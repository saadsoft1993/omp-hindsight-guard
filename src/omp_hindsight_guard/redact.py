"""Redact recognisable secrets from text before it reaches Hindsight.

Used by the proxy (every write body, including omp's automatic transcript retains, which omp does not redact)
and by the mnemopi import. Each match becomes `[REDACTED:<kind>]`; `redact_text` also returns how many of each
kind it replaced, so callers can log counts without ever logging the text.

Two families of rules:
- Token shapes that are secrets wherever they appear (AWS key ids, GitHub/GitLab/Slack/Google/npm/Hugging Face/
  Stripe/Twilio/SendGrid/Mailgun/Linear/Notion/DigitalOcean tokens, `sk-` style API keys, JWTs, Azure account
  keys, `Bearer <token>`, `Basic <base64 user:pass>`, PEM private keys, credentials inside URLs). `redact_tokens`
  applies only these, so identifiers (document ids, tags) are never rewritten by a name-based guess.
- Assignments whose *name* says secret (key, secret, token, password, credential, dsn, auth, ...) and whose
  *value* looks like one: `.env` lines, quoted assignments in code/JSON/YAML (also JSON escaped inside a string),
  unquoted YAML values, `Authorization:` and other secret-named HTTP headers, secret URL query parameters and
  `--password`/`--token`/`--secret`/`--api-key` CLI flags. Code such as `token = get_token()`, `api_key: str` or
  `KEY_PREFIX = "project:"` is left alone: calls, types, short or single-character-class values and
  placeholders are not secrets.

Every pattern runs in linear time: unbounded runs either start only where the run itself starts (a lookbehind
excludes the run's own characters) or are bounded, so adversarial input cannot stall the proxy. Strings longer
than MAX_TEXT_CHARS are refused (TextTooLarge) instead of scanned.

Pattern redaction cannot catch a secret that has no recognisable shape (a bare password in prose), nor one
split across fields or hidden with zero-width characters, homoglyphs or an extra layer of encoding.
`residual_findings` reports what still looks secret after redaction, for a human to review.
"""

import base64
import binascii
import functools
import itertools
import json
import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from urllib.parse import unquote

MARK = "[REDACTED:{}]"
MAX_TEXT_CHARS = 1_000_000


class RejectBody(ValueError):
	"""The body cannot be redacted safely and must not be forwarded."""


class TextTooLarge(RejectBody):
	"""A single string is longer than MAX_TEXT_CHARS."""


# Name segments that make an assignment secret-bearing (matched per segment, so `tokenizer`, `monkey`,
# `author` and `keyboard` do not count).
_SECRET_SEGMENTS = {
	"key",
	"apikey",
	"secret",
	"secrets",
	"token",
	"password",
	"passwd",
	"pwd",
	"pass",
	"passphrase",
	"credential",
	"credentials",
	"dsn",
	"auth",
	"privatekey",
	"accesskey",
	"clientsecret",
	# plural forms: `"tokens": [...]`, `passwords = ...`
	"keys",
	"apikeys",
	"tokens",
	"passwords",
	"passwds",
	"passphrases",
	"privatekeys",
	"accesskeys",
}
_PLACEHOLDER = re.compile(
	r"^(?:\$\{?[A-Za-z_][A-Za-z0-9_]*\}?|<[^>]*>|\*+|x{3,}|\.\.\.|…|null|none|nil|true|false|undefined"
	r"|changeme|change[_-]?me|example\w*|dummy\w*|placeholder\w*|your[_-]\w*|redacted\w*)$",
	re.IGNORECASE,
)
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
# Code references rather than literals: settings.SERVICE_API_KEY, os.environ, my_api_key, SERVICE_API_KEY.
_IDENTIFIER = re.compile(
	r"^(?:[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)+|[a-z][a-z0-9]*(?:_[a-z0-9]+)+|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+)$"
)
_HEX = re.compile(r"[0-9a-fA-F]+")


def _secret_name(name):
	parts = [p.lower() for p in re.split(r"[_.\-]+", _CAMEL.sub("_", name)) if p]
	return any(p in _SECRET_SEGMENTS for p in parts) or name.lower().replace("_", "") in _SECRET_SEGMENTS


def _secret_value(value, literal=False):
	"""A value that looks like a secret rather than code, a type, a word or a placeholder.

	`literal` says the context already makes the value a string literal (a JSON value, a quoted assignment): then
	brackets are ordinary password characters, not the mark of a call or an index expression, and a snake_case or
	dotted shape that carries a digit is a password, not a code reference (`correct_horse_7`)."""
	if value.startswith("[REDACTED") or _PLACEHOLDER.match(value):
		return False
	code_like = _IDENTIFIER.match(value) and not (literal and any(c.isdigit() for c in value))
	if (not literal and any(c in value for c in "()[]{}")) or len(value) < 6 or code_like:
		return False
	classes = sum(
		(
			any(c.islower() for c in value),
			any(c.isupper() for c in value),
			any(c.isdigit() for c in value),
		)
	)
	if classes >= 2:
		return True
	# One character class: only long unbroken runs (a random all-lowercase or all-digit key).
	return len(value) >= 24 and re.fullmatch(r"[A-Za-z0-9+/=_\-]+", value) is not None


def _literal(value, min_len):
	"""A concrete value rather than a placeholder, template, variable or code reference."""
	return (
		len(value) >= min_len
		and not _PLACEHOLDER.match(value)
		and not any(c in value for c in "{}$<>()")
		and not _IDENTIFIER.match(value)
	)


def _has_digit(value):
	return any(c.isdigit() for c in value)


# Accept callbacks take (match, value) and decide whether the matched value is a secret.
def _digit(_m, value):
	return _has_digit(value)


def _hex_mix(_m, value):
	# 32 hex chars after SK/AC: requiring both a digit and a hex letter keeps words such as SKIDDADDLE... out.
	return _has_digit(value) and any(c.isalpha() for c in value[2:])


def _notion_secret(_m, value):
	# `secret_` + 43 chars could be a long snake_case identifier; real tokens are base62 with digits and capitals.
	return _has_digit(value) and any(c.isupper() for c in value)


_JWT_ALG = frozenset(
	{
		# JWS (RFC 7518 3.1, RFC 8037) and JWE key management (RFC 7518 4.1, RFC 8037 3.2)
		"none",
		*(f"{kind}{bits}" for kind in ("HS", "RS", "ES", "PS") for bits in (256, 384, 512)),
		"ES256K",
		"EdDSA",
		"RSA1_5",
		"RSA-OAEP",
		"RSA-OAEP-256",
		"A128KW",
		"A192KW",
		"A256KW",
		"dir",
		"ECDH-ES",
		"ECDH-ES+A128KW",
		"ECDH-ES+A192KW",
		"ECDH-ES+A256KW",
		"A128GCMKW",
		"A192GCMKW",
		"A256GCMKW",
		"PBES2-HS256+A128KW",
		"PBES2-HS384+A192KW",
		"PBES2-HS512+A256KW",
	}
)
_JWT_LABEL = re.compile(r"[A-Za-z0-9+./_-]{1,24}")
_JWT_MAX_BYTES = 64


def _jwt_label(value):
	"""A `typ` or `cty` such as JWT, at+jwt or application/jwt: short, plain, and not a credential-shaped run of
	letters and digits."""
	if not isinstance(value, str) or _JWT_LABEL.fullmatch(value) is None:
		return False
	return not (len(value) >= 16 and _has_digit(value) and any(c.isalpha() for c in value))


def _public_jwt_header(value):
	"""A base64url segment that decodes to exactly the header every token of a scheme shares: a JSON object whose
	`alg` is a registered algorithm name and whose only other keys, `typ` and `cty`, are short plain labels, in at
	most 64 bytes. The values are checked, not just the key names: a nested object, an array, an unknown algorithm
	or a long or odd label could carry a secret, so none of them is exempt."""
	try:
		raw = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
		if len(raw) > _JWT_MAX_BYTES:
			return False
		header = json.loads(raw)
	except (binascii.Error, ValueError, RecursionError):
		return False
	if not isinstance(header, dict) or not set(header) <= {"alg", "typ", "cty"}:
		return False
	if not isinstance(header.get("alg"), str) or header["alg"] not in _JWT_ALG:
		return False
	return all(_jwt_label(header[key]) for key in ("typ", "cty") if key in header)


def _jwt_segment(_m, value):
	return not _public_jwt_header(value)


def _hex_named(name):
	"""A name that says the hex beside it is a key: a secret segment, `api`, or the short form `tok`."""
	parts = [p.lower() for p in re.split(r"[_.\-]+", _CAMEL.sub("_", name)) if p]
	return _secret_name(name) or any(p in ("api", "tok") for p in parts)


def _hex_secret(m, value):
	# A 64-hex run with a name that says secret (or api) beside it is a key, even when a digest word is near too.
	return _hex_named(m.group("name")) and _has_digit(value) and any(c.isalpha() for c in value)


# A 64-hex run is a checksum when something says so: `sha256:`/`sha256=`/`@sha256:`, `digest`, `checksum`, or the
# `sha256sum` output form `<hex>  <file>` (two spaces, or a space and `*` for binary mode). Anything else is
# treated as a 256-bit key: a key and a digest look the same, so an unlabelled run is redacted.
_HEX_LABEL = re.compile(
	r"(?i)(?:sha-?(?:256|384|512)(?:sum)?|digest|checksums?)[\\\"' \t:=@_\-]{0,8}(?:0x)?\Z"
)
# The word just before a digest label, on the same line: `api_key sha256:<hex>` is a key with a label stuck on it.
_NAME_BEFORE_LABEL = re.compile(r"([A-Za-z0-9_.\-]{1,40})[\\\"' \t:=@_\-]*\Z")
_SUM_LINE_AFTER = re.compile(r"(?: {2}| \*)\S")


def _hex_unlabelled(m, value):
	if not (_has_digit(value) and any(c.isalpha() for c in value)):
		return False
	before = m.string[max(0, m.start("val") - 40) : m.start("val")]
	label = _HEX_LABEL.search(before)
	if label:
		# A secret-looking name in front of the label makes the label a disguise, not a statement about the value.
		name = _NAME_BEFORE_LABEL.search(before[: label.start()])
		return bool(name and _hex_named(name.group(1)))
	line_start = m.string.rfind("\n", 0, m.start("val")) + 1
	at_line_start = not m.string[line_start : m.start("val")].strip(" \t")
	return not (at_line_start and _SUM_LINE_AFTER.match(m.string, m.end("val")))


_NTFY_RESERVED = {"docs", "static", "app", "settings", "v1", "install", "publish", "subscribe", "config"}
# Words that follow `ntfy subscribe` in a sentence, not topics.
_NTFY_PROSE = {
	"to",
	"and",
	"or",
	"the",
	"for",
	"with",
	"is",
	"a",
	"an",
	"in",
	"on",
	"from",
	"then",
	"command",
}


def _ntfy_cli_topic(m, value):
	return _ntfy_topic(m, value) and value.lower() not in _NTFY_PROSE


_NTFY_VALUE_FLAGS_PUBLISH = (
	"t|title|m|message|p|priority|T|tags|D|delay|at|in|click|i|icon|a|attach|f|filename|e|email|call|u|user|c|config"
	"|H|header|A|actions|C|cache|wait-pid|P|wait-cmd|W|token"
)
# `-p` is --poll (a switch) when subscribing, and `--since`, `--from-config` and friends take a value.
_NTFY_VALUE_FLAGS_SUBSCRIBE = "u|user|c|config|H|header|since|C|from-config|token|P|wait-pid"
_NTFY_ARG = r"""(?:"[^"\n]*"|'[^'\n]*'|[^\s"']+)"""
# The value of a flag that was written as `--flag value`: quoted, or a word that does not start with a dash.
_NTFY_VALUE = r"""(?:"[^"\n]*"|'[^'\n]*'|(?!-)[^\s"']+)"""


def _ntfy_cli(commands, valued):
	"""`ntfy <command> [flags] <topic>`: the topic is the first word that is not a flag or a flag's value. It may be
	quoted ('...' or "..."; an unbalanced quote still counts, since leaking is worse than over-redacting) and may follow
	a `--` terminator, after which it may even start with a dash.

	Each flag can be read in exactly one way, so the loop cannot backtrack exponentially on input such as
	`ntfy pub -a -a -a ...`: a flag that takes a value is followed by one (a word that does not start with a dash, or
	`=value`), a value flag followed directly by another flag is taken as a switch, and every other flag is a
	switch. The loop is also bounded (64 flags)."""
	named = rf"-{{1,2}}(?-i:{valued})"  # flags are case-sensitive: -a and -A are different flags
	flag = (
		rf"{named}(?:=(?:{_NTFY_ARG})|[ \t]+{_NTFY_VALUE})"  # takes a value
		rf"|{named}(?=[ \t]+-)"  # a value flag whose value is missing: the next word is another flag
		rf"|-{{1,2}}(?!(?-i:{valued})(?:[=\s]|$))[A-Za-z][A-Za-z0-9\-]*(?![A-Za-z0-9\-])(?:={_NTFY_ARG})?"  # a switch
	)
	return re.compile(
		rf"(?i)(?<![A-Za-z0-9_.\-/@])ntfy[ \t]+(?:{'|'.join(commands)})(?:[ \t]+(?:{flag})){{0,64}}"
		r"(?P<dd>[ \t]+--)?[ \t]+[\"']?"
		r"(?P<val>(?(dd)[A-Za-z0-9_\-]|[A-Za-z0-9_])[A-Za-z0-9_\-]*(?:,[A-Za-z0-9_\-]+)*)[\"']?"
		r"(?![A-Za-z0-9_.\-/:@])"
	)


# One topic or a comma list of them; a character may be percent-encoded (`%74opic` is `topic`).
_NTFY_TOPIC_RE = r"(?:[A-Za-z0-9_\-]|%[0-9A-Fa-f]{2})+(?:,(?:[A-Za-z0-9_\-]|%[0-9A-Fa-f]{2})+)*"


def _ntfy_topic(_m, value):
	# `ntfy.sh/docs` is a page of the service, not a topic; a list is a secret as soon as one entry is a topic.
	# The check is on the decoded name, so `%64ocs` is a page too.
	return any(t.lower() not in _NTFY_RESERVED for t in unquote(value).split(","))


def _aws_secret(_m, value):
	return _literal(value, 40) and (_has_digit(value) or "/" in value or "+" in value)


def _basic_credentials(_m, value):
	"""`Basic <x>` outside an Authorization header only when <x> is base64 of printable `user:pass`."""
	try:
		raw = base64.b64decode(value + "=" * (-len(value) % 4), validate=True)
	except (binascii.Error, ValueError):
		return False
	return b":" in raw and all(32 <= b < 127 for b in raw)


def _url_password(_m, value):
	# `http://host:8080/a/@b` is a port and a path, not a password.
	return not _PLACEHOLDER.match(value) and re.match(r"\d{1,5}(?:/|$)", value) is None


def _url_userinfo(_m, value):
	return (_HEX.fullmatch(value) is not None and len(value) >= 16) or _secret_value(value)


def _named_secret(m, value):
	# A quoted value (`q` group) is a literal, not an expression.
	return _secret_name(m.group("name")) and _secret_value(value, literal=bool(m.groupdict().get("q")))


_AUTH_SCHEMES = {"basic", "bearer", "token", "digest", "apikey", "api-key", "key", "sso-key", "negotiate"}


def _authorization(_m, value):
	return (
		value.lower() not in _AUTH_SCHEMES
		and _literal(value, 8)
		and (len(value) >= 20 or _secret_value(value))
	)


def _query_param(_m, value):
	return _literal(value, 8) and (len(value) >= 16 or _secret_value(value))


_QUERY_EXTRA = {"signature", "sig"}


def _param_name(name):
	"""A URL parameter whose name says secret: access_token, X-Amz-Signature, refresh_token, accessToken, ..."""
	parts = [p.lower() for p in re.split(r"[_.\-]+", _CAMEL.sub("_", name)) if p]
	return _secret_name(name) or any(p in _QUERY_EXTRA for p in parts)


def _url_param(m, value):
	return _param_name(m.group("name")) and _query_param(m, value)


def _cli_value(_m, value):
	return not value.startswith("-") and _literal(value, 6)


def _mysql_password(_m, value):
	return _literal(value, 1)


Accept = Callable[[re.Match, str], bool] | None
Rule = tuple[str, re.Pattern[str], Accept]

_NAME = r"[A-Za-z_][A-Za-z0-9_.\-]{0,127}"
_NB = r"(?<![A-Za-z0-9_.\-])"  # a name starts only where its run starts

# Token shapes. A rule with a `val` group replaces only that group; otherwise the whole match.
_TOKEN_RULES: list[Rule] = [
	(
		"private-key",
		re.compile(
			r"-----BEGIN [A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?"
			r"(?:-----END [A-Z0-9 ]{0,64}PRIVATE KEY(?: BLOCK)?-----|\Z)"
		),
		None,
	),
	(
		"aws-access-key",
		re.compile(r"(?<![A-Za-z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Za-z0-9])"),
		None,
	),
	(
		"github-token",
		re.compile(r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
		None,
	),
	(
		"gitlab-token",
		re.compile(
			r"(?<![A-Za-z0-9_])(?:(?:glpat|gldt|glrt|glptt|glft|glsoat|glcbt|gloas|glimt|glagent)-[A-Za-z0-9_\-]{20,}"
			r"|GR1348941[A-Za-z0-9_\-]{20,})"
		),
		None,
	),
	("slack-token", re.compile(r"(?<![A-Za-z0-9])xox[abeoprs]-[A-Za-z0-9-]{10,}"), None),
	("google-api-key", re.compile(r"(?<![A-Za-z0-9])AIza[0-9A-Za-z_\-]{35}"), None),
	("npm-token", re.compile(r"(?<![A-Za-z0-9])npm_[A-Za-z0-9]{36}"), None),
	("huggingface-token", re.compile(r"(?<![A-Za-z0-9])hf_[A-Za-z0-9]{30,}"), None),
	("stripe-key", re.compile(r"(?<![A-Za-z0-9])(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"), None),
	("twilio-key", re.compile(r"(?<![A-Za-z0-9])(?:SK|AC)[0-9a-f]{32}(?![A-Za-z0-9])"), _hex_mix),
	(
		"sendgrid-key",
		re.compile(r"(?<![A-Za-z0-9_\-])SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}(?![A-Za-z0-9_\-])"),
		None,
	),
	("mailgun-key", re.compile(r"(?<![A-Za-z0-9_\-])key-[0-9a-f]{32}(?![A-Za-z0-9])"), None),
	("linear-key", re.compile(r"(?<![A-Za-z0-9_])lin_(?:api|oauth)_[A-Za-z0-9]{32,}"), None),
	("notion-token", re.compile(r"(?<![A-Za-z0-9_])ntn_[A-Za-z0-9]{30,}"), None),
	("notion-token", re.compile(r"(?<![A-Za-z0-9_])secret_[A-Za-z0-9]{43}(?![A-Za-z0-9_])"), _notion_secret),
	("digitalocean-token", re.compile(r"(?<![A-Za-z0-9_])do[opr]_v1_[0-9a-f]{64}(?![A-Za-z0-9])"), None),
	(
		"azure-key",
		re.compile(
			r"(?i)(?<![A-Za-z0-9])(?:AccountKey|SharedAccessKey)=(?P<val>[A-Za-z0-9+/]{20,512}={0,2})"
		),
		None,
	),
	(
		"jwt",
		re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"),
		None,
	),
	# A single base64url segment that starts like a JWT header or payload (a truncated or split token).
	("jwt", re.compile(r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{40,}"), _jwt_segment),
	("clickup-token", re.compile(r"(?<![A-Za-z0-9_])pk_\d+_[A-Za-z0-9]{20,}"), None),
	# Exactly 64 hex characters (git SHAs are 40, shorter hashes are left alone) beside a key, token, secret,
	# password or api name, as an assignment or in prose ("the token is <hex>"): redacted even when a digest word
	# is nearby. The rule after this one catches every unlabelled 64-hex run.
	(
		"hex-secret",
		re.compile(
			r"(?<![A-Za-z0-9_.\-])(?P<name>[A-Za-z_][A-Za-z0-9_.\-]{0,80})(?:[\\\"']{0,3}[ \t]{0,8}[:=][ \t]{0,8}"
			r"|_|[ \t]{1,8}(?:is[ \t]{1,8})?)[\\\"']{0,3}(?:0[xX])?(?P<val>[0-9A-Fa-f]{64,})(?![A-Za-z0-9])"
		),
		_hex_secret,
	),
	# Any other hex run of 64 or more characters, bounded by anything but a letter or digit (so `tok_<hex>`,
	# `<hex>-<hex>` and a 128-hex run are caught, while a 40-hex git SHA is not), is redacted unless it is labelled as
	# a checksum (see _hex_unlabelled).
	(
		"hex-secret",
		re.compile(r"(?<![A-Za-z0-9])(?:0[xX])?(?P<val>[0-9A-Fa-f]{64,})(?![A-Za-z0-9])"),
		_hex_unlabelled,
	),
	# AWS secret access keys have no shape of their own: only the name beside a 40-character value gives them away.
	(
		"aws-secret-key",
		re.compile(
			r"(?i)(?<![A-Za-z0-9])(?:aws[_\-]?secret[_\-]?access[_\-]?key|secretaccesskey)"
			r"[\s:=\"'\\]{1,12}(?P<val>[A-Za-z0-9/+]{40})(?![A-Za-z0-9/+=])"
		),
		_aws_secret,
	),
	# ntfy topics are the only credential of a topic URL: replace the topic(s), keep the host. A comma list
	# (`a,b`) subscribes to several topics. Without a scheme the host must look like a host (a dot or a port), and
	# must not follow a `/` or `@`, so paths such as `src/ntfy/client.py` are left alone.
	# The command line: `ntfy publish [flags] <topic> ...` and `ntfy subscribe [flags] <topic>`. Flags that take a
	# value are skipped with their value, so `--title "x"` is not taken for the topic.
	(
		"ntfy-topic",
		_ntfy_cli(("pub", "publish", "send", "trigger"), _NTFY_VALUE_FLAGS_PUBLISH),
		_ntfy_cli_topic,
	),
	(
		"ntfy-topic",
		_ntfy_cli(("sub", "subscribe"), _NTFY_VALUE_FLAGS_SUBSCRIBE),
		_ntfy_cli_topic,
	),
	(
		"ntfy-topic",
		re.compile(
			r"(?i)(?<![A-Za-z0-9])(?:https?|wss?)://[A-Za-z0-9.\-]{0,100}ntfy[A-Za-z0-9.\-]{0,100}(?::\d{1,5})?/"
			r"(?P<val>" + _NTFY_TOPIC_RE + r")(?![A-Za-z0-9_\-])"
		),
		_ntfy_topic,
	),
	(
		"ntfy-topic",
		re.compile(
			r"(?i)(?<![A-Za-z0-9.\-/@:])(?:[A-Za-z0-9\-]{1,100}\.){0,10}[A-Za-z0-9\-]{0,100}ntfy[A-Za-z0-9\-]{0,100}"
			r"(?:(?:\.[A-Za-z0-9\-]{1,100}){1,10}(?::\d{1,5})?|:\d{1,5})/"
			r"(?P<val>" + _NTFY_TOPIC_RE + r")(?![A-Za-z0-9_\-])"
		),
		_ntfy_topic,
	),
	# `NTFY_TOPIC=name`, `export NTFY_TOPIC="name"`, `"ntfyTopic": "name"`: the topic is the credential.
	(
		"ntfy-topic",
		re.compile(
			r"(?i)(?<![A-Za-z0-9])[A-Za-z0-9_]{0,40}ntfy[_.\-]?topics?[\\\"']{0,3}[ \t]{0,8}[:=][ \t]{0,8}[\\\"']{0,3}"
			r"(?P<val>" + _NTFY_TOPIC_RE + r")(?![A-Za-z0-9_\-])"
		),
		_ntfy_topic,
	),
	# `sk-...` keys (issued by several model vendors) and `Bearer <token>`: the token must contain a digit, so
	# prose such as "sk-learn-compatible-estimators" or "Bearer authentication-scheme-description" (and words
	# like task-runner or disk-usage) never match. A real key without a single digit is vanishingly unlikely.
	("api-key", re.compile(r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_\-]{20,}"), _digit),
	("bearer-token", re.compile(r"(?i)\bbearer[ \t]{1,8}(?P<val>[A-Za-z0-9._~+/=\-]{20,4096})"), _digit),
	(
		"basic-auth",
		re.compile(
			r"(?i)(?<![A-Za-z0-9])basic[ \t]{1,8}(?P<val>[A-Za-z0-9+/]{8,4096}={0,2})(?![A-Za-z0-9+/=])"
		),
		_basic_credentials,
	),
	# scheme://user:password@ (user may be empty; the password may contain '/').
	(
		"url-credentials",
		re.compile(
			r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,30}://[^\s:/@\"'<>\[\]]{0,256}:(?P<val>[^\s@\"'<>]{1,256})@"
		),
		_url_password,
	),
	# scheme://<key>@host (Sentry DSNs and other key-only userinfo).
	(
		"url-credentials",
		re.compile(r"(?i)(?<![a-z0-9+.\-])[a-z][a-z0-9+.\-]{0,30}://(?P<val>[A-Za-z0-9_\-]{16,256})@"),
		_url_userinfo,
	),
]

_VALUE = r"[^\s\"'\\]{1,1024}"

# Name-based rules: run by redact_text only.
_NAME_RULES: list[Rule] = [
	(
		"authorization",
		re.compile(
			r"(?i)(?<![A-Za-z0-9_])(?:proxy-)?authorization\\{0,7}[\"']?[ \t]{0,8}[:=][ \t]{0,8}\\{0,7}[\"']?"
			r"[ \t]{0,8}(?:(?:basic|bearer|token|digest|apikey|api-key|key|sso-key|negotiate)[ \t]{1,8})?"
			r"(?P<val>[^\s\"'\\,;]{1,4096})"
		),
		_authorization,
	),
	# HTTP-style headers with a dashed name (X-Api-Key: v, Private-Token: v), at line start or after a quote.
	(
		"header",
		re.compile(
			r"(?<![^\s\"'])(?P<name>[A-Za-z][A-Za-z0-9]{0,63}(?:-[A-Za-z0-9]{1,63}){1,8}):[ \t]{0,8}"
			rf"(?P<val>{_VALUE})"
		),
		_named_secret,
	),
	# curl -H "apikey: v" / --header 'token: v'.
	(
		"header",
		re.compile(
			r"(?<![A-Za-z0-9_\-])(?:-H|--header)[ \t=]{1,8}[\"']?(?P<name>[A-Za-z][A-Za-z0-9_\-]{0,63}):[ \t]{0,8}"
			rf"(?P<val>{_VALUE})"
		),
		_named_secret,
	),
	(
		"url-param",
		# The name is matched by meaning (`_param_name`), not from a fixed list: a pre-signed URL carries
		# X-Amz-Signature and X-Amz-Security-Token, an OAuth redirect carries refresh_token and id_token.
		re.compile(r"(?i)[?&;](?P<name>[A-Za-z][A-Za-z0-9_.\-]{0,60})=(?P<val>[^&#\s\"'<>\\]{1,2048})"),
		_url_param,
	),
	(
		"cli-flag",
		re.compile(
			r"(?<![A-Za-z0-9_\-])--(?:password|passwd|pass|token|secret|api-key|apikey|api-token|access-token"
			r"|auth-token|client-secret)(?:[ \t]{1,8}|=)(?P<q>[\"']?)(?P<val>[^\s\"'\\]{1,1024})(?P=q)"
		),
		_cli_value,
	),
	# mysql -pSECRET (password glued to -p). psql/ssh `-p` is a port and is not matched.
	(
		"cli-flag",
		re.compile(
			r"(?<![A-Za-z0-9_\-])(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)\b[^\n|;&]{0,256}?"
			r"[ \t]-p(?P<q>[\"']?)(?P<val>[^\s\"'\\]{1,256})(?P=q)"
		),
		_mysql_password,
	),
	# KEY=value at line start, after a space/semicolon or after an escaped newline (.env, shell export,
	# `API_KEY=x npm start`); no spaces around '=' so `token = x` is not this rule, and `f(token=x)` (after '(')
	# is not either. An unquoted value runs to whitespace and may contain '#', ';' and quotes; it stops at an
	# escaped newline/quote and at `;NAME=` (the next assignment).
	(
		"env-assignment",
		re.compile(
			rf"(?m)(?:^|(?<=[ \t;])|(?<=\\n))(?:export[ \t]{{1,8}})?(?P<name>{_NAME})="
			r"(?:(?P<q>[\"'])(?P<val>[^\"'\r\n\\]{1,1024})(?P=q)"
			r"|(?P<uval>(?:[^\s\\;]|\\(?![nrt\"'])|;(?![A-Za-z_][A-Za-z0-9_]{0,127}=)){1,1024}))"
		),
		_named_secret,
	),
	# name = "value" / name: 'value' / "name": "value" (code, JSON, YAML, TOML), also JSON-escaped inside a
	# string (\"name\":\"value\", any escaping depth).
	(
		"assignment",
		re.compile(
			rf"{_NB}(?P<name>{_NAME})\\{{0,7}}[\"']?[ \t]{{0,8}}[:=][ \t]{{0,8}}(?P<e>\\{{0,7}})(?P<q>[\"'])"
			r"(?P<val>[^\"'\s\\]{1,1024})(?P=e)(?P=q)"
		),
		_named_secret,
	),
	# YAML `name: value` with an unquoted scalar, alone on its line.
	(
		"assignment",
		re.compile(
			rf"(?m)^[ \t]{{0,64}}(?:-[ \t]{{1,8}})?(?P<name>{_NAME}):[ \t]{{1,64}}"
			r"(?P<val>[^\s\"'#{}\[\](),]{1,1024})[ \t]{0,64}$"
		),
		_named_secret,
	),
	# Spaced `name = value` alone on its line (~/.aws/credentials, .pypirc, .my.cnf, TOML, INI), with an
	# optional trailing comment. The value is unquoted: quoted values are the `assignment` rule above.
	(
		"assignment",
		re.compile(
			rf"(?m)^[ \t]{{0,64}}(?P<name>{_NAME})[ \t]{{0,8}}=[ \t]{{0,8}}"
			r"(?P<val>[^\s\"'#]{1,1024})(?:[ \t]+[#;][^\n]{0,1024})?[ \t\r]{0,64}$"
		),
		_named_secret,
	),
	# .npmrc: `//registry.example.com/:_authToken=<value>` (the name follows `:` or `/`, so no rule above
	# sees a name start there).
	(
		"assignment",
		re.compile(r"(?<=[:/])(?P<name>_[A-Za-z][A-Za-z0-9_.\-]{0,63})=(?P<val>[^\s\"'\\]{1,1024})"),
		_named_secret,
	),
]


def _check_size(text):
	if len(text) > MAX_TEXT_CHARS:
		raise TextTooLarge(f"string longer than {MAX_TEXT_CHARS} characters")


def _apply(text, rules, counts):
	for kind, pattern, accept in rules:
		groups = [g for g in ("val", "uval") if g in pattern.groupindex]

		def repl(m, kind=kind, accept=accept, groups=groups):
			g = next((g for g in groups if m.group(g) is not None), None)
			value = m.group(g) if g else m.group(0)
			if value.startswith("[REDACTED") or (accept is not None and not accept(m, value)):
				return m.group(0)
			counts[kind] += 1
			if g is None:
				return MARK.format(kind)
			whole, base = m.group(0), m.start()
			return whole[: m.start(g) - base] + MARK.format(kind) + whole[m.end(g) - base :]

		text = pattern.sub(repl, text)
	return text


def _redact_shapes(text, extra_secrets, counts):
	for secret in extra_secrets:
		if secret and len(secret) >= 8 and secret in text:
			counts["proxy-key"] += text.count(secret)
			text = text.replace(secret, MARK.format("proxy-key"))
	return _apply(text, _TOKEN_RULES, counts)


def redact_tokens(text: str, extra_secrets: Iterable[str] = ()) -> tuple[str, Counter]:
	"""Token-shape rules only (no name-based rules): for identifier fields such as tags and document ids."""
	_check_size(text)
	counts: Counter = Counter()
	if not text:
		return text, counts
	return _redact_shapes(text, extra_secrets, counts), counts


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> tuple[str, Counter]:
	"""Return `text` with secrets replaced by `[REDACTED:<kind>]`, and a Counter of replacements per kind."""
	_check_size(text)
	counts: Counter = Counter()
	if not text:
		return text, counts
	text = _redact_shapes(text, extra_secrets, counts)
	return _apply(text, _NAME_RULES, counts), counts


_RUN = re.compile(r"(?<![A-Za-z0-9+/_=\-])[A-Za-z0-9+/_=\-]{24,}")
_UUID = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")
_SEGMENTS = re.compile(r"[/_\-+=]+")
_RESIDUAL_URL = re.compile(r"://[^/\s@:]{0,256}:(?P<val>[^@\s/]{1,256})@")
_RESIDUAL_ASSIGN = re.compile(
	r"(?i)(?:secret|token|password|passwd|api[_-]?key|private[_-]?key)(?P<sep>\W{0,3})(?P<val>\S{8,256})"
)
_ASSIGN_PREFIX = re.compile(r"[\w.\-]{0,128}[=:]{1,2}")
# `name = value` or `name: value` with a secret-named name, spaces allowed (INI, TOML, ~/.aws/credentials).
_RESIDUAL_SPACED = re.compile(
	r"(?<![\w.\-])(?P<name>[A-Za-z_][\w.\-]{0,127})[ \t]{0,8}[:=][ \t]{0,8}(?P<val>[^\s\"'#,;]{8,256})"
)
# Literal words used in documentation examples such as scheme://user:password@host.
_EXAMPLE_PASSWORDS = {"password", "pass", "passwd", "pwd", "pw", "secret"}


def _alnum_mix(value):
	return _has_digit(value) and any(c.isalpha() for c in value)


def _key_piece(piece):
	"""A long piece that mixes letters and digits often, as random keys do; words such as SchoolManagementEC2
	or hex ids such as i-082c37fe509909a9d do not."""
	if len(piece) < 16 or _HEX.fullmatch(piece) or not _alnum_mix(piece):
		return False
	kinds = ["d" if c.isdigit() else "u" if c.isupper() else "l" for c in piece]
	changes = sum(a != b for a, b in itertools.pairwise(kinds))
	return changes * 3 >= len(piece)


def _entropy(s):
	n = len(s)
	return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


# Subresource-integrity / npm lockfile hashes: `sha512-<88 base64>`, exact lengths only.
_INTEGRITY = re.compile(
	r"(?<![A-Za-z0-9+/_=\-])(?:sha256-[A-Za-z0-9+/]{43}=|sha384-[A-Za-z0-9+/]{64}|sha512-[A-Za-z0-9+/]{86}==)"
	r"(?![A-Za-z0-9+/=])"
)


def residual_findings(text: str) -> list[tuple[str, int]]:
	"""What still looks secret in (already redacted) text: a list of (kind, character offset)."""
	found = []
	# Integrity hashes are digests of public files; blank them (same length, so offsets hold) before scanning.
	text = _INTEGRITY.sub(lambda m: "x" * len(m.group(0)), text)
	for m in _RUN.finditer(text):
		run = m.group(0)
		if text.endswith("[REDACTED:", 0, m.start()):
			continue
		if (_HEX.fullmatch(run) and len(run) <= 64) or _UUID.fullmatch(run):
			continue
		if run.startswith("eyJ") and _public_jwt_header(run):
			continue
		# Names, paths, URLs, settings and cloud ids (SERVICE_ACTIVE=1, blog/13878/web-push, eipalloc-0c89…)
		# are words or short/hex pieces between separators; a key has at least one long random-looking piece.
		if not any(_key_piece(p) for p in _SEGMENTS.split(run)):
			continue
		if _entropy(run) >= 4.0:
			found.append(("high-entropy", m.start()))
	for m in _RESIDUAL_URL.finditer(text):
		value = m.group("val")
		if "[REDACTED" in m.group(0) or value.lower() in _EXAMPLE_PASSWORDS or not _url_password(m, value):
			continue
		found.append(("url-credentials", m.start()))
	for m in _RESIDUAL_ASSIGN.finditer(text):
		value = m.group("val").strip("\"'`,;!\\()[]{}")
		prefix = _ASSIGN_PREFIX.match(value)
		if prefix:
			value = value[prefix.end() :].strip("\"'`\\()[]{}")
		elif not any(c in m.group("sep") for c in ":="):
			continue  # prose ("the token, base64/...") rather than an assignment
		if "[REDACTED" in value or not (_secret_value(value) and _alnum_mix(value)):
			continue
		found.append(("secret-assignment", m.start()))
	for m in _RESIDUAL_SPACED.finditer(text):
		value = m.group("val")
		if "[REDACTED" in value or not _secret_name(m.group("name")):
			continue
		if _secret_value(value) and _alnum_mix(value):
			found.append(("secret-assignment", m.start()))
	return sorted(found, key=lambda f: f[1])


_TOP_IDENTIFIERS = {
	"async",
	"budget",
	"tags_match",
	"update_mode",
	"types",
	"tags",
	"document_tags",
	"id",
}
_ITEM_IDENTIFIERS = {"document_id", "timestamp", "update_mode", "tags"}


@functools.lru_cache(maxsize=8)
def _share_link(prefixes: tuple[str, ...]):
	alt = "|".join(re.escape(p) for p in prefixes)
	return re.compile(f"(?:{alt})([A-Za-z0-9_-]{{8,128}})(?![A-Za-z0-9_-])")


# Field names that hold an ntfy topic (the name set of the `NTFY_TOPIC=` text rule): ntfy_topic, NTFY_TOPIC, ntfyTopic,
# ntfy-topics, MY_NTFY_TOPIC. In a JSON body the key and the value are separate strings, so the text rule cannot see
# the pair; the value of such a field is redacted here, at any depth.
_NTFY_KEY = re.compile(r"(?i)[A-Za-z0-9_.]{0,40}ntfy[_.\-]?topics?")
_NTFY_FIELD_VALUE = re.compile(r"(?P<pre>[\\\"']{0,3})(?P<val>" + _NTFY_TOPIC_RE + r")(?![A-Za-z0-9_\-])")


def _ntfy_field_value(text):
	"""(prefix, topic, rest) when a string starts with an ntfy topic (optionally quoted, after any whitespace), else
	None. The whitespace is part of the prefix and is kept."""
	lead = len(text) - len(text.lstrip())
	m = _NTFY_FIELD_VALUE.match(text, lead)
	if m and _ntfy_topic(m, m.group("val")):
		return text[:lead] + m.group("pre"), m.group("val"), text[m.end() :]
	return None


def residual_json(value, link_prefixes: Iterable[str] = ()) -> list[tuple[str, int]]:
	"""`residual_findings` over the content strings of an already redacted JSON body: [(kind, offset)].

	The identifier positions `redact_json` validates are skipped, and so are base64 image blocks. The id after an
	allow-listed share-link prefix is blanked first, as the import's own scan does. Only kinds and offsets are
	returned, never text."""
	found: list[tuple[str, int]] = []
	prefixes = tuple(link_prefixes)

	def scan(text):
		if prefixes:
			text = _share_link(prefixes).sub(
				lambda m: m.group(0)[: m.start(1) - m.start(0)] + "x" * len(m.group(1)), text
			)
		found.extend(residual_findings(text))

	def topic_field(k, x):
		"""A topic-named field whose value is still a topic: the redaction missed it."""
		if not _NTFY_KEY.fullmatch(k):
			return
		if isinstance(x, str):
			if _ntfy_field_value(x) is not None:
				found.append(("ntfy-topic", 0))
		elif isinstance(x, list):
			for e in x:
				topic_field(k, e)
		elif isinstance(x, dict):
			for e in x.values():
				topic_field(k, e)

	def walk(v):
		if isinstance(v, str):
			scan(v)
		elif isinstance(v, list):
			for x in v:
				walk(x)
		elif isinstance(v, dict):
			source = v.get("source")
			if v.get("type") == "image" and isinstance(source, dict) and source.get("type") == "base64":
				return
			for k, x in v.items():
				topic_field(k, x)
				walk(x)

	def walk_except(d, skip):
		if not isinstance(d, dict):
			return walk(d)
		for k, x in d.items():
			if k not in skip:
				topic_field(k, x)
				walk(x)

	def item(i):
		if not isinstance(i, dict):
			return walk(i)
		for k, x in i.items():
			if k in _ITEM_IDENTIFIERS:
				continue
			topic_field(k, x)
			if k == "entities" and isinstance(x, list):
				for e in x:
					walk_except(e, {"type"})
			else:
				walk(x)

	if not isinstance(value, dict):
		walk(value)
		return found
	for k, x in value.items():
		if k in _TOP_IDENTIFIERS:
			continue
		topic_field(k, x)
		if k == "trigger":
			walk_except(x, {"mode"})
		elif k == "items" and isinstance(x, list):
			for i in x:
				item(i)
		else:
			walk(x)
	return found


# Identifier positions (document ids, tags, top-level mental model id) must match this; anything else is
# refused rather than forwarded, so an id or tag can never carry free text past the name-based rules.
_ID = re.compile(r"[A-Za-z0-9:_.\-/@ ]{1,200}")
# A document id is read back by path (`GET .../documents/<id>`), and the proxy takes exactly one path segment of
# these characters: an id the importer could never read back (a space, a slash) is refused when it is written.
_DOC_ID = re.compile(r"[A-Za-z0-9:_.\-@]{1,200}")
# Timestamps: ISO-8601 with an optional offset, or a bare date.
_TIMESTAMP = re.compile(r"[0-9T:.+\-Z ]{1,64}")
_MEDIA_TYPE = re.compile(r"image/[A-Za-z0-9.+\-]{1,64}")
_BASE64_DATA = re.compile(r"[A-Za-z0-9+/=_\-\s]*")


def redact_json(value, extra_secrets: Iterable[str] = (), counts: Counter | None = None):
	"""Redact every string in a decoded JSON request body. Returns (value, counts).

	Every string gets `redact_text`, except identifier positions of the Hindsight request shapes, which get the
	token-shape rules only (`redact_tokens`) so document ids stay stable and a resend replaces rather than
	duplicates: top-level async, budget, tags_match, update_mode, types[*], tags[*], document_tags[*], id,
	trigger.mode; items[*].document_id, timestamp, tags[*], update_mode, entities[*].type. Base64 image blocks in
	items[*].content keep `type`, `source.data` and `source.media_type` byte-identical. Ids and tags that do not
	match `_ID` raise RejectBody.
	"""
	counts = Counter() if counts is None else counts
	extra = tuple(extra_secrets)

	def full(s):
		out, c = redact_text(s, extra)
		counts.update(c)
		return out

	def tokens(v):
		if not isinstance(v, str):
			return walk(v)
		out, c = redact_tokens(v, extra)
		counts.update(c)
		return out

	def ident(v):
		if not isinstance(v, str):
			return tokens(v)
		if not _ID.fullmatch(v):
			raise RejectBody("invalid identifier")
		rewritten = tokens(v)
		# An identifier that must stay stable may have token shapes rewritten, but it may not carry a
		# name-and-value assignment. The alphabet allows `:` and spaces, so an assignment can be written without
		# any of the spacing the line-anchored rules need (`password:<value>`, `note password: <value>`): look
		# at every adjacent pair of words instead.
		words = [w for w in re.split(r"[:\s/@]+", rewritten) if w]
		if any(_secret_name(a) and _secret_value(b, literal=True) for a, b in itertools.pairwise(words)):
			raise RejectBody("identifier carries a secret")
		if redact_text(rewritten, extra)[0] != rewritten:
			raise RejectBody("identifier carries a secret")
		return rewritten

	def doc_id(v):
		# One invariant for writing and reading back: only the characters of _DOC_ID, no `..` (the proxy refuses it
		# in a path), and nothing the token rules would rewrite (the stored id must be the one the importer recorded).
		if isinstance(v, str) and (not _DOC_ID.fullmatch(v) or ".." in v or tokens(v) != v):
			raise RejectBody("invalid document id")
		return ident(v)

	def timestamp(v):
		if isinstance(v, str) and not _TIMESTAMP.fullmatch(v):
			raise RejectBody("invalid timestamp")
		return tokens(v)

	def tag(v):
		if not isinstance(v, str):
			raise RejectBody("tags must be strings")
		return ident(v)

	def tag_list(v):
		if v is None:
			return v
		if not isinstance(v, list):
			raise RejectBody("tags must be a list")
		return [tag(t) for t in v]

	def token_list(v):
		return [ident(x) for x in v] if isinstance(v, list) else walk(v)

	def keep(v):
		return v

	def secret_leaf(v):
		"""Everything under a secret-named key (a string, or a list or object of them): a value that looks like
		a secret is replaced whole, anything else still gets the ordinary text rules."""
		if isinstance(v, str):
			_check_size(v)
			if _secret_value(v, literal=True):
				counts["assignment"] += 1
				return MARK.format("assignment")
			return full(v)
		if isinstance(v, list):
			return [secret_leaf(x) for x in v]
		if isinstance(v, dict):
			return {k: secret_leaf(x) for k, x in v.items()}
		return v

	def ntfy_leaf(v):
		"""The value of a topic-named field (a string, or a list or object of them): the topic in it is replaced."""
		if isinstance(v, str):
			_check_size(v)
			found = _ntfy_field_value(v)
			if found is None:
				return full(v)
			pre, _, rest = found
			counts["ntfy-topic"] += 1
			return pre + MARK.format("ntfy-topic") + full(rest)
		if isinstance(v, list):
			return [ntfy_leaf(x) for x in v]
		if isinstance(v, dict):
			return {k: ntfy_leaf(x) for k, x in v.items()}
		return v

	def obj(d, special):
		out = {}
		for k, x in d.items():
			fn = special.get(k)
			if fn is not None:
				out[k] = fn(x)
			elif _NTFY_KEY.fullmatch(k) and isinstance(x, str | list | dict):
				out[k] = ntfy_leaf(x)
			elif _secret_name(k) and isinstance(x, str | list | dict):
				out[k] = secret_leaf(x)
			else:
				out[k] = walk(x)
		return out

	def walk(v):
		if isinstance(v, str):
			return full(v)
		if isinstance(v, list):
			return [walk(x) for x in v]
		if isinstance(v, dict):
			return obj(v, {})
		return v

	def is_image(b):
		if not isinstance(b, dict):
			return False
		source = b.get("source")
		return b.get("type") == "image" and isinstance(source, dict) and source.get("type") == "base64"

	def image(b):
		source = b["source"]
		media, data = source.get("media_type"), source.get("data")
		if not (isinstance(media, str) and _MEDIA_TYPE.fullmatch(media)):
			raise RejectBody("invalid image media type")
		if not (isinstance(data, str) and _BASE64_DATA.fullmatch(data)):
			raise RejectBody("image data is not base64")
		return obj(b, {"type": keep, "source": lambda s: obj(s, {"data": keep, "media_type": keep})})

	def content(v):
		if not isinstance(v, list):
			return walk(v)
		return [image(b) if is_image(b) else walk(b) for b in v]

	def entities(v):
		if not isinstance(v, list):
			return walk(v)
		return [obj(e, {"type": ident}) if isinstance(e, dict) else walk(e) for e in v]

	item_fields = {
		"document_id": doc_id,
		"timestamp": timestamp,
		"update_mode": ident,
		"tags": tag_list,
		"entities": entities,
		"content": content,
	}

	def items(v):
		if not isinstance(v, list):
			return walk(v)
		return [obj(i, item_fields) if isinstance(i, dict) else walk(i) for i in v]

	def trigger(v):
		return obj(v, {"mode": ident}) if isinstance(v, dict) else walk(v)

	top_fields = {
		"async": ident,
		"budget": ident,
		"tags_match": ident,
		"update_mode": ident,
		"types": token_list,
		"tags": tag_list,
		"document_tags": tag_list,
		"id": ident,
		"trigger": trigger,
		"items": items,
	}
	if isinstance(value, dict):
		return obj(value, top_fields), counts
	return walk(value), counts
