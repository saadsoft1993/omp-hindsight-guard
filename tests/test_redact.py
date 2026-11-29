import base64
import hashlib
import os
import re
import subprocess
import sys
import time

import pytest

from omp_hindsight_guard.redact import (
	MAX_TEXT_CHARS,
	RejectBody,
	TextTooLarge,
	redact_json,
	redact_text,
	redact_tokens,
	residual_findings,
	residual_json,
)

# Fake credentials in the real shapes. Built by concatenation so this file never holds a scanner-bait literal.
AWS = "AKIA" + "Q3EXAMPLE7KZ2M4P"
GH_PAT = "ghp_" + "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8"
GH_FINE = "github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnopqrstuvwxyz"
GL_PAT = "glpat-" + "x9Yz8Wv7Ut6Sr5Qp4On3"
SK_PROJ = "sk-proj-" + "Ab12Cd34Ef56Gh78Ij90Kl12Mn34Op56"
SK_ANT = "sk-ant-api03-" + "Zz9Yy8Xx7Ww6Vv5Uu4Tt3Ss2Rr1Qq0Pp"
SLACK = "xoxb-" + "123456789012-abcdefABCDEF"
GOOGLE = "AIza" + "SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q"
JWT = "eyJhbGciOiJIUzI1NiJ9" + ".eyJzdWIiOiIxMjM0NTY3ODkwIn0" + ".dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
# A fake PEM block, assembled so no scanner sees a begin/end pair in this file.
PEM = (
	"-----BEGIN OPENSSH " + "PRIVATE KEY-----\n"
	"b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW\n"
	"-----END OPENSSH " + "PRIVATE KEY-----"
)

# Fake values for assignments. Neutral names, so a secret scanner does not mistake this file for a leak; the
# redactor still sees the name next to the value in the test inputs, which are f-strings built from these.
V_ABC = "abc123def456" + "ghi"
V_QW = "Qw3rty9876" + "abc"
V_CS = "q9W8e7R6" + "t5Y4"
V_HEX = "9f8e7d6c5b4a" + "39281706f5e4d3c2b1a0"
V_QQ = "Qq9Ww8Ee7Rr6"
V_B64 = "dXNlcjpo" + "dW50ZXIyMg=="
V_TOK = "abcdefgh" + "12345678"
V_XAPI = "abc123secret" + "XYZ"
V_PP = "Pp0Oo9Ii8Uu7"
V_RR = "Rr5Tt6Yy7Uu8"
V_GHCLI = "abcdEF" + "123456"
V_BEARER = "abcDEF123456" + "ghiJKL789mno"


def redacted(text):
	out, counts = redact_text(text)
	return out, dict(counts)


@pytest.mark.parametrize(
	("text", "secret", "kind"),
	[
		(f"aws id {AWS} here", AWS, "aws-access-key"),
		(f"token: {GH_PAT}", GH_PAT, "github-token"),
		(f"{GH_FINE} was pasted", GH_FINE, "github-token"),
		(f"use {GL_PAT} for the api", GL_PAT, "gitlab-token"),
		(f"SK_PROJ={SK_PROJ}", SK_PROJ, "api-key"),
		(f"the key is {SK_ANT}.", SK_ANT, "api-key"),
		(f"slack {SLACK}", SLACK, "slack-token"),
		(f"maps {GOOGLE}", GOOGLE, "google-api-key"),
		(f"jwt {JWT}", JWT, "jwt"),
		(f"key:\n{PEM}\nafter", "b3BlbnNzaC1rZXktdjEAAAAA", "private-key"),
		(
			f"curl -H 'Authorization: Bearer {V_BEARER}'",
			V_BEARER,
			"bearer-token",
		),
	],
)
def test_token_shapes_are_redacted(text, secret, kind):
	out, counts = redacted(text)
	assert secret not in out
	assert counts.get(kind, 0) >= 1, counts
	assert f"[REDACTED:{kind}]" in out


def test_truncated_private_key_is_redacted_to_the_end():
	out, counts = redacted("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA7x\nmore")
	assert "MIIEowIBAAKCAQEA7x" not in out and counts["private-key"] == 1


def test_url_credentials_keep_user_and_host():
	out, counts = redacted("DATABASE_URL is postgres://app:S3cretPw9@db.example:5432/app")
	assert "S3cretPw9" not in out
	assert "postgres://app:[REDACTED:url-credentials]@db.example:5432/app" in out
	assert counts == {"url-credentials": 1}


@pytest.mark.parametrize(
	("text", "secret"),
	[
		(f"API_KEY={V_ABC}", V_ABC),
		('export GITHUB_TOKEN="Zq81mmPa0x"', "Zq81mmPa0x"),
		("DB_PASSWORD=hunter22", "hunter22"),
		(f"API_KEY={V_ABC} npm start", V_ABC),
		(f"cd app; GITLAB_TOKEN={V_QW} make deploy", V_QW),
		(
			"  aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",
			"wJalrXUtnFEMI/K7MDENG/bPxRfiCYzEXAMPLEKEY",
		),
		("SENTRY_DSN=https://abc123@o1.ingest.sentry.example/42", "abc123@o1"),
		('password = "Tr0ub4dor&3"', "Tr0ub4dor&3"),
		(f'{{"client_secret": "{V_CS}"}}', V_CS),
		("db:\n  password: s3cretValue9\n", "s3cretValue9"),
		(f"apiToken: {V_HEX}", V_HEX),
	],
)
def test_secret_assignments_are_redacted(text, secret):
	out, counts = redacted(text)
	assert secret not in out, out
	assert sum(counts.values()) >= 1


# Ordinary code, prose and identifiers: nothing here may be redacted or reported.
ORDINARY = [
	"token = get_token()",
	"password_field = forms.CharField(max_length=128)",
	"def f(api_key: str, token: str | None = None):",
	'KEY_PREFIX = "project:"',
	"const tokenizer = new AutoTokenizer(config);",
	'auth = request.headers["Authorization"]',
	"monkey_key_id = 3",
	"TOKEN_TYPE=bearer",
	"apiToken: ${HINDSIGHT_API_TOKEN}",
	"apiToken: <YOUR_KEY>",
	"password: changeme",
	"commit 67edf5f2c1d9a8b7e6f5a4b3c2d1e0f9a8b7c6d5 fixed the bug",
	"uuid 550e8400-e29b-41d4-a716-446655440000 and sha256 fd170af576ab82de03047e1122eafd474d8fcfd4",
	"run the task-runner, then disk-usage, then sk-learn-compatible-estimators",
	"clone https://git@example.com/org/repo.git or https://user@host/path",
	"The Authorization header uses the Bearer authentication-scheme-description.",
	"secret_santa: the team party is on Friday",
	"if not api_key:\n    raise ValueError('missing key')",
	"export PATH=$HOME/.local/bin:$PATH",
	"keys = sorted(bank_keys.items())",
	"client = Client(api_key=settings.SERVICE_API_KEY)",
	"run(url, token=self.token, auth=auth_tuple)",
	"API_KEY=$SERVICE_API_KEY npm start",
	"SECRET_KEY=DJANGO_SECRET_KEY python manage.py check",
	"see https://docs.python.org/3/library/re.html?highlight=key#module-re and https://example.com:8080/a/@me",
	"commits 67edf5f and 9fceb02d0ae598e95dc970b74767f19372d61af8",
	"ssh -p 2222 deploy@host",
	"psql -h db.example -p 5432 -U app",
	'curl -H "Content-Type: application/json" -H "Accept: */*" https://api.example.com/v1/items',
	"# API keys\n\n- Set `API_KEY` in `.env`.\n- **Token**: use the `gh` CLI.\n- [docs](https://x.dev/auth)",
	'headers = {"Authorization": f"Bearer {token}"}',
	'url = f"https://api.example.com/v1/x?token={token}&page={page}"',
	'print(f"token={token} api_key={api_key}")',
	"basic authentication is enabled; the basic idea is simple",
	"mytool --token $GITHUB_TOKEN --password <password>",
	"mysql -u root -p app_db",
]


@pytest.mark.parametrize("text", ORDINARY)
def test_ordinary_code_and_prose_untouched(text):
	out, counts = redacted(text)
	assert out == text, out
	assert counts == {}


def test_extra_secrets_exact_match():
	key = "f00dfeed" * 8
	out, counts = redact_text(f"proxy key {key} leaked", [key])
	assert key not in out and counts["proxy-key"] == 1


def test_idempotent():
	once, _ = redact_text(f"API_KEY={V_ABC} and {GH_PAT}")
	twice, counts = redact_text(once)
	assert twice == once and not counts


# Provider and context shapes. Fake values, assembled at runtime.
HEX32 = "0123456789abcdef" * 2
F3_CASES = [
	# JSON escaped inside a string (tool-call arguments), single and double escaping.
	('{\\"password\\":\\"hunter2Xyz\\"}', "hunter2Xyz", "assignment"),
	('{\\\\\\"password\\\\\\":\\\\\\"hunter2Xyz\\\\\\"}', "hunter2Xyz", "assignment"),
	('args: "{\\"client_secret\\": \\"q9W8e7R6t5Y4\\"}"', "q9W8e7R6t5Y4", "assignment"),
	# Query-string / URL parameters.
	(
		"GET https://api.example.com/v1/me?access_token=AbC123dEf456GhI789&page=2",
		"AbC123dEf456GhI789",
		"url-param",
	),
	(
		"https://bucket.s3.amazonaws.com/f?X-Amz-Date=1&signature=9aB8cD7eF6gH5iJ4",
		"9aB8cD7eF6gH5iJ4",
		"url-param",
	),
	("https://maps.example.com/x?apikey=Zz11Yy22Xx33&sig=Ww44Vv55Uu66", "Zz11Yy22Xx33", "url-param"),
	(f"callback?a=1&amp;client_secret={V_QQ}", V_QQ, "url-param"),
	# URL userinfo: empty user, '/' in the password, key-only DSN.
	("REDIS_URL is redis://:S3cretPass@cache:6379/0", "S3cretPass", "url-credentials"),
	("postgres://app:pa/ss9Word@db.example/app", "pa/ss9Word", "url-credentials"),
	(f"sentry at https://{HEX32}@o1.ingest.sentry.example/1", HEX32, "url-credentials"),
	# Authorization schemes and headers.
	(f'curl -H "Authorization: Basic {V_B64}" https://x', V_B64, "basic-auth"),
	("proxy sent basic YWRtaW46UzNjcmV0IQ== upstream", "YWRtaW46UzNjcmV0IQ==", "basic-auth"),
	(f"Authorization: Token {V_TOK}", V_TOK, "authorization"),
	('{\\"Authorization\\": \\"Token Kk1Ll2Mm3Nn4\\"}', "Kk1Ll2Mm3Nn4", "authorization"),
	(f'curl -H "X-Api-Key: {V_XAPI}" https://x', V_XAPI, "header"),
	(f"curl --header 'apikey: {V_PP}' https://x", V_PP, "header"),
	(f"Private-Token: {V_RR}", V_RR, "header"),
	# CLI flags.
	("mytool login --password hunter22 --verbose", "hunter22", "cli-flag"),
	("mytool login --password=hunter22", "hunter22", "cli-flag"),
	(f"gh auth --token {V_GHCLI}", V_GHCLI, "cli-flag"),
	("vault write --secret 'Qq12345678' x", "Qq12345678", "cli-flag"),
	("client --api-key Zz9988776655 run", "Zz9988776655", "cli-flag"),
	("mysql -h db -u root -pS3cret app", "S3cret", "cli-flag"),
	("mysqldump -u root -p'Hu7nter' app", "Hu7nter", "cli-flag"),
	# dotenv values containing '#', ';' and '"'.
	("PASSWORD=ab;c9Xq7Zr", "c9Xq7Zr", "env-assignment"),
	("API_KEY=abc#def123ghi", "def123ghi", "env-assignment"),
	('DB_PASSWORD=Pa"ss9word', "ss9word", "env-assignment"),
	# Provider shapes.
	(f"twilio SK{HEX32} and", f"SK{HEX32}", "twilio-key"),
	(f"account AC{HEX32}", f"AC{HEX32}", "twilio-key"),
	(
		"SG." + "aB1cD2eF3gH4iJ5kL6mN7o" + "." + "pQ8rS9tU0vW1xY2zA3bC4dE5fG6hI7jK8lM9nO0pQ1r",
		"pQ8rS9tU0vW1",
		"sendgrid-key",
	),
	(f"mailgun key-{HEX32}", HEX32, "mailgun-key"),
	("linear lin_api_" + "Ab1Cd2Ef3Gh4" * 4, "Ab1Cd2Ef3Gh4", "linear-key"),
	("notion ntn_" + "Ab1Cd2Ef3Gh4" * 4, "Ab1Cd2Ef3Gh4", "notion-token"),
	("notion secret_" + "Ab1Cd2Ef3Gh4" * 3 + "Ij5Kl6M", "Ab1Cd2Ef3Gh4", "notion-token"),
	("do dop_v1_" + HEX32 * 2, HEX32, "digitalocean-token"),
	(
		"DefaultEndpointsProtocol=https;AccountName=x;AccountKey="
		+ "Ab1+Cd2/" * 11
		+ "==;EndpointSuffix=core",
		"Ab1+Cd2/",
		"azure-key",
	),
]


@pytest.mark.parametrize(("text", "secret", "kind"), F3_CASES)
def test_context_and_provider_shapes_are_redacted(text, secret, kind):
	out, counts = redacted(text)
	assert secret not in out, out
	assert counts.get(kind, 0) >= 1, counts


def test_redaction_keeps_surrounding_text():
	out, _ = redacted("redis://:S3cretPass@cache:6379/0 and ?access_token=AbC123dEf456GhI789&page=2")
	assert (
		out
		== "redis://:[REDACTED:url-credentials]@cache:6379/0 and ?access_token=[REDACTED:url-param]&page=2"
	)
	out, _ = redacted('{\\"password\\":\\"hunter2Xyz\\"}')
	assert out == '{\\"password\\":\\"[REDACTED:assignment]\\"}'
	out, _ = redacted("cd app; PASSWORD=ab;c9Xq7Zr make")
	assert out == "cd app; PASSWORD=[REDACTED:env-assignment] make"


def test_idempotent_over_new_shapes():
	once, _ = redact_text("\n".join(text for text, _, _ in F3_CASES))
	twice, counts = redact_text(once)
	assert twice == once and not counts


def test_redact_tokens_skips_name_based_rules():
	out, counts = redact_tokens(f"project:API_KEY={V_ABC} {GH_PAT}")
	assert V_ABC in out and GH_PAT not in out
	assert dict(counts) == {"github-token": 1}


def test_text_too_large():
	assert issubclass(TextTooLarge, RejectBody) and issubclass(RejectBody, ValueError)
	big = "a" * (MAX_TEXT_CHARS + 1)
	for fn in (redact_text, redact_tokens):
		with pytest.raises(TextTooLarge):
			fn(big)
	with pytest.raises(TextTooLarge):
		redact_json({"items": [{"content": big}]})
	redact_text("a" * MAX_TEXT_CHARS)


SMALL, LARGE = 100_000, 200_000


def adversarial(n):
	"""Inputs that make a backtracking or quadratic pattern blow up, each about n characters long."""
	return {
		"spaces": lambda: " " * n,
		"tabs": lambda: "\t" * n,
		"spaces-and-tabs": lambda: " \t" * (n // 2),
		"indented-names": lambda: (" " * 60 + "a") * (n // 61),
		"dots": lambda: "a." * (n // 2),
		"equals": lambda: "=" * n,
		"colons": lambda: ":" * n,
		"base64": lambda: base64.b64encode(os.urandom(n * 3 // 4)).decode().rstrip("="),
		"query": lambda: "?a=" * (n // 3),
		"query-names": lambda: "?key=" * (n // 5),
		"schemes": lambda: "a://x:" * (n // 6),
		"dashes": lambda: "a-" * (n // 2),
		"assignments": lambda: " A=x;" * (n // 5),
		"escaped": lambda: '\\"' * (n // 2),
		"mysql": lambda: "mysql " * (n // 6),
		"authorization": lambda: "Authorization: Bearer " * (n // 22),
		"pem": lambda: "-----BEGIN " * (n // 11),
		"yaml-names": lambda: ("a" * 60 + ":") * (n // 61),
		"spaced-assignments": lambda: ("password = " + "a" * 30 + "\n") * (n // 42),
		"spaced-no-newline": lambda: "password = " + "a" * n,
		"spaced-long-names": lambda: ("a" * 120 + "  =  x y\n") * (n // 130),
		"spaced-comments": lambda: ("token = abc123XYZ " + "# c " * 40 + "\n") * (n // 200),
		"url-param-names": lambda: ("&" + "a" * 59) * (n // 60),
		"url-param-pairs": lambda: ("&token=" + "x" * 10) * (n // 17),
		"npmrc": lambda: "/:_" * (n // 3),
		"residual-spaced": lambda: ("secret_" + "a" * 100 + " = ") * (n // 110),
	}


def cpu_seconds(text):
	"""Best of seven CPU times for redacting and scanning text (CPU time, so a busy machine does not count)."""
	best = float("inf")
	for _ in range(7):
		start = time.process_time()
		redact_text(text)
		residual_findings(text)
		best = min(best, time.process_time() - start)
	return best


@pytest.mark.parametrize("name", list(adversarial(10)))
def test_adversarial_input_scales_linearly(name):
	"""Doubling the input must not much more than double the work (a quadratic pattern would quadruple it).

	A ratio (a quadratic pattern gives 4, so 3.5 still catches it), not a wall-clock bound: the absolute speed depends on the machine, the growth does not. Below
	0.02 s timer noise dominates the ratio, so only the loose absolute ceiling applies there.
	"""
	small = cpu_seconds(adversarial(SMALL)[name]())
	large = cpu_seconds(adversarial(LARGE)[name]())
	assert large < 15, f"{name}: {large:.1f} s for {LARGE} characters"
	if small >= 0.02:
		assert large / small < 3.5, f"{name}: {small:.3f} s -> {large:.3f} s for 2x the input"


# residual_findings
PLANTED = "q8Zr2LmX0vB7nT4yW1cK9pD6sF3hJ5gA"


@pytest.mark.parametrize(
	("text", "kind"),
	[
		(f"the log line had {PLANTED} in it", "high-entropy"),
		("connect to amqp://guest:hunter22@rabbit/vhost", "url-credentials"),
		("password: S0meth1ngLong", "secret-assignment"),
		('{"api_key": "Zq81mmPa0x77"}', "secret-assignment"),
	],
)
def test_residual_findings_report_leftovers(text, kind):
	found = residual_findings(text)
	assert kind in [k for k, _ in found], found
	assert all(isinstance(offset, int) and 0 <= offset < len(text) for _, offset in found)


@pytest.mark.parametrize("text", ORDINARY)
def test_residual_findings_quiet_on_ordinary_text(text):
	assert residual_findings(text) == []


def test_residual_findings_quiet_after_redaction():
	text = "\n".join(t for t, _, _ in F3_CASES) + f"\n{GH_PAT} {AWS} {JWT} postgres://app:S3cretPw9@db/x"
	out, _ = redact_text(text)
	assert residual_findings(out) == [], [out[o : o + 40] for _, o in residual_findings(out)]
	marks_and_ids = (
		"[REDACTED:github-token] [REDACTED:url-credentials] [REDACTED:assignment]\n"
		"git 67edf5f2c1d9a8b7e6f5a4b3c2d1e0f9a8b7c6d5 uuid 550e8400-e29b-41d4-a716-446655440000\n"
		"sha256 " + "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
	)
	assert residual_findings(marks_and_ids) == []


# redact_json
def test_redact_json_identifier_positions_get_token_rules_only():
	body = {
		"async": True,
		"document_tags": ["source:omp"],
		"items": [
			{
				"content": f"user pasted {AWS}",
				"context": "omp",
				"document_id": "sess-1",  # a token-shaped id is refused, not rewritten: see test_review5_fixes
				"timestamp": "2026-11-09T10:00:00Z",
				"tags": ["project:acme-app", "leak:" + GH_PAT],
				"metadata": {"session_id": "abc", "password": "hunter2Value"},
				"entities": [{"text": f"key {AWS}", "type": "PERSON"}],
			}
		],
	}
	out, counts = redact_json(body)
	item = out["items"][0]
	assert AWS not in item["content"] and AWS not in item["entities"][0]["text"]
	assert item["document_id"] == "sess-1"
	assert item["tags"] == ["project:acme-app", "leak:[REDACTED:github-token]"]
	assert item["timestamp"] == "2026-11-09T10:00:00Z" and item["entities"][0]["type"] == "PERSON"
	assert item["metadata"] == {"session_id": "abc", "password": "[REDACTED:assignment]"}
	assert out["async"] is True and out["document_tags"] == ["source:omp"]
	assert counts["aws-access-key"] == 2 and counts["assignment"] == 1 and counts["github-token"] == 1


def test_redact_json_identifier_names_elsewhere_are_fully_redacted():
	body = {
		"items": [
			{
				"content": "x",
				"metadata": {"data": GH_PAT, "type": f"key {AWS}", "id": f"API_KEY={V_ABC}"},
			}
		],
		"nested": {"id": f"API_KEY={V_ABC}", "data": {"type": AWS}},
		"trigger": {"mode": "on_retain", "note": f"API_KEY={V_ABC}"},
	}
	out, _ = redact_json(body)
	meta = out["items"][0]["metadata"]
	assert meta["data"] == "[REDACTED:github-token]" and AWS not in meta["type"]
	assert meta["id"] == "API_KEY=[REDACTED:env-assignment]"
	assert out["nested"] == {
		"id": "API_KEY=[REDACTED:env-assignment]",
		"data": {"type": "[REDACTED:aws-access-key]"},
	}
	assert out["trigger"] == {"mode": "on_retain", "note": "API_KEY=[REDACTED:env-assignment]"}


def test_redact_json_name_based_rules_skip_identifier_positions():
	body = {"id": "model:api-key-1", "types": ["world", "experience"], "budget": "mid", "tags_match": "any"}
	out, counts = redact_json(body)
	assert out == body and not counts


@pytest.mark.parametrize(
	"body",
	[
		{"items": [{"content": "x", "document_id": f"sess\nAPI_KEY={V_ABC}"}]},
		{"items": [{"content": "x", "document_id": ""}]},
		{"items": [{"content": "x", "document_id": "a" * 201}]},
		{"items": [{"content": "x", "tags": ["ok", "bad{tag}"]}]},
		{"items": [{"content": "x", "tags": [3]}]},
		{"items": [{"content": "x", "tags": "project:x"}]},
		{"tags": ['password="hunter2Value"']},
		{"document_tags": ["a\tb"]},
		{"id": "model?id=1"},
		{
			"items": [
				{
					"content": [
						{"type": "image", "source": {"type": "base64", "media_type": "text/x", "data": ""}}
					]
				}
			]
		},
		{
			"items": [
				{
					"content": [
						{
							"type": "image",
							"source": {"type": "base64", "media_type": "image/png", "data": "a b!"},
						}
					]
				}
			]
		},
	],
)
def test_redact_json_rejects_invalid_identifiers(body):
	with pytest.raises(RejectBody):
		redact_json(body)


def test_redact_json_preserves_image_blocks():
	data = base64.b64encode(b"AKIA" + os.urandom(3000) + AWS.encode()).decode()
	block = {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": data}}
	text_block = {"type": "text", "text": f"see {AWS}"}
	body = {"items": [{"content": [text_block, block], "document_id": "doc-1"}]}
	out, counts = redact_json(body)
	content = out["items"][0]["content"]
	assert content[1] == block and content[1]["source"]["data"] is data
	assert content[0] == {"type": "text", "text": "see [REDACTED:aws-access-key]"}
	assert dict(counts) == {"aws-access-key": 1}


# SEC-4 shapes: low-entropy fakes assembled at runtime.
CLICKUP = "pk_1_" + "ab" * 12
SEGMENT = "eyJ" + "ab" * 24
HEX64 = "ab12" * 16
AWS_SECRET = "aB1/" * 10


@pytest.mark.parametrize(
	("text", "kind", "secret"),
	[
		(f"token {CLICKUP} end", "clickup-token", CLICKUP),
		(f'{{"t": "{SEGMENT}"}}', "jwt", SEGMENT),
		(f"API_TOKEN={HEX64}\n", "hex-secret", HEX64),
		(f"client_secret: {HEX64}", "hex-secret", HEX64),
		(f'{{"password": "{HEX64}"}}', "hex-secret", HEX64),
		(f"the api key is {HEX64} ok", "hex-secret", HEX64),
		(f'\\"token\\": \\"{HEX64}\\"', "hex-secret", HEX64),
		(f"aws_secret_access_key = {AWS_SECRET}", "aws-secret-key", AWS_SECRET),
		(f'"SecretAccessKey": "{AWS_SECRET}"', "aws-secret-key", AWS_SECRET),
		("see https://ntfy." + "example.org/" + "ab" * 8, "ntfy-topic", "ab" * 8),
		("http://my-ntfy-box:8080/" + "ab" * 8 + "?x=1", "ntfy-topic", "ab" * 8),
		("https://ntfy.sh/ab", "ntfy-topic", "/ab"),
		("https://ntfy.sh/x", "ntfy-topic", "/x"),
	],
)
def test_sec4_shapes_are_redacted(text, kind, secret):
	out, counts = redact_text(text)
	assert secret not in out
	assert counts[kind] >= 1


def test_sec4_ntfy_keeps_the_host():
	out, _ = redact_text("https://ntfy." + "example.org/" + "ab" * 8)
	assert out == "https://ntfy.example.org/[REDACTED:ntfy-topic]"


@pytest.mark.parametrize(
	"text",
	[
		f"sha256: {HEX64}",
		f"sha256sum {HEX64}  release.tar.gz",
		f"checksum={HEX64}",
		f"digest: {HEX64}",
		f"image: registry.example.org/app@sha256:{HEX64}",
		f'{{"digest": "sha256:{HEX64}"}}',
		f"{HEX64}  build/output.bin",
		"commit " + "ab12" * 10 + " fixed it",  # a git SHA is 40 hex
		"x" + HEX64,  # glued to other characters
		"0123456789" * 6 + "0123",  # all digits
		"https://ntfy.sh/docs",
		"https://example.org/" + "ab" * 8,  # not an ntfy host
		"pk_x_" + "ab" * 12,
		"eyJ" + "ab" * 10,  # too short for a token
		"aws_secret_access_key = " + "ab" * 5,  # not 40 chars
		"the SecretAccessKey field is " + "ab" * 20 + " words",  # no assignment separator after the name
	],
)
def test_sec4_leaves_lookalikes_alone(text):
	assert redact_text(text)[0] == text


def test_sec4_short_ntfy_topic_is_redacted_but_reserved_routes_stay():
	assert redact_text("https://ntfy.sh/ab")[0] == "https://ntfy.sh/[REDACTED:ntfy-topic]"
	assert redact_text("https://ntfy.sh/v1/health")[0] == "https://ntfy.sh/v1/health"


def test_sec4_hashed_document_id_survives():
	doc_id = "mnemopi:alpha:x@h" + HEX64
	out, _ = redact_json({"items": [{"content": "c", "document_id": doc_id}]})
	assert out["items"][0]["document_id"] == doc_id


def _b64u(raw):
	return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


# A public header (alg/typ/cty only, long enough for the single-segment rule) and a payload that is not one.
PUBLIC_HEADER = _b64u(b'{"alg":"RS256","typ":"JWT","cty":"JWT"}')
PAYLOAD_SEGMENT = _b64u(b'{"sub":"1234567890","name":"ab ab ab ab ab"}')
# Real digests of a fixed input (public, built at runtime), as an npm lockfile writes them.
INTEGRITY_512 = "sha512-" + base64.b64encode(hashlib.sha512(b"x").digest()).decode()
INTEGRITY_256 = "sha256-" + base64.b64encode(hashlib.sha256(b"x").digest()).decode()


@pytest.mark.parametrize(
	"text",
	[
		"curl -d hi ntfy.sh/" + "ab" * 8,
		"curl -d hi ntfy.example.org/ab",
		"curl -d hi my-ntfy:8080/x",
		"https://ntfy.sh/" + "ab" * 8 + "," + "cd" * 8,
		"ntfy.sh/ab,cd",
		"https://ntfy.sh/" + "a" * 100,
	],
)
def test_sec4_ntfy_without_scheme_and_lists(text):
	out, counts = redact_text(text)
	assert counts["ntfy-topic"] == 1
	assert "ab" * 8 not in out and "/ab" not in out and "/x" not in out and "cd" * 8 not in out
	assert "a" * 100 not in out and ",cd" not in out


@pytest.mark.parametrize(
	"text",
	[
		"src/ntfy/client.py",
		"see ntfy.sh/docs",
		"https://ntfy.sh/v1/health",
		"ntfy.sh/",
		"import ntfy.sh",
	],
)
def test_sec4_ntfy_lookalikes_stay(text):
	assert redact_text(text)[0] == text


def test_sec4_public_jwt_header_is_not_redacted_or_a_residual():
	text = f"header {PUBLIC_HEADER} only"
	assert redact_text(text)[0] == text
	assert residual_findings(text) == []
	standard = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
	assert residual_findings(f"x {standard} y") == []


def test_sec4_other_jwt_segments_are_still_redacted():
	out, counts = redact_text(f"payload {PAYLOAD_SEGMENT} end")
	assert PAYLOAD_SEGMENT not in out and counts["jwt"] == 1
	# A header that carries anything beyond alg/typ/cty (a key id) is not the shared header.
	kid = _b64u(b'{"alg":"RS256","typ":"JWT","kid":"ab ab ab ab ab ab"}')
	out, counts = redact_text(f"h {kid}")
	assert kid not in out and counts["jwt"] == 1


@pytest.mark.parametrize(
	"header",
	[
		b'{"alg":"RS256","cty":{"client_secret":"' + b"q7Zk" * 6 + b'"}}',  # a nested object under cty
		b'{"alg":"RS256","typ":["' + b"q7Zk" * 6 + b'"]}',  # an array
		b'{"alg":"' + b"q7Zk" * 6 + b'","typ":"JWT"}',  # an algorithm nobody registered
		b'{"alg":"HS256","typ":"' + b"q7Zk" * 12 + b'"}',  # a long label
		b'{"alg":"HS256","typ":"' + b"ab_" + b"Q7zk" * 5 + b'"}',  # a secret-shaped label (too long, odd)
		b'{"alg":"HS256","typ":"' + b"Q7zk" * 5 + b'"}',  # 20 letters and digits: credential-shaped
		b'{"alg":"HS256","cty":"' + b"Q7zk" * 5 + b'"}',  # the same under cty
		b'{"alg":"' + b"Q7zk" * 10 + b'"}',  # a 40-character secret as the algorithm
		b'{"alg":"HS256","typ":"JWT","cty":"' + b"Q7zk" * 12 + b'"}',  # over 64 bytes decoded
		b'{"alg":"HS256","typ":"JWT","enc":"' + b"q7Zk" * 6 + b'"}',  # another key
	],
)
def test_sec5_jwt_header_exemption_checks_values_not_only_key_names(header):
	segment = _b64u(header)
	text = f"header {segment} end"
	out, counts = redact_text(text)
	assert segment not in out and counts["jwt"] == 1
	assert residual_findings(text) != []


def test_sec5_standard_jwt_headers_stay_exempt():
	for raw in (
		b'{"alg":"HS256","typ":"JWT"}',
		b'{"alg":"RS256","typ":"JWT","cty":"JWT"}',
		b'{"alg":"EdDSA","typ":"at+jwt"}',
		b'{"alg":"none"}',
		b'{"alg":"ECDH-ES+A128KW","cty":"application/json"}',
	):
		segment = _b64u(raw)
		if len(segment) < 40:  # the segment rule only looks at long ones; the residual scan sees all
			assert residual_findings(f"x {segment} y") == []
			continue
		text = f"header {segment} only"
		assert redact_text(text)[0] == text
		assert residual_findings(text) == []


def test_sec5_a_deeply_nested_header_does_not_crash_the_scan():
	segment = _b64u(b'{"alg":' + b"[" * 100000)
	assert segment not in redact_text(f"x {segment}")[0]


@pytest.mark.parametrize("integrity", [INTEGRITY_512, INTEGRITY_256])
def test_sec4_integrity_hashes_are_not_residual_findings(integrity):
	text = f'"integrity": "{integrity}",'
	assert (
		residual_findings(f"v {integrity[:-4]}") != []
	)  # the scan does look at this shape without the exemption
	assert residual_findings(text) == []
	assert redact_text(text)[0] == text


def test_sec4_integrity_exemption_is_exact():
	# Wrong length: not an integrity hash, so the scan still looks at it.
	odd = INTEGRITY_512[:-4]
	assert residual_findings(f"v {odd}") != []


# --- ntfy: websocket URLs and the command line ---------------------------------------------------------------------

TOPIC = "alerts-" + "q7zk" * 3


@pytest.mark.parametrize(
	"text",
	[
		f"wss://ntfy.sh/{TOPIC}/ws",
		f"ws://ntfy.example.org:8080/{TOPIC}/ws",
		f"WSS://my-ntfy-box/{TOPIC}/json",
		f"curl -s https://ntfy.sh/{TOPIC}/sse",
	],
)
def test_sec5_ntfy_websocket_urls_lose_their_topic(text):
	out, counts = redact_text(text)
	assert TOPIC not in out and counts["ntfy-topic"] == 1
	assert out.split("//")[1].split("/")[0] == text.split("//")[1].split("/")[0]  # the host is kept


@pytest.mark.parametrize(
	"command",
	[
		f"ntfy publish {TOPIC} hello",
		f"ntfy pub {TOPIC}",
		f"ntfy subscribe {TOPIC}",
		f"ntfy sub {TOPIC}",
		f"ntfy sub --poll {TOPIC}",
		f"ntfy sub -p {TOPIC}",  # -p is a switch when subscribing
		f"ntfy sub --since=all {TOPIC}",
		f"ntfy sub --since 10m {TOPIC}",
		f'ntfy publish --title "disk is full" --priority high {TOPIC} "see the log"',
		f"ntfy pub -p 5 -T warning,skull {TOPIC} msg",  # -p takes a value when publishing
		f"ntfy publish -u user:pass {TOPIC} hello",
		f"ntfy subscribe {TOPIC},other-{TOPIC}",
		f"NTFY Publish {TOPIC} hi",
		f"echo hi | ntfy publish {TOPIC}",
	],
)
def test_sec5_ntfy_command_line_topics_are_redacted(command):
	out, counts = redact_text(command)
	assert TOPIC not in out and counts["ntfy-topic"] == 1, out


@pytest.mark.parametrize(
	"command",
	[
		f'ntfy publish "{TOPIC}" hello',
		f"ntfy subscribe '{TOPIC}'",
		f'ntfy pub "{TOPIC}"',
		f"ntfy publish -- {TOPIC} hello",
		f"ntfy sub -- '{TOPIC}'",
		f'ntfy publish --title "disk full" --priority high -- "{TOPIC}" "see the log"',
		f'ntfy publish -p 5 -- "-{TOPIC}" msg',  # after `--` a topic may start with a dash
		f"ntfy subscribe '{TOPIC},other-{TOPIC}'",
		f"ntfy publish \"{TOPIC}' unbalanced",  # a quote that never closes still hides nothing
	],
)
def test_sec5_ntfy_quoted_topics_and_the_option_terminator(command):
	out, counts = redact_text(command)
	assert TOPIC not in out and counts["ntfy-topic"] == 1, out


def test_sec5_a_quoted_topic_keeps_its_quotes_and_the_rest():
	out, _ = redact_text(f'ntfy publish --title "a b" "{TOPIC}" "the message"')
	assert out == 'ntfy publish --title "a b" "[REDACTED:ntfy-topic]" "the message"'


def test_sec5_ntfy_command_line_keeps_the_rest_of_the_command():
	out, _ = redact_text(f'ntfy pub -p 5 --title "hi there" {TOPIC} message')
	assert out == 'ntfy pub -p 5 --title "hi there" [REDACTED:ntfy-topic] message'


@pytest.mark.parametrize(
	"text",
	[
		"use ntfy subscribe to listen for alerts",
		"ntfy publish --help",
		"run ntfy to publish messages",
		"the ntfy subscribe command",
		"src/ntfy publish.py",
		"ntfy publishing is easy",
	],
)
def test_sec5_ntfy_prose_stays(text):
	assert redact_text(text)[0] == text


# --- a bare 64-hex run is a key until something labels it a checksum ------------------------------------------------

KEY64 = "c3d4" * 16


@pytest.mark.parametrize(
	"text",
	[
		KEY64,
		f"here it is: {KEY64}",
		f"key {KEY64} end",
		f'{{"value": "{KEY64}"}}',
		f"id={KEY64}",
		f"hash {KEY64}",  # a hash of what? not labelled as a checksum
		f"x\n{KEY64}\ny",
		f"{KEY64} release.tar.gz",  # one space: not the sha256sum layout
		f"note {KEY64}  trailing words",  # two spaces, but not at the start of a line
		f"api_digest: {KEY64}",  # a secret name beside it wins over the digest word
	],
)
def test_sec5_an_unlabelled_64_hex_run_is_redacted(text):
	out, counts = redact_text(text)
	assert KEY64 not in out and counts["hex-secret"] == 1, out
	assert residual_findings(out) == []


@pytest.mark.parametrize(
	"text",
	[
		f"sha256:{KEY64}",
		f"sha256: {KEY64}",
		f"SHA256={KEY64}",
		f"sha-256 {KEY64}",
		f"sha256 {KEY64}",
		f"image: registry.example.org/app@sha256:{KEY64}",
		f'{{"digest": "{KEY64}"}}',
		f'{{"digest": "sha256:{KEY64}"}}',
		f'{{\\"digest\\": \\"sha256:{KEY64}\\"}}',
		f"digest: {KEY64}",
		f"Checksum = {KEY64}",
		f"checksums: {KEY64}",
		f"sha256sum {KEY64}  release.tar.gz",
		f"{KEY64}  release.tar.gz",  # sha256sum output
		f"{KEY64} *release.tar.gz",  # sha256sum binary mode
		f"build log\n{KEY64}  dist/app.whl\n{KEY64}  dist/app.tar.gz",
		"0123456789" * 6 + "0123",  # all digits
		"x" + KEY64,  # glued to other characters
		"commit " + "ab12" * 10 + " fixed it",  # a git SHA is 40 hex
	],
)
def test_sec5_labelled_checksums_survive(text):
	out, counts = redact_text(text)
	assert out == text and counts["hex-secret"] == 0
	assert residual_findings(text) == []


def test_sec5_each_run_is_judged_on_its_own():
	other = "e5f6" * 16
	text = f"sha256: {KEY64}\nsecret value {other}"
	assert redact_text(text)[0] == f"sha256: {KEY64}\nsecret value [REDACTED:hex-secret]"


def linear_in_a_subprocess(text, timeout=5):
	"""Run redact_text and residual_findings on `text` in a fresh interpreter with a hard timeout: a pattern that
	backs off exponentially hangs for minutes, so any generous bound tells it from a linear one, and a loaded
	machine cannot make a correct pattern fail."""
	code = (
		"import sys\n"
		"from omp_hindsight_guard.redact import redact_text, residual_findings\n"
		"text = sys.stdin.read()\n"
		"redact_text(text)\n"
		"residual_findings(text)\n"
	)
	proc = subprocess.run(
		[sys.executable, "-c", code], input=text, capture_output=True, text=True, timeout=timeout, check=False
	)
	assert proc.returncode == 0, proc.stderr[-500:]


# --- ntfy command-line scanning is linear: no input makes it back off exponentially ---------------------------------


@pytest.mark.parametrize(
	"text",
	[
		"ntfy pub" + " -a" * 40,
		"ntfy sub" + " -a" * 40,
		"ntfy pub" + " -p" * 40,
		"ntfy sub" + " -p" * 40,
		"ntfy pub" + " -P" * 40,
		"ntfy pub" + " -T" * 40,
		"ntfy publish" + " --title x" * 40,
		"ntfy publish" + " --title" * 40,
		"ntfy subscribe" + " --since 1" * 40,
		"ntfy pub" + " -a=x" * 40,
		"ntfy pub" + ' -a "x"' * 40,
		"ntfy pub" + " -a" * 4000,
		"ntfy pub" + " " * 5000 + "-",
	],
)
def test_sec6_ntfy_flag_scanning_does_not_backtrack(text):
	linear_in_a_subprocess(text)


def test_sec6_a_topic_after_many_flags_is_still_found():
	command = "ntfy pub" + " -a -T x" * 20 + f" {TOPIC} hello"
	out, counts = redact_text(command)
	assert TOPIC not in out and counts["ntfy-topic"] == 1


def test_sec6_flag_names_are_case_sensitive_but_commands_are_not():
	assert TOPIC not in redact_text(f"NTFY PUB -A x -a y {TOPIC}")[0]
	# -P takes a value when publishing, -p too: both skip their value and find the topic after it
	assert TOPIC not in redact_text(f"ntfy publish -P 1 -p 2 {TOPIC}")[0]


# --- hex keys joined by separators or inside longer runs; env-variable and percent-encoded ntfy topics ---------------

GIT_SHA = "67edf5f2c1d9a8b7e6f5a4b3c2d1e0f9a8b7c6d5"  # 40 hex: a git object name, not a key


@pytest.mark.parametrize(
	"text",
	[
		f"tok_{KEY64}",
		f"k-{KEY64}-z",
		f"{KEY64}-{KEY64}",  # two keys joined by a dash: both
		f"{KEY64}_{KEY64}",
		f"{KEY64}{KEY64}",  # 128 hex: a longer pure run is redacted whole
		f"{KEY64}0",  # 65 hex
		f"{KEY64}.tar.gz",
		f"key=prefix_{KEY64}_suffix",
		f"(see {KEY64}).",
		"a" * 3 + "1" + "f" * 66,  # a long run with a digit
	],
)
def test_sec7_a_64_hex_key_with_separators_or_in_a_longer_run_is_redacted(text):
	out, counts = redact_text(text)
	assert counts["hex-secret"] >= 1, out
	assert not any(len(run) >= 40 for run in re.findall(r"[0-9a-fA-F]+", out)), out


def test_sec7_every_key_of_a_joined_pair_is_redacted():
	other = "e5f6" * 16
	out, counts = redact_text(f"{KEY64}-{other}")
	assert out == "[REDACTED:hex-secret]-[REDACTED:hex-secret]" and counts["hex-secret"] == 2


@pytest.mark.parametrize(
	"text",
	[
		GIT_SHA,
		f"commit {GIT_SHA}",
		f"tag_{GIT_SHA}",
		f"{GIT_SHA}-{GIT_SHA}",  # still two 40-hex names
		f"sha256-{KEY64}",
		f"sha256_{KEY64}",
		f"sha512: {KEY64 + KEY64}",  # a labelled 128-hex digest
		f"sha384={'ab12' * 24}",
		f"digest-{KEY64 + KEY64}",
		f"{KEY64 + KEY64}  release.tar.gz",  # sha512sum output
		"0" * 130,  # all digits
		"deadbeef" * 9,  # letters only: no digit, nothing key-like
		"x" + KEY64,  # glued to a letter: another rule's business
		KEY64 + "g",
	],
)
def test_sec7_git_shas_and_labelled_digests_survive(text):
	out, counts = redact_text(text)
	assert out == text and counts["hex-secret"] == 0


@pytest.mark.parametrize(
	"text",
	[
		"NTFY_TOPIC=" + TOPIC,
		"export NTFY_TOPIC=" + TOPIC,
		f'export NTFY_TOPIC="{TOPIC}"',
		f"NTFY_TOPIC='{TOPIC}'",
		f"ntfy_topic = {TOPIC}",
		f"MY_NTFY_TOPIC: {TOPIC}",
		f'{{"NTFY_TOPIC": "{TOPIC}"}}',
		f'{{\\"ntfyTopic\\": \\"{TOPIC}\\"}}',
		f"NTFY_TOPICS={TOPIC},other-{TOPIC}",
		f"ntfy-topic: {TOPIC}",
		f"https://ntfy.sh/%74{TOPIC}",
		f"https://ntfy.sh/{TOPIC[:3]}%2D{TOPIC[4:]}",
		f"https://ntfy.sh/%61lerts-{TOPIC[7:]}/json",
		f"wss://ntfy.example.org/%{ord(TOPIC[0]):02X}{TOPIC[1:]}/ws",
		f"ntfy.sh/%74{TOPIC}",
		f"https://ntfy.sh/{TOPIC}%2Cother{TOPIC}",
	],
)
def test_sec7_env_and_percent_encoded_ntfy_topics_are_redacted(text):
	out, counts = redact_text(text)
	assert counts["ntfy-topic"] == 1, out
	assert TOPIC not in out and TOPIC[7:] not in out and "%74" + TOPIC not in out


def test_sec7_only_the_topic_part_is_replaced():
	assert redact_text(f'export NTFY_TOPIC="{TOPIC}"')[0] == 'export NTFY_TOPIC="[REDACTED:ntfy-topic]"'
	assert redact_text("https://ntfy.sh/%74opic-x/json")[0] == "https://ntfy.sh/[REDACTED:ntfy-topic]/json"


@pytest.mark.parametrize(
	"text",
	[
		"NTFY_TOPIC=docs",  # a page of the service, not a topic
		"NTFY_TOPIC=$TOPIC",
		"NTFY_TOPIC=",
		"NTFY_TOPIC_URL=https://example.org/x",
		"NTFY_TOPICAL=" + TOPIC,
		"ntfy topic is a name",
		"https://ntfy.sh/%64ocs",  # `docs`, percent-encoded
		"https://ntfy.sh/v1/health",
		"https://example.org/%74opic",  # not an ntfy host
	],
)
def test_sec7_env_and_percent_lookalikes_stay(text):
	assert redact_text(text)[0] == text


@pytest.mark.parametrize(
	"text",
	[
		("ab12" * 4 + "-") * 20000,
		"ab12" * 20000,
		"ab12" * 20000 + "g",
		"-" + "ab12" * 20000 + "-",
		("ab12" * 16 + "_") * 3000,
		"a_" * 20000 + "ntfy_topic=a",
		"NTFY_TOPIC=" * 20000,
		"_ntfy" * 20000,
		"NTFY" * 20000,
		"ntfy_topic" * 20000,
		"ntfy_topic" + " " * 20000 + "=",
		"a" * 20000 + "ntfy_topic",
		"https://ntfy.sh/" + "%7" * 20000,
		"https://ntfy.sh/" + "%74" * 20000,
		"https://ntfy.sh/" + "%" * 20000,
		"https://ntfy.sh/a," * 5000,
		"ntfy.sh/" * 20000,
		"ntfy." * 20000 + "/",
	],
)
def test_sec7_the_new_patterns_are_linear(text):
	linear_in_a_subprocess(text)


# --- ntfy topics in structured JSON ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
	"body",
	[
		{"NTFY_TOPIC": TOPIC},
		{"ntfyTopic": TOPIC},
		{"ntfy_topic": TOPIC},
		{"MY_NTFY_TOPIC": TOPIC},
		{"ntfy-topics": f"{TOPIC},other-{TOPIC}"},
		{"items": [{"content": "plain note", "metadata": {"ntfyTopic": TOPIC}}]},
		{"items": [{"content": "x", "metadata": {"deep": [{"a": {"NTFY_TOPIC": TOPIC}}]}}]},
		{"metadata": {"NTFY_TOPIC": [TOPIC, {"inner": TOPIC}]}},
		{"NTFY_TOPIC": f'"{TOPIC}"'},
		{"NTFY_TOPIC": f"%74{TOPIC}"},
		{"trigger": {"mode": "x", "ntfy_topic": TOPIC}},
	],
)
def test_sec8_json_fields_named_for_an_ntfy_topic_are_redacted(body):
	assert residual_json(body) != []  # the scan sees what is there before redaction
	out, counts = redact_json(body)
	assert TOPIC not in str(out) and counts["ntfy-topic"] >= 1
	assert residual_json(out) == []
	assert "[REDACTED:ntfy-topic]" in str(out)


def test_sec8_only_the_value_changes_and_other_fields_are_left_alone():
	out, _ = redact_json({"NTFY_TOPIC": TOPIC, "note": "hello", "n": 3, "items": [{"content": "ok"}]})
	assert out == {
		"NTFY_TOPIC": "[REDACTED:ntfy-topic]",
		"note": "hello",
		"n": 3,
		"items": [{"content": "ok"}],
	}


@pytest.mark.parametrize(
	"body",
	[
		{"NTFY_TOPIC": "docs"},  # a page of the service
		{"NTFY_TOPIC": ""},
		{"NTFY_TOPIC": 3},
		{"NTFY_TOPIC": None},
		{"NTFY_TOPIC": "$TOPIC"},
		{"ntfy_topic_url": "https://example.org/x"},
		{"topic": TOPIC},  # not an ntfy-named field: the generic rules decide, as before
	],
)
def test_sec8_json_lookalikes_stay(body):
	assert redact_json(body)[0] == body
	assert residual_json(body) == []


# --- 0x-prefixed keys, digest labels stuck on a key, dotted ntfy topic ---------------------------------------------------

ADDRESS = "67edf5f2c1d9a8b7e6f5a4b3c2d1e0f9a8b7c6d5"  # 40 hex after 0x: an address, public


@pytest.mark.parametrize(
	"text",
	[
		f"0x{KEY64}",
		f"0X{KEY64}",
		f"key=0x{KEY64}",
		f"private key: 0x{KEY64}",
		f"[0x{KEY64}]",
		f"0x{KEY64}{KEY64}",
	],
)
def test_sec9_a_0x_prefixed_64_hex_key_is_redacted(text):
	out, counts = redact_text(text)
	assert counts["hex-secret"] >= 1 and not re.search(r"[0-9a-fA-F]{40}", out), out


@pytest.mark.parametrize(
	"text",
	[f"0x{ADDRESS}", f"to: 0x{ADDRESS}", f"sha256:{KEY64}", f"x0x{KEY64}"],
)
def test_sec9_0x_addresses_and_glued_runs_stay(text):
	assert redact_text(text)[0] == text


@pytest.mark.parametrize(
	"text",
	[
		f"api_key sha256:{KEY64}",
		f"api_key_digest_{KEY64}",
		f"tok_sha256_{KEY64}",
		f"token sha256: {KEY64}",
		f"secret-checksum={KEY64}",
		f"api_key_{KEY64}",
		f'"password": "digest {KEY64}"',
		f"api_key  digest:0x{KEY64}",
	],
)
def test_sec9_a_digest_label_after_a_secret_name_does_not_exempt_the_value(text):
	out, counts = redact_text(text)
	assert counts["hex-secret"] >= 1 and KEY64 not in out, out


@pytest.mark.parametrize(
	"text",
	[
		f"sha256:{KEY64}",
		f"checksum={KEY64}",
		f"checksums: {KEY64}",
		f"{KEY64}  release.tar.gz",
		f"{KEY64} *release.tar.gz",
		f"image_digest: sha256:{KEY64}",
		f"docker pull registry.example.org/app@sha256:{KEY64}",
		f"api_key = x\nchecksum={KEY64}",  # a different line
		f"digest-{KEY64}",
		f"sha512sum: {KEY64 + KEY64}",
	],
)
def test_sec9_real_checksums_survive(text):
	assert redact_text(text)[0] == text


@pytest.mark.parametrize(
	"text",
	[
		f"ntfy.topic: {TOPIC}",
		f"ntfy.topic={TOPIC}",
		f"app.ntfy.topic: '{TOPIC}'",
		f'"ntfy.topic": "{TOPIC}"',
		f"  ntfy.topics: {TOPIC},b-{TOPIC}",
	],
)
def test_sec9_the_dotted_ntfy_topic_form_is_redacted(text):
	out, counts = redact_text(text)
	assert counts["ntfy-topic"] == 1 and TOPIC not in out, out


def test_sec9_dotted_topic_lookalikes_and_json_field():
	assert redact_text("ntfy.topic: docs")[0] == "ntfy.topic: docs"
	assert redact_text("see ntfy.topic for details")[0] == "see ntfy.topic for details"
	out, _ = redact_json({"ntfy.topic": TOPIC})
	assert out == {"ntfy.topic": "[REDACTED:ntfy-topic]"}


@pytest.mark.parametrize(
	"text",
	[
		"0x" * 20000,
		("0x" + "ab12" * 16 + "-") * 14000,
		"0x" + "ab12" * 20000,
		"api_key_" * 20000,
		"api_key sha256:" * 20000,
		"tok_" * 20000,
		"digest_" * 20000,
		"sha256:" * 20000,
		("a" * 80 + "_") * 10000,
		("a" * 80 + "_" + "ab12" * 16 + " ") * 5000,
		"api_key_digest_" + "ab12" * 20000,
		"api_key sha256:" + "ab12" * 20000 + "g",
		"ntfy." * 20000 + "topic",
		"ntfy.topic" * 20000,
		"a." * 20000 + "ntfy.topic=",
	],
)
def test_sec9_the_new_shapes_are_linear(text):
	linear_in_a_subprocess(text)


@pytest.mark.parametrize("pad", [" ", "  ", "\t", "\n", ' "', " '"])
def test_sec10_a_topic_field_value_with_leading_whitespace_is_redacted(pad):
	body = {
		"ntfy_topic": pad + TOPIC,
		"items": [{"content": "x", "metadata": {"NTFY_TOPIC": pad + TOPIC + " "}}],
	}
	assert residual_json(body) != []
	out, counts = redact_json(body)
	assert TOPIC not in str(out) and counts["ntfy-topic"] == 2
	assert residual_json(out) == []
	assert out["ntfy_topic"] == pad + "[REDACTED:ntfy-topic]"


def test_sec10_whitespace_only_or_reserved_topic_values_stay():
	body = {"ntfy_topic": "  ", "NTFY_TOPIC": " docs"}
	assert redact_json(body)[0] == body and residual_json(body) == []
