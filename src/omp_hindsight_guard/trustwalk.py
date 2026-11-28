"""Is this path one that only you (or root) can change? The one implementation of that question, used by the
configuration loader, the importer, the shell hook helper and the backup and outbox scripts.

A path is walked the way the kernel resolves it: component by component with lstat, following symlinks (the target
is read losslessly) and `..` (taken from the real directory reached so far). Every directory passed through, the
ones that hold a symlink and the ones a symlink leads into, must belong to you or root and must not be writable by
group or other (a sticky directory such as /tmp is the exception); every symlink must belong to you or root. On top
of the mode bits, access control lists are inspected where the platform has them (macOS: `ls -le`; Linux: the POSIX
ACL extended attribute): an ACL entry that lets another principal write to a path (or read it, for a file that
holds a secret) makes the path untrusted, whether the entry was set on the path itself or inherited from a parent
(an inherited entry stays on a file after the parent's own ACL is removed). Deny entries are harmless. Nothing is
skipped silently: an ACL entry this code cannot parse, a permission or flag name it does not know, an unexpected
`ls` listing or an ACL that cannot be read all make the path untrusted. On Linux a directory's default ACL (what a
new file inside it will get) is checked like its access ACL. Standard library only: the scripts load this file by
path.

Out of scope on purpose: root, and processes running as you. Either can change anything you can.
"""

from __future__ import annotations

import os
import pwd
import re
import stat
import sys
from pathlib import Path
from subprocess import SubprocessError
from subprocess import run as _run  # bound now: a test that stubs subprocess.run must not break the ACL check

MAX_LINKS = 40
# macOS ACL permission names. A grant of any of these to someone else lets them change or replace the path.
ACL_WRITE = {
	"write",
	"append",
	"delete",
	"delete_child",
	"writeattr",
	"writeextattr",
	"writesecurity",
	"chown",
	"add_file",
	"add_subdirectory",
}
ACL_READ = {"read", "readattr", "readextattr", "readsecurity", "list"}
# Permissions that grant nothing worth refusing, and the inheritance flags `ls -e` prints in the same list.
ACL_HARMLESS = {"execute", "search"}
ACL_FLAGS = {"file_inherit", "directory_inherit", "limit_inherit", "only_inherit"}
_ACL_KNOWN = ACL_WRITE | ACL_READ | ACL_HARMLESS | ACL_FLAGS
# `0: user:name allow read,write` and `1: group:everyone inherited allow add_file,file_inherit`. The principal may
# contain spaces ("user:Jane Doe"); the permission list may not.
_ACL_LINE = re.compile(
	r"^\s*\d+:\s+(?P<who>\S.*?)\s+(?:inherited\s+)?(?P<verdict>allow|deny)\s+(?P<perms>[a-z_]+(?:,[a-z_]+)*)\s*$"
)
_ACL_ANY = re.compile(r"^\s*\d+:")
_ENTRY_LINE = re.compile(r"^[-dlbcpsw?][-rwxsStTl]{9}[@+.: ]?\s")


class TrustError(Exception):
	"""The path is not trusted; the message says which part and why."""


def _owner_ok(info: os.stat_result) -> bool:
	return info.st_uid in (os.getuid(), 0)


def _directory(info: os.stat_result, current: Path) -> None:
	if not _owner_ok(info):
		raise TrustError(f"{current} belongs to another user")
	if info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX:
		raise TrustError(
			f"{current} is writable by group or other (a private directory below it could be replaced); "
			f"run chmod go-w {current}"
		)


def _acl_entries_macos(paths: list[str]) -> dict[str, list[tuple[str, str, set[str]]]]:
	"""`ls -lde` parsed: path -> [(principal, allow|deny, permissions)]. Raises TrustError when it cannot run."""
	paths = list(dict.fromkeys(paths))  # a path reached twice (through a symlink) is listed once
	if not paths:
		return {}
	if any("\n" in p for p in paths):
		raise TrustError("a path with a newline cannot be checked for ACLs")
	try:
		proc = _run(
			["/bin/ls", "-lde", "--", *paths],
			capture_output=True,
			text=True,
			timeout=10,
			check=False,
			env={"LC_ALL": "C", "PATH": "/bin:/usr/bin"},
		)
	except (OSError, SubprocessError) as err:
		raise TrustError(f"cannot inspect ACLs ({type(err).__name__})") from None
	if proc.returncode != 0:
		raise TrustError("cannot inspect ACLs (ls failed)")
	found: dict[str, list[tuple[str, str, set[str]]]] = {}
	current: str | None = None
	seen = 0
	for line in proc.stdout.splitlines():
		if _ENTRY_LINE.match(line):  # ls sorts its operands, so the entry is matched by the name it ends with
			current = max((p for p in paths if line.endswith(" " + p)), key=len, default=None)
			if current is None:
				raise TrustError("cannot inspect ACLs (unexpected ls output)")
			seen += 1
			continue
		if not line.strip():
			continue
		if current is None or not _ACL_ANY.match(line):
			raise TrustError("cannot inspect ACLs (unexpected ls output)")
		match = _ACL_LINE.match(line)
		if (
			match is None or "inherited" in match.group("who").split()
		):  # an entry that cannot be read cannot be judged
			raise TrustError(f"{current} has an ACL entry that cannot be parsed")
		perms = set(match.group("perms").split(","))
		if not perms <= _ACL_KNOWN:
			raise TrustError(
				f"{current} has an ACL entry with an unknown permission ({', '.join(sorted(perms - _ACL_KNOWN))})"
			)
		found.setdefault(current, []).append((match.group("who"), match.group("verdict"), perms))
	if seen != len(set(paths)):
		raise TrustError("cannot inspect ACLs (unexpected ls output)")
	return found


_POSIX_TAGS = {0x01, 0x02, 0x04, 0x08, 0x10, 0x20}  # user_obj, user, group_obj, group, mask, other


def _posix_acl(path: str, name: str, owner: int, secret: bool, what: str) -> str | None:
	"""A problem in one POSIX ACL attribute (`name`) of `path`, or None. A malformed attribute is untrusted."""
	try:
		raw = os.getxattr(path, name, follow_symlinks=False)
	except OSError as err:
		raise TrustError(f"cannot read the ACL of {path} ({err.strerror})") from None
	if len(raw) < 4 or (len(raw) - 4) % 8 or int.from_bytes(raw[:4], "little") != 2:
		raise TrustError(f"the ACL of {path} cannot be parsed")
	for offset in range(4, len(raw), 8):
		tag = int.from_bytes(raw[offset : offset + 2], "little")
		perm = int.from_bytes(raw[offset + 2 : offset + 4], "little")
		who = int.from_bytes(raw[offset + 4 : offset + 8], "little")
		if tag not in _POSIX_TAGS:
			raise TrustError(f"the ACL of {path} has an unknown entry")
		if tag == 0x02 and who == owner:  # the owner's own named entry
			continue
		if tag in (0x02, 0x08):  # a named user or a named group
			if perm & 0x02:
				return f"{path} has {what} that lets another user or group write to it"
			if secret and perm & 0x04:
				return f"{path} has {what} that lets another user or group read it"
	return None


def _acl_linux(path: str, secret: bool) -> str | None:
	"""A problem found in the POSIX ACL extended attributes of `path`, or None: its access ACL and, for a directory,
	its default ACL (what every file created in it will start with)."""
	try:
		names = os.listxattr(path, follow_symlinks=False)
	except OSError as err:
		if err.errno in (95, 61, 38):  # ENOTSUP, ENODATA, ENOSYS: no ACLs on this filesystem
			return None
		raise TrustError(f"cannot inspect ACLs of {path} ({err.strerror})") from None
	owner = os.lstat(path).st_uid
	if "system.posix_acl_access" in names:
		problem = _posix_acl(path, "system.posix_acl_access", owner, secret, "an ACL entry")
		if problem:
			return problem
	if "system.posix_acl_default" in names:
		return _posix_acl(path, "system.posix_acl_default", owner, False, "a default ACL entry")
	return None


def _acl_problem(directories: list[str], leaf: str | None, secret: bool) -> str | None:
	if sys.platform == "darwin":
		listing = _acl_entries_macos([*directories, *([leaf] if leaf else [])])
		try:
			me = pwd.getpwuid(os.getuid()).pw_name
		except KeyError:
			me = ""
		for path, entries in listing.items():
			for principal, verdict, perms in entries:
				if verdict != "allow" or principal == f"user:{me}":
					continue
				bad = perms & ACL_WRITE
				if secret and path == leaf:
					bad = bad | (perms & ACL_READ)
				if bad:
					return f"{path} has an ACL entry ({principal} allow {','.join(sorted(bad))})"
		return None
	if sys.platform.startswith("linux"):
		for path in directories:
			problem = _acl_linux(path, False)
			if problem:
				return problem
		if leaf:
			return _acl_linux(leaf, secret)
	return None


def check_path(path: str | Path, *, secret: bool = False) -> None:
	"""Raise TrustError unless `path` is trusted (see the module docstring). A missing component ends the walk: what
	exists before it has been checked. When the path names an existing non-directory, that file must also be ours or
	root's and not writable by group or other, and with `secret` not readable by them either."""
	queue = [part for part in os.path.join(os.getcwd(), os.path.expanduser(str(path))).split("/") if part]
	current = Path("/")
	links = 0
	directories = ["/"]
	leaf: str | None = None
	_directory(os.lstat("/"), current)
	while queue:
		part = queue.pop(0)
		if part == ".":
			continue
		if part == "..":  # `current` is a real directory, so its parent is exactly what the kernel would use
			current = current.parent
			continue
		candidate = current / part
		try:
			info = os.lstat(candidate)
		except FileNotFoundError:
			break
		except OSError as err:
			raise TrustError(f"cannot inspect {candidate} ({err.strerror or type(err).__name__})") from None
		if stat.S_ISLNK(info.st_mode):
			links += 1
			if links > MAX_LINKS:
				raise TrustError(f"too many symbolic links in {path}")
			if not _owner_ok(info):
				raise TrustError(f"the symbolic link {candidate} belongs to another user")
			target = os.readlink(candidate)  # exact: str, no newline trimming
			if target.startswith("/"):
				current = Path("/")
			queue = [p for p in target.split("/") if p] + queue
			continue
		if stat.S_ISDIR(info.st_mode):
			_directory(info, candidate)
			current = candidate
			directories.append(str(candidate))
			continue
		if queue:
			raise TrustError(f"{candidate} is not a directory")
		if not _owner_ok(info):
			raise TrustError(f"{candidate} belongs to another user")
		if info.st_mode & 0o022:
			raise TrustError(f"{candidate} is writable by group or other; run chmod go-w {candidate}")
		if secret and info.st_mode & 0o077:
			raise TrustError(f"{candidate} is accessible to group or other; run chmod 600 {candidate}")
		leaf = str(candidate)
	problem = _acl_problem(directories, leaf, secret)
	if problem:
		raise TrustError(problem)


def main(argv: list[str]) -> int:
	"""`trustwalk.py [--secret] PATH...`: exit 0 when every path is trusted, else 1 with the reason on stderr."""
	secret = "--secret" in argv
	paths = [a for a in argv[1:] if a != "--secret"]
	if not paths:
		print("usage: trustwalk.py [--secret] PATH...", file=sys.stderr)
		return 2
	for path in paths:
		try:
			check_path(path, secret=secret)
		except (TrustError, OSError) as err:
			print(f"{path}: {err}", file=sys.stderr)
			return 1
	return 0


if __name__ == "__main__":
	sys.exit(main(sys.argv))
