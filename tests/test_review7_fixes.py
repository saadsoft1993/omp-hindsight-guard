# ruff: noqa: F811
"""Fifth verification pass: ACL entries that macOS (and Linux) attach to a path by inheritance (W1), the ACL of an
overlay file itself in the importer and the launcher (W2) and the backup directory's ancestry (W3). Each failed
before its fix. The macOS tests use real `chmod +a` on temporary directories; the parser tests feed `ls -lde` and
getxattr data that was captured or built by hand, so they run everywhere."""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

from omp_hindsight_guard import config as cfg
from omp_hindsight_guard import overlays as ov
from omp_hindsight_guard import trustwalk
from tests.test_hook import overlay_args
from tests.test_review3_hooks import launch, runner, world  # noqa: F401
from tests.test_scripts import rig, run_backup  # noqa: F401

CHMOD = "/bin/chmod"
DARWIN = sys.platform == "darwin"
mac_only = pytest.mark.skipif(not DARWIN, reason="needs macOS ACLs (chmod +a)")

# What the verify5 probes granted: everything an ACE can say about writing, replacing or reading, inheritable.
EVERYTHING = "list,add_file,search,add_subdirectory,delete_child,writeattr,writeextattr,writesecurity,read"
BOTH_INHERIT = "file_inherit,directory_inherit"


def acl(path, entry):
	subprocess.run([CHMOD, "+a", entry, str(path)], check=True)


def drop_acl(path):
	subprocess.run([CHMOD, "-N", str(path)], check=True)


def inheritable(parent, perms):
	"""A 0700 directory whose ACL hands `perms` to everybody on whatever is created below it."""
	parent.mkdir(mode=0o700)
	acl(parent, f"everyone allow {perms},{BOTH_INHERIT}")
	return parent


def write_json_setup(config_dir):
	"""banks.json plus two key files, written by hand (make_setup would load, and so refuse, the result)."""
	import json

	keys = config_dir / "keys"
	keys.mkdir(parents=True)
	keys.chmod(0o700)
	for name in ("upstream", "alpha"):
		(keys / f"{name}.key").write_text(f"{name}-" + "k" * 40 + "\n")
		(keys / f"{name}.key").chmod(0o600)
	data = {
		"version": 1,
		"proxy": {"upstream_key_file": "keys/upstream.key"},
		"banks": {"alpha": {"key_file": "keys/alpha.key", "roots": ["~/a"]}},
	}
	path = config_dir / "banks.json"
	path.write_text(json.dumps(data))
	path.chmod(0o600)
	return path


OVERLAY = "hindsight:\n  apiUrl: http://127.0.0.1:9\n  apiToken: " + "t" * 24 + "\n  bankId: alpha\n"


def overlay_file(directory, name="alpha.yml"):
	path = directory / name
	path.write_text(OVERLAY)
	path.chmod(0o600)
	return path


# --- W1: inherited entries, after the parent's own ACL has been removed -------------------------------------------


@mac_only
def test_w1_inherited_write_acl_on_banks_json_makes_the_loader_refuse(tmp_path):
	parent = inheritable(tmp_path / "parent", "write,read,delete,add_file,add_subdirectory,delete_child")
	path = write_json_setup(parent / "cfg")
	drop_acl(parent)  # the parent looks clean again; its children keep what they inherited
	listing = subprocess.run(["/bin/ls", "-led", str(path)], capture_output=True, text=True).stdout
	assert "inherited" in listing  # the fixture really is the verify5 layout
	with pytest.raises(cfg.ConfigError, match="ACL"):
		cfg.load_config(path)


@mac_only
def test_w1_inherited_read_acl_on_a_key_file_is_refused(tmp_path):
	parent = inheritable(tmp_path / "parent", "read")
	path = write_json_setup(parent / "cfg")
	key = path.parent / "keys" / "alpha.key"
	drop_acl(parent)
	assert "inherited" in subprocess.run(["/bin/ls", "-led", str(key)], capture_output=True, text=True).stdout
	with pytest.raises(cfg.ConfigError, match="ACL"):
		cfg.read_key(key, "t")


@mac_only
def test_w1_an_inherited_directory_grant_makes_every_path_below_untrusted(tmp_path):
	parent = inheritable(tmp_path / "parent", "add_file,add_subdirectory,delete_child")
	child = parent / "child"
	child.mkdir()
	(child / "f").write_text("x")
	(child / "f").chmod(0o600)
	drop_acl(parent)
	with pytest.raises(trustwalk.TrustError, match="ACL"):
		trustwalk.check_path(child / "f")


@mac_only
def test_w1_a_deny_only_inheritable_acl_is_harmless(tmp_path):
	parent = tmp_path / "parent"
	parent.mkdir(mode=0o700)
	acl(parent, f"everyone deny chown,{BOTH_INHERIT}")  # a deny that leaves the owner able to work
	(parent / "f").write_text("x")
	(parent / "f").chmod(0o600)
	trustwalk.check_path(parent / "f", secret=True)


@mac_only
@pytest.mark.parametrize("flag", ["only_inherit", "limit_inherit,only_inherit", "file_inherit,limit_inherit"])
def test_w1_inheritance_flags_do_not_hide_a_grant(tmp_path, flag):
	parent = tmp_path / "parent"
	parent.mkdir(mode=0o700)
	acl(parent, f"group:everyone allow add_file,delete_child,{flag}")
	with pytest.raises(trustwalk.TrustError, match="ACL"):
		trustwalk.check_path(parent)


def listing(*lines):
	return SimpleNamespace(returncode=0, stdout="\n".join(lines) + "\n")


def ls_stub(monkeypatch, *lines):
	monkeypatch.setattr(trustwalk, "_run", lambda *a, **k: listing(*lines))


HEADER = "drwx------+ 3 me  staff  96 Nov 29 00:29 /x/p"


def test_w1_the_inherited_entry_syntax_is_parsed(monkeypatch):
	ls_stub(
		monkeypatch,
		HEADER,
		" 0: group:everyone inherited allow write",
		" 1: group:everyone inherited allow add_file,file_inherit,directory_inherit",
		" 2: user:me allow read",
		" 3: user:Jane Doe inherited deny delete,limit_inherit",
	)
	found = trustwalk._acl_entries_macos(["/x/p"])
	assert found["/x/p"] == [
		("group:everyone", "allow", {"write"}),
		("group:everyone", "allow", {"add_file", "file_inherit", "directory_inherit"}),
		("user:me", "allow", {"read"}),
		("user:Jane Doe", "deny", {"delete", "limit_inherit"}),
	]


@pytest.mark.parametrize(
	"line",
	[
		" 0: group:everyone allow write,teleport",  # a permission this code has never heard of
		" 0: group:everyone allow",  # no permissions
		" 0: group:everyone maybe write",  # neither allow nor deny
		" 0: group:everyone inherited inherited allow write",
		" 0 group:everyone allow write",  # no colon after the index
		" 0: allow write",
		" 0: group:everyone allow write extra",
	],
)
def test_w1_an_acl_line_that_does_not_parse_marks_the_path_untrusted(monkeypatch, line):
	ls_stub(monkeypatch, HEADER, line)
	with pytest.raises(trustwalk.TrustError):
		trustwalk._acl_entries_macos(["/x/p"])


def test_w1_unexpected_ls_output_is_untrusted(monkeypatch):
	ls_stub(monkeypatch, HEADER, "somebody else's line")
	with pytest.raises(trustwalk.TrustError):
		trustwalk._acl_entries_macos(["/x/p"])
	ls_stub(monkeypatch, "an ACL line before any entry: 0: group:everyone allow write", HEADER)
	with pytest.raises(trustwalk.TrustError):
		trustwalk._acl_entries_macos(["/x/p"])


@pytest.mark.parametrize(
	("line", "secret", "bad"),
	[
		(" 0: group:everyone inherited allow write", False, True),
		(" 0: group:everyone inherited allow add_file,file_inherit,directory_inherit", False, True),
		(" 0: group:everyone allow delete_child,only_inherit", False, True),
		(" 0: group:everyone inherited allow read", False, False),  # not a secret: reading is fine
		(" 0: group:everyone inherited allow read", True, True),
		(" 0: group:everyone inherited allow readextattr,limit_inherit", True, True),
		(" 0: user:me inherited allow write,read", True, False),  # the owner's own entry
		(" 0: group:everyone inherited deny write,read", True, False),
		(" 0: group:everyone inherited allow execute,search,file_inherit", True, False),
	],
)
def test_w1_inherited_grants_count_exactly_like_explicit_ones(monkeypatch, line, secret, bad):
	monkeypatch.setattr(sys, "platform", "darwin")
	monkeypatch.setattr(trustwalk.pwd, "getpwuid", lambda uid: SimpleNamespace(pw_name="me"))
	ls_stub(monkeypatch, HEADER, line)
	problem = trustwalk._acl_problem([], "/x/p", secret)
	assert (problem is not None) == bad, line
	explicit = line.replace(" inherited", "")
	ls_stub(monkeypatch, HEADER, explicit)
	assert (trustwalk._acl_problem([], "/x/p", secret) is not None) == bad  # same verdict without the word


def posix_acl(*items):
	import struct

	return struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *item) for item in items)


BASE = [(0x01, 6, 0xFFFFFFFF), (0x04, 0, 0xFFFFFFFF), (0x20, 0, 0xFFFFFFFF)]
MASK7 = (0x10, 7, 0xFFFFFFFF)  # the kernel always stores a mask beside named entries


def xattrs(monkeypatch, **attrs):
	"""Pretend `path` carries these POSIX ACL attributes (access=, default=: raw bytes)."""
	table = {f"system.posix_acl_{name}": raw for name, raw in attrs.items()}
	monkeypatch.setattr(os, "listxattr", lambda p, follow_symlinks=True: list(table), raising=False)
	monkeypatch.setattr(os, "getxattr", lambda p, n, follow_symlinks=True: table[n], raising=False)


def test_w1_a_linux_default_acl_that_lets_another_user_write_is_untrusted(monkeypatch, tmp_path):
	directory = tmp_path / "d"
	directory.mkdir()
	xattrs(monkeypatch, default=posix_acl(*BASE, (0x02, 2, 12345), MASK7))
	assert "default ACL" in trustwalk._acl_linux(str(directory), False)
	xattrs(monkeypatch, default=posix_acl(*BASE, (0x08, 7, 12345), MASK7))
	assert trustwalk._acl_linux(str(directory), False) is not None
	xattrs(monkeypatch, default=posix_acl(*BASE, (0x02, 4, 12345), MASK7))  # read only: nothing to replace
	assert trustwalk._acl_linux(str(directory), False) is None
	xattrs(monkeypatch, access=posix_acl(*BASE), default=posix_acl(*BASE))
	assert trustwalk._acl_linux(str(directory), False) is None


@pytest.mark.parametrize(
	"raw",
	[
		b"",
		b"\x02\x00\x00",  # shorter than the header
		posix_acl(*BASE)[:-3],  # an entry cut short
		b"\x01\x00\x00\x00" + posix_acl(*BASE)[4:],  # a version other than 2
		posix_acl(*BASE, (0x40, 6, 12345)),  # a tag this code does not know
	],
)
@pytest.mark.parametrize("name", ["access", "default"])
def test_w1_a_posix_acl_that_cannot_be_parsed_is_untrusted(monkeypatch, tmp_path, raw, name):
	path = tmp_path / "d"
	path.mkdir()
	xattrs(monkeypatch, **{name: raw})
	with pytest.raises(trustwalk.TrustError):
		trustwalk._acl_linux(str(path), False)


# --- Review follow-up: owning-group and other entries, the mask, and ACLs that are not well formed -----------------

U_OBJ, G_OBJ, OTHER, MASK = 0x01, 0x04, 0x20, 0x10
NONE = 0xFFFFFFFF


def acl_of(user=6, group=0, other=0, *extra):
	return posix_acl((U_OBJ, user, NONE), (G_OBJ, group, NONE), (OTHER, other, NONE), *extra)


@pytest.mark.parametrize("name", ["access", "default"])
@pytest.mark.parametrize(
	("raw", "secret", "bad"),
	[
		(acl_of(group=2), False, True),  # the owning group may write
		(acl_of(group=6), False, True),
		(acl_of(other=2), False, True),  # everybody may write
		(acl_of(other=7), False, True),
		(acl_of(group=4), False, False),  # reading is fine for something that is not a secret
		(acl_of(other=5), False, False),
		(acl_of(6, 7, 0, (MASK, 5, NONE)), False, False),  # the mask leaves read and execute
		(acl_of(6, 7, 0, (MASK, 2, NONE)), False, True),  # the mask leaves write
		(acl_of(group=4), True, True),  # a secret the owning group can read (access ACL only, see below)
		(acl_of(other=4), True, True),
	],
)
def test_review_group_obj_and_other_entries_count_with_the_mask(
	monkeypatch, tmp_path, name, raw, secret, bad
):
	path = tmp_path / "d"
	path.mkdir()
	xattrs(monkeypatch, **{name: raw})
	if name == "default" and secret:
		bad = False  # a default ACL is only about what is created, never about reading the directory's secret
	problem = trustwalk._acl_linux(str(path), secret)
	assert (problem is not None) == bad, (name, raw.hex(), secret)


def test_review_a_group_entry_is_cut_down_by_the_mask_but_other_is_not(monkeypatch, tmp_path):
	path = tmp_path / "d"
	path.mkdir()
	cases = [
		(acl_of(6, 7, 0, (MASK, 0, NONE)), None),
		(acl_of(6, 0, 2, (MASK, 0, NONE)), "write"),
		(acl_of(0, 0, 0, (0x02, 6, 12345), (MASK, 4, NONE)), None),  # a named user, masked to read
	]
	for raw, expected in cases:
		xattrs(monkeypatch, default=raw)
		problem = trustwalk._acl_linux(str(path), False)
		assert (problem is None) == (expected is None), raw.hex()


def test_review_a_sticky_directory_may_be_writable_by_others_but_its_default_acl_may_not(
	monkeypatch, tmp_path
):
	path = tmp_path / "d"
	path.mkdir()
	path.chmod(0o1777)
	xattrs(monkeypatch, access=acl_of(other=7, group=7))
	assert trustwalk._acl_linux(str(path), False) is None
	xattrs(monkeypatch, default=acl_of(other=2))
	assert "default ACL" in trustwalk._acl_linux(str(path), False)
	path.chmod(0o777)  # not sticky: the same access ACL is refused
	xattrs(monkeypatch, access=acl_of(other=7))
	assert "ACL entry" in trustwalk._acl_linux(str(path), False)


@pytest.mark.parametrize(
	"raw",
	[
		b"\x02\x00\x00\x00",  # a header and no entries
		acl_of(user=8),  # a permission bit outside rwx
		acl_of(other=0x10),
		posix_acl((U_OBJ, 6, NONE), (OTHER, 0, NONE)),  # no group_obj
		posix_acl((G_OBJ, 0, NONE), (OTHER, 0, NONE)),  # no user_obj
		posix_acl((U_OBJ, 6, NONE), (G_OBJ, 0, NONE)),  # no other
		posix_acl((U_OBJ, 6, NONE), (U_OBJ, 6, NONE), (G_OBJ, 0, NONE), (OTHER, 0, NONE)),  # user_obj twice
		posix_acl((U_OBJ, 6, NONE), (G_OBJ, 0, NONE), (G_OBJ, 0, NONE), (OTHER, 0, NONE)),
		posix_acl((U_OBJ, 6, NONE), (G_OBJ, 0, NONE), (OTHER, 0, NONE), (OTHER, 2, NONE)),
		acl_of(6, 0, 0, (0x02, 4, 12345), (0x02, 4, 12345), (MASK, 7, NONE)),  # the same named user twice
		acl_of(6, 0, 0, (0x08, 4, 12345), (0x08, 6, 12345), (MASK, 7, NONE)),  # the same named group twice
		acl_of(6, 0, 0, (MASK, 7, NONE), (MASK, 7, NONE)),  # two masks
		acl_of(6, 0, 0, (0x02, 4, 12345)),  # a named user and no mask
		acl_of(6, 0, 0, (0x08, 4, 12345)),  # a named group and no mask
	],
)
@pytest.mark.parametrize("name", ["access", "default"])
def test_review_a_malformed_posix_acl_is_untrusted(monkeypatch, tmp_path, raw, name):
	path = tmp_path / "d"
	path.mkdir()
	xattrs(monkeypatch, **{name: raw})
	with pytest.raises(trustwalk.TrustError):
		trustwalk._acl_linux(str(path), False)


def test_review_a_well_formed_acl_with_every_entry_kind_is_still_accepted(monkeypatch, tmp_path):
	path = tmp_path / "d"
	path.mkdir()
	good = acl_of(7, 5, 0, (0x02, 4, 12345), (0x08, 4, 12346), (MASK, 5, NONE))
	xattrs(monkeypatch, access=good, default=good)
	assert trustwalk._acl_linux(str(path), False) is None


# --- W2: the overlay's own ACL, for the importer's reader and for the launcher -------------------------------------


def test_w2_a_clean_overlay_is_still_read(tmp_path):
	directory = tmp_path / "ov"
	directory.mkdir(mode=0o700)
	read = ov.read_overlay(overlay_file(directory))
	assert (read.url, read.bank) == ("http://127.0.0.1:9", "alpha")


@mac_only
@pytest.mark.parametrize("what", ["read", "write"])
def test_w2_the_importer_reader_refuses_an_overlay_with_an_explicit_acl(tmp_path, what):
	directory = tmp_path / "ov"
	directory.mkdir(mode=0o700)
	path = overlay_file(directory)
	acl(path, f"everyone allow {what}")
	with pytest.raises(ValueError, match="ACL"):
		ov.read_overlay(path)
	assert ov.overlay_bank(path) is None  # and the helper built on it says "unusable"


@mac_only
@pytest.mark.parametrize("what", ["read", "write"])
def test_w2_the_importer_reader_refuses_an_overlay_with_an_inherited_acl(tmp_path, what):
	directory = inheritable(tmp_path / "ov", what)
	path = overlay_file(directory)
	drop_acl(directory)
	assert (
		"inherited" in subprocess.run(["/bin/ls", "-led", str(path)], capture_output=True, text=True).stdout
	)
	with pytest.raises(ValueError, match="ACL"):
		ov.read_overlay(path)


@mac_only
def test_w2_the_reader_refuses_an_overlay_swapped_after_it_was_opened(tmp_path, monkeypatch):
	directory = tmp_path / "ov"
	directory.mkdir(mode=0o700)
	path = overlay_file(directory)
	real = ov.check_ancestor

	def swap(p, what, **kw):
		real(p, what, **kw)
		os.replace(overlay_file(directory, "other.yml"), path)  # a different file under the same pathname

	monkeypatch.setattr(ov, "check_ancestor", swap)
	with pytest.raises(ValueError, match="replaced"):
		ov.read_overlay(path)


@mac_only
@pytest.mark.parametrize("what", ["read", "write"])
def test_w2_the_launcher_ignores_an_overlay_with_an_explicit_acl(runner, world, what):
	(world["overlays"] / "beta.yml").chmod(0o600)
	acl(world["overlays"] / "beta.yml", f"everyone allow {what}")
	proc, _ = launch(runner, world, world["home"] / "work/beta-site")
	assert "ACL" in proc.stderr and proc.stdout.splitlines()[0] == "argv:"


@mac_only
@pytest.mark.parametrize("what", ["read", "write"])
def test_w2_the_launcher_ignores_an_overlay_with_an_inherited_acl(runner, world, what):
	directory = world["overlays"]
	acl(directory, f"everyone allow {what},file_inherit")
	body = (directory / "beta.yml").read_text()
	(directory / "beta.yml").unlink()
	(directory / "beta.yml").write_text(body)  # created now, so it inherits
	(directory / "beta.yml").chmod(0o600)
	drop_acl(directory)
	proc, _ = launch(runner, world, world["home"] / "work/beta-site")
	assert "ACL" in proc.stderr and proc.stdout.splitlines()[0] == "argv:"


def test_w2_a_private_overlay_is_still_used_by_the_launcher(runner, world):
	(world["overlays"] / "beta.yml").chmod(0o600)
	proc, _ = launch(runner, world, world["home"] / "work/beta-site")
	assert proc.stdout.splitlines()[0] == overlay_args(world, "beta")


def test_w2_the_launcher_treats_an_overlay_as_a_secret(runner, world):
	"""A token-bearing overlay readable by group or other is refused (the launcher used to ask only for no write)."""
	(world["overlays"] / "beta.yml").chmod(0o644)
	proc, _ = launch(runner, world, world["home"] / "work/beta-site")
	assert "accessible to group or other" in proc.stderr and proc.stdout.splitlines()[0] == "argv:"


# --- W3: the backup directory below an inherited writable ancestor -------------------------------------------------


FAKE_ACL = """\
import os, sys
sys.platform = "linux"
_target = os.path.realpath(os.environ["OHG_FAKE_ACL_PATH"])
_blob = bytes.fromhex(os.environ["OHG_FAKE_ACL_HEX"])
os.listxattr = lambda path, follow_symlinks=True: (
	["system.posix_acl_default"] if os.path.realpath(path) == _target else []
)
os.getxattr = lambda path, name, follow_symlinks=True: _blob
"""


def fake_default_acl(tmp_path, ancestor, raw):
	"""An environment in which every python started by the backup script sees `raw` as the default ACL of `ancestor`
	(as a Linux filesystem would report it), whatever this machine is."""
	hook = tmp_path / "fakeacl"
	hook.mkdir()
	(hook / "sitecustomize.py").write_text(FAKE_ACL)
	return {"PYTHONPATH": str(hook), "OHG_FAKE_ACL_PATH": str(ancestor), "OHG_FAKE_ACL_HEX": raw.hex()}


@pytest.mark.parametrize("group,other", [(0, 2), (2, 0), (7, 7)])
def test_review_backup_refuses_below_a_default_acl_that_lets_others_write(rig, tmp_path, group, other):
	"""mkdir -p would create the missing directories with that default ACL; the check before it must refuse."""
	shared = tmp_path / "shared"
	shared.mkdir(mode=0o700)
	target = shared / "a" / "b" / "backups"  # a and b do not exist yet
	env = fake_default_acl(tmp_path, shared, acl_of(group=group, other=other))
	done = run_backup(rig, HINDSIGHT_BACKUP_DIR=str(target), **env)
	assert done.returncode == 1 and "not in a trusted location" in done.stderr
	assert not (shared / "a").exists()  # nothing was created
	assert not rig["log"].exists()  # no dump tool, no export


def test_review_backup_still_runs_below_a_harmless_default_acl(rig, tmp_path):
	shared = tmp_path / "shared"
	shared.mkdir(mode=0o700)
	env = fake_default_acl(tmp_path, shared, acl_of(group=5, other=0))
	done = run_backup(rig, HINDSIGHT_BACKUP_DIR=str(shared / "a" / "b" / "backups"), **env)
	assert done.returncode == 0, done.stderr


@pytest.mark.skipif(
	not (sys.platform.startswith("linux") and shutil.which("setfacl")), reason="needs Linux setfacl"
)
@pytest.mark.parametrize("entry", ["o::rwx", "g::rwx"])
def test_review_backup_refuses_below_a_real_linux_default_acl(rig, tmp_path, entry):
	shared = tmp_path / "shared"
	shared.mkdir(mode=0o700)
	subprocess.run([shutil.which("setfacl"), "-d", "-m", entry, str(shared)], check=True)
	target = shared / "a" / "b" / "backups"
	done = run_backup(rig, HINDSIGHT_BACKUP_DIR=str(target))
	assert done.returncode == 1 and "not in a trusted location" in done.stderr
	assert not (shared / "a").exists() and not rig["log"].exists()


@mac_only
def test_w3_backup_refuses_before_creating_anything_below_an_inherited_writable_ancestor(rig, tmp_path):
	shared = inheritable(tmp_path / "shared", "add_file,add_subdirectory,delete_child")
	middle = shared / "middle"
	middle.mkdir()  # inherits the grant
	drop_acl(shared)
	target = middle / "backups"
	done = run_backup(rig, HINDSIGHT_BACKUP_DIR=str(target))
	assert done.returncode == 1 and "not in a trusted location" in done.stderr
	assert not target.exists()  # nothing created
	assert not rig["log"].exists()  # no dump tool, no export


@mac_only
def test_w3_backup_refuses_an_existing_directory_that_carries_an_inherited_grant(rig, tmp_path):
	shared = inheritable(tmp_path / "shared", "add_file,add_subdirectory,delete_child")
	target = shared / "backups"
	target.mkdir()
	drop_acl(shared)
	done = run_backup(rig, HINDSIGHT_BACKUP_DIR=str(target))
	assert done.returncode == 1 and "not in a trusted location" in done.stderr
	assert not rig["log"].exists()


# --- W4: the CI workflow is the automatic gate ---------------------------------------------------------------------

WORKFLOW = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml"


def test_w4_the_workflow_exists_and_is_read_only_secretless_and_pinned():
	import yaml

	text = WORKFLOW.read_text()
	data = yaml.safe_load(text)
	assert data["permissions"] == {"contents": "read"}
	assert "secrets." not in text and "pull_request_target" not in text
	uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", text, re.M)
	assert uses  # there are actions to pin
	for ref in uses:
		assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"not pinned to a full commit: {ref}"
	for job in data["jobs"].values():
		for step in job["steps"]:
			if str(step.get("uses", "")).startswith("actions/checkout"):
				assert step["with"]["persist-credentials"] is False


def test_w4_the_workflow_runs_the_three_gates():
	data = __import__("yaml").safe_load(WORKFLOW.read_text())
	runs = "\n".join(step.get("run", "") for job in data["jobs"].values() for step in job["steps"])
	assert "pytest" in runs and "--editable ." in runs
	assert "unittest discover -s tools/public-tree-check" in runs
	assert "gitleaks detect" in runs
	assert "sha256sum --check" in runs  # the scanner download is verified before it runs
	assert re.search(r"GITLEAKS_SHA256: [0-9a-f]{64}", WORKFLOW.read_text())
