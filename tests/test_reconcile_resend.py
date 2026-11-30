# ruff: noqa: F811
"""Reconcile releases a reservation whose send failed without an operation id, so the next run sends it again.

A send that ends in a 5xx or a network error leaves the entry `pending` with `operations: []`. When the stored
document then still holds the content the ledger confirmed earlier, the failed send wrote nothing, and the entry
is released instead of being reported `different` on every run."""

import io

from omp_hindsight_guard import importer as im
from tests.test_importer import (
	FakeOpener,
	document_reply,
	dry_digest,
	retain_reply,
	run_main,
	world,  # noqa: F401
	write_overlays,
)
from tests.test_operations import OP_ID, OVERLAYS, ledger_of

DOC = "mnemopi:alpha:work:wm:1"
OLD = im.content_hash("old text")
NEW = im.content_hash("new text")


def ledger(**entry):
	"""A ledger that confirmed DOC with OLD, and a pending re-send of NEW."""
	pending = {"bank": "alpha", "sha": NEW, "sources": ["s:1"], "operations": []} | entry
	return im.Ledger(
		documents={DOC: {"bank": "alpha", "sha": OLD}},
		contents={OLD: {"alpha": DOC}},
		sources={"s:1": "alpha"},
		pending={DOC: pending},
	)


def settle(led, stored, drop_unknown=False, release_stale=True):
	out = io.StringIO()
	opener = FakeOpener(documents={} if stored is None else {DOC: stored})
	result = im.reconcile(led, OVERLAYS, opener, out, drop_unknown, release_stale=release_stale)
	return result, out.getvalue()


def test_a_send_that_wrote_nothing_is_released_and_logged_once():
	led = ledger()
	(confirmed, failed, pending, unconfirmed), text = settle(led, document_reply(DOC, content_hash=OLD))
	assert (confirmed, failed, pending, unconfirmed) == (0, 0, 0, 0)
	assert led.pending == {} and led.failed == {}
	assert led.documents[DOC] == {"bank": "alpha", "sha": OLD}  # the confirmed record is untouched
	assert led.sources == {"s:1": "alpha"}  # still pinned to the bank
	assert text.count("released bank=alpha id=" + DOC) == 1
	assert "released=1" in text and "unconfirmed bank=" not in text


def test_the_old_content_is_recognised_by_its_stored_text_too():
	led = ledger()
	_, text = settle(led, document_reply(DOC, text="old text"))
	assert led.pending == {} and "released=1" in text


def test_a_document_that_took_the_new_content_is_confirmed_not_released():
	led = ledger()
	(confirmed, _, pending, unconfirmed), text = settle(led, document_reply(DOC, content_hash=NEW))
	assert (confirmed, pending, unconfirmed) == (1, 0, 0) and "released=0" in text
	assert led.documents[DOC]["sha"] == NEW


def test_an_operation_id_keeps_the_old_behaviour():
	led = ledger(operations=[OP_ID])
	opener = FakeOpener(op_status="not_found", documents={DOC: document_reply(DOC, content_hash=OLD)})
	out = io.StringIO()
	_, _, _, unconfirmed = im.reconcile(led, OVERLAYS, opener, out, release_stale=True)
	assert unconfirmed == 1 and DOC in led.pending
	assert "document different" in out.getvalue() and "released bank=" not in out.getvalue()


def test_a_document_absent_on_the_server_is_not_released():
	# Absent could be a send still in flight or a deliberate delete: re-creating it needs a person.
	led = ledger()
	(_, _, _, unconfirmed), text = settle(led, None)
	assert unconfirmed == 1 and DOC in led.pending and "document absent" in text


def test_a_document_that_holds_neither_version_is_not_released():
	led = ledger()
	(_, _, _, unconfirmed), text = settle(led, document_reply(DOC, content_hash="0" * 64, text="third"))
	assert unconfirmed == 1 and DOC in led.pending and "document different" in text


def test_an_unreadable_document_is_not_released():
	led = ledger()
	(_, _, _, unconfirmed), _ = settle(led, 500)
	assert unconfirmed == 1 and DOC in led.pending


def test_a_document_the_ledger_never_confirmed_is_not_released():
	led = ledger()
	led.documents.clear()
	(_, _, _, unconfirmed), _ = settle(led, document_reply(DOC, content_hash=OLD))
	assert unconfirmed == 1 and DOC in led.pending


def test_a_confirmed_record_for_another_bank_does_not_count():
	led = ledger()
	led.documents[DOC] = {"bank": "beta", "sha": OLD}
	(_, _, _, unconfirmed), _ = settle(led, document_reply(DOC, content_hash=OLD))
	assert unconfirmed == 1 and DOC in led.pending


def test_a_batch_the_server_accepted_without_an_id_is_not_released():
	# 2xx with no usable id: the server took it and is still processing, so the old content proves nothing.
	led = ledger(accepted=True)
	(_, _, _, unconfirmed), _ = settle(led, document_reply(DOC, content_hash=OLD))
	assert unconfirmed == 1 and DOC in led.pending


def test_this_runs_own_send_is_not_released_in_the_same_run():
	led = ledger()
	(_, _, _, unconfirmed), _ = settle(led, document_reply(DOC, content_hash=OLD), release_stale=False)
	assert unconfirmed == 1 and DOC in led.pending


def test_drop_unknown_still_works_the_same_way():
	led = ledger(accepted=True)
	(_, _, pending, unconfirmed), text = settle(led, document_reply(DOC, content_hash=OLD), drop_unknown=True)
	assert pending == 0 and unconfirmed == 0 and led.pending == {} and "dropped=1" in text


def test_a_reply_without_an_operation_id_marks_the_entry_accepted(world):
	write_overlays(world["overlays"])
	reply = {"success": True, "async": False}  # no operation id
	run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener(reply=reply))
	entries = ledger_of(world)["pending"].values()
	assert entries and all(e["accepted"] is True and e["operations"] == [] for e in entries)


def test_a_failed_send_leaves_no_accepted_marker(world):
	write_overlays(world["overlays"])
	run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener([502]))
	entries = ledger_of(world)["pending"].values()
	assert entries and all("accepted" not in e and e["operations"] == [] for e in entries)


def test_an_unattended_run_recovers_from_a_failed_send_by_itself(world):
	write_overlays(world["overlays"])
	digest = dry_digest(world)
	run_main(world, "--send", "--confirm", digest, opener=FakeOpener(op_status="completed"))
	# Pretend the server holds an older version of every document and the ledger confirmed that version.
	path = world["state"] / im.LEDGER_NAME
	led = im.load_ledger(path)
	old = {}
	for doc_id, entry in led.documents.items():
		old[doc_id] = im.content_hash("older " + doc_id)
		entry["sha"] = old[doc_id]
		led.contents = {s: b for s, b in led.contents.items() if doc_id not in b.values()}
		led.contents[old[doc_id]] = {entry["bank"]: doc_id}
	im.save_ledger(path, led)
	code, _ = run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener([502]))
	assert code == 1
	stuck = ledger_of(world)["pending"]
	assert stuck and all(e["operations"] == [] for e in stuck.values())
	stored = {d: document_reply(d, content_hash=old[d]) for d in stuck}
	opener = FakeOpener(op_status="pending", documents=stored, reply=retain_reply(OP_ID))
	code, text = run_main(world, "--unattended", opener=opener)
	assert text.count("released bank=") == len(stuck)
	assert code == 0 and "unconfirmed bank=" not in text
	assert opener.requests  # sent again in the same run
	assert all(e["operations"] == [OP_ID] for e in ledger_of(world)["pending"].values())
