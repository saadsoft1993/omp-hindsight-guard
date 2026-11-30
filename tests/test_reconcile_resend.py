# ruff: noqa: F811
"""Reconcile releases a reservation whose send failed without an operation id, so the next run sends it again.

A send that ends in a 5xx or a network error leaves the entry `pending` with `operations: []`. The entry is
released only when it has aged, the server has no retain operation open for the bank, and the stored document still
holds the content the ledger confirmed earlier. The old content alone proves nothing: a write the server queued
before the reply was lost may land later."""

import io
import urllib.error

from omp_hindsight_guard import importer as im
from tests.test_importer import (
	FakeOpener,
	FakeResponse,
	document_reply,
	dry_digest,
	retain_reply,
	run_main,
	sent_ids,
	world,  # noqa: F401
	write_overlays,
)
from tests.test_operations import OP_ID, OVERLAYS, ledger_of

DOC = "mnemopi:alpha:work:wm:1"
OLD = im.content_hash("old text")
NEW = im.content_hash("new text")
SENT = 1_000_000.0
HOUR = 3600.0
LATER = SENT + 3 * HOUR  # past the 2 hour default
AGE = 2 * HOUR


class Listing(FakeOpener):
	"""A FakeOpener that also answers `GET .../operations?status=S&type=retain`: `open_ops` maps S to the total the
	server reports, or to an HTTP status (int >= 400) for a failing listing."""

	def __init__(self, *args, open_ops=None, **kwargs):
		super().__init__(*args, **kwargs)
		self.open_ops = open_ops or {}
		self.listings = []

	def open(self, req, timeout=None):
		if req.get_method() == "GET" and "/operations?" in req.full_url:
			status = req.full_url.split("status=")[1].split("&")[0]
			assert "type=retain" in req.full_url
			self.listings.append(status)
			value = self.open_ops.get(status, 0)
			if isinstance(value, int) and value >= 400:
				raise urllib.error.HTTPError(req.full_url, value, "err", {}, None)
			body = value if isinstance(value, dict) else {"total": value, "operations": [], "limit": 1}
			return FakeResponse(200, body)
		return super().open(req, timeout)


def ledger(sent_at=SENT, **entry):
	"""A ledger that confirmed DOC with OLD, and a pending re-send of NEW (sources s:1 and a merged s:2)."""
	pending = {"bank": "alpha", "sha": NEW, "sources": ["s:1", "s:2"], "operations": []} | entry
	if sent_at is not None:
		pending["sent_at"] = sent_at
	return im.Ledger(
		documents={DOC: {"bank": "alpha", "sha": OLD}},
		contents={OLD: {"alpha": DOC}},
		sources={"s:1": "alpha"},
		pending={DOC: pending},
	)


def settle(led, stored, *, drop_unknown=False, release_after=AGE, now=LATER, **opener_args):
	out = io.StringIO()
	opener = Listing(documents={} if stored is None else {DOC: stored}, **opener_args)
	result = im.reconcile(led, OVERLAYS, opener, out, drop_unknown, release_after=release_after, now=now)
	return result, out.getvalue(), opener


def old_doc():
	return document_reply(DOC, content_hash=OLD)


def kept(led, text, unconfirmed=1):
	assert DOC in led.pending and f"unconfirmed={unconfirmed}" in text and "released bank=" not in text


# --- the release itself ------------------------------------------------------------------------------------------


def test_an_aged_failed_send_with_an_idle_server_is_released_and_logged_once():
	led = ledger()
	(confirmed, failed, pending, unconfirmed), text, opener = settle(led, old_doc())
	assert (confirmed, failed, pending, unconfirmed) == (0, 0, 0, 0)
	assert led.pending == {} and led.failed == {}
	assert led.documents[DOC] == {"bank": "alpha", "sha": OLD}  # the confirmed record is untouched
	assert text.count("released bank=alpha id=" + DOC) == 1 and "released=1" in text
	assert sorted(opener.listings) == ["pending", "processing"]


def test_every_source_of_a_released_entry_stays_pinned_to_its_bank_but_is_not_synced():
	led = ledger()
	settle(led, old_doc())
	assert led.sources == {"s:1": "alpha", "s:2": "alpha"}  # s:2 existed only in the pending entry
	assert led.documents[DOC]["sha"] == OLD and NEW not in led.contents  # nothing marked synced
	assert im.effective_ledger(led).sources["s:2"] == "alpha"


def test_a_pin_already_held_for_another_bank_is_never_moved():
	led = ledger()
	led.sources["s:2"] = "beta"
	settle(led, old_doc())
	assert led.sources["s:2"] == "beta"


def test_the_old_content_is_recognised_by_its_stored_text_too():
	led = ledger()
	_, text, _ = settle(led, document_reply(DOC, text="old text"))
	assert led.pending == {} and "released=1" in text


def test_a_document_that_took_the_new_content_is_confirmed_not_released():
	led = ledger()
	(confirmed, _, pending, unconfirmed), text, _ = settle(led, document_reply(DOC, content_hash=NEW))
	assert (confirmed, pending, unconfirmed) == (1, 0, 0) and "released=0" in text
	assert led.documents[DOC]["sha"] == NEW


# --- the gates ---------------------------------------------------------------------------------------------------


def test_a_failed_send_that_is_too_young_is_not_released_and_asks_nothing_more():
	led = ledger()
	_, text, opener = settle(led, old_doc(), now=SENT + AGE - 1)
	kept(led, text)
	assert opener.listings == []


def test_an_entry_without_a_send_time_is_never_released():
	led = ledger(sent_at=None)  # written by an older version
	_, text, _ = settle(led, old_doc(), now=SENT + 1000 * HOUR)
	kept(led, text)


def test_a_clock_that_ran_backwards_does_not_release():
	led = ledger(sent_at=LATER + HOUR)
	_, text, _ = settle(led, old_doc())
	kept(led, text)


def test_release_is_off_unless_the_caller_asks_for_it():
	led = ledger()
	_, text, _ = settle(led, old_doc(), release_after=None)
	kept(led, text)


def test_a_retain_operation_still_open_blocks_the_release():
	for status in ("pending", "processing"):
		led = ledger()
		_, text, _ = settle(led, old_doc(), open_ops={status: 1})
		kept(led, text)


def test_a_listing_that_fails_or_is_unreadable_blocks_the_release():
	for answer in (500, 404, {"operations": []}, {"total": "0"}, {"total": True}, {"total": None}, []):
		led = ledger()
		_, text, _ = settle(led, old_doc(), open_ops={"pending": answer})
		kept(led, text)


def test_a_missing_accepted_key_is_not_a_reason_to_release_on_its_own():
	# No `accepted` key means "unknown": it releases only through the age and the idle server, never by itself.
	led = ledger()
	assert "accepted" not in led.pending[DOC]
	_, text, _ = settle(led, old_doc(), now=SENT + 1, open_ops={})
	kept(led, text)


def test_a_batch_the_server_accepted_without_an_id_is_not_released():
	led = ledger(accepted=True)
	_, text, _ = settle(led, old_doc(), now=SENT + 1000 * HOUR)
	kept(led, text)


def test_an_operation_id_keeps_the_old_behaviour():
	led = ledger(operations=[OP_ID])
	out = io.StringIO()
	opener = Listing(op_status="not_found", documents={DOC: old_doc()})
	_, _, _, unconfirmed = im.reconcile(led, OVERLAYS, opener, out, release_after=AGE, now=LATER)
	assert unconfirmed == 1 and DOC in led.pending
	assert "document different" in out.getvalue() and "released bank=" not in out.getvalue()
	assert opener.listings == []


def test_a_document_absent_on_the_server_is_not_released():
	led = ledger()
	_, text, _ = settle(led, None)
	kept(led, text)
	assert "document absent" in text


def test_a_document_that_holds_neither_version_is_not_released():
	led = ledger()
	_, text, _ = settle(led, document_reply(DOC, content_hash="0" * 64, text="third"))
	kept(led, text)
	assert "document different" in text


def test_an_unreadable_document_is_not_released():
	led = ledger()
	_, text, _ = settle(led, 500)
	kept(led, text)


def test_a_document_the_ledger_never_confirmed_is_not_released():
	led = ledger()
	led.documents.clear()
	_, text, _ = settle(led, old_doc())
	kept(led, text)


def test_a_confirmed_record_for_another_bank_does_not_count():
	led = ledger()
	led.documents[DOC] = {"bank": "beta", "sha": OLD}
	_, text, _ = settle(led, old_doc())
	kept(led, text)


def test_drop_unknown_still_works_the_same_way():
	led = ledger(accepted=True)
	(_, _, pending, unconfirmed), text, _ = settle(led, old_doc(), drop_unknown=True)
	assert pending == 0 and unconfirmed == 0 and led.pending == {} and "dropped=1" in text


# --- a write that lands after the reply was lost -----------------------------------------------------------------


def test_a_delayed_write_is_never_released_and_is_confirmed_when_it_lands():
	led = ledger()
	# Hours later the worker has the queued write and is still on it: the old content is not evidence.
	_, text, _ = settle(led, old_doc(), now=SENT + 10 * HOUR, open_ops={"processing": 1})
	kept(led, text)
	# It finishes: the document holds the new content and the entry is confirmed, with no second send.
	(confirmed, _, pending, _), text, _ = settle(led, document_reply(DOC, content_hash=NEW))
	assert (confirmed, pending) == (1, 0) and led.documents[DOC]["sha"] == NEW


def test_a_write_queued_under_an_id_we_never_saw_gets_the_age_to_settle(world, monkeypatch):
	"""The server queued the batch and the connection dropped before the reply reached us: the reservation was
	saved, `accepted` never was. A run a minute later must leave it alone; the write then lands."""
	write_overlays(world["overlays"])
	digest = dry_digest(world)
	run_main(world, "--send", "--confirm", digest, opener=FakeOpener(op_status="completed"))
	path = world["state"] / im.LEDGER_NAME
	led = im.load_ledger(path)
	old = {d: im.content_hash("older " + d) for d in led.documents}
	for doc_id, entry in led.documents.items():
		entry["sha"] = old[doc_id]
	led.contents = {old[d]: {led.documents[d]["bank"]: d} for d in old}
	im.save_ledger(path, led)
	monkeypatch.setattr(im, "_epoch", lambda now=None: SENT)
	lost = FakeOpener([urllib.error.URLError("connection reset")])
	code, _ = run_main(world, "--send", "--confirm", dry_digest(world), opener=lost)
	stuck = ledger_of(world)["pending"]
	assert code == 1 and stuck
	assert all(e["operations"] == [] and "accepted" not in e and e["sent_at"] == SENT for e in stuck.values())
	stored = {d: document_reply(d, content_hash=old[d]) for d in stuck}
	monkeypatch.setattr(im, "_epoch", lambda now=None: SENT + 60)
	opener = Listing(documents=stored)
	code, text = run_main(world, "--unattended", opener=opener)
	assert code == 1 and "released bank=" not in text
	assert not set(sent_ids(opener)) & set(stuck)  # the stuck documents are not sent a second time
	assert set(ledger_of(world)["pending"]) >= set(stuck)
	# The write lands: the next run confirms it and sends nothing.
	landed = {d: document_reply(d, content_hash=e["sha"]) for d, e in stuck.items()}
	opener = Listing(documents=landed)
	code, text = run_main(world, "--unattended", opener=opener)
	assert "released bank=" not in text and not set(sent_ids(opener)) & set(stuck)
	assert not any(d in ledger_of(world)["pending"] for d in stuck)


# --- the markers and the whole unattended run --------------------------------------------------------------------


def test_a_reply_without_an_operation_id_marks_the_entry_accepted(world):
	write_overlays(world["overlays"])
	reply = {"success": True, "async": False}  # no operation id
	run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener(reply=reply))
	entries = ledger_of(world)["pending"].values()
	assert entries and all(e["accepted"] is True and e["operations"] == [] for e in entries)


def test_a_failed_send_records_its_time_and_no_accepted_marker(world, monkeypatch):
	monkeypatch.setattr(im, "_epoch", lambda now=None: SENT)
	write_overlays(world["overlays"])
	run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener([502]))
	entries = ledger_of(world)["pending"].values()
	assert entries and all("accepted" not in e and e["operations"] == [] for e in entries)
	assert all(e["sent_at"] == SENT for e in entries)


def stuck_world(world, monkeypatch):
	"""Every document synced with an older version, then one re-send that fails with a 502 at time SENT."""
	write_overlays(world["overlays"])
	run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener(op_status="completed"))
	path = world["state"] / im.LEDGER_NAME
	led = im.load_ledger(path)
	old = {d: im.content_hash("older " + d) for d in led.documents}
	for doc_id, entry in led.documents.items():
		entry["sha"] = old[doc_id]
	led.contents = {old[d]: {led.documents[d]["bank"]: d} for d in old}
	im.save_ledger(path, led)
	monkeypatch.setattr(im, "_epoch", lambda now=None: SENT)
	code, _ = run_main(world, "--send", "--confirm", dry_digest(world), opener=FakeOpener([502]))
	assert code == 1
	stuck = ledger_of(world)["pending"]
	assert stuck and all(e["operations"] == [] for e in stuck.values())
	return stuck, {d: document_reply(d, content_hash=old[d]) for d in stuck}


def test_an_unattended_run_recovers_from_a_failed_send_by_itself(world, monkeypatch):
	stuck, stored = stuck_world(world, monkeypatch)
	monkeypatch.setattr(im, "_epoch", lambda now=None: LATER)
	opener = Listing(op_status="pending", documents=stored, reply=retain_reply(OP_ID))
	code, text = run_main(world, "--unattended", opener=opener)
	assert text.count("released bank=") == len(stuck)
	assert code == 0 and "unconfirmed bank=" not in text
	assert opener.requests  # sent again in the same run
	assert all(e["operations"] == [OP_ID] for e in ledger_of(world)["pending"].values())


def test_the_age_is_configurable(world, monkeypatch):
	stuck, stored = stuck_world(world, monkeypatch)
	monkeypatch.setattr(im, "_epoch", lambda now=None: SENT + 600)
	opener = Listing(documents=stored)
	code, text = run_main(world, "--unattended", opener=opener)
	assert code == 1 and "released bank=" not in text and not set(sent_ids(opener)) & set(stuck)
	opener = Listing(op_status="pending", documents=stored, reply=retain_reply(OP_ID))
	code, text = run_main(world, "--unattended", "--release-after-minutes", "5", opener=opener)
	assert code == 0 and text.count("released bank=") == len(stuck)


# --- the pins survive a release ----------------------------------------------------------------------------------

A5 = "webapp-3tntylzrz3coh:w:a5"  # routes to beta in the world fixture


def pinned_world(world):
	"""A released entry whose only record of the a5 -> alpha destination is its `sources`."""
	write_overlays(world["overlays"])
	im.save_ledger(
		world["state"] / im.LEDGER_NAME,
		im.Ledger(
			documents={DOC: {"bank": "alpha", "sha": OLD}},
			contents={OLD: {"alpha": DOC}},
			pending={DOC: {"bank": "alpha", "sha": NEW, "sources": [A5], "operations": [], "sent_at": SENT}},
		),
	)
	opener = Listing(documents={DOC: old_doc()})
	code, text = run_main(world, "--reconcile", opener=opener)
	assert code == 0 and "released=1" in text
	assert ledger_of(world)["pending"] == {}
	assert ledger_of(world)["sources"] == {A5: "alpha"}


def test_a_later_bank_change_is_still_a_conflict_after_a_release(world):
	pinned_world(world)
	_, text = run_main(world)
	assert "ledger-conflict:\twebapp-3tntylzrz3coh\tworking_memory\ta5\t-> beta\t" in text
	assert "earlier=alpha\tsource" in text and "ledger_conflicts=1" in text


def test_a_quarantined_conflict_keeps_its_pin_after_a_release(world):
	pinned_world(world)
	code, text = run_main(world, "--unattended", opener=FakeOpener())
	assert code == im.EXIT_QUARANTINE and "quarantined=1" in text
	assert ledger_of(world)["sources"][A5] == "alpha"
	assert not any(A5 in e["sources"] for e in ledger_of(world)["documents"].values() if "sources" in e)
