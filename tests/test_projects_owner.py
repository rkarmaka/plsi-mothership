"""Regression tests for Gazette publication metadata (projects.go_gazette): the public credit, the consent and the
MeSH tags of a project come only from accepted notes sent from its registered owner_address. Another sender's note
naming the project id stays stored, listed and readable, but changes none of them.

This is interim containment keyed on the sender address, not authenticated ownership: a note with a forged From
address is outside what these tests (or the code) protect. Registration itself (`project publish` taking the owner
from whichever receipt a steward names) is unchanged and not covered here. Synthetic data only."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from itertools import count

import pytest

from mother import clock, projects, research
from mother.errors import Refused
from mother.store import LocalStore, read_json, write_json

PID = "11111111-2222-4333-8444-555555555555"
OWNER, STRANGER, HELPER = "contributor.a@example.org", "contributor.b@example.net", "helper.a@example.org"
NOTE, INVITE = "PLSI research note: synthetic", "PLSI project invite: synthetic"
A_YES = {"publish": True, "contributor": "Contributor A"}
B_YES = {"publish": True, "contributor": "Contributor B"}
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
FEED_KEYS = {"project_id", "title", "publication_url", "published", "tags", "contributor"}
TABLE_KEYS = {"project_id", "title", "link", "owner", "published"}
MISSING = object()


@pytest.fixture
def store(tmp_path, monkeypatch) -> LocalStore:
    """A fresh local store, one allow-listed steward, and a clock that moves one second per reading, so every note
    has its own received_at (same-second ties are ordered by folder name, a separate matter)."""
    monkeypatch.setenv("MOTHER_STEWARDS", "alice")
    monkeypatch.setenv("MOTHER_ACTOR", "alice")
    ticks = count()
    monkeypatch.setattr(clock, "now", lambda: START + timedelta(seconds=next(ticks)))
    return LocalStore(tmp_path)


def _note(credit=None, mesh="D000001", claim="a claim from A", title="Project A", project=True) -> str:
    item = {"claim": claim, "grade": "moderate", "evidence_class": "observational",
            "sources": [{"kind": "pmid", "id": "12345678"}], "falsified_by": "a null result in a larger cohort",
            "next_step": "check a second cohort",
            "tags": [{"mesh": mesh, "label": f"Placeholder {mesh}", "tree": ["G07.100"]}]}
    doc = {"kind": "plsi_research_note", "schema_version": 4, "plsi_version": "0.5.5", "items": [item],
           "method": "literature review of public sources"}
    if project:
        doc["project"] = {"id": PID, "title": title}
    if credit is not None:
        doc["credit"] = credit
    return json.dumps(doc)


def _invite(emails: list[str], action: str = "invite") -> str:
    return json.dumps({"kind": "plsi_project_invite", "schema_version": 4, "project_id": PID, "emails": emails,
                       "action": action})


def _email(sender: str, body: str, subject: str = NOTE) -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "mother+research@example.com", subject
    msg["Authentication-Results"] = "mx.example.com; dmarc=pass header.from=" + sender.split("@")[1]
    msg.set_content("```plsi\n" + body + "\n```\n")
    return msg.as_bytes()


def _accept(store: LocalStore, sender: str, body: str) -> str:
    rid = research.intake(store, _email(sender, body))["receipt"]
    research.review(store, rid, "ok", "synthetic review")
    research.decide(store, rid, "accepted", "alice", "synthetic decision")
    return rid


def _registered(store: LocalStore, credit=A_YES, sender: str = OWNER) -> str:
    """The owner's accepted note, its project registered from it and a publication/ folder ready; the receipt."""
    rid = _accept(store, sender, _note(credit))
    projects.create_project(store, rid)
    store.write(f"projects/{PID}/publication/summary.md", "synthetic publication")
    return rid


def _stranger(store: LocalStore, credit=B_YES, mesh="D000002", claim="a claim from B") -> str:
    return _accept(store, STRANGER, _note(credit, mesh, claim))


def _row(store: LocalStore) -> dict:
    return read_json(store, projects.INDEX)[PID]


def _edit_row(store: LocalStore, **fields) -> None:
    index = read_json(store, projects.INDEX)
    for key, value in fields.items():
        if value is MISSING:
            index[PID].pop(key, None)
        else:
            index[PID][key] = value
    write_json(store, projects.INDEX, index)


def _feed(store: LocalStore) -> dict | None:
    return next((p for p in projects.gazette_public(store)["projects"] if p["project_id"] == PID), None)


def _shown(row: dict | None) -> tuple:
    """(name, MeSH ids) a gazette row shows."""
    return row.get("contributor"), [t["mesh"] for t in row.get("tags") or []]


def _refused(code: str, fn, *args) -> None:
    with pytest.raises(Refused) as refused:
        fn(*args)
    assert refused.value.code == code


# 1-12: the Phase A scenarios


def test_owner_notes_set_and_update_name_and_tags(store):
    _registered(store)
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])
    _accept(store, OWNER, _note({"publish": True, "contributor": "A. Contributor"}, "D000003", "a second claim"))
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("A. Contributor", ["D000001", "D000003"])
    assert _shown(_feed(store)) == ("A. Contributor", ["D000001", "D000003"])


def test_owner_newest_note_that_carries_a_credit_decides(store):
    """The selection rule is kept: the newest owner note with a credit, so a later owner note without one keeps the
    earlier answer, and a later owner no refuses."""
    _registered(store)
    _accept(store, OWNER, _note(None, "D000003", "a claim without a credit"))
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001", "D000003"])
    _accept(store, OWNER, _note({"publish": False}, "D000001", "a later no"))
    _refused("NO_CONSENT", projects.go_gazette, store, PID)


def test_stranger_cannot_take_or_change_ownership(store):
    _registered(store)
    before = {k: _row(store)[k] for k in ("owner_id", "owner_address", "title", "created")}
    b = _accept(store, STRANGER, _note(B_YES, "D000002", "a claim from B", title="Title chosen by B"))
    _refused("ALREADY_PUBLISHED", projects.create_project, store, b)
    _refused("NOT_OWNER", projects.intake, store, _email(STRANGER, _invite(["helper.b@example.net"]), INVITE))
    projects.go_gazette(store, PID)
    assert {k: _row(store)[k] for k in before} == before
    assert before["owner_address"] == OWNER and _row(store)["invitees"] == []


def test_stranger_cannot_change_public_name_or_tags(store):
    _registered(store)
    projects.go_gazette(store, PID)
    _stranger(store)
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])
    assert _shown(_feed(store)) == ("Contributor A", ["D000001"])


def test_stranger_cannot_erase_public_name(store):
    _registered(store)
    _stranger(store, {"publish": True}, "D000001")
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])


def test_stranger_cannot_give_consent(store):
    _registered(store, {"publish": False})
    _stranger(store)
    _refused("NO_CONSENT", projects.go_gazette, store, PID)
    row = _row(store)
    assert (row["status"], row["publication_url"], row.get("contributor")) == ("workspace", None, None)
    assert _feed(store) is None


def test_stranger_cannot_block_reapproval(store):
    _registered(store)
    projects.go_gazette(store, PID)
    _stranger(store, {"publish": False})
    projects.go_gazette(store, PID)
    assert _row(store)["status"] == "gazette" and _shown(_row(store)) == ("Contributor A", ["D000001"])


def test_collaborator_access_unchanged_and_their_note_is_not_publication_metadata(store):
    """Owner invite and revoke work as before. Under the current implementation only the owner's notes carry the
    Gazette credit, consent and tags, so an invitee's own note is stored and listed like any other sender's; this
    records today's rule, not a ban on collaborator credit that a later membership design may add."""
    _registered(store)
    assert projects.intake(store, _email(OWNER, _invite([HELPER]), INVITE))["invited"] == [HELPER]
    assert [i["email"] for i in _row(store)["invitees"]] == [HELPER]
    assert {"path": f"projects/{PID}", "email": HELPER, "role": "writer"} in read_json(store, "grants.json", [])
    h = _accept(store, HELPER, _note({"publish": True, "contributor": "Helper"}, "D000004", "a claim from the helper"))
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])
    assert h in [n["receipt"] for n in research.listing(store, PID)]
    assert projects.intake(store, _email(OWNER, _invite([HELPER], "revoke"), INVITE))["revoked"] == [HELPER]
    assert _row(store)["invitees"] == [] and read_json(store, "grants.json", []) == []


def test_project_creation_unchanged(store):
    rid = research.intake(store, _email(OWNER, _note(A_YES)))["receipt"]
    _refused("NOT_ACCEPTED", projects.create_project, store, rid)
    research.review(store, rid, "ok", "synthetic review")
    research.decide(store, rid, "accepted", "alice", "synthetic decision")
    out = projects.create_project(store, rid)
    row = _row(store)
    assert (out["status"], out["owner"], out["link"]) == ("workspace", row["owner_id"], None)
    assert (row["owner_address"], row["title"], row["publication_url"]) == (OWNER, "Project A", None)
    assert row["invitees"] == []
    _refused("ALREADY_PUBLISHED", projects.create_project, store, rid)
    loose = _accept(store, STRANGER, _note(project=False))
    _refused("NO_PROJECT", projects.create_project, store, loose)


def test_accepted_notes_stay_readable(store):
    a = _registered(store)
    b = _stranger(store)
    stored = {r: store.read(f"{research.folder(store, r)}/note.json") for r in (a, b)}
    projects.go_gazette(store, PID)
    assert sorted(n["receipt"] for n in research.listing(store, PID)) == sorted([a, b])
    assert {r: store.read(f"{research.folder(store, r)}/note.json") for r in (a, b)} == stored
    shown = research.show(store, b)
    assert (shown["receipt"], shown["status"]) == (b, "accepted")


def test_repeated_submissions_never_change_owner_or_credit(store):
    _registered(store)
    projects.go_gazette(store, PID)
    body = _note(B_YES, "D000002", "a claim from B")
    first = _accept(store, STRANGER, body)
    again = research.intake(store, _email(STRANGER, body))
    assert (again["receipt"], again["repeat"]) == (first, True)
    _stranger(store, {"publish": True, "contributor": "Someone else"}, "D000005", "another claim from B")
    assert research.intake(store, _email(OWNER, _note(A_YES)))["repeat"] is True
    for _ in range(3):
        projects.go_gazette(store, PID)
        row = _row(store)
        assert (row["owner_address"], *_shown(row)) == (OWNER, "Contributor A", ["D000001"])


def test_public_feed_shape_unchanged(store):
    _registered(store)
    projects.go_gazette(store, PID)
    gazette, table = projects.gazette_public(store), projects.public(store)
    assert set(gazette) == set(table) == {"built", "projects"}
    assert set(gazette["projects"][0]) == FEED_KEYS and set(table["projects"][0]) == TABLE_KEYS
    assert gazette["projects"][0]["tags"] == [{"mesh": "D000001", "label": "Placeholder D000001", "tree": ["G07.100"]}]
    assert table["projects"][0]["owner"] == _row(store)["owner_id"]


def test_existing_listing_kept_until_a_steward_reruns_gazette(store):
    """No migration: a row that a non-owner's credit wrote before this fix is served as it is until the next
    `project gazette`, which then takes the owner's credit and tags."""
    _registered(store)
    projects.go_gazette(store, PID)
    _stranger(store)
    _edit_row(store, contributor="Contributor B", tags=[{"mesh": m, "label": f"Placeholder {m}", "tree": ["G07.100"]}
                                                         for m in ("D000001", "D000002")])
    assert projects.status(store, PID)["status"] == "gazette"
    assert _shown(_feed(store)) == ("Contributor B", ["D000001", "D000002"])
    projects.go_gazette(store, PID)
    assert _shown(_feed(store)) == ("Contributor A", ["D000001"])


# Edge cases: address normalization, missing or malformed identity, no owner notes


def test_owner_address_matches_without_case_or_surrounding_spaces(store):
    """Both sides are stripped and lowercased, as the invite owner check compares them: a From in capitals, and a
    sender.json or registry address kept with capitals or spaces (an older or hand-repaired record), still match."""
    a = _registered(store, sender="Contributor.A@Example.ORG")
    _stranger(store)
    _edit_row(store, owner_address="  CONTRIBUTOR.A@example.org ")
    at = research.folder(store, a)
    sender = read_json(store, f"{at}/sender.json")
    write_json(store, f"{at}/sender.json", {**sender, "address": " Contributor.A@EXAMPLE.org"})
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])


@pytest.mark.parametrize("sender", [MISSING, {}, {"address": None}, {"address": 7}, {"address": ""}, {"address": "  "}],
                         ids=["no-file", "no-address", "null", "number", "empty", "blank"])
def test_note_without_a_usable_sender_address_is_never_used(store, sender):
    _registered(store)
    at = research.folder(store, _stranger(store))
    if sender is MISSING:
        (store.root / at / "sender.json").unlink()
    else:
        write_json(store, f"{at}/sender.json", {"received_at": "2026-12-31T00:00:00+00:00", "dmarc": "pass", **sender})
    projects.go_gazette(store, PID)
    assert _shown(_row(store)) == ("Contributor A", ["D000001"])


def test_owner_note_that_lost_its_address_is_not_replaced_by_others(store):
    """No fallback: the owner's own note without its address matches nothing, other senders' notes are not used in
    its place, and the Gazette refuses for want of an owner's yes."""
    a = _registered(store)
    _stranger(store)
    at = research.folder(store, a)
    sender = read_json(store, f"{at}/sender.json")
    write_json(store, f"{at}/sender.json", {k: v for k, v in sender.items() if k != "address"})
    _refused("NO_CONSENT", projects.go_gazette, store, PID)
    assert _row(store)["status"] == "workspace" and _feed(store) is None


@pytest.mark.parametrize("text", ["{not json", "[]"], ids=["not-json", "not-an-object"])
def test_unreadable_sender_metadata_stops_the_command(store, text):
    """A corrupt sender.json stops `project gazette`, as before this change: nothing is shared or saved."""
    _registered(store)
    store.write(f"{research.folder(store, _stranger(store))}/sender.json", text)
    before = read_json(store, projects.INDEX)
    with pytest.raises((ValueError, AttributeError)):
        projects.go_gazette(store, PID)
    assert read_json(store, projects.INDEX) == before


@pytest.mark.parametrize("owner", [MISSING, None, "", "   ", 7, [OWNER]],
                         ids=["missing", "null", "empty", "blank", "number", "list"])
def test_registry_row_without_a_usable_owner_address_uses_no_notes(store, owner):
    """No fallback: a row whose owner_address is missing or not an address matches no note, so no sender's credit,
    consent or tags are used and the Gazette refuses NO_CONSENT."""
    _registered(store)
    _stranger(store)
    _edit_row(store, owner_address=owner)
    _refused("NO_CONSENT", projects.go_gazette, store, PID)
    row = _row(store)
    assert (row["status"], row["publication_url"]) == ("workspace", None)
    assert (row.get("contributor"), row.get("tags")) == (None, None)


def test_no_accepted_owner_note_means_no_consent(store):
    _registered(store)
    _stranger(store)
    _edit_row(store, owner_address="someone.else@example.org")
    _refused("NO_CONSENT", projects.go_gazette, store, PID)
    assert _feed(store) is None
