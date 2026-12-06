"""Regression tests for research intake taking only research notes (Task 004B.0, U1): the gate lets an email carry a
research note, feedback or a project invite, and `mother research intake` now refuses anything but a research note
(GATE_FAILED, kind:not_research_note) before it reads or writes any research state. Before, an invite or feedback
payload under a research subject was stored as a pending note and then broke `research list`, `research digest` and
the dashboard; no authenticated sender was needed.

What this is: a kind check. What it is not: structural validation of research notes beyond the existing gate (items
without required fields, wrong field types or item counts outside 1-10 are a separate, deferred matter), nor a
change to the gate, to DMARC or to who may send. Synthetic data only, on a local store the CLI opens."""

from __future__ import annotations

import io
import json
import re
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from itertools import count

import pytest

from mother import cli, clock, feedback, projects, research
from mother.store import LocalStore, read_json, read_jsonl

PID = "11111111-2222-4333-8444-555555555555"
OWNER, ANYONE, HELPER = "owner.a@example.org", "anyone.b@example.net", "helper.a@example.org"
SUBJECT = "PLSI research note: synthetic"
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
ITEM = {"claim": "a claim from A", "grade": "moderate", "evidence_class": "observational",
        "sources": [{"kind": "pmid", "id": "12345678"}], "falsified_by": "a null result in a larger cohort",
        "next_step": "check a second cohort"}
NOTE = {"kind": "plsi_research_note", "schema_version": 4, "plsi_version": "0.5.5", "items": [ITEM],
        "method": "literature review of public sources"}
FULL = NOTE | {"items": [ITEM | {"question": "does it hold in humans?", "hallmarks": ["genomic instability"],
                                 "tags": [{"mesh": "D000001", "label": "Placeholder", "tree": ["G07.100"]}]}],
               "project": {"id": PID, "title": "Project A"}, "credit": {"publish": True, "contributor": "Contributor A"},
               "report": "A short synthetic report."}
INVITE = {"kind": "plsi_project_invite", "schema_version": 4, "plsi_version": "0.5.5", "project_id": PID,
          "emails": [HELPER], "action": "invite"}
FEEDBACK = {"kind": "plsi_feedback", "schema_version": 4, "plsi_version": "0.5.5", "role": "individual", "stages": [],
            "frustrations": [{"stage": "install", "what": "the install was slow", "severity": "low"}],
            "suggestions": []}
NOT_A_NOTE = [{"path": "kind", "rule": "not_research_note"}]
TRANSPORTS = ["block", "json_in_email", "attachment_flag", "zip_in_email", "bundle_flag"]


@pytest.fixture
def store(tmp_path, monkeypatch) -> LocalStore:
    """A fresh local store the CLI opens too; steward alice; a clock that moves one second per reading."""
    root = tmp_path / "store"
    monkeypatch.setenv("MOTHER_STORE", f"local:{root}")
    monkeypatch.setenv("MOTHER_STEWARDS", "alice")
    monkeypatch.setenv("MOTHER_ACTOR", "alice")
    ticks = count()
    monkeypatch.setattr(clock, "now", lambda: START + timedelta(seconds=next(ticks)))
    return LocalStore(root)


def _block(doc: dict) -> str:
    """A message as PLSI puts it in an email body (indent 1, as its project-invite draft does): one plsi block."""
    return "```plsi\n" + json.dumps(doc, ensure_ascii=False, indent=1) + "\n```"


def _zip(doc: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("note.json", json.dumps(doc))
    return buf.getvalue()


def _email(sender: str, body: str, subject: str = SUBJECT, dmarc: str | None = None,
           json_part: dict | None = None, zip_part: bytes | None = None) -> bytes:
    """A raw email; no Authentication-Results header unless `dmarc` is given (an unauthenticated sender)."""
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "mother+research@example.com", subject
    if dmarc is not None:
        msg["Authentication-Results"] = f"mx.example.com; dmarc={dmarc} header.from=" + sender.split("@")[1]
    msg.set_content(body)
    if json_part is not None:
        msg.add_attachment(json.dumps(json_part).encode(), maintype="application", subtype="json", filename="note.json")
    if zip_part is not None:
        msg.add_attachment(zip_part, maintype="application", subtype="zip", filename="note.zip")
    return msg.as_bytes()


def _intake_argv(tmp_path, doc: dict, transport: str, sender: str = ANYONE) -> list[str]:
    """`research intake` for `doc` sent one way: in the body, as a .json part, as a .json the bot saved apart
    (--attachment), as note.json in a .zip part, or in a .zip saved apart (--bundle)."""
    extra: list[str] = []
    if transport == "block":
        raw = _email(sender, _block(doc))
    elif transport == "json_in_email":
        raw = _email(sender, "see the attached note", json_part=doc)
    elif transport == "attachment_flag":
        (tmp_path / "saved.json").write_text(json.dumps(doc), encoding="utf-8")
        raw, extra = _email(sender, "see the attached note"), ["--attachment", str(tmp_path / "saved.json")]
    elif transport == "zip_in_email":
        raw = _email(sender, "see the zip", zip_part=_zip(doc))
    else:
        (tmp_path / "saved.zip").write_bytes(_zip(doc))
        raw, extra = _email(sender, "see the zip"), ["--bundle", str(tmp_path / "saved.zip")]
    path = tmp_path / f"{transport}.eml"
    path.write_bytes(raw)
    return ["research", "intake", "--eml", str(path), *extra]


def _run(capsys, argv: list[str]) -> tuple[int, dict]:
    capsys.readouterr()
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


def _ok(capsys, argv: list[str]) -> dict:
    code, out = _run(capsys, argv)
    assert (code, out["ok"]) == (0, True), out["error"]
    return out["data"]


def _state(store: LocalStore) -> dict[str, bytes | None]:
    """Every file (with its bytes) and folder of the store except the audit log."""
    root = store.root
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*") if p.relative_to(root).parts[0] != "audit"} if root.exists() else {}


def _audit(store: LocalStore) -> list[tuple[str, str]]:
    return [(e["action"], e["target"]) for e in read_jsonl(store, "audit/audit.jsonl")]


def _refused_before_anything_is_stored(store, capsys, argv) -> dict:
    """Run a research intake that must be refused: the store holds exactly what it held before, apart from one
    `research_intake_refused` audit entry naming the error code. Returns the error."""
    before, audit_before = _state(store), _audit(store)
    code, out = _run(capsys, argv)
    assert (code, out["ok"], out["command"], out["data"]) == (1, False, "research intake", None)
    assert _state(store) == before  # no note.json, files/, sender.json, senders.json or anything else
    assert _audit(store) == audit_before + [("research_intake_refused", out["error"]["code"])]
    return out["error"]


# 1-2, 4: U1 itself, every transport, and nothing stored

@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("payload", [INVITE, FEEDBACK], ids=["invite", "feedback"])
def test_a_research_subject_carrying_another_email_kind_is_refused_before_anything_is_stored(store, capsys, tmp_path,
                                                                                            payload, transport):
    error = _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, payload, transport))
    assert (error["code"], error["violations"]) == ("GATE_FAILED", NOT_A_NOTE)
    assert research.receipts(store) == [] and research.waiting(store) == 0


def test_a_refused_invite_payload_leaves_the_senders_existing_notes_and_pseudonym_untouched(store, capsys, tmp_path):
    rid = _ok(capsys, _intake_argv(tmp_path, NOTE, "block", sender=OWNER))["receipt"]
    senders = read_json(store, research.SENDERS)
    error = _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, INVITE, "block", sender=OWNER))
    assert error["violations"] == NOT_A_NOTE
    assert research.receipts(store) == [rid] and read_json(store, research.SENDERS) == senders


# 3: other kinds, unknown kinds and old versions keep their existing refusals (the gate runs first)

@pytest.mark.parametrize("doc,rule", [
    ({"kind": "plsi_contribution", "schema_version": 4, "contributor_id": "c"}, "sender"),
    ({"kind": "plsi_registry_update", "schema_version": 4, "items": []}, "sender"),
    ({"kind": "plsi_finding", "schema_version": 4}, "sender"),
    ({"kind": "plsi_something_else", "schema_version": 4}, "unknown_kind"),
], ids=["contribution", "registry_update", "finding", "unknown"])
def test_kinds_the_gate_already_refuses_keep_their_refusal(store, capsys, tmp_path, doc, rule):
    error = _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, doc, "block"))
    assert error["code"] == "GATE_FAILED" and {"path": "kind", "rule": rule} in error["violations"]
    assert {"path": "kind", "rule": "not_research_note"} not in error["violations"]


@pytest.mark.parametrize("doc", [NOTE, INVITE], ids=["note", "invite"])
def test_an_old_plsi_message_keeps_the_gate_refusal_and_the_update_hint(store, capsys, tmp_path, doc):
    old = doc | {"schema_version": 3, "plsi_version": "0.2.0"}
    error = _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, old, "block"))
    assert error["violations"] == [{"path": "schema_version", "rule": "schema_version"}]  # the gate's, not the kind's
    assert "update PLSI to 0.3 or later" in error["hint"]


# 5: legitimate notes are still taken in as before, and a repeat is still a repeat

@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("doc", [NOTE, FULL], ids=["minimal", "full"])
def test_a_legitimate_research_note_is_still_taken_in(store, capsys, tmp_path, doc, transport):
    data = _ok(capsys, _intake_argv(tmp_path, doc, transport, sender=OWNER))
    assert re.fullmatch(r"r_[0-9a-f]{16}", data["receipt"]) and data["status"] == "pending_review"
    assert (data["claims"], data["reply_to"], data["dmarc"]) == (1, OWNER, "none")
    assert research.receipts(store) == [data["receipt"]]
    assert _audit(store)[-1] == ("research_intake", data["receipt"])
    assert read_json(store, research.SENDERS) != {}


@pytest.mark.parametrize("version", [None, "0.3.0", "0.5.5"], ids=["no-plsi_version", "0.3.0", "0.5.5"])
def test_a_supported_note_version_is_still_taken_in(store, capsys, tmp_path, version):
    doc = {k: v for k, v in NOTE.items() if k != "plsi_version"} | ({"plsi_version": version} if version else {})
    assert _ok(capsys, _intake_argv(tmp_path, doc, "block", sender=OWNER))["status"] == "pending_review"


def test_the_same_note_twice_is_one_receipt_and_a_refused_payload_twice_stays_refused(store, capsys, tmp_path):
    first = _ok(capsys, _intake_argv(tmp_path, NOTE, "block", sender=OWNER))
    before = _state(store)
    again = _ok(capsys, _intake_argv(tmp_path, NOTE, "block", sender=OWNER))
    assert (again["receipt"], again.get("repeat")) == (first["receipt"], True) and _state(store) == before
    for _ in range(2):
        assert _refused_before_anything_is_stored(
            store, capsys, _intake_argv(tmp_path, INVITE, "block", sender=OWNER))["violations"] == NOT_A_NOTE


# 6-7: the readers keep working, and the audit convention is unchanged

def test_research_readers_still_work_after_refusals(store, capsys, tmp_path):
    for payload in (INVITE, FEEDBACK):
        _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, payload, "block"))
    rid = _ok(capsys, _intake_argv(tmp_path, NOTE, "block", sender=OWNER))["receipt"]
    assert [n["receipt"] for n in _ok(capsys, ["research", "list"])] == [rid]
    _ok(capsys, ["research", "digest", "--date", "2026-12-01"])
    _ok(capsys, ["dashboard"])
    report = _ok(capsys, ["steward", "report", "--days", "7"])
    assert report["refusals"] == {"research_intake:GATE_FAILED": 2}


def test_a_refusal_is_audited_as_before_and_names_no_address(store, capsys, tmp_path):
    _refused_before_anything_is_stored(store, capsys, _intake_argv(tmp_path, INVITE, "block"))
    log = (store.root / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    assert ANYONE not in log and HELPER not in log


# 8: the neighbouring handlers still take their own messages

def test_feedback_intake_still_takes_feedback(store):
    out = feedback.intake(store, _email(ANYONE, _block(FEEDBACK), subject="PLSI feedback: 1 frustration, 0 suggestions"))
    assert out["receipt"] in feedback.receipts(store)


def test_project_invite_still_takes_the_owners_invite(store, capsys, tmp_path):
    rid = _ok(capsys, _intake_argv(tmp_path, FULL, "block", sender=OWNER))["receipt"]
    research.review(store, rid, "ok", "synthetic review")
    research.decide(store, rid, "accepted", "alice", "synthetic decision")
    projects.create_project(store, rid)
    out = projects.intake(store, _email(OWNER, _block(INVITE), subject="PLSI project invite:", dmarc="pass"))
    assert out["invited"] == [HELPER]
    assert {"path": f"projects/{PID}", "email": HELPER, "role": "writer"} in read_json(store, "grants.json", [])
