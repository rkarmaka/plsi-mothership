"""Regression tests for `mother research inbox` (Task 004B): one email to the +research address runs as exactly one
existing command, chosen by its subject alone. A subject that starts as a project-access email's
(projects.SUBJECT) runs as `project invite`; anything else runs as `research intake`. The chosen command answers,
audits and refreshes the dashboard exactly as when it is run directly, and its refusal is final.

What this is: classification. What it is not: authorization (the subject proves nothing; `project invite` keeps its
owner and DMARC checks), acknowledgement of a request, replay of a missed one, or exactly-once processing. Daily
recovery keeps `research intake`, which never applies a project-access request. Synthetic data only, on local stores
the CLI opens; Drive permission changes are observed through a spy on LocalStore, never live Drive."""

from __future__ import annotations

import io
import json
import secrets
import zipfile
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from itertools import count

import pytest

from mother import cli, clock, mail, projects, research
from mother.errors import MotherError
from mother.store import LocalStore, read_json, read_jsonl

PID = "11111111-2222-4333-8444-555555555555"
OTHER_PID = "99999999-2222-4333-8444-555555555555"
OWNER, STRANGER, HELPER, HELPER2 = ("owner.a@example.org", "stranger.b@example.net", "helper.a@example.org",
                                   "helper.b@example.org")
NOTE_SUBJECT, INVITE_SUBJECT = "PLSI research note: synthetic", "PLSI project invite:"
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
ITEM = {"claim": "a claim from A", "grade": "moderate", "evidence_class": "observational",
        "sources": [{"kind": "pmid", "id": "12345678"}], "falsified_by": "a null result in a larger cohort",
        "next_step": "check a second cohort"}
NOTE = {"kind": "plsi_research_note", "schema_version": 4, "plsi_version": "0.5.5", "items": [ITEM],
        "method": "literature review of public sources"}
FULL = NOTE | {"items": [ITEM | {"tags": [{"mesh": "D000001", "label": "Placeholder", "tree": ["G07.100"]}]}],
               "project": {"id": PID, "title": "Project A"}, "credit": {"publish": True, "contributor": "Contributor A"}}
ROUTED, RESEARCH, PROJECT = ("research", "inbox"), ("research", "intake"), ("project", "invite")
TRANSPORTS = ["block", "json_in_email", "attachment_flag", "zip_in_email", "bundle_flag", "both_flags"]


def _message(action: str, emails: list[str], project: str = PID) -> dict:
    """A project-access message as PLSI 0.5.5 builds it (`plsi mothership project invite|revoke`)."""
    return {"kind": "plsi_project_invite", "schema_version": 4, "plsi_version": "0.5.5", "project_id": project,
            "emails": emails, "action": action}


def _block(doc: dict) -> str:
    """The body PLSI drafts since Task 004A: the message alone in one plsi block, indent 1."""
    return "```plsi\n" + json.dumps(doc, ensure_ascii=False, indent=1) + "\n```"


def _zip(doc: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("note.json", json.dumps(doc))
    return buf.getvalue()


def _email(sender: str, subject: str | None, body: str, dmarc: str | None = "pass",
           json_part: dict | None = None, zip_part: bytes | None = None) -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"] = sender, "mother+research@example.com"
    if subject is not None:
        msg["Subject"] = subject
    if dmarc is not None:
        msg["Authentication-Results"] = f"mx.example.com; dmarc={dmarc} header.from=" + sender.split("@")[1]
    msg.set_content(body)
    if json_part is not None:
        msg.add_attachment(json.dumps(json_part).encode(), maintype="application", subtype="json", filename="note.json")
    if zip_part is not None:
        msg.add_attachment(zip_part, maintype="application", subtype="zip", filename="note.zip")
    return msg.as_bytes()


def _access(action: str, emails: list[str], sender: str = OWNER, dmarc: str | None = "pass") -> bytes:
    return _email(sender, INVITE_SUBJECT, _block(_message(action, emails)), dmarc)


def _note_email(doc: dict, transport: str, sender: str = OWNER) -> tuple[bytes, dict[str, bytes]]:
    """A research note sent one way, and the files the bot saved apart (--attachment, --bundle)."""
    if transport == "block":
        return _email(sender, NOTE_SUBJECT, _block(doc)), {}
    if transport == "json_in_email":
        return _email(sender, NOTE_SUBJECT, "see the attached note", json_part=doc), {}
    if transport == "zip_in_email":
        return _email(sender, NOTE_SUBJECT, "see the zip", zip_part=_zip(doc)), {}
    saved = {"attachment_flag": {"--attachment": json.dumps(doc).encode()}, "bundle_flag": {"--bundle": _zip(doc)},
             "both_flags": {"--attachment": json.dumps(doc).encode(), "--bundle": _zip(doc)}}[transport]
    return _email(sender, NOTE_SUBJECT, "see the attached files"), saved


@pytest.fixture
def shares(monkeypatch) -> list[tuple[str, str]]:
    """Every Drive permission change asked of the store (link, unlink, grant, revoke): a spy, not live Drive."""
    calls: list[tuple[str, str]] = []
    for name in ("link", "unlink", "grant", "revoke"):
        original = getattr(LocalStore, name)

        def spy(self, path, *rest, _name=name, _original=original):
            calls.append((_name, path))
            return _original(self, path, *rest)

        monkeypatch.setattr(LocalStore, name, spy)
    return calls


@pytest.fixture
def fresh(tmp_path, monkeypatch, shares):
    """fresh(name): a new local store the CLI opens, with its own clock, receipts and sender ids starting over, so two
    stores fed the same emails come out byte-identical. Steward alice."""
    monkeypatch.setenv("MOTHER_STEWARDS", "alice")
    monkeypatch.setenv("MOTHER_ACTOR", "alice")

    def make(name: str = "store") -> LocalStore:
        ticks, ids = count(), count()
        monkeypatch.setattr(clock, "now", lambda: START + timedelta(seconds=next(ticks)))
        monkeypatch.setattr(secrets, "token_hex", lambda n=32: f"{next(ids):0{2 * n}x}")
        root = tmp_path / name
        monkeypatch.setenv("MOTHER_STORE", f"local:{root}")
        return LocalStore(root)
    return make


SENT = count()


def _send(capsys, tmp_path, command: tuple[str, str], raw: bytes | None, saved: dict[str, bytes] | None = None,
          eml: str | None = None) -> tuple[int, dict]:
    """Run `command` on one email the bot saved (and the files it saved apart); (exit code, envelope)."""
    n = next(SENT)
    argv = [*command, "--eml", eml or str(tmp_path / f"m{n}.eml")]
    if raw is not None:
        (tmp_path / f"m{n}.eml").write_bytes(raw)
    for flag, data in (saved or {}).items():
        (tmp_path / f"m{n}{flag}").write_bytes(data)
        argv += [flag, str(tmp_path / f"m{n}{flag}")]
    capsys.readouterr()
    code = cli.main(argv)
    return code, json.loads(capsys.readouterr().out)


def _state(store: LocalStore) -> dict[str, bytes | None]:
    """Every file (with its bytes) and folder of the store except the audit log."""
    root = store.root
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*") if p.relative_to(root).parts[0] != "audit"} if root.exists() else {}


def _research(store: LocalStore) -> dict:
    return {k: v for k, v in _state(store).items() if k.startswith("research")}


def _audit(store: LocalStore) -> list[tuple[str, str]]:
    return [(e["action"], e["target"]) for e in read_jsonl(store, "audit/audit.jsonl")]


def _registered(store: LocalStore, invited: tuple[str, ...] = (HELPER,)) -> None:
    """The owner's accepted note, its project registered from it, a publication/ folder, and `invited` on the team."""
    rid = research.intake(store, _email(OWNER, NOTE_SUBJECT, _block(FULL)))["receipt"]
    research.review(store, rid, "ok", "synthetic review")
    research.decide(store, rid, "accepted", "alice", "synthetic decision")
    projects.create_project(store, rid)
    store.write(f"projects/{PID}/publication/summary.md", "synthetic publication")
    if invited:
        projects.invite(store, PID, list(invited), OWNER, "pass")


def _twin(fresh, capsys, tmp_path, explicit: tuple[str, str], emails, setup=None):
    """The same emails through `research inbox` in one fresh store and through `explicit` in another: for each,
    the envelopes (with exit codes), the store's files and its audit log."""
    out = []
    for name, command in (("routed", ROUTED), ("explicit", explicit)):
        store, inbox = fresh(name), tmp_path / f"{name}-saved"  # the bot's saved files live outside the store
        inbox.mkdir()
        if setup:
            setup(store)
        sent = [_send(capsys, inbox, command, raw, saved) for raw, saved in emails]
        out.append((sent, _state(store), _audit(store)))
    return out


# Research routing parity

@pytest.mark.parametrize("transport", TRANSPORTS)
@pytest.mark.parametrize("doc", [NOTE, FULL], ids=["minimal", "full"])
def test_a_research_note_runs_as_research_intake_byte_for_byte(fresh, capsys, tmp_path, doc, transport):
    routed, explicit = _twin(fresh, capsys, tmp_path, RESEARCH, [_note_email(doc, transport)] * 2)  # and its repeat
    assert routed == explicit
    (first, again), _, audit = routed
    assert (first[1]["command"], first[1]["data"]["status"], again[1]["data"]["repeat"]) == ("research intake",
                                                                                           "pending_review", True)
    assert first[1]["next"] == cli.COMMANDS["research intake"][1]
    assert [a for a, _ in audit] == ["research_intake"]  # the handler's own entry, no router entry


def test_research_refusals_and_unknown_subjects_are_unchanged(fresh, capsys, tmp_path):
    old = NOTE | {"schema_version": 3, "plsi_version": "0.2.0"}
    emails = [(_email(OWNER, "Hello", _block(NOTE)), {}),  # an unknown subject
              (_email(OWNER, None, _block(NOTE)), {}),  # no subject
              (_email(OWNER, "PLSI feedback: x", _block(NOTE)), {}),  # another channel's subject
              (_email(OWNER, NOTE_SUBJECT, _block(_message("invite", [HELPER]))), {}),  # Task 004B.0
              (_email(OWNER, NOTE_SUBJECT, _block(old)), {}),  # an old PLSI: the gate's refusal and hint
              (b"\x00\xff not an email", {})]
    routed, explicit = _twin(fresh, capsys, tmp_path, RESEARCH, emails)
    assert routed == explicit
    sent, state, audit = routed
    assert [(code, out["command"], out["error"]["code"]) for code, out in sent] == [
        (1, "research intake", "NO_RESEARCH_NOTE")] * 3 + [(1, "research intake", "GATE_FAILED")] * 2 + [
        (1, "research intake", "BAD_SENDER")]
    assert sent[3][1]["error"]["violations"] == [{"path": "kind", "rule": "not_research_note"}]
    assert "update PLSI" in sent[4][1]["error"]["hint"] and state == {}
    assert all(a == "research_intake_refused" for a, _ in audit)


def test_an_unreadable_email_file_is_refused_as_research_intake_refuses_it(fresh, capsys, tmp_path):
    out = []
    for name, command in (("routed", ROUTED), ("explicit", RESEARCH)):
        store = fresh(name)
        out.append((_send(capsys, tmp_path, command, None, eml=str(tmp_path / "missing.eml")), _audit(store)))
    assert out[0] == out[1]
    (code, envelope), audit = out[0]
    assert (code, envelope["command"], envelope["error"]["code"], audit) == (
        2, "research intake", "USAGE", [("research_intake_refused", "USAGE")])


# Project-access routing

def test_an_invite_and_a_revoke_run_as_project_invite_byte_for_byte(fresh, capsys, tmp_path, shares):
    emails = [(_access("invite", [HELPER2]), {}), (_access("invite", [HELPER2]), {}),
              (_access("revoke", [HELPER2]), {}), (_access("revoke", [HELPER2]), {})]
    routed, explicit = _twin(fresh, capsys, tmp_path, PROJECT, emails, setup=_registered)
    assert routed == explicit
    sent, state, audit = routed
    assert [(code, out["command"], out["next"]) for code, out in sent] == [
        (0, "project invite", cli.COMMANDS["project invite"][1])] * 4
    assert [out["data"].get("invited") or out["data"].get("revoked") for _, out in sent] == [[HELPER2]] * 4
    store = LocalStore(tmp_path / "routed")
    assert [i["email"] for i in read_json(store, projects.INDEX)[PID]["invitees"]] == [HELPER]
    assert [a for a, _ in audit][-4:] == ["project_invite", "project_invite", "project_revoke", "project_revoke"]
    assert [a for a, _ in audit].count("research_intake") == 1 and len(research.receipts(store)) == 1  # setup's note


@pytest.mark.parametrize("raw,code", [
    (_access("invite", [STRANGER], sender=STRANGER), "NOT_OWNER"),
    (_access("invite", [HELPER2], sender=HELPER), "NOT_OWNER"),  # an invited collaborator
    (_access("invite", [HELPER2], dmarc=None), "NOT_OWNER"),
    (_access("invite", [HELPER2], dmarc="fail"), "NOT_OWNER"),
    (_email(OWNER, INVITE_SUBJECT, "```plsi\n{not json\n```"), "GATE_FAILED"),
    (_email(OWNER, INVITE_SUBJECT, _block(_message("invite", [HELPER2], "not-a-project"))), "GATE_FAILED"),
    (_email(OWNER, INVITE_SUBJECT, json.dumps(_message("invite", [HELPER2]), indent=1)), "NO_PROJECT_INVITE"),
    (_email(OWNER, INVITE_SUBJECT, _block(_message("invite", [HELPER2])) + "\n" + _block(NOTE)), "NO_PROJECT_INVITE"),
    (_email(OWNER, INVITE_SUBJECT, _block(FULL)), "GATE_FAILED"),  # a research payload under the invite subject
    (_email(OWNER, INVITE_SUBJECT, _block(_message("invite", [HELPER2], OTHER_PID))), "NOT_FOUND"),
], ids=["stranger", "collaborator", "no-dmarc", "dmarc-fail", "malformed-json", "bad-project-id", "bare-json",
        "two-payloads", "research-payload", "unknown-project"])
def test_a_refused_project_access_email_is_final_and_changes_nothing(fresh, capsys, tmp_path, shares, raw, code):
    routed, explicit = _twin(fresh, capsys, tmp_path, PROJECT, [(raw, {})], setup=_registered)
    assert routed == explicit
    store = LocalStore(tmp_path / "routed")
    [(exit_code, out)], state, audit = routed
    assert (exit_code, out["ok"], out["command"], out["error"]["code"]) == (1, False, "project invite", code)
    assert audit[-1] == ("project_invite_refused", code)  # never a research_intake entry: no fall-through
    assert shares == [("grant", f"projects/{PID}")] * 2  # each setup's invite of HELPER, and nothing else
    assert [i["email"] for i in read_json(store, projects.INDEX)[PID]["invitees"]] == [HELPER]
    assert len(research.receipts(store)) == 1  # the owner's note from setup, nothing new


# Subject handling: the router reads the subject exactly as the handlers' own prefix check does

def _raw(subject_line: str | None) -> bytes:
    head = f"From: {OWNER}\nTo: mother+research@example.com\n" + (subject_line or "")
    return (head + "Authentication-Results: mx.example.com; dmarc=pass\nContent-Type: text/plain; charset=utf-8\n\n"
            + _block(_message("invite", [HELPER2])) + "\n").encode()


@pytest.mark.parametrize("raw,selected", [
    (_raw("Subject: PLSI project invite: x\n"), "project invite"),
    (_raw("Subject:\n PLSI project invite: x\n"), "project invite"),  # folded
    (_raw("Subject: =?utf-8?q?PLSI_project_invite=3A_x?=\n"), "project invite"),  # RFC 2047 encoded
    (_raw("Subject:    PLSI project invite: x\n"), "project invite"),  # leading white space
    (_raw("Subject: plsi project invite: x\n"), "research intake"),  # lowercase
    (_raw("Subject: Re: PLSI project invite: x\n"), "research intake"),  # a reply
    (_raw(None), "research intake"),  # no subject
    (b"\x00\xff not an email", "research intake"),
], ids=["plain", "folded", "encoded", "leading-space", "lowercase", "reply", "missing", "malformed"])
def test_the_router_and_the_handlers_read_a_subject_the_same_way(fresh, capsys, tmp_path, raw, selected):
    store = fresh()
    _registered(store)
    _, out = _send(capsys, tmp_path, ROUTED, raw)
    assert out["command"] == selected
    try:
        mail.read(raw, projects.SUBJECT, "PREFIX")
        accepts = True
    except MotherError as refused:
        accepts = False
        assert refused.code in ("PREFIX", "BAD_SENDER")
    assert accepts == (selected == "project invite")


# Unsupported arguments on the project-access route

@pytest.mark.parametrize("flags", [["--attachment"], ["--bundle"], ["--attachment", "--bundle"]],
                         ids=["attachment", "bundle", "both"])
def test_a_project_access_email_with_saved_files_is_refused_before_anything_changes(fresh, capsys, tmp_path, shares,
                                                                                   flags):
    store = fresh()
    _registered(store)
    before, audit_before, shares_before = _state(store), _audit(store), list(shares)
    saved = {flag: json.dumps(_message("invite", [HELPER2]) | {"marker": "saved-apart"}).encode() for flag in flags}
    code, out = _send(capsys, tmp_path, ROUTED, _access("invite", [HELPER2]), saved)
    assert (code, out["ok"], out["command"], out["data"], out["error"]["code"]) == (2, False, "project invite", None,
                                                                                   "USAGE")
    assert _state(store) == before and shares == shares_before
    assert _audit(store) == audit_before + [("project_invite_refused", "USAGE")]
    log = (store.root / "audit" / "audit.jsonl").read_text(encoding="utf-8")
    assert not any(x in log for x in (OWNER, HELPER, HELPER2, "saved-apart"))


def test_usage_errors_before_a_handler_is_chosen_name_research_inbox_and_explicit_commands_keep_their_flags(
        fresh, capsys, tmp_path):
    store = fresh()
    capsys.readouterr()
    code = cli.main(["research", "inbox"])
    out = json.loads(capsys.readouterr().out)
    assert (code, out["command"], out["error"]["code"]) == (2, "research inbox", "USAGE") and _audit(store) == []
    (tmp_path / "x.eml").write_bytes(_access("invite", [HELPER2]))
    code = cli.main(["project", "invite", "--eml", str(tmp_path / "x.eml"), "--attachment", str(tmp_path / "x.eml")])
    out = json.loads(capsys.readouterr().out)
    assert (code, out["command"], out["error"]["code"]) == (2, "project invite", "USAGE")  # as before: unrecognized


# Daily recovery keeps `research intake`, which never applies a project-access request

def test_explicit_research_intake_never_applies_a_project_access_request(fresh, capsys, tmp_path, shares):
    store = fresh()
    _registered(store)
    before, shares_before = _state(store), list(shares)
    for raw in (_access("invite", [HELPER2]), _access("revoke", [HELPER])):
        code, out = _send(capsys, tmp_path, RESEARCH, raw)
        assert (code, out["command"], out["error"]["code"]) == (1, "research intake", "NO_RESEARCH_NOTE")
        assert _audit(store)[-1] == ("research_intake_refused", "NO_RESEARCH_NOTE")
    code, out = _send(capsys, tmp_path, RESEARCH, _email(OWNER, NOTE_SUBJECT, _block(_message("revoke", [HELPER]))))
    assert out["error"]["violations"] == [{"path": "kind", "rule": "not_research_note"}]  # Task 004B.0
    assert _state(store) == before and shares == shares_before  # no grant, no revoke, registry and research unchanged


# Result, audit and address hygiene

def test_routing_adds_no_audit_entry_and_keeps_invitee_addresses_out_of_reports(fresh, capsys, tmp_path):
    store = fresh()
    _registered(store, invited=())
    for raw in (_access("invite", [HELPER2]), _access("revoke", [HELPER2]),
                _access("invite", [STRANGER], sender=STRANGER), _email(STRANGER, NOTE_SUBJECT, _block(NOTE))):
        _send(capsys, tmp_path, ROUTED, raw)
    _send(capsys, tmp_path, ROUTED, _access("invite", [HELPER2]), {"--bundle": b"x"})
    assert (store.root / "Mothership dashboard" / "Overview.csv").is_file()  # refreshed after the routed changes
    assert not any(a.startswith("research_inbox") for a, _ in _audit(store))
    capsys.readouterr()
    cli.main(["steward", "report", "--days", "7"])
    report = capsys.readouterr().out
    shown = report + (store.root / "audit" / "audit.jsonl").read_text(encoding="utf-8") + "".join(
        p.read_text(encoding="utf-8") for p in (store.root / "Mothership dashboard").glob("*.csv"))
    assert not any(address in shown for address in (HELPER2, STRANGER, OWNER))


# Gazette invariants

def test_routed_access_changes_leave_the_gazette_listing_untouched(fresh, capsys, tmp_path):
    store = fresh()
    _registered(store)
    projects.go_gazette(store, PID)
    keep = {k: v for k, v in read_json(store, projects.INDEX)[PID].items() if k != "invitees"}
    feed, due = projects.gazette_public(store), projects.withdrawals_due(store)
    for raw in (_access("invite", [HELPER2]), _access("revoke", [HELPER])):
        assert _send(capsys, tmp_path, ROUTED, raw)[1]["ok"]
    row = read_json(store, projects.INDEX)[PID]
    assert {k: v for k, v in row.items() if k != "invitees"} == keep
    assert [i["email"] for i in row["invitees"]] == [HELPER2]
    assert (projects.gazette_public(store), projects.withdrawals_due(store)) == (feed, due)
    assert projects.withdraw(store, PID)["status"] == "workspace"
