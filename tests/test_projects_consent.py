"""Regression tests for consent-revocation detection on the Gazette: `mother steward report` lists, in
`gazette_withdrawals_due`, each gazette-stage project whose registered owner's newest accepted note with a credit says
`publish: false`; `mother project gazette` on such a project keeps refusing NO_CONSENT but its hint says to verify the
request, withdraw and update both public feeds.

What this is: detection and an alert for the stewards. What it is not: automatic withdrawal, or authenticated
consent. The owner is matched by the note's From address (Task 001), so an accepted note is a recorded answer, not
proof that the owner sent it; a forged owner note can raise the alert and never withdraws anything. Withdrawal stays
the separate, unchanged `mother project withdraw`, and the public feeds change only when a steward runs `mother
publish gazette` and `mother publish projects`.

Synthetic data only, on a local store. Drive permissions are observed through a spy on LocalStore's share methods
and the relay KV through a fake `net.call`: simulated, never live Drive or relay behaviour."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from itertools import count

import pytest

from mother import audit, cli, clock, dashboard, net, projects, publish, report, research
from mother.errors import MotherError
from mother.store import LocalStore, read_json, write_json

PID = "11111111-2222-4333-8444-555555555555"
OTHER_PID = "22222222-3333-4444-8555-666666666666"
THIRD_PID = "33333333-4444-4555-8666-777777777777"
PUB = f"projects/{PID}/publication"
OWNER, STRANGER, INVITEE = "contributor.a@example.org", "contributor.b@example.net", "helper.a@example.org"
YES = {"publish": True, "contributor": "Contributor A"}
NO = {"publish": False}
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
FIELD = "gazette_withdrawals_due"
ALERT_KEYS = {"project_id", "since"}
REPORT_KEYS = {"since", "days", "intake", "refusals", "deletions", "contributors", "notes_pending", "research_waiting",
               "findings", "audit_entries"}  # the report's fields before this change
FEED_KEYS = {"project_id", "title", "publication_url", "published", "tags", "contributor"}
TABLE_KEYS = {"project_id", "title", "link", "owner", "published"}
SUMMARY_KEYS = {"project_id", "title", "owner", "status", "created", "invitees", "link"}
ENVELOPE_KEYS, ERROR_KEYS = {"ok", "command", "data", "error", "next"}, {"code", "message", "hint", "violations"}
NO_CONSENT_MESSAGE = "the contributor has not agreed to show this project in the Gazette"
OLD_HINT = 'the contributor sends a new note of the project with credit {"publish": true}; accept it, then run this again'
WITHDRAW_NEXT = "run mother publish gazette and mother publish projects so the public pages drop it too"
DASHBOARD_TABS = ["Overview", "Research notes", "Last 7 days"]
UNSET = None


def _as(monkeypatch, stewards: str | None, actor: str | None) -> None:
    for name, value in (("MOTHER_STEWARDS", stewards), ("MOTHER_ACTOR", actor)):
        if value is UNSET:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


@pytest.fixture
def shares(monkeypatch) -> list[tuple[str, str]]:
    """Every Drive permission change the store is asked for (public link, unlink, grant, revoke): a spy on the local
    store, not live Drive."""
    calls: list[tuple[str, str]] = []
    for name in ("link", "unlink", "grant", "revoke"):
        original = getattr(LocalStore, name)

        def spy(self, path, *rest, _name=name, _original=original):
            calls.append((_name, path))
            return _original(self, path, *rest)

        monkeypatch.setattr(LocalStore, name, spy)
    return calls


@pytest.fixture
def relay(monkeypatch) -> dict:
    """A fake relay KV for `mother publish` (`net.call`); `fail` makes the next publish fail. Simulated only."""
    kv: dict = {"fail": False}

    def call(path, body, purpose):
        if kv["fail"]:
            raise MotherError("simulated relay failure", code="RELAY_UNREACHABLE")
        kv[f"pub:{body['what']}"] = body["body"]
        return {"ok": True}

    monkeypatch.setattr(net, "call", call)
    return kv


@pytest.fixture
def store(tmp_path, monkeypatch, shares) -> LocalStore:
    """A fresh local store the CLI opens too; steward alice; a clock that moves one second per reading."""
    root = tmp_path / "store"
    monkeypatch.setenv("MOTHER_STORE", f"local:{root}")
    _as(monkeypatch, "alice", "alice")
    ticks = count()
    monkeypatch.setattr(clock, "now", lambda: START + timedelta(seconds=next(ticks)))
    return LocalStore(root)


def _note(credit=None, claim="a synthetic claim", project=PID) -> str:
    item = {"claim": claim, "grade": "moderate", "evidence_class": "observational",
            "sources": [{"kind": "pmid", "id": "12345678"}], "falsified_by": "a null result in a larger cohort",
            "next_step": "check a second cohort",
            "tags": [{"mesh": "D000001", "label": "Placeholder D000001", "tree": ["G07.100"]}]}
    doc = {"kind": "plsi_research_note", "schema_version": 4, "plsi_version": "0.5.5", "items": [item],
           "method": "literature review of public sources", "project": {"id": project, "title": "Project A"}}
    if credit is not None:
        doc["credit"] = credit
    return json.dumps(doc)


def _email(sender: str, body: str, dmarc: str | None = "pass", results: str | None = None,
           subject: str = "PLSI research note: synthetic") -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = sender, "mother+research@example.com", subject
    if results is not None:
        msg["Authentication-Results"] = results
    elif dmarc is not None:
        msg["Authentication-Results"] = f"mx.example.com; dmarc={dmarc} header.from=" + sender.split("@")[1]
    msg.set_content("```plsi\n" + body + "\n```\n")
    return msg.as_bytes()


def _intake(store, sender: str, body: str, **mail) -> str:
    return research.intake(store, _email(sender, body, **mail))["receipt"]


def _decided(store, rid: str, decision: str = "accepted") -> str:
    research.review(store, rid, "ok" if decision == "accepted" else "reject", "synthetic review")
    research.decide(store, rid, decision, "alice", "synthetic decision")
    return rid


def _accept(store, sender: str, body: str, **mail) -> str:
    return _decided(store, _intake(store, sender, body, **mail))


def _registered(store, credit=YES, project=PID) -> str:
    rid = _accept(store, OWNER, _note(credit, project=project))
    projects.create_project(store, rid, by="alice")
    store.write(f"projects/{project}/publication/summary.md", "synthetic publication")
    return rid


def _listed(store, project=PID) -> str:
    rid = _registered(store, project=project)
    projects.go_gazette(store, project, by="alice")
    return rid


def _revoked(store) -> str:
    """A listed project whose owner then sent a `publish: false` note that was accepted; that note's receipt."""
    _listed(store)
    return _accept(store, OWNER, _note(NO, claim="a later note that answers no"))


def _received(store, rid: str) -> str:
    return read_json(store, research.folder(store, rid) + "/sender.json")["received_at"]


def _due(store) -> list[dict]:
    return report.report(store, 1)[FIELD]


def _row(store) -> dict:
    return read_json(store, projects.INDEX)[PID]


def _edit_row(store, **fields) -> None:
    index = read_json(store, projects.INDEX)
    index[PID].update(fields)
    write_json(store, projects.INDEX, index)


def _state(store) -> dict[str, bytes | None]:
    """Every file (with its bytes) and folder of the store except the audit log."""
    root = store.root
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*") if p.relative_to(root).parts[0] != "audit"}


def _research(store) -> dict[str, bytes]:
    return {p.relative_to(store.root).as_posix(): p.read_bytes() for p in (store.root / "research").rglob("*")
            if p.is_file()}


def _run(capsys, *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    code = cli.main(list(argv))
    return code, json.loads(capsys.readouterr().out)


def _ok(capsys, *argv: str):
    code, out = _run(capsys, *argv)
    assert (code, out["ok"]) == (0, True), out["error"]
    return out["data"]


def _feeds(store) -> tuple[list, list]:
    return publish.payload(store, "gazette")["body"]["projects"], publish.payload(store, "projects")["body"]["projects"]


# 1. An explicit, accepted owner revocation on a listed project is reported


def test_owner_revocation_on_a_listed_project_is_reported(store):
    rid = _revoked(store)
    assert _due(store) == [{"project_id": PID, "since": _received(store, rid)}]


def test_the_cli_report_carries_the_alert(store, capsys):
    rid = _revoked(store)
    data = _ok(capsys, "steward", "report", "--days", "1")
    assert data[FIELD] == [{"project_id": PID, "since": _received(store, rid)}]


def test_the_alert_holds_only_the_approved_fields(store, capsys):
    """project_id and since only: no address, sender pseudonym, contributor name, title or note text."""
    _revoked(store)
    data = _ok(capsys, "steward", "report", "--days", "1")
    assert [set(a) for a in data[FIELD]] == [ALERT_KEYS]
    shown = json.dumps(data[FIELD])
    for private in (OWNER, _row(store)["owner_id"], "Contributor A", "Project A", "a later note that answers no",
                    "example.org"):
        assert private not in shown


def test_since_is_the_revocation_notes_recorded_receipt_time_not_its_decision_time(store):
    _listed(store)
    rid = _intake(store, OWNER, _note(NO, claim="a no"))
    received = _received(store, rid)
    _decided(store, rid)  # decided later: the clock has moved on
    assert _due(store) == [{"project_id": PID, "since": received}]


def test_only_the_revoked_listing_is_reported_in_registry_order(store):
    _revoked(store)
    _listed(store, OTHER_PID)  # still consenting: not reported
    rid = _accept(store, OWNER, _note(NO, claim="no for the third", project=THIRD_PID))
    projects.create_project(store, rid, by="alice")  # a workspace, never listed: not reported
    assert [a["project_id"] for a in _due(store)] == [PID]


# 2. What never raises the alert (Task 001 selection kept)


def test_nothing_is_reported_without_a_revocation(store):
    assert _due(store) == []
    _listed(store)
    assert _due(store) == []


def test_a_newer_owner_note_without_a_credit_is_not_a_revocation(store):
    _listed(store)
    _accept(store, OWNER, _note(None, claim="no credit at all"))
    assert _due(store) == []
    projects.go_gazette(store, PID, by="alice")  # the earlier yes still stands
    assert _row(store)["status"] == "gazette"


def test_a_listing_with_no_owner_credit_at_all_is_not_reported(store):
    """A row listed before Task 001 on another sender's credit: missing owner credit is not a revocation."""
    _registered(store, credit=None)
    _edit_row(store, status="gazette", publication_url=f"local:/{PUB}")
    _accept(store, STRANGER, _note(NO, claim="a stranger's no"))
    assert _due(store) == []


@pytest.mark.parametrize("sender", [STRANGER, INVITEE])
def test_a_non_owner_revocation_is_not_reported(store, sender):
    _listed(store)
    if sender == INVITEE:
        invite = json.dumps({"kind": "plsi_project_invite", "schema_version": 4, "project_id": PID,
                             "emails": [INVITEE], "action": "invite"})
        projects.intake(store, _email(OWNER, invite, subject="PLSI project invite: synthetic"))
    _accept(store, sender, _note(NO, claim="a non-owner's no"))
    assert _due(store) == []


@pytest.mark.parametrize("stage", ["pending", "reviewed", "rejected"])
def test_a_pending_or_rejected_owner_revocation_is_not_reported(store, stage):
    _listed(store)
    rid = _intake(store, OWNER, _note(NO, claim="an undecided no"))
    if stage == "reviewed":
        research.review(store, rid, "ok", "synthetic review")
    elif stage == "rejected":
        _decided(store, rid, "rejected")
    assert _due(store) == []


def test_a_later_owner_yes_clears_the_alert(store):
    _revoked(store)
    assert [a["project_id"] for a in _due(store)] == [PID]
    _accept(store, OWNER, _note({"publish": True}, claim="yes again, with no name"))
    assert _due(store) == []
    projects.go_gazette(store, PID, by="alice")
    assert _row(store)["status"] == "gazette"


def test_newest_means_received_first_not_decided_last(store):
    """An older no accepted after a newer yes is not the owner's newest answer."""
    _listed(store)
    older_no = _intake(store, OWNER, _note(NO, claim="no, sent first"))
    newer_yes = _intake(store, OWNER, _note(YES, claim="yes, sent later"))
    _decided(store, newer_yes)
    _decided(store, older_no)
    assert _due(store) == []


def test_an_unlisted_workspace_is_not_reported(store):
    _registered(store)
    _accept(store, OWNER, _note(NO, claim="a no before any listing"))
    assert _due(store) == []


def test_a_withdrawn_project_leaves_the_alert(store):
    _revoked(store)
    projects.withdraw(store, PID)
    assert _due(store) == []


# 3. The report is read-only and repeatable


def test_the_report_changes_no_state_files_or_permissions(store, capsys, shares):
    _revoked(store)
    shares.clear()
    before, research_before, logged = _state(store), _research(store), audit.entries(store)
    _ok(capsys, "steward", "report", "--days", "1")
    assert _state(store) == before and _research(store) == research_before
    assert shares == []
    assert [(e["actor"], e["action"], e["target"]) for e in audit.entries(store)[len(logged):]] == \
        [("alice", "steward_report", "1d")]


def test_repeated_reports_agree_on_unchanged_input(store, capsys):
    _revoked(store)
    first = _ok(capsys, "steward", "report", "--days", "1")
    second = _ok(capsys, "steward", "report", "--days", "1")
    assert first[FIELD] == second[FIELD] == [{"project_id": PID, "since": first[FIELD][0]["since"]}]


@pytest.mark.parametrize("stewards, actor", [(UNSET, UNSET), ("", "")])
def test_the_report_needs_no_steward_configuration(store, capsys, monkeypatch, stewards, actor):
    _revoked(store)
    _as(monkeypatch, stewards, actor)
    assert [a["project_id"] for a in _ok(capsys, "steward", "report", "--days", "1")[FIELD]] == [PID]


# 4. A forged owner note may raise the alert; nothing is ever withdrawn automatically


@pytest.mark.parametrize("mail", [{"dmarc": "fail"}, {"dmarc": None},
                                  {"results": "evil.example; dmarc=pass header.from=example.org"}])
def test_a_forged_owner_note_may_alert_but_never_withdraws(store, capsys, shares, mail):
    _listed(store)
    _accept(store, OWNER, _note(NO, claim="a forged no"), **mail)
    shares.clear()
    assert [a["project_id"] for a in _ok(capsys, "steward", "report", "--days", "1")[FIELD]] == [PID]
    code, out = _run(capsys, "project", "gazette", "--id", PID, "--by", "alice")
    assert (code, out["error"]["code"]) == (1, "NO_CONSENT")
    assert _row(store)["status"] == "gazette" and _row(store)["publication_url"]
    assert [p["project_id"] for p in _feeds(store)[0]] == [PID]
    assert shares == [] and not any(e["action"] == "project_withdraw" for e in audit.entries(store))


# 5. Damaged metadata is never read as a revocation, never silently skipped


def _corrupt(store, rid: str, name: str, text: str = "{not json") -> None:
    store.write(f"{research.folder(store, rid)}/{name}", text)


@pytest.mark.parametrize("damage", ["note", "sender", "registry"])
def test_unreadable_metadata_stops_the_report_instead_of_alerting(store, capsys, damage):
    """The existing failure convention: one unreadable record refuses the whole command (INTERNAL, audited), so it
    is neither shown as a revocation nor skipped without a trace."""
    rid = _revoked(store)
    if damage == "registry":
        store.write(projects.INDEX, "{not json")
    else:
        _corrupt(store, rid, f"{damage}.json")
    code, out = _run(capsys, "steward", "report", "--days", "1")
    assert (code, out["ok"], out["data"], (out["error"] or {}).get("code")) == (1, False, None, "INTERNAL")
    assert audit.entries(store)[-1]["action"] == "steward_report_refused"


def test_a_revocation_whose_sender_address_is_gone_is_not_an_owner_note(store):
    """Task 001: a note without a usable sender address is never one of the owner's notes."""
    _listed(store)
    rid = _accept(store, OWNER, _note(NO, claim="a no that lost its address"))
    at = research.folder(store, rid)
    write_json(store, f"{at}/sender.json", {k: v for k, v in read_json(store, f"{at}/sender.json").items()
                                            if k != "address"})
    assert _due(store) == []


@pytest.mark.parametrize("credit", [{"publish": "false"}, {"publish": None}, {"publish": 0}])
def test_a_publish_value_that_is_not_false_is_not_a_revocation(store, credit):
    """Only `publish: false` itself counts (a stored note edited around the gate, here)."""
    _listed(store)
    rid = _accept(store, OWNER, _note(NO, claim="to be damaged"))
    doc = json.loads(store.read(f"{research.folder(store, rid)}/note.json"))
    _corrupt(store, rid, "note.json", json.dumps({**doc, "credit": credit}))
    assert _due(store) == []


def test_a_credit_that_is_not_an_object_is_passed_over(store):
    """Task 001: the newest credit that IS an object decides; the earlier yes stands."""
    _listed(store)
    rid = _accept(store, OWNER, _note(NO, claim="to be damaged"))
    doc = json.loads(store.read(f"{research.folder(store, rid)}/note.json"))
    _corrupt(store, rid, "note.json", json.dumps({**doc, "credit": False}))
    assert _due(store) == []


def test_a_revocation_without_a_receipt_time_sorts_oldest(store):
    """Task 001 orders a note with no received_at first, so the owner's timestamped yes stays newest."""
    _listed(store)
    rid = _accept(store, OWNER, _note(NO, claim="a no that lost its time"))
    at = research.folder(store, rid)
    write_json(store, f"{at}/sender.json", {k: v for k, v in read_json(store, f"{at}/sender.json").items()
                                            if k != "received_at"})
    assert _due(store) == []


# 6. The corrected NO_CONSENT hint


def _refused_gazette(capsys, store, shares, *by: str) -> dict:
    """`project gazette` refused NO_CONSENT with the existing envelope, message and exit code, changing nothing but
    the existing refusal line in the audit log; the envelope."""
    shares.clear()
    before, logged = _state(store), audit.entries(store)
    code, out = _run(capsys, "project", "gazette", "--id", PID, *by)
    assert (code, out["ok"], out["data"]) == (1, False, None)
    assert set(out) == ENVELOPE_KEYS and set(out["error"]) == ERROR_KEYS
    assert (out["error"]["code"], out["error"]["message"], out["error"]["violations"]) == \
        ("NO_CONSENT", NO_CONSENT_MESSAGE, None)
    assert out["next"] == out["error"]["hint"]
    assert _state(store) == before and shares == []
    actor = os.environ.get("MOTHER_ACTOR") or "mother"
    assert [(e["actor"], e["action"], e["target"]) for e in audit.entries(store)[len(logged):]] == \
        [(actor, "project_gazette_refused", "NO_CONSENT")]
    return out


def test_a_revoked_listing_gets_the_withdraw_hint_and_nothing_changes(store, capsys, shares):
    _revoked(store)
    hint = _refused_gazette(capsys, store, shares, "--by", "alice")["error"]["hint"]
    assert hint != OLD_HINT
    for step in ("verif", "mother project withdraw --id <id>", "mother publish gazette", "mother publish projects"):
        assert step in hint
    assert PID not in hint and OWNER not in hint  # no input value is echoed
    assert _row(store)["status"] == "gazette"  # nothing is withdrawn


@pytest.mark.parametrize("stewards, actor, by", [("alice", "mallory", None), (UNSET, UNSET, None),
                                                 ("alice", "Mother bot", "mallory")])
def test_the_hint_keeps_the_state_refusal_ahead_of_the_steward_guard(store, capsys, shares, monkeypatch, stewards,
                                                                      actor, by):
    _revoked(store)
    _as(monkeypatch, stewards, actor)
    out = _refused_gazette(capsys, store, shares, *(("--by", by) if by else ()))
    assert "mother project withdraw" in out["error"]["hint"]


def _never_listed_no(store):
    _registered(store, credit=NO)


def _withdrawn_then_no(store):
    _revoked(store)
    projects.withdraw(store, PID)


def _listed_without_owner_credit(store):
    _registered(store, credit=None)
    _edit_row(store, status="gazette", publication_url=f"local:/{PUB}")


def _listed_with_a_damaged_answer(store):
    _listed(store)
    rid = _accept(store, OWNER, _note(NO, claim="to be damaged"))
    doc = json.loads(store.read(f"{research.folder(store, rid)}/note.json"))
    _corrupt(store, rid, "note.json", json.dumps({**doc, "credit": {"publish": "false"}}))


@pytest.mark.parametrize("case", [_never_listed_no, _withdrawn_then_no, _listed_without_owner_credit,
                                  _listed_with_a_damaged_answer])
def test_the_hint_is_unchanged_unless_a_listed_projects_owner_said_no(store, capsys, shares, case):
    case(store)
    assert _refused_gazette(capsys, store, shares, "--by", "alice")["error"]["hint"] == OLD_HINT


# 7. Withdrawal is unchanged


def test_explicit_withdrawal_is_unchanged(store, capsys, shares):
    rid = _revoked(store)
    store.write("grants.json", json.dumps([{"path": f"projects/{PID}", "email": INVITEE, "role": "writer"}]))
    grants, research_before = store.read("grants.json"), _research(store)
    shares.clear()
    code, out = _run(capsys, "project", "withdraw", "--id", PID)
    assert (code, out["ok"], out["next"]) == (0, True, WITHDRAW_NEXT)
    assert set(out["data"]) == SUMMARY_KEYS and (out["data"]["status"], out["data"]["link"]) == ("workspace", None)
    row = _row(store)
    assert (row["status"], row["publication_url"], row["tags"], row["contributor"], row["approved_by"]) == \
        ("workspace", None, [], None, "alice")
    assert shares == [("unlink", PUB)]
    assert store.read("grants.json") == grants and _research(store) == research_before
    assert store.exists(f"{PUB}/summary.md") and store.exists(f"{research.folder(store, rid)}/note.json")
    assert _due(store) == []
    shares.clear()
    code, out = _run(capsys, "project", "withdraw", "--id", PID)
    assert (code, out["error"]["code"], shares) == (1, "NOT_PUBLIC", [])


@pytest.mark.parametrize("stewards, actor", [(UNSET, UNSET), ("", ""), ("alice", "mallory")])
def test_withdrawal_needs_no_steward_configuration(store, capsys, shares, monkeypatch, stewards, actor):
    _revoked(store)
    _as(monkeypatch, stewards, actor)
    shares.clear()
    assert _ok(capsys, "project", "withdraw", "--id", PID)["status"] == "workspace"
    assert shares == [("unlink", PUB)]


# 8. Public feeds, dashboard and the report's existing fields are unchanged


def test_public_feed_fields_are_unchanged_and_the_report_does_not_touch_them(store, capsys):
    _revoked(store)
    feed, table = _feeds(store)
    assert [set(p) for p in feed] == [FEED_KEYS] and [set(p) for p in table] == [TABLE_KEYS]
    _ok(capsys, "steward", "report", "--days", "1")
    assert _feeds(store) == (feed, table)  # still listed until a steward withdraws and republishes


def test_the_dashboard_is_unchanged_and_does_not_run_the_check(store, monkeypatch):
    _revoked(store)

    def boom(*_):
        raise AssertionError("the dashboard must not run the consent check")

    monkeypatch.setattr(projects, "withdrawals_due", boom, raising=False)
    tabs = dashboard.build(store)
    assert list(tabs) == DASHBOARD_TABS
    assert not any(FIELD in str(cell) or PID in str(cell) for rows in tabs.values() for row in rows for cell in row)


def test_the_reports_existing_fields_are_unchanged(store):
    _revoked(store)
    out = report.report(store, 7)
    assert set(out) == REPORT_KEYS | {FIELD}
    assert set(report.counts(store, 7)) == REPORT_KEYS  # what the dashboard reads
    assert {k: out[k] for k in REPORT_KEYS - {"since", "audit_entries"}} == \
        {k: v for k, v in report.counts(store, 7).items() if k not in ("since", "audit_entries")}


# 9. Failure behaviour (documented; withdrawal itself unchanged)


def test_a_withdrawal_whose_registry_save_fails_keeps_the_alert_until_a_retry(store, monkeypatch, shares):
    """Unshare first, then the registry: a failed save leaves the share ended but the row listed, so the alert stays
    and a retry (the unshare again, a no-op on Drive) completes it."""
    _revoked(store)
    save = projects._save

    def fail(*_):
        raise OSError("simulated registry write failure")

    monkeypatch.setattr(projects, "_save", fail)
    shares.clear()
    with pytest.raises(OSError):
        projects.withdraw(store, PID)
    assert shares == [("unlink", PUB)] and _row(store)["status"] == "gazette"
    monkeypatch.setattr(projects, "_save", save)
    assert [a["project_id"] for a in _due(store)] == [PID]
    projects.withdraw(store, PID)
    assert _due(store) == [] and shares == [("unlink", PUB), ("unlink", PUB)]


def test_a_failed_feed_publish_is_invisible_to_the_alert(store, capsys, relay):
    """The report reads the registry, not the relay KV: once withdrawn the alert clears even while the published
    feed (simulated here) still lists the project, until a steward's publish succeeds."""
    _revoked(store)
    assert _ok(capsys, "publish", "gazette")["published"] == "gazette"
    projects.withdraw(store, PID)
    relay["fail"] = True
    code, out = _run(capsys, "publish", "gazette")
    assert (code, out["error"]["code"]) == (1, "RELAY_UNREACHABLE")
    assert [p["project_id"] for p in relay["pub:gazette"]["projects"]] == [PID]
    assert _due(store) == []
    relay["fail"] = False
    _ok(capsys, "publish", "gazette")
    assert relay["pub:gazette"]["projects"] == []
