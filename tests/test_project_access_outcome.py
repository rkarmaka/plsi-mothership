"""Task 004C: the result facts the Mother's project-access acknowledgement rests on (skill `research` step 1,
`mother.md` §7). On arrival, the Mother emails a fixed, count-only acknowledgement only for a `project invite` result
with `ok: true`, to its `data.reply_to` alone; every `ok: false` result gets none. These tests pin, on unchanged code,
what such results carry and what they do not:

- a success names its action by exactly one of `invited` or `revoked`, which lists the requested addresses as sent,
  and its `reply_to` is the registry's owner address (the one From header, after the owner gate), never a Reply-To,
  a Cc or another collaborator's address;
- every refusal and failure has `data: null`, so it holds no address, title or project id to answer with;
- INTERNAL does not show that nothing changed: a permission, the registry or both may already have changed;
- the daily path (`research intake`) never gives a `project invite` result and never changes a permission.

What they do not show: that the Mother follows the instructions, that the email tool addresses `reply_to` alone, that
an email is delivered, or what access anyone has in Drive. Synthetic data on local stores; permission changes are seen
through the LocalStore spy and its grants sidecar, never live Drive or email."""

from __future__ import annotations

import json

import pytest

from mother import audit, dashboard, projects, research
from mother.store import LocalStore, read_json
from test_research_inbox import (FULL, HELPER, HELPER2, INVITE_SUBJECT, NOTE, NOTE_SUBJECT, OTHER_PID, OWNER, PID,
                                 RESEARCH, ROUTED, STRANGER, _access, _audit, _block, _email, _message, _registered,
                                 _send, _state, fresh, shares)  # noqa: F401 - fresh and shares are the 004B fixtures

HELPER3 = "helper.c@example.org"
FOLDER = f"projects/{PID}"
TITLE = "Project A"
INVITED = {"project_id", "title", "invited", "link", "dmarc", "reply_to"}  # a success result's keys
REVOKED = (INVITED - {"invited"}) | {"revoked"}


class DriveDown(Exception):
    """Stands in for a Drive or network error: googleapiclient's HttpError is not a MotherError."""


def _owner(store: LocalStore) -> str:
    return read_json(store, projects.INDEX)[PID]["owner_address"].strip().lower()


def _team(store: LocalStore) -> list[str]:
    return [i["email"] for i in read_json(store, projects.INDEX)[PID]["invitees"]]


def _direct(store: LocalStore) -> list[str]:
    """The direct grants on the project folder in LocalStore's sidecar (the Drive backend keeps real permissions)."""
    return sorted(r["email"] for r in read_json(store, LocalStore.GRANTS, []) if r["path"] == FOLDER)


def _shown(envelope: dict) -> str:
    return json.dumps(envelope, ensure_ascii=False)


def _headers(raw: bytes, **extra: str) -> bytes:
    """`raw` with headers added above its own (Reply_To -> Reply-To), the rest byte for byte."""
    return "".join(f"{name.replace('_', '-')}: {value}\n" for name, value in extra.items()).encode() + raw


def _two_from() -> bytes:
    return (f"From: {OWNER}\nFrom: {STRANGER}\nTo: mother+research@example.com\nSubject: {INVITE_SUBJECT}\n"
            "Authentication-Results: mx.example.com; dmarc=pass\nContent-Type: text/plain; charset=utf-8\n\n"
            + _block(_message("invite", [HELPER2])) + "\n").encode()


# E1, E2: a success names its action, the requested addresses and the checked owner address

@pytest.mark.parametrize("requested", [[HELPER2], [HELPER2, HELPER3], [HELPER2, "Helper.B@Example.org"]],
                         ids=["one", "two", "same-address-twice"])
def test_a_successful_invite_lists_the_requested_addresses_and_the_checked_owner(fresh, capsys, tmp_path, requested):
    store = fresh()
    _registered(store)  # HELPER is on the team already
    receipts = research.receipts(store)
    code, out = _send(capsys, tmp_path, ROUTED, _access("invite", requested))
    assert (code, out["ok"], out["command"], out["error"]) == (0, True, "project invite", None)
    assert set(out["data"]) == INVITED  # `invited` and never `revoked`: the action is unambiguous
    assert out["data"]["invited"] == requested  # as requested, not distinct or verified collaborators
    assert out["data"]["reply_to"] == _owner(store) == OWNER
    assert HELPER not in _shown(out)  # another collaborator never appears
    assert research.receipts(store) == receipts  # no research receipt: nothing goes to review


@pytest.mark.parametrize("requested", [[HELPER2], [HELPER2, HELPER3]], ids=["one", "one-without-access"])
def test_a_successful_revoke_lists_the_requested_addresses_and_the_checked_owner(fresh, capsys, tmp_path, requested):
    store = fresh()
    _registered(store, invited=(HELPER, HELPER2))
    receipts = research.receipts(store)
    code, out = _send(capsys, tmp_path, ROUTED, _access("revoke", requested))
    assert (code, out["ok"], out["command"], out["error"]) == (0, True, "project invite", None)
    assert set(out["data"]) == REVOKED
    assert out["data"]["revoked"] == requested  # an address that held no access is listed too
    assert out["data"]["reply_to"] == _owner(store) == OWNER
    assert HELPER not in _shown(out)
    assert _team(store) == [HELPER] and research.receipts(store) == receipts


# E3: reply_to comes from the one From header, whatever else the email names

@pytest.mark.parametrize("raw", [
    _headers(_access("invite", [HELPER2]), Reply_To=STRANGER),
    _headers(_access("invite", [HELPER2]), Reply_To=f"Stranger B <{STRANGER}>", Cc=HELPER3),
    _access("invite", [HELPER2], sender="Owner.A@Example.ORG"),
    _access("invite", [HELPER2], sender=f"Owner A <{OWNER}>"),
], ids=["reply-to", "reply-to-and-cc", "mixed-case-from", "display-name"])
def test_reply_to_is_the_owner_address_whatever_else_the_email_names(fresh, capsys, tmp_path, raw):
    store = fresh()
    _registered(store, invited=())
    code, out = _send(capsys, tmp_path, ROUTED, raw)
    assert (code, out["ok"], out["data"]["invited"]) == (0, True, [HELPER2])
    assert out["data"]["reply_to"] == _owner(store) == OWNER
    assert STRANGER not in _shown(out) and HELPER3 not in _shown(out)


# E4: a refusal holds nothing to answer with, discloses nothing and changes nothing

REFUSED = [
    (_access("invite", [STRANGER], sender=STRANGER), {}, "NOT_OWNER"),
    (_access("revoke", [HELPER], sender=HELPER), {}, "NOT_OWNER"),  # a collaborator, not the owner
    (_access("invite", [HELPER2], dmarc=None), {}, "NOT_OWNER"),
    (_headers(_access("revoke", [HELPER], dmarc="fail"), Reply_To=STRANGER), {}, "NOT_OWNER"),  # a forged owner From
    (_email(STRANGER, INVITE_SUBJECT, _block(_message("invite", [HELPER2], OTHER_PID))), {}, "NOT_FOUND"),
    (_email(OWNER, INVITE_SUBJECT, _block(_message("invite", ["not-an-address"]))), {}, "GATE_FAILED"),
    (_email(OWNER, INVITE_SUBJECT, _block(FULL)), {}, "GATE_FAILED"),  # a research note under the invite subject
    (_email(OWNER, INVITE_SUBJECT, "no plsi block here"), {}, "NO_PROJECT_INVITE"),
    (_two_from(), {}, "BAD_SENDER"),
    (_access("invite", [HELPER2]), {"--attachment": b"{}"}, "USAGE"),
]


@pytest.mark.parametrize("raw,saved,code", REFUSED, ids=[
    "stranger", "collaborator", "no-dmarc", "forged-owner-with-reply-to", "unknown-project", "bad-address",
    "research-payload", "no-block", "two-from", "saved-attachment"])
def test_a_refused_result_has_no_data_discloses_nothing_and_changes_nothing(fresh, capsys, tmp_path, shares, raw,
                                                                           saved, code):
    store = fresh()
    _registered(store)
    before, calls, log = _state(store), list(shares), _audit(store)
    exit_code, out = _send(capsys, tmp_path, ROUTED, raw, saved)
    assert (exit_code, out["ok"], out["command"], out["data"], out["error"]["code"]) == (
        2 if code == "USAGE" else 1, False, "project invite", None, code)
    assert not any(x in _shown(out) for x in (OWNER, HELPER, HELPER2, HELPER3, STRANGER, TITLE, PID, OTHER_PID))
    assert _state(store) == before and shares == calls  # no permission, registry, research or dashboard change
    assert _audit(store) == log + [("project_invite_refused", code)]  # the existing refusal entry, as before


# E5: a failure after the owner check is INTERNAL with no data, whatever it had already changed

def _fail_nth(name: str, nth: int):
    def install(monkeypatch) -> None:
        inner, seen = getattr(LocalStore, name), []

        def failing(self, path, *rest):
            seen.append(path)
            if len(seen) == nth:
                raise DriveDown("synthetic")
            return inner(self, path, *rest)
        monkeypatch.setattr(LocalStore, name, failing)
    return install


def _fail_registry_save(monkeypatch) -> None:
    inner = LocalStore.write

    def failing(self, path, text):
        if path == projects.INDEX:
            raise DriveDown("synthetic")
        return inner(self, path, text)
    monkeypatch.setattr(LocalStore, "write", failing)


def _fail_change_audit(monkeypatch) -> None:
    inner = audit.record

    def failing(store, action, target):
        if action in ("project_invite", "project_revoke"):
            raise DriveDown("synthetic")
        return inner(store, action, target)
    monkeypatch.setattr(audit, "record", failing)


BOTH = (HELPER, HELPER2)
FAILURES = [  # (action, team before, failure, direct grants after, team after); the request names BOTH
    ("invite", (), _fail_nth("grant", 1), [], []),
    ("invite", (), _fail_nth("grant", 2), [HELPER], []),  # partial: one granted, the registry records neither
    ("revoke", BOTH, _fail_nth("revoke", 1), [HELPER, HELPER2], [HELPER, HELPER2]),
    ("revoke", BOTH, _fail_nth("revoke", 2), [HELPER2], [HELPER, HELPER2]),  # partial: one removed, both listed
    ("invite", (), _fail_registry_save, [HELPER, HELPER2], []),  # Drive changed, the registry not
    ("revoke", BOTH, _fail_registry_save, [], [HELPER, HELPER2]),
    ("invite", (), _fail_change_audit, [HELPER, HELPER2], [HELPER, HELPER2]),  # applied in full, still INTERNAL
]


@pytest.mark.parametrize("action,team,fail,direct,listed", FAILURES, ids=[
    "first-grant", "second-grant", "first-revoke", "second-revoke", "registry-after-grants", "registry-after-revokes",
    "audit-after-save"])
def test_a_failure_after_the_owner_check_is_internal_with_no_data_whatever_it_changed(fresh, capsys, tmp_path,
                                                                                     monkeypatch, action, team, fail,
                                                                                     direct, listed):
    store = fresh()
    _registered(store, invited=team)
    fail(monkeypatch)
    code, out = _send(capsys, tmp_path, ROUTED, _access(action, list(BOTH)))
    assert (code, out["ok"], out["command"], out["data"], out["error"]["code"]) == (
        1, False, "project invite", None, "INTERNAL")
    assert not any(x in _shown(out) for x in (OWNER, HELPER, HELPER2, TITLE, PID))
    assert (_direct(store), _team(store)) == (direct, listed)  # what had changed: INTERNAL says nothing about it
    assert _audit(store)[-1] == ("project_invite_refused", "INTERNAL")


# E6: a dashboard failure after a success leaves the success result as it was

def test_a_dashboard_failure_after_a_success_keeps_the_success_result(fresh, capsys, tmp_path, monkeypatch):
    store = fresh()
    _registered(store, invited=())

    def down(_store):
        raise DriveDown("synthetic")
    monkeypatch.setattr(dashboard, "write", down)
    code, out = _send(capsys, tmp_path, ROUTED, _access("invite", [HELPER2]))
    assert (code, out["ok"], out["data"]["invited"], out["data"]["reply_to"]) == (0, True, [HELPER2], OWNER)
    assert _audit(store)[-2:] == [("project_invite", PID), ("dashboard_refused", "DriveDown")]


# E7: one result is one run of the requested permission calls; the daily path makes none and gives no such result

def test_one_result_runs_the_requested_permission_calls_once_and_the_daily_path_none(fresh, capsys, tmp_path, shares):
    store = fresh()
    _registered(store, invited=())
    calls = len(shares)
    invite, revoke = _access("invite", [HELPER2, HELPER3]), _access("revoke", [HELPER2])
    assert _send(capsys, tmp_path, ROUTED, invite)[1]["ok"] and _send(capsys, tmp_path, ROUTED, revoke)[1]["ok"]
    assert shares[calls:] == [("grant", FOLDER)] * 2 + [("revoke", FOLDER)]
    before, calls = _state(store), len(shares)
    for raw in (invite, revoke):  # the daily run takes the same emails in again, with research intake
        code, out = _send(capsys, tmp_path, RESEARCH, raw)
        assert (code, out["command"], out["data"], out["error"]["code"]) == (
            1, "research intake", None, "NO_RESEARCH_NOTE")
    assert _state(store) == before and len(shares) == calls  # never applied again


def test_a_research_note_result_is_never_a_project_access_result(fresh, capsys, tmp_path, shares):
    fresh()
    calls = len(shares)
    code, out = _send(capsys, tmp_path, ROUTED, _email(STRANGER, NOTE_SUBJECT, _block(NOTE)))
    assert (code, out["command"], out["data"]["status"], out["data"]["reply_to"]) == (
        0, "research intake", "pending_review", STRANGER)  # the research receipt reply, as before
    assert not {"invited", "revoked"} & set(out["data"]) and len(shares) == calls
