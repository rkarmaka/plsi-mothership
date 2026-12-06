"""Regression tests for the steward-name guard on `mother project publish` and `mother project gazette`.

What the guard is: an operational check and a recorded attribution. Before either command writes or shares anything,
the steward it names (`--by`, else an explicitly set, nonempty MOTHER_ACTOR) must be one of MOTHER_STEWARDS, and the
name is kept in the project registry as `published_by` / `approved_by`. What it is not: authentication. The name and
the list both come from the caller's environment, so anyone holding the store credentials can name any listed steward
(one test pins that limit). `mother project withdraw` takes no steward name and must keep working without any steward
configuration. `research review` and `research decide` are unchanged. Synthetic data only."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from itertools import count

import pytest

from mother import audit, cli, clock, projects, publish, research
from mother.errors import Refused
from mother.store import LocalStore, read_json, write_json

PID = "11111111-2222-4333-8444-555555555555"
OTHER_PID = "22222222-3333-4444-8555-666666666666"
OWNER = "contributor.a@example.org"
YES = {"publish": True, "contributor": "Contributor A"}
START = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
FEED_KEYS = {"project_id", "title", "publication_url", "published", "tags", "contributor"}
TABLE_KEYS = {"project_id", "title", "link", "owner", "published"}
SUMMARY_KEYS = {"project_id", "title", "owner", "status", "created", "invitees", "link"}
UNSET = None
NO_STEWARDS = [UNSET, "", " , ,"]


def _as(monkeypatch, stewards: str | None, actor: str | None) -> None:
    """Set MOTHER_STEWARDS and MOTHER_ACTOR, or remove one when it is UNSET."""
    for name, value in (("MOTHER_STEWARDS", stewards), ("MOTHER_ACTOR", actor)):
        if value is UNSET:
            monkeypatch.delenv(name, raising=False)
        else:
            monkeypatch.setenv(name, value)


@pytest.fixture
def shares(monkeypatch) -> list[tuple[str, str]]:
    """Every Drive permission change the store is asked for (public link, unlink, grant, revoke), from any instance."""
    calls: list[tuple[str, str]] = []
    for name in ("link", "unlink", "grant", "revoke"):
        original = getattr(LocalStore, name)

        def spy(self, path, *rest, _name=name, _original=original):
            calls.append((_name, path))
            return _original(self, path, *rest)

        monkeypatch.setattr(LocalStore, name, spy)
    return calls


@pytest.fixture
def store(tmp_path, monkeypatch, shares) -> LocalStore:
    """A fresh local store that the CLI opens too (MOTHER_STORE). Preconditions are built as steward alice; each test
    then switches to the environment it checks. The clock moves one second per reading."""
    root = tmp_path / "store"
    monkeypatch.setenv("MOTHER_STORE", f"local:{root}")
    _as(monkeypatch, "alice", "alice")
    ticks = count()
    monkeypatch.setattr(clock, "now", lambda: START + timedelta(seconds=next(ticks)))
    return LocalStore(root)


def _note(credit=YES, claim="a synthetic claim", project=PID) -> str:
    item = {"claim": claim, "grade": "moderate", "evidence_class": "observational",
            "sources": [{"kind": "pmid", "id": "12345678"}], "falsified_by": "a null result in a larger cohort",
            "next_step": "check a second cohort",
            "tags": [{"mesh": "D000001", "label": "Placeholder D000001", "tree": ["G07.100"]}]}
    doc = {"kind": "plsi_research_note", "schema_version": 4, "plsi_version": "0.5.5", "items": [item],
           "method": "literature review of public sources"}
    if project:
        doc["project"] = {"id": project, "title": "Project A"}
    if credit is not None:
        doc["credit"] = credit
    return json.dumps(doc)


def _email(body: str) -> bytes:
    msg = EmailMessage()
    msg["From"], msg["To"], msg["Subject"] = OWNER, "mother+research@example.com", "PLSI research note: synthetic"
    msg["Authentication-Results"] = "mx.example.com; dmarc=pass header.from=example.org"
    msg.set_content("```plsi\n" + body + "\n```\n")
    return msg.as_bytes()


def _accepted(store: LocalStore, body: str) -> str:
    rid = research.intake(store, _email(body))["receipt"]
    research.review(store, rid, "ok", "synthetic review")
    research.decide(store, rid, "accepted", "alice", "synthetic decision")
    return rid


def _publication(store: LocalStore) -> None:
    store.write(f"projects/{PID}/publication/summary.md", "synthetic publication")


def _registered(store: LocalStore, credit=YES) -> str:
    """The owner's accepted note and its project, registered by the library's default (MOTHER_ACTOR alice), with a
    publication/ folder ready; the receipt."""
    rid = _accepted(store, _note(credit))
    projects.create_project(store, rid)
    _publication(store)
    return rid


def _listed(store: LocalStore) -> str:
    rid = _registered(store)
    projects.go_gazette(store, PID)
    return rid


def _publish_argv(store: LocalStore) -> list[str]:
    """`project publish` of an accepted, not yet registered note."""
    return ["project", "publish", "--receipt", _accepted(store, _note())]


def _gazette_argv(store: LocalStore) -> list[str]:
    """`project gazette` of a registered project that has a publication/ folder and the owner's yes."""
    _registered(store)
    return ["project", "gazette", "--id", PID]


COMMANDS = {"publish": _publish_argv, "gazette": _gazette_argv}
GUARDED = pytest.mark.parametrize("command", list(COMMANDS))


def _row(store: LocalStore) -> dict:
    return read_json(store, projects.INDEX)[PID]


def _state(store: LocalStore) -> dict[str, bytes | None]:
    """Every file (with its bytes) and folder of the store except the audit log: the registry, the notes, the project
    folders and the local permission sidecar."""
    root = store.root
    return {p.relative_to(root).as_posix(): p.read_bytes() if p.is_file() else None
            for p in root.rglob("*") if p.relative_to(root).parts[0] != "audit"}


def _actions(store: LocalStore, action: str) -> list[dict]:
    return [e for e in audit.entries(store) if e["action"] == action]


def _run(capsys, *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    code = cli.main(list(argv))
    return code, json.loads(capsys.readouterr().out)


def _ok(capsys, *argv: str) -> dict:
    code, out = _run(capsys, *argv)
    assert (code, out["ok"]) == (0, True), out["error"]
    return out["data"]


def _refused(capsys, store: LocalStore, shares: list, code: str, *argv: str) -> None:
    """Refused with `code` in the existing envelope and exit code; no registry row, file, folder or permission
    changes; the audit log gains exactly the existing refusal line, under the existing actor convention."""
    shares.clear()
    before, logged = _state(store), audit.entries(store)
    exit_code, out = _run(capsys, *argv)
    assert (exit_code, out["ok"], (out["error"] or {}).get("code")) == (1, False, code), out
    assert _state(store) == before
    assert shares == []
    after = audit.entries(store)
    assert after[:len(logged)] == logged
    actor = os.environ.get("MOTHER_ACTOR") or "mother"
    assert [(e["actor"], e["action"], e["target"]) for e in after[len(logged):]] == \
        [(actor, "_".join(argv[:2]) + "_refused", code)]


# 1. Who may register a project and approve it for the Gazette

def test_mother_names_the_steward_who_instructed_it(store, capsys, monkeypatch):
    """The Mother's workflow: its own MOTHER_ACTOR is not a steward, so it names the steward who told it to act. The
    registry keeps that steward's name and the audit log keeps the Mother's, so both are on record."""
    rid = _accepted(store, _note())
    _as(monkeypatch, "alice,bob", "Mother bot")
    _ok(capsys, "project", "publish", "--receipt", rid, "--by", "alice")
    _publication(store)
    _ok(capsys, "project", "gazette", "--id", PID, "--by", "bob")
    row = _row(store)
    assert (row["published_by"], row["approved_by"], row["status"]) == ("alice", "bob", "gazette")
    assert [e["actor"] for e in _actions(store, "project_publish") + _actions(store, "project_gazette")] == \
        ["Mother bot", "Mother bot"]


def test_configured_actor_names_the_steward_when_by_is_left_out(store, capsys, monkeypatch):
    """A steward's machine: MOTHER_ACTOR spelled as in MOTHER_STEWARDS, no --by needed (Option A')."""
    rid = _accepted(store, _note())
    _as(monkeypatch, "alice,bob", "bob")
    _ok(capsys, "project", "publish", "--receipt", rid)
    _publication(store)
    _ok(capsys, "project", "gazette", "--id", PID)
    assert (_row(store)["published_by"], _row(store)["approved_by"]) == ("bob", "bob")


def test_explicit_by_works_without_any_actor(store, capsys, monkeypatch):
    rid = _accepted(store, _note())
    _as(monkeypatch, "alice", UNSET)
    _ok(capsys, "project", "publish", "--receipt", rid, "--by", "alice")
    _publication(store)
    _ok(capsys, "project", "gazette", "--id", PID, "--by", "alice")
    assert (_row(store)["published_by"], _row(store)["approved_by"]) == ("alice", "alice")


def test_actor_explicitly_named_mother_passes_when_deliberately_listed(store, capsys, monkeypatch):
    rid = _accepted(store, _note())
    _as(monkeypatch, "mother", "mother")
    _ok(capsys, "project", "publish", "--receipt", rid)
    _publication(store)
    _ok(capsys, "project", "gazette", "--id", PID)
    assert (_row(store)["published_by"], _row(store)["approved_by"]) == ("mother", "mother")


# 2. No implicit default and no fallback

@GUARDED
@pytest.mark.parametrize("actor", [UNSET, ""])
def test_no_configured_actor_never_falls_back_to_the_default_mother(store, capsys, shares, monkeypatch, command,
                                                                    actor):
    """audit.actor() would say "mother" here, and "mother" is listed; the guard still refuses (U1)."""
    argv = COMMANDS[command](store)
    _as(monkeypatch, "mother,alice", actor)
    _refused(capsys, store, shares, "NOT_A_STEWARD", *argv)


@GUARDED
def test_actor_that_is_not_listed_is_refused(store, capsys, shares, monkeypatch, command):
    argv = COMMANDS[command](store)
    _as(monkeypatch, "alice", "Mother bot")
    _refused(capsys, store, shares, "NOT_A_STEWARD", *argv)


@GUARDED
@pytest.mark.parametrize("by", [["--by", ""], ["--by="], ["--by", "mallory"], ["--by", "Alice"], ["--by", " alice"]])
def test_explicit_by_is_never_replaced_by_the_actor(store, capsys, shares, monkeypatch, command, by):
    """MOTHER_ACTOR alice alone would pass, but an explicit --by that is empty, unlisted or differently spelled is
    refused as given (exact match, the existing rule; no new normalization)."""
    argv = COMMANDS[command](store)
    _as(monkeypatch, "alice", "alice")
    _refused(capsys, store, shares, "NOT_A_STEWARD", *argv, *by)


@GUARDED
def test_by_without_a_value_is_a_usage_error(store, capsys, shares, monkeypatch, command):
    argv = COMMANDS[command](store)
    shares.clear()
    before, logged = _state(store), audit.entries(store)
    code, out = _run(capsys, *argv, "--by")
    assert (code, out["error"]["code"]) == (2, "USAGE")
    assert (_state(store), audit.entries(store), shares) == (before, logged, [])


@GUARDED
@pytest.mark.parametrize("stewards", NO_STEWARDS)
@pytest.mark.parametrize("by", [[], ["--by", "alice"]])
def test_missing_steward_list_refuses_publication(store, capsys, shares, monkeypatch, command, stewards, by):
    argv = COMMANDS[command](store)
    _as(monkeypatch, stewards, "alice")
    _refused(capsys, store, shares, "STEWARDS_NOT_CONFIGURED", *argv, *by)


def test_named_steward_is_recorded_not_authenticated(store, capsys, monkeypatch):
    """The limit this guard keeps: the name is stated, not proven. Whoever runs the command (here MOTHER_ACTOR mallory)
    can name a listed steward and is let through. The registry keeps the named steward and the audit log the stated
    actor, so the mismatch stays visible afterwards; neither name is authenticated."""
    argv = _gazette_argv(store)
    _as(monkeypatch, "alice", "mallory")
    _ok(capsys, *argv, "--by", "alice")
    assert _row(store)["approved_by"] == "alice"
    assert _actions(store, "project_gazette")[-1]["actor"] == "mallory"


# 3. Existing state refusals come first, and nothing is written before the guard

def _unknown_receipt(store):
    return ["project", "publish", "--receipt", "r_0000000000000000"], "NOT_FOUND"


def _pending_receipt(store):
    return ["project", "publish", "--receipt", research.intake(store, _email(_note()))["receipt"]], "NOT_ACCEPTED"


def _note_without_project(store):
    return ["project", "publish", "--receipt", _accepted(store, _note(credit=None, project=None))], "NO_PROJECT"


def _already_registered(store):
    return ["project", "publish", "--receipt", _registered(store)], "ALREADY_PUBLISHED"


def _unknown_project(store):
    return ["project", "gazette", "--id", OTHER_PID], "NOT_FOUND"


def _no_publication_folder(store):
    projects.create_project(store, _accepted(store, _note()))
    return ["project", "gazette", "--id", PID], "NO_PUBLICATION"


def _no_consent(store):
    _registered(store, credit={"publish": False})
    return ["project", "gazette", "--id", PID], "NO_CONSENT"


@pytest.mark.parametrize("case", [_unknown_receipt, _pending_receipt, _note_without_project, _already_registered,
                                  _unknown_project, _no_publication_folder, _no_consent])
@pytest.mark.parametrize("stewards, actor", [("alice", "mallory"), (UNSET, UNSET)])
def test_state_refusals_keep_their_precedence(store, capsys, shares, monkeypatch, case, stewards, actor):
    """A caller the guard would refuse still gets the existing state refusal (U2); none of these checks writes a file,
    makes a folder or changes a permission."""
    argv, code = case(store)
    _as(monkeypatch, stewards, actor)
    _refused(capsys, store, shares, code, *argv)


# 4. Attribution lifecycle

def test_published_by_is_set_once(store, capsys, shares, monkeypatch):
    rid = _accepted(store, _note())
    _as(monkeypatch, "alice,bob", "Mother bot")
    _ok(capsys, "project", "publish", "--receipt", rid, "--by", "alice")
    _refused(capsys, store, shares, "ALREADY_PUBLISHED", "project", "publish", "--receipt", rid, "--by", "bob")
    _publication(store)
    _ok(capsys, "project", "gazette", "--id", PID, "--by", "bob")
    assert _row(store)["published_by"] == "alice"


def test_approved_by_follows_the_latest_successful_approval(store, capsys, shares, monkeypatch):
    _registered(store)
    _as(monkeypatch, "alice,bob", "Mother bot")
    _ok(capsys, "project", "gazette", "--id", PID, "--by", "alice")
    assert _row(store)["approved_by"] == "alice"
    _ok(capsys, "project", "gazette", "--id", PID, "--by", "bob")  # a re-approval of a listed project
    assert _row(store)["approved_by"] == "bob"
    _refused(capsys, store, shares, "NOT_A_STEWARD", "project", "gazette", "--id", PID, "--by", "mallory")
    _as(monkeypatch, "alice,bob", "alice")
    _accepted(store, _note(credit={"publish": False}, claim="a later claim"))  # the owner's later no
    _as(monkeypatch, "alice,bob", "Mother bot")
    _refused(capsys, store, shares, "NO_CONSENT", "project", "gazette", "--id", PID, "--by", "alice")
    assert _row(store)["approved_by"] == "bob"
    _ok(capsys, "project", "withdraw", "--id", PID)
    row = _row(store)
    assert (row["status"], row["publication_url"], row["approved_by"], row["published_by"]) == \
        ("workspace", None, "bob", "alice")


def test_rows_registered_before_this_change_keep_working(store, capsys, monkeypatch):
    """A registry row without published_by/approved_by still lists, shows, goes to the gazette, publishes and
    withdraws; nothing backfills published_by."""
    _registered(store)
    index = read_json(store, projects.INDEX)
    for key in ("published_by", "approved_by"):
        index[PID].pop(key, None)
    write_json(store, projects.INDEX, index)
    assert [r["project_id"] for r in _ok(capsys, "project", "list")] == [PID]
    assert _ok(capsys, "project", "status", "--id", PID)["status"] == "workspace"
    assert _ok(capsys, "project", "gazette", "--id", PID)["status"] == "gazette"
    assert [p["project_id"] for p in projects.gazette_public(store)["projects"]] == [PID]
    assert _ok(capsys, "project", "withdraw", "--id", PID)["status"] == "workspace"
    assert "published_by" not in _row(store)


def test_recorded_names_appear_in_no_output(store, capsys, monkeypatch):
    rid = _accepted(store, _note())
    _as(monkeypatch, "ada.steward,bo.steward", "Mother bot")
    outputs = [_ok(capsys, "project", "publish", "--receipt", rid, "--by", "ada.steward")]
    _publication(store)
    outputs.append(_ok(capsys, "project", "gazette", "--id", PID, "--by", "bo.steward"))
    outputs.append(_ok(capsys, "project", "status", "--id", PID))
    listing = _ok(capsys, "project", "list")
    feed, table = publish.payload(store, "gazette")["body"], publish.payload(store, "projects")["body"]
    assert all(set(o) == SUMMARY_KEYS for o in outputs + listing)
    assert [set(p) for p in feed["projects"]] == [FEED_KEYS] and [set(p) for p in table["projects"]] == [TABLE_KEYS]
    shown = json.dumps([outputs, listing, feed, table])
    assert not any(word in shown for word in ("ada.steward", "bo.steward", "published_by", "approved_by"))


# 5. Withdrawal is unchanged: no steward name, no steward configuration

@pytest.mark.parametrize("stewards, actor", [(UNSET, UNSET), ("", ""), ("alice", "mallory")])
def test_withdraw_needs_no_steward_configuration(store, capsys, shares, monkeypatch, stewards, actor):
    _listed(store)
    shares.clear()
    _as(monkeypatch, stewards, actor)
    data = _ok(capsys, "project", "withdraw", "--id", PID)
    row = _row(store)
    assert (row["status"], row["publication_url"], row["tags"], row["contributor"]) == ("workspace", None, [], None)
    assert (data["status"], data["link"]) == ("workspace", None)
    assert shares == [("unlink", f"projects/{PID}/publication")]
    last = _actions(store, "project_withdraw")[-1]
    assert (last["actor"], last["target"]) == (actor or "mother", PID)


def test_withdraw_takes_no_steward_name(store, capsys, shares, monkeypatch):
    _listed(store)
    shares.clear()
    before = _state(store)
    code, out = _run(capsys, "project", "withdraw", "--id", PID, "--by", "alice")
    assert (code, out["error"]["code"]) == (2, "USAGE")
    assert (_state(store), shares) == (before, [])


# 6. The research path is unchanged

def test_research_review_and_decide_are_unchanged(store, capsys, shares, monkeypatch, tmp_path):
    """The Mother reviews under its own actor (the shared default "mother" when MOTHER_ACTOR is unset, untouched by
    the project guard), and a steward's decision still needs a listed --by."""
    rid = research.intake(store, _email(_note()))["receipt"]
    notes, reason = tmp_path / "notes.txt", tmp_path / "reason.txt"
    notes.write_text("synthetic review notes\n", encoding="utf-8")
    reason.write_text("synthetic reason\n", encoding="utf-8")
    _as(monkeypatch, "alice", UNSET)
    assert _ok(capsys, "research", "review", "--receipt", rid, "--verdict", "ok", "--notes-file", str(notes))["by"] \
        == "mother"
    _as(monkeypatch, "alice", "Mother bot")
    decide = ["research", "decide", "--receipt", rid, "--decision", "accepted", "--reason-file", str(reason)]
    _refused(capsys, store, shares, "NOT_A_STEWARD", *decide, "--by", "mallory")
    decided = _ok(capsys, *decide, "--by", "alice")
    assert (decided["by"], decided["decision"]) == ("alice", "accepted")


# 7. The library resolves the steward the same way

def test_library_calls_resolve_the_steward_like_the_cli(store, monkeypatch):
    rid = _accepted(store, _note())
    _as(monkeypatch, "alice", "alice")
    with pytest.raises(Refused) as refused:
        projects.create_project(store, rid, "")
    assert refused.value.code == "NOT_A_STEWARD"
    projects.create_project(store, rid)  # by left out: the configured MOTHER_ACTOR
    assert _row(store)["published_by"] == "alice"
