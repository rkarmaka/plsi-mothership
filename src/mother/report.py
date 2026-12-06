"""`mother steward report`: what happened over the last N days, in counts only: intake by kind, deletions, refusals
(from the audit log), contributors by status, registry updates and research notes waiting for a decision, and
findings by status. Whatever the window, it also lists `gazette_withdrawals_due`: the Gazette listings whose owner's
newest accepted note answers publish: false (project id and when that note was received; no address, no note)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from mother import audit, clock, findings, index, notes, projects, research
from mother.intake import DELETIONS
from mother.store import Store, read_json


def report(store: Store, days: int = 7) -> dict[str, Any]:
    """The counts plus `gazette_withdrawals_due` (projects.withdrawals_due), which only the report reads: the
    dashboard (`counts`) never runs it. It detects, and withdraws nothing."""
    out = {**counts(store, days), "gazette_withdrawals_due": projects.withdrawals_due(store)}
    audit.record(store, "steward_report", f"{days}d")
    return out


def counts(store: Store, days: int = 7) -> dict[str, Any]:
    """The report's counts without an audit entry (the dashboard)."""
    since = clock.since(days)
    recent = [e for e in audit.entries(store) if e["at"] >= since]
    intake = Counter(e["target"].split("/")[0] for e in recent if e["action"] == "intake")
    refusals = Counter(f"{e['action'].removesuffix('_refused')}:{e['target']}" for e in recent
                       if e["action"].endswith("_refused"))
    deletions = [d for d in (read_json(store, p) for p in store.list(DELETIONS)) if d["at"] >= since]
    decided = notes.decisions(store)
    pending = [r for r in notes.receipts(store) if r not in decided]
    return {"since": since, "days": days, "intake": dict(intake), "refusals": dict(refusals),
            "deletions": {"count": len(deletions), "packages_deleted": sum(d["packages_deleted"] for d in deletions)},
            "contributors": index.summary(index.load(store)), "notes_pending": len(pending),
            "research_waiting": research.waiting(store),
            "findings": dict(Counter(r["status"] for r in findings.rows(store))),
            "audit_entries": len(recent)}
