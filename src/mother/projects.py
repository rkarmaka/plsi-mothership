"""`mother project` (WIRE §7): published research projects. A steward publishes an accepted note's project into a
stable, shareable Drive folder at projects/<project_id>/ and records it in the registry projects/index.json; the
folder is never moved or deleted, so its link and the collaborators' access last for life. The canonical note pipeline
(research/) is untouched: a living folder is never read as pipeline input or as a source for any published document.

The project OWNER grows and shrinks the team themselves: they email the Mother a project-access message (`mother
project invite --eml`), intake verifies DMARC==pass and that the sender is the project's owner_address, then its
`action` either gives each address Drive WRITER on the folder and records it (invite, the default) or removes that
access and drops the address from the registry (revoke, the symmetric inverse; idempotent). Invitees need only a
Google account. The public table (publish projects) is built only from the registry and carries no address and no
invitee list."""

from __future__ import annotations

import json
import os
from typing import Any

from mother import audit, clock, gate, mail, research
from mother.errors import GateFailed, NotFound, Refused, violation
from mother.store import Store, read_json, write_json
from mother.vocab import Dmarc, Kind, ProjectAction, ProjectStatus, Sender

ROOT = "projects"
INDEX = "projects/index.json"
ACCEPTED = "research/accepted/"
SUBJECT = "PLSI project invite:"
PUBLICATION = "publication"  # the subfolder a gazette-stage project public-shares; the working dir never is
REVOKED = ("still listed, but the owner's newest accepted note answers publish: false, a recorded answer and not a "
           "verified request: once a steward has verified it, mother project withdraw --id <id>, then a steward runs "
           "mother publish gazette and mother publish projects from their own terminal")


def _load(store: Store) -> dict[str, dict[str, Any]]:
    return read_json(store, INDEX, {})


def _save(store: Store, index: dict[str, dict[str, Any]]) -> None:
    write_json(store, INDEX, index)


def _folder(project_id: str) -> str:
    return f"{ROOT}/{project_id}"


def _publication(project_id: str) -> str:
    return f"{ROOT}/{project_id}/{PUBLICATION}"


def _entry(store: Store, project_id: str) -> dict[str, Any]:
    entry = _load(store).get(project_id)
    if entry is None:
        raise NotFound("not a published project", hint="mother project list")
    return entry


def _summary(entry: dict[str, Any]) -> dict[str, Any]:
    """A steward's view: never the owner's or an invitee's address. `link` is the public gazette link, None until the
    project goes to the gazette (the workspace is never public-shared)."""
    return {"project_id": entry["project_id"], "title": entry["title"], "owner": entry["owner_id"],
            "status": entry["status"], "created": entry["created"], "invitees": len(entry["invitees"]),
            "link": entry.get("publication_url")}


def _address(value: Any) -> str:
    """An address as the owner checks compare it, stripped and lowercased; "" for anything that is not text."""
    return value.strip().lower() if isinstance(value, str) else ""


def _accepted(store: Store, project_id: str, owner_address: Any) -> list[tuple[str, dict[str, Any]]]:
    """(folder, note) of every accepted research note of this project sent from its registered owner_address, oldest
    received first; a note or a registry row without an address matches nothing, and another sender's note naming the
    project is left out. Interim containment, not authenticated ownership: the address is the note's From, so a
    forged From is not caught."""
    owner, found = _address(owner_address), []
    for path in store.list(ACCEPTED):
        if not path.endswith("/note.json"):
            continue
        note = json.loads(store.read(path))
        if (note.get("project") or {}).get("id") == project_id:
            at = path.removesuffix("/note.json")
            sender = read_json(store, f"{at}/sender.json", {})
            if owner and _address(sender.get("address")) == owner:
                found.append((sender.get("received_at") or "", at, note))
    return [(at, note) for _, at, note in sorted(found, key=lambda f: (f[0], f[1]))]


def _accepted_tags(notes: list[tuple[str, dict[str, Any]]]) -> list[dict[str, Any]]:
    """The deduped MeSH tags of the project's accepted notes (each tag {mesh, label, tree}, first occurrence kept,
    distinct by mesh id)."""
    seen: set[str] = set()
    tags: list[dict[str, Any]] = []
    for _, note in notes:
        for item in note.get("items") or []:
            for tag in item.get("tags") or []:
                if tag["mesh"] not in seen:
                    seen.add(tag["mesh"])
                    tags.append({"mesh": tag["mesh"], "label": tag["label"], "tree": tag["tree"]})
    return tags


def _credited(notes: list[tuple[str, dict[str, Any]]]) -> tuple[str, dict[str, Any]] | None:
    """(folder, note) of the newest of the owner's accepted notes that carries a credit object, else None."""
    return next(((at, note) for at, note in reversed(notes) if isinstance(note.get("credit"), dict)), None)


def _credit(notes: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """The owner's own answer for the Gazette: the `credit` of the newest of their accepted notes that carries one, so
    a later note changes it; none says no."""
    found = _credited(notes)
    return found[1]["credit"] if found else {}


def _steward(by: str | None) -> str:
    """The steward a publication step names, checked by the existing rule (`audit.require_steward`: NOT_A_STEWARD, or
    STEWARDS_NOT_CONFIGURED when MOTHER_STEWARDS is empty). An explicit `--by` is checked as given, empty or not, and
    never replaced; without it, the MOTHER_ACTOR actually set, never the audit log's implicit default "mother". A
    stated name the registry records, not an authenticated identity: anyone holding the store credentials can name
    any listed steward."""
    return audit.require_steward(os.environ.get("MOTHER_ACTOR", "") if by is None else by)


def create_project(store: Store, receipt: str, by: str | None = None) -> dict[str, Any]:
    """Open the WORKSPACE stage of an ACCEPTED note's project: make the stable, invite-only folder and register it.
    Nothing is public-shared here — the workspace is private; `mother project gazette` later takes it public. After the
    state checks and before anything is written, the steward named (`_steward`) is checked and kept as
    `published_by`."""
    at = research.folder(store, receipt)
    if not at.startswith(ACCEPTED):
        raise Refused("only an accepted research note's project can be published", code="NOT_ACCEPTED",
                      hint="mother research review then mother research decide --decision accepted")
    note = json.loads(store.read(f"{at}/note.json"))
    project = note.get("project")
    if not project:
        raise Refused("the note names no project to publish", code="NO_PROJECT")
    project_id, index = project["id"], _load(store)
    if project_id in index:
        raise Refused("the project is already published", code="ALREADY_PUBLISHED", hint="mother project status --id <id>")
    steward = _steward(by)
    folder = _folder(project_id)
    store.write(f"{folder}/.keep", "")  # make the stable working folder without public-sharing it (no store.link)
    entry = {"project_id": project_id, "title": project["title"], "owner_id": at.split("/")[2],
             "owner_address": read_json(store, f"{at}/sender.json")["address"], "folder_id": folder,
             "publication_url": None, "status": ProjectStatus.WORKSPACE.value, "created": clock.stamp(), "invitees": [],
             "published_by": steward}
    index[project_id] = entry
    _save(store, index)
    audit.record(store, "project_publish", project_id)
    return _summary(entry)


def go_gazette(store: Store, project_id: str, by: str | None = None) -> dict[str, Any]:
    """The GAZETTE stage: a steward approves and takes the project public. Only projects/<id>/publication/ is ever
    public-shared (never the working dir); the MeSH tags of the owner's accepted notes are aggregated and the status
    becomes gazette, with the owner's name when their credit gave one. Only notes from the registered owner_address
    count (`_accepted`). Refused if the team has not created the publication/ subfolder yet (NO_PUBLICATION), or the
    owner's newest credit is not publish: true (NO_CONSENT; a listed project's owner no gets the REVOKED hint and is
    not withdrawn here). Then, before anything is shared or written, the steward named (`_steward`) is checked and
    kept as `approved_by`, replaced at each approval and kept on withdrawal."""
    row = _entry(store, project_id)
    publication = _publication(project_id)
    if not store.exists(publication):
        raise Refused("the project has no publication/ subfolder to present yet", code="NO_PUBLICATION",
                      hint="the team adds projects/<id>/publication/ with what to show, then run this again")
    notes = _accepted(store, project_id, row.get("owner_address"))
    credit = _credit(notes)
    if credit.get("publish") is not True:
        revoked = row["status"] == ProjectStatus.GAZETTE and credit.get("publish") is False
        raise Refused("the contributor has not agreed to show this project in the Gazette", code="NO_CONSENT",
                      hint=REVOKED if revoked else "the contributor sends a new note of the project with credit "
                                                   "{\"publish\": true}; accept it, then run this again")
    steward = _steward(by)
    index = _load(store)
    entry = index[project_id]
    entry["publication_url"] = store.link(publication)  # ONLY the publication subfolder is public-shared
    entry["tags"] = _accepted_tags(notes)
    entry["contributor"] = credit.get("contributor")  # the name the contributor chose to show; None shows no name
    entry["approved_by"] = steward
    entry["status"] = ProjectStatus.GAZETTE.value
    _save(store, index)
    audit.record(store, "project_gazette", project_id)
    return _summary(entry)


def withdraw(store: Store, project_id: str) -> dict[str, Any]:
    """Take a gazette project back to its private WORKSPACE stage, when its contributor withdraws their yes or asks
    to be unlisted: the publication/ subfolder's public share ends, and the public link, MeSH tags and name are
    dropped from the registry. Nothing is deleted; the team keeps the folder and its access."""
    entry = _entry(store, project_id)
    if entry["status"] != ProjectStatus.GAZETTE:
        raise Refused("the project is not in the gazette", code="NOT_PUBLIC", hint="mother project status --id <id>")
    store.unlink(_publication(project_id))
    index = _load(store)
    entry = index[project_id]
    entry.update(status=ProjectStatus.WORKSPACE.value, publication_url=None, tags=[], contributor=None)
    _save(store, index)
    audit.record(store, "project_withdraw", project_id)
    return _summary(entry)


def withdrawals_due(store: Store) -> list[dict[str, Any]]:
    """{project_id, since} of each gazette-stage project whose owner's newest accepted credit (go_gazette's selection)
    answers publish: false; `since` is that note's recorded received_at. Read-only: nothing is written, shared or
    withdrawn. A recorded answer matched by sender address, not a verified request. No credit, or a `publish` that is
    not false, is no revocation; an unreadable note, sender.json or registry stops the caller, never read as one."""
    due = []
    for row in _gazette_rows(store):
        found = _credited(_accepted(store, row["project_id"], row.get("owner_address")))
        if found and found[1]["credit"].get("publish") is False:
            due.append({"project_id": row["project_id"],
                        "since": read_json(store, f"{found[0]}/sender.json").get("received_at")})
    return due


def _owned(store: Store, project_id: str, sender_address: str, dmarc: str) -> dict[str, Any]:
    """The project's registry index after the owner-gate: DMARC pass and the sender is the project's owner, else
    Refused NOT_OWNER. Shared by invite() and revoke(), its symmetric inverse."""
    entry = _entry(store, project_id)
    if dmarc != Dmarc.PASS or sender_address.strip().lower() != entry["owner_address"].strip().lower():
        raise Refused("only the project owner may change the team, with DMARC pass", code="NOT_OWNER")
    return _load(store)


def invite(store: Store, project_id: str, emails: list[str], sender_address: str, dmarc: str) -> dict[str, Any]:
    """Owner-gated self-serve collaborators: DMARC pass and the sender must be the project's owner, then each address
    is granted Drive WRITER on the living folder and recorded. An address already invited is granted again, not doubled."""
    index = _owned(store, project_id, sender_address, dmarc)
    entry = index[project_id]
    known = {i["email"].strip().lower() for i in entry["invitees"]}  # dedup case-insensitively, as revoke() matches
    for email in emails:
        store.grant(_folder(project_id), email, "writer")
        if (key := email.strip().lower()) not in known:
            entry["invitees"].append({"email": email, "at": clock.stamp()})
            known.add(key)
    _save(store, index)
    audit.record(store, "project_invite", project_id)
    return {"project_id": project_id, "title": entry["title"], "invited": list(emails),
            "link": entry.get("publication_url")}


def revoke(store: Store, project_id: str, emails: list[str], sender_address: str, dmarc: str) -> dict[str, Any]:
    """The symmetric inverse of invite(): same owner-gate, then each address loses Drive WRITER on the living folder
    and leaves the invitee list. Idempotent: revoking an address that holds no access is a no-op, never an error.
    Only projects/<id>/ is touched; research/ and every other project are untouched."""
    index = _owned(store, project_id, sender_address, dmarc)
    entry = index[project_id]
    dropped = {e.strip().lower() for e in emails}
    for email in emails:
        store.revoke(_folder(project_id), email)
    entry["invitees"] = [i for i in entry["invitees"] if i["email"].strip().lower() not in dropped]
    _save(store, index)
    audit.record(store, "project_revoke", project_id)
    return {"project_id": project_id, "title": entry["title"], "revoked": list(emails),
            "link": entry.get("publication_url")}


def intake(store: Store, raw: bytes) -> dict[str, Any]:
    """One project-access email: parsed, gated and routed by its action to the owner-gated invite() or revoke()."""
    address, text, dmarc, media = mail.read(raw, SUBJECT, "NO_PROJECT_INVITE")
    doc = gate.checked(text, Sender.EMAIL)
    if doc["kind"] != Kind.PROJECT_INVITE:
        raise GateFailed([violation("kind", "not_project_invite")])
    act = revoke if doc.get("action", ProjectAction.INVITE) == ProjectAction.REVOKE else invite
    out = act(store, doc["project_id"], doc["emails"], address, dmarc)
    return {**out, "dmarc": dmarc, "reply_to": address, **mail.ignored(media)}


def listing(store: Store) -> list[dict[str, Any]]:
    audit.record(store, "project_list", INDEX)
    return [_summary(e) for e in sorted(_load(store).values(), key=lambda e: (e["created"], e["project_id"]))]


def status(store: Store, project_id: str) -> dict[str, Any]:
    entry = _entry(store, project_id)
    audit.record(store, "project_status", project_id)
    return _summary(entry)


def _gazette_rows(store: Store) -> list[dict[str, Any]]:
    """The gazette-stage registry rows, oldest first; a workspace-stage project appears in no public surface."""
    return [e for e in sorted(_load(store).values(), key=lambda e: (e["created"], e["project_id"]))
            if e["status"] == ProjectStatus.GAZETTE]


def public(store: Store) -> dict[str, Any]:
    """The token-gated researcher table (WIRE §4): id, title, the public link, pseudonymous owner and when it was
    published. Only gazette-stage projects, built only from the registry; never an address, never the invitee list."""
    projects = [{"project_id": e["project_id"], "title": e["title"], "link": e["publication_url"],
                 "owner": e["owner_id"], "published": e["created"]}
                for e in _gazette_rows(store)]
    return {"built": clock.month(), "projects": projects}


def gazette_public(store: Store) -> dict[str, Any]:
    """The fully public gazette (WIRE §7): each gazette-stage project with its MeSH tags and the publication link, for
    the booru-style browser. Built only from the registry; never an address, never the invitee list."""
    projects = [{"project_id": e["project_id"], "title": e["title"], "publication_url": e["publication_url"],
                 "published": e["created"], "tags": e.get("tags") or [], "contributor": e.get("contributor")}
                for e in _gazette_rows(store)]
    return {"built": clock.month(), "projects": projects}
