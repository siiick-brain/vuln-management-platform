"""ADR-001 matching and merge. Identity lives here and nowhere else."""

import hashlib
import uuid
from collections.abc import Iterable
from typing import Any

from sqlalchemy import func, or_, select, update
from sqlalchemy.dialects import postgresql, sqlite
from sqlalchemy.orm import Session

from app.audit import audit
from app.db import utcnow
from app.enums import EventKind
from app.ingest.protocol import NormalizedRecord
from app.lifecycle.service import _event, lock_findings, recompute_state
from app.lifecycle.states import FindingState
from app.models import (
    AliasLink,
    Finding,
    FindingAlias,
    FindingLocation,
    LocationPresence,
    MergeRecord,
    Observation,
    VerificationRecord,
)
from app.triage import purl as purls
from app.triage.scoring import rescore


def record_identity(r: NormalizedRecord) -> tuple[str, str]:
    """(purl identity, ecosystem) for a record, falling back to name when no purl exists."""
    if r.purl:
        p = purls.parse(r.purl)
        return purls.identity(p, r.source_package_name), p.type
    eco = (r.ecosystem or "generic").lower()
    return purls.identity(purls.from_name(eco, r.source_package_name or r.package_name)), eco


def _insert_ignore(session: Session, model: type[AliasLink] | type[FindingAlias]) -> Any:
    # Concurrent scans can assert the same link or alias; the unique key decides who wins.
    dialect = postgresql if session.get_bind().dialect.name == "postgresql" else sqlite
    return dialect.insert(model).on_conflict_do_nothing()


def record_links(session: Session, r: NormalizedRecord, source: str) -> None:
    """A record that names other ids for its advisory asserts those equivalences."""
    pairs = {tuple(sorted((r.vuln_id, a))) for a in r.aliases if a != r.vuln_id}
    for a, b in sorted(pairs):
        session.execute(
            _insert_ignore(session, AliasLink).values(
                id=uuid.uuid4(), alias_a=a, alias_b=b, source=source, first_seen_at=utcnow()
            )
        )


def alias_closure(session: Session, aliases: Iterable[str]) -> set[str]:
    seen = set(aliases)
    frontier = set(seen)
    while frontier:
        links = session.execute(
            select(AliasLink.alias_a, AliasLink.alias_b).where(
                or_(AliasLink.alias_a.in_(frontier), AliasLink.alias_b.in_(frontier))
            )
        ).all()
        found = {a for link in links for a in link} - seen
        seen |= found
        frontier = found
    return seen


def _lock_key(asset_id: uuid.UUID, ident: str) -> int:
    digest = hashlib.sha256(f"{asset_id}|{ident}".encode()).digest()
    return int.from_bytes(digest[:8], "big", signed=True)


def lock_identities(session: Session, asset_id: uuid.UUID, idents: Iterable[str]) -> None:
    """Serialize finding creation per (asset, purl identity) until the transaction ends.

    Without it two scans of the same asset can both see no match and each create a
    finding for one vulnerability. Keys are taken in ascending order, so a caller that
    matches many records should pass every identity here first; taking them one record
    at a time in report order lets two scans wait on each other. SQLite serializes
    writers on its own, so this is a no-op there.
    """
    if session.get_bind().dialect.name != "postgresql":
        return
    for key in sorted({_lock_key(asset_id, i) for i in idents}):
        session.execute(select(func.pg_advisory_xact_lock(key)))


def match_record(
    session: Session, asset_id: uuid.UUID, r: NormalizedRecord, source: str
) -> uuid.UUID:
    ident, eco = record_identity(r)
    lock_identities(session, asset_id, [ident])
    record_links(session, r, source)
    closure = alias_closure(session, r.aliases)
    ids = sorted(
        set(
            session.scalars(
                select(Finding.id)
                .join(FindingAlias, FindingAlias.finding_id == Finding.id)
                .where(
                    Finding.asset_id == asset_id,
                    Finding.purl_identity == ident,
                    Finding.status != FindingState.duplicate,
                    FindingAlias.alias.in_(closure),
                )
            )
        )
    )
    if not ids:
        f = Finding(
            asset_id=asset_id, purl_identity=ident, ecosystem=eco, status=FindingState.found
        )
        session.add(f)
        session.flush()
        _event(session, f, EventKind.created, FindingState.found)
        target = f.id
    elif len(ids) == 1:
        target = ids[0]
    else:
        target = merge(session, ids)
    have = set(session.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == target)))
    for a in sorted(closure - have):
        session.execute(
            _insert_ignore(session, FindingAlias).values(
                id=uuid.uuid4(), finding_id=target, alias=a, source=source, first_seen_at=utcnow()
            )
        )
    session.flush()
    return target


def _lock_live_group(session: Session, ids: Iterable[uuid.UUID]) -> list[Finding]:
    """Lock the findings and follow any that a concurrent merge already folded.

    Matching reads candidates without locks, so by the time the locks are granted a
    candidate may be a duplicate. Its survivor joins the group instead. Survivors found
    this way are locked after the first set, out of id order; that wait is short and a
    lock timeout turns a rare deadlock into a retryable 503.
    """
    locked: dict[uuid.UUID, Finding] = {}
    pending = set(ids)
    while pending:
        for f in lock_findings(session, sorted(pending)):
            locked[f.id] = f
        pending = {
            f.merged_into_id
            for f in locked.values()
            if f.status == FindingState.duplicate
            and f.merged_into_id is not None
            and f.merged_into_id not in locked
        }
    return sorted(
        (f for f in locked.values() if f.status != FindingState.duplicate), key=lambda f: f.id
    )


def merge(session: Session, ids: list[uuid.UUID]) -> uuid.UUID:
    """Earliest first-seen survives. Nothing is deleted; records move to the survivor."""
    findings = _lock_live_group(session, ids)
    survivor = min(findings, key=lambda f: (f.first_seen_at, f.id))
    if len(findings) == 1:
        return survivor.id
    op = str(uuid.uuid4())

    def snap(f: Finding) -> dict[str, str | None]:
        return {
            "id": str(f.id),
            "status": f.status.value,
            "fix_release_id": str(f.fix_release_id) if f.fix_release_id else None,
            "risk_accepted_until": f.risk_accepted_until.isoformat()
            if f.risk_accepted_until
            else None,
        }

    # Rule 4 keeps the earliest expiry. The snapshots handed to recompute_state do not
    # carry it, so it is settled here and cleared again if the state does not survive.
    expiries = [f.risk_accepted_until for f in findings if f.risk_accepted_until]
    all_accepted = all(f.status == FindingState.risk_accepted for f in findings)
    survivor_before = snap(survivor)
    last: MergeRecord | None = None
    for f in findings:
        if f is survivor:
            continue
        last = MergeRecord(
            survivor_id=survivor.id,
            merged_id=f.id,
            rule_applied="earliest_first_seen",
            detail={"op": op, "before": snap(f), "survivor_before": survivor_before},
        )
        session.add(last)
        session.flush()
        _move(session, f.id, survivor.id)
        _event(
            session,
            f,
            EventKind.merge,
            FindingState.duplicate,
            merge_record_id=last.id,
            detail={"survivor_id": str(survivor.id)},
        )
        f.merged_into_id = survivor.id
        audit(
            session,
            "finding.merge",
            "finding",
            f.id,
            survivor_id=survivor.id,
            merge_record_id=last.id,
            op=op,
        )
    assert last is not None
    if all_accepted and expiries:
        survivor.risk_accepted_until = min(expiries)
    state = recompute_state(session, survivor.id, cause="merge", merge_record_id=last.id)
    if state != FindingState.risk_accepted:
        survivor.risk_accepted_until = None
    rescore(session, survivor, merged=True)
    session.flush()
    return survivor.id


def _move(session: Session, src: uuid.UUID, dst: uuid.UUID) -> None:
    have = set(session.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == dst)))
    for a in session.scalars(select(FindingAlias).where(FindingAlias.finding_id == src)):
        # An alias the survivor already holds stays on the duplicate, which matching skips.
        if a.alias not in have:
            a.finding_id = dst
    dst_locs = {
        loc.location_key: loc
        for loc in session.scalars(select(FindingLocation).where(FindingLocation.finding_id == dst))
    }
    for loc in session.scalars(select(FindingLocation).where(FindingLocation.finding_id == src)):
        same = dst_locs.get(loc.location_key)
        if same is None:
            loc.finding_id = dst
            continue
        # Same location on both: keep one row and carry the presence history over.
        for pr in session.scalars(
            select(LocationPresence).where(LocationPresence.location_id == loc.id)
        ):
            dup = session.scalars(
                select(LocationPresence).where(
                    LocationPresence.location_id == same.id, LocationPresence.scan_id == pr.scan_id
                )
            ).first()
            if dup is None:
                pr.location_id = same.id
        session.execute(
            update(Observation).where(Observation.location_id == loc.id).values(location_id=same.id)
        )
    session.execute(update(Observation).where(Observation.finding_id == src).values(finding_id=dst))
    session.execute(
        update(VerificationRecord)
        .where(VerificationRecord.finding_id == src)
        .values(finding_id=dst)
    )
    session.flush()
