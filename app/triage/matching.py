"""ADR-001 matching and merge. Identity lives here and nowhere else."""

import uuid
from collections.abc import Iterable

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from app.audit import audit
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
    eco = r.ecosystem or "generic"
    return f"pkg:{eco}/{(r.source_package_name or r.package_name).lower()}", eco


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


def match_record(
    session: Session, asset_id: uuid.UUID, r: NormalizedRecord, source: str
) -> uuid.UUID:
    ident, eco = record_identity(r)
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
        # shortcut: two concurrent uploads can both create this finding; the
        # concurrent-dedup work adds an advisory lock on (asset, identity).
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
    session.add_all(
        FindingAlias(finding_id=target, alias=a, source=source) for a in sorted(closure - have)
    )
    session.flush()
    return target


def merge(session: Session, ids: list[uuid.UUID]) -> uuid.UUID:
    """Earliest first-seen survives. Nothing is deleted; records move to the survivor."""
    findings = lock_findings(session, ids)
    survivor = min(findings, key=lambda f: (f.first_seen_at, f.id))
    op = str(uuid.uuid4())

    def snap(f: Finding) -> dict[str, str | None]:
        return {
            "id": str(f.id),
            "status": f.status.value,
            "fix_release_id": str(f.fix_release_id) if f.fix_release_id else None,
        }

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
        )
    assert last is not None
    recompute_state(session, survivor.id, cause="merge", merge_record_id=last.id)
    rescore(session, survivor, merged=True)
    return survivor.id


def _move(session: Session, src: uuid.UUID, dst: uuid.UUID) -> None:
    have = set(session.scalars(select(FindingAlias.alias).where(FindingAlias.finding_id == dst)))
    for a in session.scalars(select(FindingAlias).where(FindingAlias.finding_id == src)):
        if a.alias in have:
            session.delete(a)  # the survivor already holds this alias with its own first-seen date
        else:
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
