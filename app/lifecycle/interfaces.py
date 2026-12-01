"""Entry points that triage and ingestion call into lifecycle.

Both take the finding locks themselves.
"""

import uuid
from collections.abc import Sequence
from typing import Literal, Protocol

from sqlalchemy.orm import Session

from app.lifecycle.states import FindingState

RecomputeCause = Literal["merge", "risk_expiry"]


class RecomputeState(Protocol):
    def __call__(
        self,
        session: Session,
        finding_id: uuid.UUID,
        *,
        cause: RecomputeCause,
        merge_record_id: uuid.UUID | None,
    ) -> FindingState:
        """Rebuild a finding's state from applied evidence only (ADR-001 rules 1 to 4).

        Locks the finding, writes one lifecycle event naming the cause and the rule
        applied, and returns the new state. Must not commit: the caller owns the
        transaction so the merge and its reconciliation land together.
        """
        ...


class FinalizeFindings(Protocol):
    def __call__(
        self, session: Session, scan_id: uuid.UUID, finding_ids: Sequence[uuid.UUID]
    ) -> None:
        """Evaluate one batch of a scan under each finding's lock, in ascending id order.

        Writes presence and absence by omission for in-scope locations and any
        transition, keyed by (scan_id, finding_id, kind) so a resumed batch writes
        nothing twice. Before the scan is applied only presence-caused reopens may
        change state (ADR-007). Commits once per batch.
        """
        ...
