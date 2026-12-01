import pytest
from sqlalchemy import Engine, text

from app.lifecycle.states import OPEN_STATES


@pytest.mark.postgres_only
def test_q2_partial_index_predicate_matches_open_states(engine: Engine) -> None:
    with engine.connect() as conn:
        indexdef = conn.execute(
            text("SELECT indexdef FROM pg_indexes WHERE indexname = 'ix_findings_open_asset_score'")
        ).scalar_one()
    in_index = {
        s
        for s in (
            "found",
            "assigned",
            "fixed",
            "verified",
            "reopened",
            "wont_fix",
            "false_positive",
            "risk_accepted",
            "duplicate",
        )
        if f"'{s}'" in indexdef
    }
    assert in_index == {s.value for s in OPEN_STATES}
