"""History records real input and formula changes only (ADR-002)."""

import json
from pathlib import Path

import pytest
from sqlalchemy.orm import Session

from app.config import get_settings
from app.enums import Exposure, ScoreReason
from app.models import Asset, Finding
from app.triage.scoring import rescore
from tests.triage.helpers import history, make_asset, match, record

CVE = "CVE-2024-0727"


def feeds_at(
    tmp: Path, monkeypatch: pytest.MonkeyPatch, *, percentile: str | None, kev: str | None
) -> None:
    tmp.mkdir(exist_ok=True)
    scores = (
        [{"cve": CVE, "epss": "0.01", "percentile": percentile, "date": "2026-12-01"}]
        if percentile
        else []
    )
    (tmp / "epss.json").write_text(json.dumps({"scores": scores}), encoding="utf-8")
    vulns = [{"cveID": CVE, "dateAdded": kev}] if kev else []
    (tmp / "kev.json").write_text(json.dumps({"vulnerabilities": vulns}), encoding="utf-8")
    monkeypatch.setattr(get_settings(), "feeds_dir", str(tmp))


def scored(db: Session) -> tuple[Asset, Finding]:
    asset = make_asset(db, exposure=Exposure.internal)
    f = db.get_one(Finding, match(db, asset, record(CVE, "pkg:apk/openssl@3.1.4-r2")))
    assert rescore(db, f)
    db.commit()
    return asset, f


@pytest.mark.portable
def test_identical_inputs_replayed_write_nothing(db: Session) -> None:
    _, f = scored(db)
    for _ in range(3):
        assert not rescore(db, f)
    db.commit()
    assert [h.reason for h in history(db, f.id)] == [ScoreReason.initial]


@pytest.mark.portable
def test_epss_change_writes_one_entry(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds_at(tmp_path / "a", monkeypatch, percentile="0.40", kev=None)
    _, f = scored(db)
    feeds_at(tmp_path / "b", monkeypatch, percentile="0.90", kev=None)
    assert rescore(db, f)
    assert not rescore(db, f)
    db.commit()
    rows = history(db, f.id)
    assert [r.reason for r in rows] == [ScoreReason.initial, ScoreReason.input_change]
    assert rows[1].changed_fields == ["epss_percentile"]
    assert rows[1].score_bp > rows[0].score_bp


@pytest.mark.portable
def test_kev_listing_writes_one_entry(
    db: Session, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    feeds_at(tmp_path / "a", monkeypatch, percentile=None, kev=None)
    _, f = scored(db)
    feeds_at(tmp_path / "b", monkeypatch, percentile=None, kev="2026-11-30")
    assert rescore(db, f)
    db.commit()
    rows = history(db, f.id)
    assert [r.reason for r in rows] == [ScoreReason.initial, ScoreReason.input_change]
    assert rows[1].changed_fields == ["kev", "kev_date_added"]
    assert rows[1].inputs["kev_date_added"] == "2026-11-30"


@pytest.mark.portable
def test_exposure_internal_public_internal_is_three_entries(db: Session) -> None:
    asset, f = scored(db)
    for exposure in (Exposure.public, Exposure.internal):
        asset.exposure = exposure
        db.commit()
        assert rescore(db, f)
        db.commit()
    rows = history(db, f.id)
    assert [r.inputs["exposure"] for r in rows] == ["internal", "public", "internal"]
    assert [r.reason for r in rows] == [
        ScoreReason.initial,
        ScoreReason.input_change,
        ScoreReason.input_change,
    ]
    assert all(r.changed_fields == ["exposure"] for r in rows[1:])
    assert [r.effective_at for r in rows] == sorted(r.effective_at for r in rows)
    assert rows[0].inputs_hash == rows[2].inputs_hash


@pytest.mark.portable
def test_formula_change_is_its_own_reason(db: Session, monkeypatch: pytest.MonkeyPatch) -> None:
    _, f = scored(db)
    s = get_settings()
    monkeypatch.setattr(s, "score_version", "2026.2")
    monkeypatch.setattr(s, "score_weights", {**s.score_weights, "kev": 0.10, "exposure": 0.15})
    assert rescore(db, f)
    db.commit()
    rows = history(db, f.id)
    assert [(r.score_version, r.reason) for r in rows] == [
        ("2026.1", ScoreReason.initial),
        ("2026.2", ScoreReason.formula_change),
    ]
