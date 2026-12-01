"""EPSS and KEV snapshots load and refresh from local files; nothing touches the network."""

import gzip
import json
import socket
from datetime import date
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from app.config import get_settings
from app.triage import feeds


@pytest.fixture(autouse=True)
def no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*args: Any, **kwargs: Any) -> None:
        raise AssertionError("network access attempted")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "create_connection", refuse)


EPSS_CSV = (
    "#model_version:v2025.03.14,score_date:2026-11-30T12:55:00+0000\n"
    "cve,epss,percentile\n"
    "CVE-2024-0727,0.00123,0.45678\n"
    "CVE-2021-44228,0.97500,0.99990\n"
)
KEV = {
    "catalogVersion": "2026.11.30",
    "dateReleased": "2026-11-30T19:44:39.2733Z",
    "vulnerabilities": [
        {"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10", "vendorProject": "Apache"}
    ],
}


def write_sources(tmp: Path, epss: bytes | None = None) -> tuple[Path, Path]:
    e, k = tmp / "epss.csv.gz", tmp / "kev-source.json"
    e.write_bytes(epss if epss is not None else gzip.compress(EPSS_CSV.encode()))
    k.write_text(json.dumps(KEV), encoding="utf-8")
    return e, k


@pytest.mark.portable
def test_committed_snapshots_load() -> None:
    f = feeds.load_feeds()
    assert get_settings().feeds_dir == "tests/fixtures/feeds"
    e = f.epss["CVE-2024-0727"]
    assert e.date == date(2026, 12, 1)
    assert Decimal(0) <= e.percentile <= Decimal(1)
    assert f.kev == {}


@pytest.mark.portable
def test_refresh_writes_snapshots_the_loader_reads(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    e, k = write_sources(tmp_path)
    out = tmp_path / "snap"
    assert feeds.main(["refresh", "--epss", str(e), "--kev", str(k), "--out", str(out)]) == 0
    doc = json.loads((out / "epss.json").read_text(encoding="utf-8"))
    assert [r["cve"] for r in doc["scores"]] == ["CVE-2021-44228", "CVE-2024-0727"]
    assert doc["scores"][1] == {
        "cve": "CVE-2024-0727",
        "epss": "0.00123",
        "percentile": "0.45678",
        "date": "2026-11-30",
    }
    kev = json.loads((out / "kev.json").read_text(encoding="utf-8"))
    # Only the fields scoring uses are kept.
    assert kev["vulnerabilities"] == [{"cveID": "CVE-2021-44228", "dateAdded": "2021-12-10"}]

    monkeypatch.setattr(get_settings(), "feeds_dir", str(out))
    loaded = feeds.load_feeds()
    assert loaded.epss["CVE-2021-44228"].percentile == Decimal("0.99990")
    assert loaded.kev == {"CVE-2021-44228": date(2021, 12, 10)}


@pytest.mark.portable
def test_epss_api_json_is_accepted() -> None:
    row = {"cve": "CVE-2024-0727", "epss": "0.1", "percentile": "0.9", "date": "2026-12-01"}
    doc = feeds.parse_epss(json.dumps({"data": [row]}).encode())
    assert doc["scores"] == [row]


@pytest.mark.portable
@pytest.mark.parametrize(
    "bad_row",
    ["not-a-cve,0.1,0.2", "CVE-2024-0001,1.5,0.2", "CVE-2024-0001,abc,0.2"],
)
def test_bad_feed_changes_nothing(tmp_path: Path, bad_row: str) -> None:
    e, k = write_sources(tmp_path, gzip.compress((EPSS_CSV + bad_row + "\n").encode()))
    out = tmp_path / "snap"
    out.mkdir()
    (out / "epss.json").write_text('{"scores": []}', encoding="utf-8")
    assert feeds.main(["refresh", "--epss", str(e), "--kev", str(k), "--out", str(out)]) == 1
    assert (out / "epss.json").read_text(encoding="utf-8") == '{"scores": []}'
    assert not (out / "kev.json").exists()


@pytest.mark.portable
@pytest.mark.parametrize("src", ["http://example.invalid/epss.csv", "file:///etc/passwd"])
def test_only_https_urls_are_fetched(src: str) -> None:
    with pytest.raises(ValueError, match="https"):
        feeds.read_source(src)


@pytest.mark.portable
def test_size_caps(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    big = tmp_path / "big.csv"
    big.write_bytes(b"x" * 2048)
    monkeypatch.setattr(feeds, "MAX_DOWNLOAD_BYTES", 1024)
    with pytest.raises(ValueError, match="larger than"):
        feeds.read_source(str(big))
    bomb = tmp_path / "bomb.gz"
    bomb.write_bytes(gzip.compress(b"0" * 100_000))
    monkeypatch.setattr(feeds, "MAX_DECOMPRESSED_BYTES", 10_000)
    with pytest.raises(ValueError, match="decompresses"):
        feeds.read_source(str(bomb))
