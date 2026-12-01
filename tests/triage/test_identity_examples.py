"""Each ADR-001 worked example: identity, normalized version and the matching outcome."""

import uuid

import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.enums import Role
from app.models import Asset, Component, FindingLocation, Observation
from app.triage import purl as purls
from app.triage.matching import record_identity
from tests.triage.helpers import (
    ALPINE_FX,
    MERGE_FX,
    aliases,
    digest,
    live,
    make_asset,
    make_principal,
    match,
    record,
    upload,
)

ALPINE_A = "sha256:51b67269f354137895d43f3b3d810bfacd3945438e94dc5ac55fdac340352f48"


def ident(p: str, source: str | None = None) -> tuple[str, str | None]:
    parsed = purls.parse(p)
    return purls.identity(parsed, source), purls.normalize_version(parsed)


@pytest.mark.portable
@pytest.mark.parametrize(
    ("a", "a_src", "b", "b_src", "identity", "va", "vb"),
    [
        (
            "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?arch=amd64&distro=jammy",
            None,
            "pkg:deb/openssl@3.0.2-0ubuntu1.10",
            None,
            "pkg:deb/openssl",
            "0:3.0.2-0ubuntu1.10",
            "0:3.0.2-0ubuntu1.10",
        ),
        (
            "pkg:rpm/redhat/openssl-libs@1:3.0.7-24.el9?arch=x86_64",
            "openssl",
            "pkg:rpm/openssl@3.0.7-24.el9?epoch=1",
            None,
            "pkg:rpm/openssl",
            "1:3.0.7-24.el9",
            "1:3.0.7-24.el9",
        ),
        (
            "pkg:rpm/openssl@3.0.7-24.el9?epoch=1",
            None,
            "pkg:rpm/openssl@3.0.7-24.el9",
            None,
            "pkg:rpm/openssl",
            "1:3.0.7-24.el9",
            "0:3.0.7-24.el9",
        ),
        (
            "pkg:pypi/Django@4.2.0",
            None,
            "pkg:pypi/django@4.2",
            None,
            "pkg:pypi/django",
            "4.2.0",
            "4.2",
        ),
        (
            "pkg:pypi/zope.interface@6.0",
            None,
            "pkg:pypi/zope-interface@6.0",
            None,
            "pkg:pypi/zope-interface",
            "6.0",
            "6.0",
        ),
        (
            "pkg:npm/%40babel/traverse@7.22.0",
            None,
            "pkg:npm/@babel/traverse@v7.22.0",
            None,
            "pkg:npm/@babel/traverse",
            "7.22.0",
            "7.22.0",
        ),
        (
            "pkg:golang/golang.org/x/net@v0.17.0",
            None,
            "pkg:golang/golang.org/x/net@0.17.0",
            None,
            "pkg:golang/golang.org/x/net",
            "v0.17.0",
            "v0.17.0",
        ),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            None,
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar&classifier=sources",
            None,
            "pkg:maven/org.apache.logging.log4j/log4j-core",
            "2.14.1",
            "2.14.1",
        ),
        (
            "pkg:apk/alpine/libssl3@3.1.4-r2?arch=x86_64&origin=openssl",
            None,
            "pkg:apk/openssl@3.1.4-r2",
            None,
            "pkg:apk/openssl",
            "3.1.4-r2",
            "3.1.4-r2",
        ),
    ],
)
def test_same_identity(
    a: str, a_src: str | None, b: str, b_src: str | None, identity: str, va: str, vb: str
) -> None:
    assert ident(a, a_src) == (identity, va)
    assert ident(b, b_src) == (identity, vb)


@pytest.mark.portable
@pytest.mark.parametrize(
    ("a", "b"),
    [
        ("pkg:npm/%40babel/traverse", "pkg:npm/traverse"),
        ("pkg:golang/github.com/Sirupsen/logrus", "pkg:golang/github.com/sirupsen/logrus"),
        ("pkg:rpm/OpenSSL", "pkg:rpm/openssl"),
        ("pkg:maven/org.Example/lib", "pkg:maven/org.example/lib"),
    ],
)
def test_different_identity(a: str, b: str) -> None:
    assert ident(a)[0] != ident(b)[0]


@pytest.mark.portable
def test_golang_incompatible_suffix_kept() -> None:
    assert ident("pkg:golang/github.com/docker/docker@20.10.7+incompatible")[1] == (
        "v20.10.7+incompatible"
    )


@pytest.mark.portable
@pytest.mark.parametrize(
    ("raw", "normal"),
    [
        ("1.0.0-alpha.1", "1.0.0a1"),
        ("2.0b", "2.0b0"),
        ("1.0-preview2", "1.0rc2"),
        ("1.0.post", "1.0.post0"),
        ("1.0-3", "1.0.post3"),
        ("v01.02", "1.2"),
        ("0!1.0", "1.0"),
        ("2!1.0.dev4", "2!1.0.dev4"),
        ("1.0+Ubuntu_1-2", "1.0+ubuntu.1.2"),
        ("not a version", "not a version"),
    ],
)
def test_pep440_normal_form(raw: str, normal: str) -> None:
    assert purls.pep440(raw) == normal


@pytest.mark.portable
def test_identity_without_purl_keeps_case_rules() -> None:
    r = record("CVE-2024-0001", "pkg:generic/x")
    for eco, name, expected in [
        ("maven", "org.Example:Lib", "pkg:maven/org.Example/Lib"),
        ("golang", "github.com/Sirupsen/logrus", "pkg:golang/github.com/Sirupsen/logrus"),
        ("pypi", "Zope.Interface", "pkg:pypi/zope-interface"),
    ]:
        no_purl = r.__class__(
            **{**r.__dict__, "purl": None, "ecosystem": eco, "package_name": name}
        )
        assert record_identity(no_purl) == (expected, eco)


@pytest.mark.portable
@pytest.mark.parametrize(
    ("a", "a_src", "b", "b_src"),
    [
        (
            "pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1.10?arch=amd64&distro=jammy",
            None,
            "pkg:deb/openssl@3.0.2-0ubuntu1.10",
            None,
        ),
        (
            "pkg:rpm/redhat/openssl-libs@1:3.0.7-24.el9",
            "openssl",
            "pkg:rpm/openssl@3.0.7-24.el9",
            None,
        ),
        ("pkg:pypi/Django@4.2.0", None, "pkg:pypi/django@4.2", None),
        ("pkg:npm/%40babel/traverse@7.22.0", None, "pkg:npm/@babel/traverse@v7.22.0", None),
        ("pkg:golang/golang.org/x/net@v0.17.0", None, "pkg:golang/golang.org/x/net@0.17.0", None),
        (
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1",
            None,
            "pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?classifier=sources",
            None,
        ),
    ],
)
def test_worked_example_is_one_finding(
    db: Session, a: str, a_src: str | None, b: str, b_src: str | None
) -> None:
    asset = make_asset(db)
    first = match(db, asset, record("CVE-2024-9999", a, source_name=a_src))
    second = match(db, asset, record("GHSA-xxxx-yyyy-zzzz", b, aliases=("CVE-2024-9999",)))
    assert first == second
    assert [f.id for f in live(db, asset)] == [first]


@pytest.mark.portable
def test_shared_package_without_shared_advisory_is_two_findings(db: Session) -> None:
    asset = make_asset(db)
    a = match(db, asset, record("CVE-2024-0001", "pkg:deb/openssl@3.0.2"))
    b = match(db, asset, record("CVE-2024-0002", "pkg:deb/openssl@3.0.2"))
    assert a != b


@pytest.mark.portable
def test_trivy_and_osv_version_disagreement(db: Session) -> None:
    asset = make_asset(db)
    p = make_principal(db)
    upload(db, asset, "1.0", MERGE_FX / "ubuntu-trivy-openssl.json", "trivy", digest(1), p)
    upload(db, asset, "1.0", MERGE_FX / "ubuntu-osv-openssl.json", "osv", digest(1), p)
    (f,) = live(db, asset)
    assert f.purl_identity == "pkg:deb/openssl"
    assert {"CVE-2023-0464", "UBUNTU-CVE-2023-0464"} <= aliases(db, f.id)
    obs = db.scalars(select(Observation).where(Observation.finding_id == f.id)).all()
    assert {(o.scanner_name, o.package_version, o.normalized_version) for o in obs} == {
        ("trivy", "3.0.2-0ubuntu1.10", "0:3.0.2-0ubuntu1.10"),
        ("osv-scanner", "3.0.2", "0:3.0.2"),
    }


@pytest.mark.portable
def test_container_sbom_and_host(db: Session) -> None:
    """Image scan and SBOM share the container asset; the host is its own asset."""
    container = make_asset(db, "alpine-image")
    host = make_asset(db, "build-host")
    p = make_principal(db, "uploader", Role.analyst)
    trivy = ALPINE_FX / "trivy-0.77.0-alpine-3.19.0.json"
    upload(db, container, "3.19.0", trivy, "trivy", ALPINE_A, p)
    upload(
        db,
        container,
        "3.19.0",
        ALPINE_FX / "trivy-0.77.0-alpine-3.19.0.cdx.json",
        "cyclonedx",
        ALPINE_A,
        p,
    )
    upload(db, host, "2026-12-01", trivy, "trivy", ALPINE_A, p)

    def openssl(asset: Asset) -> list[uuid.UUID]:
        return [
            f.id
            for f in live(db, asset)
            if f.purl_identity == "pkg:apk/openssl" and "CVE-2024-0727" in aliases(db, f.id)
        ]

    in_container, on_host = openssl(container), openssl(host)
    assert len(in_container) == 1 and len(on_host) == 1
    assert in_container != on_host
    # The SBOM yields inventory, not findings, and links through purl identity.
    comps = db.scalars(
        select(Component).where(
            Component.asset_id == container.id, Component.purl_identity == "pkg:apk/openssl"
        )
    ).all()
    assert comps
    assert not db.scalars(select(Component).where(Component.asset_id == host.id)).all()


@pytest.mark.portable
def test_alias_gained_later_keeps_finding_id(db: Session) -> None:
    asset = make_asset(db)
    p = make_principal(db)
    upload(db, asset, "1", MERGE_FX / "ghsa-1-osv.json", "osv", digest(1), p)
    (f,) = live(db, asset)
    assert aliases(db, f.id) == {"GHSA-aaaa-bbbb-cccc", "CVE-2024-1111"}
    upload(db, asset, "1", MERGE_FX / "ghsa-3-osv.json", "osv", digest(1), p)
    (again,) = live(db, asset)
    assert again.id == f.id
    assert aliases(db, f.id) == {"GHSA-aaaa-bbbb-cccc", "CVE-2024-1111", "CVE-2024-2222"}


@pytest.mark.portable
def test_one_finding_collects_two_locations(db: Session) -> None:
    asset = make_asset(db)
    p = make_principal(db)
    upload(db, asset, "1", MERGE_FX / "two-copies-trivy.json", "trivy", digest(1), p)
    (f,) = live(db, asset)
    assert f.purl_identity == "pkg:pypi/example-lib"
    locs = db.scalars(select(FindingLocation).where(FindingLocation.finding_id == f.id)).all()
    assert sorted(loc.path or "" for loc in locs) == [
        "/srv/a/site-packages/example_lib-1.0.dist-info/METADATA",
        "/srv/b/site-packages/example_lib-1.2.0.dist-info/METADATA",
    ]
    versions = set(
        db.scalars(select(Observation.normalized_version).where(Observation.finding_id == f.id))
    )
    assert versions == {"1.0", "1.2.0"}
