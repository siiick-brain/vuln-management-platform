"""Package URL identity per the ADR-001 qualifier policy."""

import re
from dataclasses import dataclass
from urllib.parse import unquote

# One artifact has one OS vendor, so the namespace adds nothing to identity for these
# and tools disagree on emitting it (ADR-001).
_NAMESPACE_FREE = {"deb", "rpm", "apk"}
_CASE_SENSITIVE = {"rpm", "golang", "maven"}

# Where OS package managers keep their database. Used as the location of an OS
# package so the same component keeps one location across releases.
OS_DB_PATHS = {
    "apk": "/lib/apk/db/installed",
    "deb": "/var/lib/dpkg/status",
    "rpm": "/var/lib/rpm",
}


@dataclass(frozen=True)
class Purl:
    type: str
    namespace: str | None
    name: str
    version: str | None
    qualifiers: dict[str, str]


_PURL = re.compile(r"^pkg:(?P<type>[A-Za-z.+-]+)/(?P<rest>[^?#]+)(?:\?(?P<q>[^#]*))?(?:#.*)?$")


def parse(purl: str) -> Purl:
    m = _PURL.match(purl)
    if not m:
        raise ValueError(f"not a package URL: {purl[:100]!r}")
    rest = m["rest"]
    version = None
    if "@" in rest.rsplit("/", 1)[-1]:
        rest, version = rest.rsplit("@", 1)
        version = unquote(version)
    parts = [unquote(p) for p in rest.strip("/").split("/")]
    qualifiers = {}
    for pair in (m["q"] or "").split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            qualifiers[k.lower()] = unquote(v)
    namespace = "/".join(parts[:-1]) or None
    return Purl(m["type"].lower(), namespace, parts[-1], version, qualifiers)


def _norm_name(ptype: str, name: str) -> str:
    if ptype == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    return name if ptype in _CASE_SENSITIVE else name.lower()


def identity(p: Purl, source_name: str | None = None) -> str:
    """Identity string for matching. Source package name wins for OS packages."""
    name = source_name or p.qualifiers.get("origin") or p.name
    if p.type in _NAMESPACE_FREE:
        return f"pkg:{p.type}/{_norm_name(p.type, name)}"
    ns = p.namespace
    if ns and p.type not in _CASE_SENSITIVE:
        ns = ns.lower()
    prefix = f"pkg:{p.type}/{ns}/" if ns else f"pkg:{p.type}/"
    return prefix + _norm_name(p.type, name)


def from_name(ecosystem: str, name: str) -> Purl:
    """A versionless purl for a record that carried only an ecosystem and a package name."""
    if ecosystem == "maven" and ":" in name:
        group, artifact = name.split(":", 1)
        return Purl(ecosystem, group, artifact, None, {})
    if ecosystem in {"npm", "golang"} and "/" in name:
        ns, base = name.rsplit("/", 1)
        return Purl(ecosystem, ns, base, None, {})
    return Purl(ecosystem, None, name, None, {})


_PEP440 = re.compile(
    r"""^v?(?:(?P<epoch>[0-9]+)!)?(?P<release>[0-9]+(?:\.[0-9]+)*)
    (?:[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?:-(?P<post_n1>[0-9]+)|[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?)?
    (?:[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$""",
    re.VERBOSE | re.IGNORECASE,
)
_PRE = {"alpha": "a", "a": "a", "beta": "b", "b": "b"}


def pep440(v: str) -> str:
    """PEP 440 normal form. A string that is not a valid version is kept as reported."""
    m = _PEP440.match(v.strip())
    if not m:
        return v
    out = f"{int(m['epoch'])}!" if m["epoch"] and int(m["epoch"]) else ""
    out += ".".join(str(int(x)) for x in m["release"].split("."))
    if m["pre_l"]:
        out += f"{_PRE.get(m['pre_l'].lower(), 'rc')}{int(m['pre_n'] or 0)}"
    if m["post_n1"] or m["post_l"]:
        out += f".post{int(m['post_n1'] or m['post_n2'] or 0)}"
    if m["dev_l"]:
        out += f".dev{int(m['dev_n'] or 0)}"
    if m["local"]:
        out += "+" + re.sub(r"[-_]", ".", m["local"].lower())
    return out


def normalize_version(p: Purl) -> str | None:
    v = p.version
    if v is None:
        return None
    if p.type in {"deb", "rpm"}:
        if ":" in v:
            return v
        return f"{p.qualifiers.get('epoch') or 0}:{v}"
    if p.type == "pypi":
        return pep440(v)
    if p.type == "npm":
        return v.lstrip("v=")
    if p.type == "golang":
        return v if v.startswith("v") else f"v{v}"
    return v
