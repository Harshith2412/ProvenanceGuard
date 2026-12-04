"""Package identity: Package URL (purl) and CPE 2.3 parsing and normalization.

Normalization follows the purl specification's per-type rules. The identity key is
(type, namespace, name) after normalization; version and qualifiers are kept separate
so distinct packages are never merged (e.g. pypi/requests and npm/requests remain
distinct, and deb packages keep their distro qualifier).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote


class IdentityError(ValueError):
    pass


# purl type -> OSV ecosystem name
PURL_TO_OSV = {
    "pypi": "PyPI",
    "npm": "npm",
    "maven": "Maven",
    "golang": "Go",
    "cargo": "crates.io",
    "deb": "Debian",
}
OSV_TO_PURL = {v.lower(): k for k, v in PURL_TO_OSV.items()}
OSV_TO_PURL["ubuntu"] = "deb"


@dataclass(frozen=True)
class PackageURL:
    type: str
    namespace: str | None
    name: str
    version: str | None = None
    qualifiers: tuple = field(default_factory=tuple)
    subpath: str | None = None

    @property
    def identity_key(self) -> str:
        ns = f"{self.namespace}/" if self.namespace else ""
        return f"pkg:{self.type}/{ns}{self.name}"

    @property
    def distro(self) -> str | None:
        return dict(self.qualifiers).get("distro")

    @property
    def osv_ecosystem(self) -> str | None:
        return PURL_TO_OSV.get(self.type)

    @property
    def osv_name(self) -> str:
        if self.type == "maven":
            return f"{self.namespace}:{self.name}"
        if self.type == "npm" and self.namespace:
            return f"{self.namespace}/{self.name}"
        if self.type == "golang" and self.namespace:
            return f"{self.namespace}/{self.name}"
        return self.name

    def to_string(self) -> str:
        s = "pkg:" + self.type + "/"
        if self.namespace:
            s += "/".join(quote(p, safe="") for p in self.namespace.split("/")) + "/"
        s += quote(self.name, safe="")
        if self.version:
            s += "@" + quote(self.version, safe="+")
        if self.qualifiers:
            s += "?" + "&".join(f"{k}={quote(v, safe='/:')}" for k, v in self.qualifiers)
        if self.subpath:
            s += "#" + self.subpath
        return s


def normalize_pypi_name(name: str) -> str:
    """PEP 503 normalization, as required by the purl spec for type pypi."""
    return re.sub(r"[-_.]+", "-", name).lower()


def parse_purl(purl: str) -> PackageURL:
    if not purl or not purl.startswith("pkg:"):
        raise IdentityError(f"not a purl: {purl!r}")
    rest = purl[4:].lstrip("/")
    subpath = None
    if "#" in rest:
        rest, subpath = rest.split("#", 1)
        subpath = "/".join(p for p in subpath.split("/") if p not in ("", ".", "..")) or None
    qualifiers: dict[str, str] = {}
    if "?" in rest:
        rest, q = rest.split("?", 1)
        for pair in q.split("&"):
            if not pair:
                continue
            if "=" not in pair:
                raise IdentityError(f"bad qualifier {pair!r} in {purl!r}")
            k, v = pair.split("=", 1)
            if v:
                qualifiers[k.lower()] = unquote(v)
    version = None
    at = rest.rfind("@")
    if at > rest.rfind("/"):
        rest, version = rest[:at], unquote(rest[at + 1:]) or None
    parts = [p for p in rest.split("/") if p]
    if len(parts) < 2:
        raise IdentityError(f"purl missing type or name: {purl!r}")
    ptype = parts[0].lower()
    if not re.fullmatch(r"[a-z][a-z0-9.+\-]*", ptype):
        raise IdentityError(f"invalid purl type {ptype!r}")
    name = unquote(parts[-1])
    namespace = "/".join(unquote(p) for p in parts[1:-1]) or None

    # Type-specific normalization (purl spec "Known purl types").
    if ptype == "pypi":
        name = normalize_pypi_name(name)
    elif ptype in ("npm",):
        name = name.lower()
        namespace = namespace.lower() if namespace else None
    elif ptype in ("deb", "apk"):
        name = name.lower()
        namespace = namespace.lower() if namespace else None
    elif ptype == "golang":
        namespace = namespace.lower() if namespace else None
        name = name.lower()
    elif ptype == "github":
        name = name.lower()
        namespace = namespace.lower() if namespace else None
    # maven: case-sensitive group and artifact ids are preserved as-is.
    if not name:
        raise IdentityError(f"purl has empty name: {purl!r}")
    return PackageURL(ptype, namespace, name, version, tuple(sorted(qualifiers.items())), subpath)


@dataclass(frozen=True)
class CPE:
    part: str
    vendor: str
    product: str
    version: str

    @property
    def key(self) -> str:
        return f"{self.part}:{self.vendor}:{self.product}"


def parse_cpe(cpe: str) -> CPE:
    """Parse a CPE 2.3 formatted string (cpe:2.3:part:vendor:product:version:...)."""
    if not cpe.startswith("cpe:2.3:"):
        raise IdentityError(f"only CPE 2.3 formatted strings are supported: {cpe!r}")
    fields = re.split(r"(?<!\\):", cpe)
    if len(fields) < 6:
        raise IdentityError(f"truncated CPE: {cpe!r}")
    part, vendor, product, version = (f.lower() for f in fields[2:6])
    if part not in ("a", "o", "h"):
        raise IdentityError(f"invalid CPE part {part!r}")
    return CPE(part, vendor, product, version)


def purl_from_osv(ecosystem: str, name: str) -> PackageURL | None:
    """Build the package identity for an OSV (ecosystem, name) pair."""
    base, _, release = ecosystem.partition(":")
    ptype = OSV_TO_PURL.get(base.lower())
    if ptype is None:
        return None
    quals: tuple = ()
    if ptype == "maven":
        if ":" not in name:
            raise IdentityError(f"Maven package name must be group:artifact, got {name!r}")
        ns, n = name.split(":", 1)
    elif ptype in ("npm", "golang") and "/" in name:
        ns, n = name.rsplit("/", 1)
    elif ptype == "deb":
        ns, n = base.lower(), name
        if release:
            quals = (("distro", f"{base.lower()}-{release.lower()}"),)
    else:
        ns, n = None, name
    s = "pkg:" + ptype + "/" + (quote(ns, safe="/") + "/" if ns else "") + quote(n, safe="")
    p = parse_purl(s)
    return PackageURL(p.type, p.namespace, p.name, None, quals, None)
