"""Ecosystem-aware version parsing and comparison.

No string comparison is ever used to order versions. Each supported ecosystem has
its own comparator; an unsupported ecosystem or an unparsable version raises, and
callers translate that into an UNKNOWN exposure state rather than guessing.

Supported:
  PyPI      PEP 440 via `packaging`
  npm, Go, crates.io, SEMVER   Semantic Versioning 2.0.0 (Go accepts leading "v")
  Maven     Simplified Maven ComparableVersion (documented in docs/DESIGN.md)
  Debian, Ubuntu   dpkg version algorithm (epoch:upstream-revision, '~' ordering)
"""
from __future__ import annotations

import functools
import re
from dataclasses import dataclass

from packaging.version import InvalidVersion, Version


class VersionError(ValueError):
    """Raised when a version cannot be parsed for its ecosystem."""


class UnsupportedEcosystem(ValueError):
    """Raised when no comparator exists for an ecosystem."""


# --------------------------------------------------------------------------- PEP 440
def _pypi_key(v: str):
    try:
        return Version(v)
    except InvalidVersion as exc:
        raise VersionError(f"invalid PEP 440 version {v!r}") from exc


# --------------------------------------------------------------------------- SemVer
_SEMVER = re.compile(
    r"^v?(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-((?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*)(?:\.(?:0|[1-9]\d*|\d*[A-Za-z-][0-9A-Za-z-]*))*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@functools.total_ordering
@dataclass(frozen=True)
class SemVer:
    major: int
    minor: int
    patch: int
    pre: tuple

    @classmethod
    def parse(cls, v: str, allow_v: bool = True) -> "SemVer":
        if not allow_v and v.startswith("v"):
            raise VersionError(f"invalid semver {v!r}")
        m = _SEMVER.match(v.strip())
        if not m:
            raise VersionError(f"invalid semver {v!r}")
        pre = tuple(m.group(4).split(".")) if m.group(4) else ()
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)), pre)

    def _cmp(self, other: "SemVer") -> int:
        a = (self.major, self.minor, self.patch)
        b = (other.major, other.minor, other.patch)
        if a != b:
            return -1 if a < b else 1
        # A version without prerelease has higher precedence.
        if not self.pre and not other.pre:
            return 0
        if not self.pre:
            return 1
        if not other.pre:
            return -1
        for x, y in zip(self.pre, other.pre):
            if x == y:
                continue
            xn, yn = x.isdigit(), y.isdigit()
            if xn and yn:
                return -1 if int(x) < int(y) else 1
            if xn:  # numeric identifiers have lower precedence
                return -1
            if yn:
                return 1
            return -1 if x < y else 1
        if len(self.pre) == len(other.pre):
            return 0
        return -1 if len(self.pre) < len(other.pre) else 1

    def __eq__(self, other):  # build metadata is ignored, as SemVer requires
        return isinstance(other, SemVer) and self._cmp(other) == 0

    def __lt__(self, other):
        return self._cmp(other) < 0

    def __hash__(self):
        return hash((self.major, self.minor, self.patch, self.pre))


# --------------------------------------------------------------------------- Maven
_MAVEN_QUALIFIERS = {
    "alpha": 0, "a": 0,
    "beta": 1, "b": 1,
    "milestone": 2, "m": 2,
    "rc": 3, "cr": 3,
    "snapshot": 4,
    "": 5, "ga": 5, "final": 5, "release": 5,
    "sp": 6,
}
_RELEASE_RANK = 5


def _maven_tokens(v: str) -> list:
    v = v.strip().lower()
    if not v:
        raise VersionError("empty Maven version")
    items: list = []
    for part in re.split(r"[.\-]", v):
        for tok in re.findall(r"\d+|[a-z]+", part):
            if tok.isdigit():
                items.append((0, int(tok)))
            else:
                items.append((1, tok))
        if not re.fullmatch(r"[0-9a-z]*", part):
            raise VersionError(f"invalid Maven version {v!r}")
    return items


def _maven_item_cmp(a, b) -> int:
    def norm(x):
        if x is None:
            return None
        return x

    a, b = norm(a), norm(b)
    if a is None and b is None:
        return 0
    if a is None:
        return -_maven_item_cmp(b, None)
    kind, val = a
    if b is None:
        if kind == 0:
            return 0 if val == 0 else 1
        rank = _MAVEN_QUALIFIERS.get(val)
        if rank is None:
            return 1  # unknown qualifiers sort after release, as in Maven
        return (rank > _RELEASE_RANK) - (rank < _RELEASE_RANK)
    bkind, bval = b
    if kind == 0 and bkind == 0:
        return (val > bval) - (val < bval)
    if kind == 0:  # number beats qualifier: 1.0.1 > 1.0-rc1
        return 1
    if bkind == 0:
        return -1
    ra, rb = _MAVEN_QUALIFIERS.get(val), _MAVEN_QUALIFIERS.get(bval)
    if ra is not None and rb is not None:
        return (ra > rb) - (ra < rb)
    if ra is not None:
        return -1
    if rb is not None:
        return 1
    return (val > bval) - (val < bval)


def maven_compare(a: str, b: str) -> int:
    ta, tb = _maven_tokens(a), _maven_tokens(b)
    for i in range(max(len(ta), len(tb))):
        c = _maven_item_cmp(ta[i] if i < len(ta) else None, tb[i] if i < len(tb) else None)
        if c:
            return c
    return 0


# --------------------------------------------------------------------------- Debian
_DEB = re.compile(r"^(?:(\d+):)?([0-9][A-Za-z0-9.+~:\-]*?)(?:-([A-Za-z0-9.+~]+))?$")


def _deb_order(c: str) -> int:
    if c == "~":
        return -1
    if c.isdigit():
        return 0
    if not c:
        return 0
    if c.isalpha():
        return ord(c)
    return ord(c) + 256


def _deb_verrevcmp(a: str, b: str) -> int:
    i = j = 0
    while i < len(a) or j < len(b):
        first_diff = 0
        while (i < len(a) and not a[i].isdigit()) or (j < len(b) and not b[j].isdigit()):
            ac = _deb_order(a[i]) if i < len(a) else 0
            bc = _deb_order(b[j]) if j < len(b) else 0
            if ac != bc:
                return ac - bc
            i += 1
            j += 1
        while i < len(a) and a[i] == "0":
            i += 1
        while j < len(b) and b[j] == "0":
            j += 1
        while i < len(a) and a[i].isdigit() and j < len(b) and b[j].isdigit():
            if not first_diff:
                first_diff = ord(a[i]) - ord(b[j])
            i += 1
            j += 1
        if i < len(a) and a[i].isdigit():
            return 1
        if j < len(b) and b[j].isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def _deb_parse(v: str):
    m = _DEB.match(v.strip())
    if not m:
        raise VersionError(f"invalid Debian version {v!r}")
    return int(m.group(1) or 0), m.group(2), m.group(3) or ""


def debian_compare(a: str, b: str) -> int:
    ea, ua, ra = _deb_parse(a)
    eb, ub, rb = _deb_parse(b)
    if ea != eb:
        return -1 if ea < eb else 1
    c = _deb_verrevcmp(ua, ub)
    if c:
        return -1 if c < 0 else 1
    c = _deb_verrevcmp(ra, rb)
    return (c > 0) - (c < 0)


# --------------------------------------------------------------------------- dispatch
def _canonical_ecosystem(ecosystem: str) -> str:
    base = ecosystem.split(":", 1)[0].strip().lower()
    aliases = {
        "pypi": "pypi", "pip": "pypi",
        "npm": "semver", "go": "go", "golang": "go", "crates.io": "semver", "cargo": "semver",
        "semver": "semver",
        "maven": "maven",
        "debian": "debian", "deb": "debian", "ubuntu": "debian",
    }
    if base not in aliases:
        raise UnsupportedEcosystem(f"no version comparator for ecosystem {ecosystem!r}")
    return aliases[base]


def compare(ecosystem: str, a: str, b: str) -> int:
    """Return -1, 0 or 1. Raises VersionError / UnsupportedEcosystem."""
    eco = _canonical_ecosystem(ecosystem)
    if eco == "pypi":
        ka, kb = _pypi_key(a), _pypi_key(b)
        return (ka > kb) - (ka < kb)
    if eco in ("semver", "go"):
        ka, kb = SemVer.parse(a, allow_v=(eco == "go")), SemVer.parse(b, allow_v=(eco == "go"))
        return (ka > kb) - (ka < kb)
    if eco == "maven":
        return maven_compare(a, b)
    if eco == "debian":
        return debian_compare(a, b)
    raise UnsupportedEcosystem(ecosystem)  # pragma: no cover


def validate(ecosystem: str, v: str) -> None:
    compare(ecosystem, v, v)


def is_supported(ecosystem: str) -> bool:
    try:
        _canonical_ecosystem(ecosystem)
        return True
    except UnsupportedEcosystem:
        return False


def in_osv_range(ecosystem: str, version: str, events: list[dict]) -> bool:
    """Evaluate an OSV ECOSYSTEM/SEMVER range.

    Implements the OSV evaluation algorithm: events are sorted by version ("0" is the
    lowest possible version) and walked in order; `introduced` opens the range,
    `fixed` closes it exclusively and `last_affected` closes it inclusively.
    """
    def key(e):
        kind, val = next(iter(e.items()))
        return kind, val

    parsed = []
    for e in events:
        kind, val = key(e)
        if kind not in ("introduced", "fixed", "last_affected", "limit"):
            continue
        if not (kind == "introduced" and val == "0"):
            validate(ecosystem, val)
        parsed.append((kind, val))
    validate(ecosystem, version)

    def cmp_events(x, y):
        if x[1] == "0" and y[1] == "0":
            return 0
        if x[1] == "0":
            return -1
        if y[1] == "0":
            return 1
        return compare(ecosystem, x[1], y[1])

    parsed.sort(key=functools.cmp_to_key(cmp_events))
    affected = False
    for kind, val in parsed:
        if kind == "introduced":
            if val == "0" or compare(ecosystem, version, val) >= 0:
                affected = True
        elif kind == "fixed":
            if compare(ecosystem, version, val) >= 0:
                affected = False
        elif kind == "last_affected":
            if compare(ecosystem, version, val) > 0:
                affected = False
        elif kind == "limit":
            if compare(ecosystem, version, val) >= 0:
                affected = False
    return affected
