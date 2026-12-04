"""SBOM ingestion for SPDX 2.2/2.3 JSON and CycloneDX 1.4-1.6 JSON.

Validation is a structural check of the fields ProvenanceGuard depends on (required
fields, types, identifier uniqueness, referential integrity of relationships). It is
NOT a full validation against the official JSON Schemas; when the `jsonschema` package
and the official schema files are present (scripts/fetch_schemas.sh), `validate_official`
additionally runs them. Diagnostics carry a JSON path and an actionable message.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from . import identity
from .store import Store, dumps, iso, parse_iso

DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")


class SBOMValidationError(Exception):
    def __init__(self, diagnostics: list[dict]):
        super().__init__(f"{len(diagnostics)} validation error(s)")
        self.diagnostics = diagnostics


@dataclass
class Component:
    ref: str
    name: str
    version: str | None
    purl: str | None
    cpes: list[str]
    identity_key: str | None = None
    ecosystem: str | None = None


@dataclass
class ParsedSBOM:
    format: str
    spec_version: str
    created: str | None
    root_ref: str | None
    image_digest: str | None
    components: dict[str, Component]
    edges: set[tuple[str, str]]
    complete: bool
    warnings: list[dict] = field(default_factory=list)

    def depths(self) -> dict[str, int | None]:
        """Shortest dependency depth from the root (1 = direct). None = undetermined."""
        if not self.root_ref or not self.edges:
            return {r: None for r in self.components}
        children: dict[str, list[str]] = {}
        for p, c in self.edges:
            children.setdefault(p, []).append(c)
        depth: dict[str, int] = {}
        q = deque([(self.root_ref, 0)])
        seen = {self.root_ref}
        while q:
            node, d = q.popleft()
            for c in children.get(node, []):
                if c not in seen:
                    seen.add(c)
                    depth[c] = d + 1
                    q.append((c, d + 1))
        return {r: depth.get(r) for r in self.components}


def _err(path: str, msg: str) -> dict:
    return {"path": path, "message": msg, "severity": "error"}


def _warn(path: str, msg: str) -> dict:
    return {"path": path, "message": msg, "severity": "warning"}


def _require(obj: dict, key: str, typ, path: str, errs: list):
    if key not in obj:
        errs.append(_err(f"{path}.{key}", f"required field '{key}' is missing"))
        return None
    if not isinstance(obj[key], typ):
        errs.append(_err(f"{path}.{key}", f"expected {getattr(typ, '__name__', typ)}, got {type(obj[key]).__name__}"))
        return None
    return obj[key]


def detect_format(doc: dict) -> str | None:
    if isinstance(doc, dict) and str(doc.get("spdxVersion", "")).startswith("SPDX-"):
        return "spdx"
    if isinstance(doc, dict) and doc.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    return None


def _component_identity(c: Component, path: str, warnings: list, errs: list):
    if c.purl:
        try:
            p = identity.parse_purl(c.purl)
            c.identity_key = p.identity_key
            c.ecosystem = p.osv_ecosystem or p.type
            if not c.version and p.version:
                c.version = p.version
            if c.version and p.version and c.version != p.version:
                warnings.append(_warn(path, f"version '{c.version}' differs from purl version '{p.version}'; purl version is used"))
                c.version = p.version
        except identity.IdentityError as exc:
            errs.append(_err(path + ".purl", f"invalid purl: {exc}"))
    else:
        warnings.append(_warn(path, f"component '{c.name}' has no purl; it can only be matched by CPE"))
    if not c.version:
        warnings.append(_warn(path, f"component '{c.name}' has no version; exposure for it will be UNKNOWN"))
    for cpe in c.cpes:
        try:
            identity.parse_cpe(cpe)
        except identity.IdentityError as exc:
            warnings.append(_warn(path + ".cpe", str(exc)))


def parse_spdx(doc: dict) -> ParsedSBOM:
    errs: list[dict] = []
    warnings: list[dict] = []
    ver = _require(doc, "spdxVersion", str, "$", errs) or ""
    if ver and ver not in ("SPDX-2.2", "SPDX-2.3"):
        errs.append(_err("$.spdxVersion", f"unsupported version {ver!r}; expected SPDX-2.2 or SPDX-2.3"))
    if doc.get("SPDXID") != "SPDXRef-DOCUMENT":
        errs.append(_err("$.SPDXID", "document SPDXID must be 'SPDXRef-DOCUMENT'"))
    _require(doc, "name", str, "$", errs)
    _require(doc, "dataLicense", str, "$", errs)
    _require(doc, "documentNamespace", str, "$", errs)
    ci = _require(doc, "creationInfo", dict, "$", errs) or {}
    created = None
    if ci:
        created = _require(ci, "created", str, "$.creationInfo", errs)
        _require(ci, "creators", list, "$.creationInfo", errs)
        if created:
            try:
                parse_iso(created)
            except ValueError:
                errs.append(_err("$.creationInfo.created", f"not an ISO-8601 timestamp: {created!r}"))
                created = None
    packages = doc.get("packages", [])
    if not isinstance(packages, list):
        errs.append(_err("$.packages", "expected array"))
        packages = []
    comps: dict[str, Component] = {}
    image_digest = None
    for i, pkg in enumerate(packages):
        path = f"$.packages[{i}]"
        if not isinstance(pkg, dict):
            errs.append(_err(path, "expected object"))
            continue
        sid = _require(pkg, "SPDXID", str, path, errs)
        name = _require(pkg, "name", str, path, errs)
        if not sid or not name:
            continue
        if sid in comps:
            errs.append(_err(path + ".SPDXID", f"duplicate SPDXID {sid!r}"))
            continue
        purl, cpes = None, []
        for ref in pkg.get("externalRefs", []) or []:
            rtype = ref.get("referenceType")
            loc = ref.get("referenceLocator")
            if rtype == "purl" and loc:
                purl = loc
            elif rtype in ("cpe23Type",) and loc:
                cpes.append(loc)
        version = pkg.get("versionInfo")
        if isinstance(version, str) and version.startswith("sha256:") and not purl:
            if not DIGEST_RE.match(version):
                errs.append(_err(f"{path}.versionInfo", f"malformed image digest {version!r}; expected sha256:<64 hex>"))
            else:
                image_digest = image_digest or version  # Syft records image digests this way
        comps[sid] = Component(sid, name, version if isinstance(version, str) else None, purl, cpes)
    root = None
    edges: set[tuple[str, str]] = set()
    complete = True
    known = set(comps) | {"SPDXRef-DOCUMENT"}
    for i, rel in enumerate(doc.get("relationships", []) or []):
        path = f"$.relationships[{i}]"
        a, t, b = rel.get("spdxElementId"), rel.get("relationshipType"), rel.get("relatedSpdxElement")
        if not (a and t and b):
            errs.append(_err(path, "relationship requires spdxElementId, relationshipType and relatedSpdxElement"))
            continue
        if b in ("NOASSERTION", "NONE"):
            if b == "NOASSERTION" and t in ("DEPENDS_ON", "CONTAINS"):
                complete = False
            continue
        for end in (a, b):
            if end not in known and not end.startswith("DocumentRef-"):
                errs.append(_err(path, f"relationship references unknown element {end!r}"))
        if t == "DESCRIBES" and a == "SPDXRef-DOCUMENT":
            root = root or b
        elif t == "DEPENDS_ON":
            edges.add((a, b))
        elif t == "DEPENDENCY_OF":
            edges.add((b, a))
    if root is None and isinstance(doc.get("documentDescribes"), list) and doc["documentDescribes"]:
        root = doc["documentDescribes"][0]
    if errs:
        raise SBOMValidationError(errs)
    out = ParsedSBOM("spdx", ver, created, root, image_digest, {}, edges, complete, warnings)
    for sid, c in comps.items():
        if sid == root and not c.purl:
            continue  # the described artifact itself (e.g. the image), not a package
        _component_identity(c, f"$.packages[{sid}]", warnings, errs)
        out.components[sid] = c
    if errs:
        raise SBOMValidationError(errs)
    return out


def parse_cyclonedx(doc: dict) -> ParsedSBOM:
    errs: list[dict] = []
    warnings: list[dict] = []
    spec = _require(doc, "specVersion", str, "$", errs) or ""
    if spec and spec not in ("1.4", "1.5", "1.6"):
        errs.append(_err("$.specVersion", f"unsupported CycloneDX version {spec!r}; expected 1.4-1.6"))
    sn = doc.get("serialNumber")
    if sn is not None and not re.fullmatch(r"urn:uuid:[0-9a-fA-F\-]{36}", str(sn)):
        errs.append(_err("$.serialNumber", "serialNumber must be a urn:uuid"))
    meta = doc.get("metadata", {}) or {}
    created = meta.get("timestamp")
    if created:
        try:
            parse_iso(created)
        except ValueError:
            errs.append(_err("$.metadata.timestamp", f"not an ISO-8601 timestamp: {created!r}"))
            created = None
    root = None
    image_digest = None
    mc = meta.get("component")
    if isinstance(mc, dict):
        root = mc.get("bom-ref") or "__root__"
        v = mc.get("version")
        if isinstance(v, str) and DIGEST_RE.match(v):
            image_digest = v
        elif isinstance(v, str) and v.startswith("sha256:"):
            errs.append(_err("$.metadata.component.version", f"malformed image digest {v!r}; expected sha256:<64 hex>"))
        for h in mc.get("hashes", []) or []:
            if h.get("alg") == "SHA-256" and re.fullmatch(r"[0-9a-f]{64}", h.get("content", "")):
                image_digest = image_digest or "sha256:" + h["content"]
    comps: dict[str, Component] = {}

    def walk(items, path):
        if not isinstance(items, list):
            errs.append(_err(path, "expected array"))
            return
        for i, c in enumerate(items):
            p = f"{path}[{i}]"
            if not isinstance(c, dict):
                errs.append(_err(p, "expected object"))
                continue
            _require(c, "type", str, p, errs)
            name = _require(c, "name", str, p, errs)
            if not name:
                continue
            ref = c.get("bom-ref") or c.get("purl") or f"{name}@{c.get('version', '')}#{p}"
            if ref in comps:
                errs.append(_err(p + ".bom-ref", f"duplicate bom-ref {ref!r}"))
                continue
            cpes = [c["cpe"]] if c.get("cpe") else []
            comps[ref] = Component(ref, name, c.get("version"), c.get("purl"), cpes)
            if "components" in c:
                walk(c["components"], p + ".components")

    walk(doc.get("components", []) or [], "$.components")
    edges: set[tuple[str, str]] = set()
    known = set(comps) | ({root} if root else set())
    for i, d in enumerate(doc.get("dependencies", []) or []):
        p = f"$.dependencies[{i}]"
        ref = d.get("ref")
        if not ref:
            errs.append(_err(p, "dependency entry requires 'ref'"))
            continue
        if ref not in known:
            errs.append(_err(p + ".ref", f"unknown bom-ref {ref!r}"))
        for child in d.get("dependsOn", []) or []:
            if child not in known:
                errs.append(_err(p + ".dependsOn", f"unknown bom-ref {child!r}"))
            edges.add((ref, child))
    complete = True
    for comp in doc.get("compositions", []) or []:
        agg = comp.get("aggregate", "")
        if agg.startswith("incomplete") or agg in ("unknown", "not_specified"):
            complete = False
    if errs:
        raise SBOMValidationError(errs)
    out = ParsedSBOM("cyclonedx", spec, created, root, image_digest, comps, edges, complete, warnings)
    for ref, c in comps.items():
        _component_identity(c, f"$.components[{ref}]", warnings, errs)
    if errs:
        raise SBOMValidationError(errs)
    return out


def parse(raw: bytes) -> ParsedSBOM:
    try:
        doc = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise SBOMValidationError([_err("$", f"document is not valid JSON: {exc}")])
    fmt = detect_format(doc)
    if fmt == "spdx":
        return parse_spdx(doc)
    if fmt == "cyclonedx":
        return parse_cyclonedx(doc)
    raise SBOMValidationError([_err("$", "unrecognized SBOM: expected SPDX JSON (spdxVersion) or CycloneDX JSON (bomFormat)")])


def validate_official(raw: bytes, schema_dir: Path) -> list[dict]:  # pragma: no cover - optional
    """Validate against official JSON Schemas if jsonschema and schema files are available."""
    import jsonschema
    doc = json.loads(raw)
    fmt = detect_format(doc)
    name = {"spdx": "spdx-schema.json", "cyclonedx": f"bom-{doc.get('specVersion')}.schema.json"}.get(fmt)
    schema = json.loads((schema_dir / name).read_text())
    v = jsonschema.Draft7Validator(schema)
    return [_err("$." + ".".join(map(str, e.path)), e.message) for e in v.iter_errors(doc)]


@dataclass
class IngestResult:
    status: str  # ingested | duplicate | stale | rejected
    sha256: str
    sbom_id: int | None = None
    component_count: int = 0
    diagnostics: list[dict] = field(default_factory=list)


def ingest(store: Store, raw: bytes, image_digest: str | None = None, actor: str = "system",
           correlation_id: str | None = None) -> IngestResult:
    """Idempotent: the SHA-256 of the exact submitted bytes is the natural key."""
    sha = hashlib.sha256(raw).hexdigest()
    existing = store.one("SELECT id, component_count FROM sbom_documents WHERE sha256=?", (sha,))
    if existing:
        return IngestResult("duplicate", sha, existing["id"], existing["component_count"])
    try:
        parsed = parse(raw)
    except SBOMValidationError as exc:
        with store.tx():
            store.execute(
                "INSERT INTO validation_failures(sha256, received_at, format_guess, errors) VALUES (?,?,?,?) "
                "ON CONFLICT(sha256) DO NOTHING",
                (sha, iso(), None, dumps(exc.diagnostics)))
            store.audit(actor, "sbom.reject", sha, "rejected", {"errors": len(exc.diagnostics)}, correlation_id)
        return IngestResult("rejected", sha, diagnostics=exc.diagnostics)

    digest = image_digest or parsed.image_digest
    diagnostics = list(parsed.warnings)
    if digest and not DIGEST_RE.match(digest):
        return _reject(store, sha, [_err("image_digest", f"image digest must be sha256:<64 hex>, got {digest!r}")], actor, correlation_id)
    if image_digest and parsed.image_digest and image_digest != parsed.image_digest:
        return _reject(store, sha, [_err("image_digest",
                       f"submitted digest {image_digest} does not match digest recorded in SBOM {parsed.image_digest}")],
                       actor, correlation_id)
    if not digest:
        diagnostics.append(_warn("image_digest", "SBOM is not associated with an immutable image digest"))

    status = "ingested"
    if digest and parsed.created:
        newer = store.one(
            "SELECT document_created FROM sbom_documents WHERE image_digest=? AND document_created > ? LIMIT 1",
            (digest, parsed.created))
        if newer:
            status = "stale"
            diagnostics.append(_warn("$", f"a newer SBOM (created {newer['document_created']}) already exists for {digest}; "
                                          "this submission is stored but not authoritative"))
    depths = parsed.depths()
    with store.tx():
        cur = store.execute(
            "INSERT INTO sbom_documents(sha256, format, spec_version, image_digest, document_created, ingested_at, "
            "complete, component_count, raw) VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(sha256) DO NOTHING RETURNING id",
            (sha, parsed.format, parsed.spec_version, digest, parsed.created, iso(), int(parsed.complete),
             len(parsed.components), raw.decode("utf-8")))
        rows = cur.fetchall()
        row = rows[0] if rows else None
        if row is None:  # concurrent ingestion of the same bytes won the race
            existing = store.one("SELECT id, component_count FROM sbom_documents WHERE sha256=?", (sha,))
            return IngestResult("duplicate", sha, existing["id"], existing["component_count"])
        sbom_id = row[0]
        for ref, c in parsed.components.items():
            d = depths.get(ref)
            store.execute(
                "INSERT INTO components(sbom_id, bom_ref, name, version, purl, identity_key, ecosystem, cpes, is_direct, depth) "
                "VALUES (?,?,?,?,?,?,?,?,?,?)",
                (sbom_id, ref, c.name, c.version, c.purl, c.identity_key, c.ecosystem, dumps(c.cpes),
                 -1 if d is None else int(d == 1), d))
        for p, ch in parsed.edges:
            store.execute("INSERT INTO dependencies(sbom_id, parent_ref, child_ref) VALUES (?,?,?) ON CONFLICT DO NOTHING",
                          (sbom_id, p, ch))
        store.audit(actor, "sbom.ingest", sha, status, {"components": len(parsed.components), "image_digest": digest},
                    correlation_id)
    return IngestResult(status, sha, sbom_id, len(parsed.components), diagnostics)


def _reject(store, sha, diags, actor, correlation_id):
    with store.tx():
        store.execute("INSERT INTO validation_failures(sha256, received_at, format_guess, errors) VALUES (?,?,?,?) "
                      "ON CONFLICT(sha256) DO NOTHING", (sha, iso(), None, dumps(diags)))
        store.audit(actor, "sbom.reject", sha, "rejected", {"errors": len(diags)}, correlation_id)
    return IngestResult("rejected", sha, diagnostics=diags)
