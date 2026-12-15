"""Offline Graph Interoperability (Cypher / GraphML / JSON-LD Export & Import — Zero Drivers).

Provides IP-safe, Zero-Docker offline graph bridges without any runtime Neo4j driver:
  - Export: `mories-lite export-graph --format cypher|graphml|jsonld --out <file>`
    * Whitelisted labels/edge types (`MoriesItem`, `SUPERSEDES`, `CONTRADICTS`) + strict Cypher escaping.
    * Fail-closed on `crypto_enabled=True` unless `allow_plaintext_export=True`.
    * Never exports `purged`, `revoked`, or `agent_private` records.
  - Import: `parse_graph_file()` reads offline JSON (`{nodes, edges}` or Neo4j APOC JSONL)
    and XML GraphML (with DTD/XXE rejection and size caps) into `ParsedRecord` objects.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import stat
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
import xml.etree.ElementTree as ET
from xml.parsers import expat as _expat

from .importers import (
    MAX_CHUNK_CHARS,
    ParsedRecord,
    ParsedWikiBundle,
    _normalize_valid_time,
)
from .projects import _reject_symlinks_in_path
from .store import (
    ALLOWED_MEMORY_KINDS,
    MoriesPersonalLiteEngine,
    PersonalLiteValidationError,
    _validate_namespace,
)

SUPPORTED_GRAPH_EXPORT_FORMATS: frozenset[str] = frozenset({"cypher", "graphml", "jsonld"})
MAX_GRAPH_IMPORT_BYTES = 25 * 1024 * 1024
MAX_GRAPH_IMPORT_NODES = 10_000
MAX_GRAPH_IMPORT_EDGES = 20_000
_CTRL_STRIP_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_XML10_ILLEGAL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f\ud800-\udfff\ufffe\uffff]")
_XML_DOCTYPE_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)


def _xml10_clean(value: Any) -> str:
    return _XML10_ILLEGAL_RE.sub("", str(value if value is not None else ""))


def _parse_xml_no_dtd(raw_bytes: bytes) -> ET.Element:
    """Parse XML strictly forbidding DOCTYPE, ENTITY, NOTATION, and external refs across all encodings (UTF-8/16/32)."""
    if _XML_DOCTYPE_RE.search(raw_bytes):
        raise PersonalLiteValidationError("Refusing GraphML XML containing DOCTYPE/ENTITY declarations (XXE guard)")
    ep = _expat.ParserCreate()

    def _forbid(*_args: Any, **_kwargs: Any) -> Any:
        raise PersonalLiteValidationError(
            "Refusing GraphML XML containing DOCTYPE/ENTITY/external declarations (XXE guard)"
        )

    ep.StartDoctypeDeclHandler = _forbid
    ep.EntityDeclHandler = _forbid
    ep.UnparsedEntityDeclHandler = _forbid
    ep.NotationDeclHandler = _forbid
    ep.ExternalEntityRefHandler = _forbid
    try:
        ep.Parse(raw_bytes, True)
    except PersonalLiteValidationError:
        raise
    except _expat.ExpatError as exc:
        raise PersonalLiteValidationError(f"Invalid GraphML XML: {exc}") from exc
    try:
        return ET.fromstring(raw_bytes)
    except ET.ParseError as exc:
        raise PersonalLiteValidationError(f"Invalid GraphML XML: {exc}") from exc


def _cypher_quote(value: Any) -> str:
    """Strictly escape and single-quote a string literal for Cypher (zero injection surface)."""
    s = _CTRL_STRIP_RE.sub("", str(value if value is not None else ""))
    s = (
        s.replace("\\", "\\\\")
        .replace("'", "\\'")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )
    return f"'{s}'"


def _atomic_write_text(path: Path, text: str) -> None:
    _reject_symlinks_in_path(path, label="export output path")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".mories_graph_", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _collect_exportable_graph(
    engine: MoriesPersonalLiteEngine,
    *,
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    include_superseded: bool = True,
    allow_plaintext_export: bool = False,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    ns = _validate_namespace(namespace)
    if engine.crypto_enabled and not allow_plaintext_export:
        raise PersonalLiteValidationError(
            "Refusing plaintext graph export from crypto_enabled=True database "
            "(pass allow_plaintext_export=True / --allow-plaintext-export to override)"
        )
    conn = engine._require_conn()
    with engine._lock:
        raw_items = engine._fetch_visible_items_locked(
            conn, ns, viewer_agent_id=viewer_agent_id, include_all_visibilities=False
        )
        raw_rels = engine._active_relations_snapshot(conn, ns)

    # Strictly export shared_local active records (never private drafts)
    shared_items = [it for it in raw_items if str(it.get("visibility") or "shared_local") == "shared_local"]
    shared_ids = {str(it["item_id"]) for it in shared_items}
    shared_rels = [
        dict(r)
        for r in raw_rels
        if str(r["source_id"]) in shared_ids
        and str(r["target_id"]) in shared_ids
        and str(r.get("rel_type") or "") in ("SUPERSEDES", "CONTRADICTS", "RELATED_TO")
    ]
    if not include_superseded:
        sup_targets = {str(r["target_id"]) for r in shared_rels if r["rel_type"] == "SUPERSEDES"}
        shared_items = [it for it in shared_items if str(it["item_id"]) not in sup_targets]
        keep_ids = {str(it["item_id"]) for it in shared_items}
        shared_rels = [
            r for r in shared_rels if str(r["source_id"]) in keep_ids and str(r["target_id"]) in keep_ids
        ]
    return shared_items, shared_rels


def render_graph_cypher(
    items: Sequence[Mapping[str, Any]],
    relations: Sequence[Mapping[str, Any]],
    *,
    namespace: str = "default",
) -> str:
    """Render deterministic idempotent Cypher script compatible with Neo4j Desktop/Aura/cypher-shell."""
    ns = _validate_namespace(namespace)
    ts = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
    lines: List[str] = [
        f"// Mories Lite Offline Graph Export (format=cypher, namespace={ns}, generated_at={ts})",
        "CREATE CONSTRAINT mories_item_id IF NOT EXISTS FOR (n:MoriesItem) REQUIRE n.item_id IS UNIQUE;",
    ]
    for it in items:
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        doc_type = str(meta.get("doc_type") or "")
        tags_list = [str(t) for t in (meta.get("tags") or [])[:20]] if isinstance(meta.get("tags"), list) else []
        props_parts = [
            f"n.namespace = {_cypher_quote(it.get('namespace') or namespace)}",
            f"n.memory_kind = {_cypher_quote(it.get('memory_kind') or 'fact')}",
            f"n.content = {_cypher_quote(it.get('content') or '')}",
            f"n.content_sha256 = {_cypher_quote(it.get('content_sha256') or '')}",
            f"n.valid_time = {_cypher_quote(it.get('valid_time') or '')}",
            f"n.created_at = {_cypher_quote(it.get('created_at') or '')}",
            f"n.agent_id = {_cypher_quote(it.get('agent_id') or 'default')}",
        ]
        if doc_type:
            props_parts.append(f"n.doc_type = {_cypher_quote(doc_type)}")
        if tags_list:
            props_parts.append("n.tags = [" + ", ".join(_cypher_quote(t) for t in tags_list) + "]")
        props = ", ".join(props_parts)
        lines.append(f"MERGE (n:MoriesItem {{item_id: {_cypher_quote(it['item_id'])}}}) SET {props};")
    for rel in relations:
        rtype = str(rel.get("rel_type") or "")
        if rtype not in ("SUPERSEDES", "CONTRADICTS", "RELATED_TO"):
            continue
        lines.append(
            f"MATCH (a:MoriesItem {{item_id: {_cypher_quote(rel['source_id'])}}}), "
            f"(b:MoriesItem {{item_id: {_cypher_quote(rel['target_id'])}}}) "
            f"MERGE (a)-[r:{rtype}]->(b) "
            f"SET r.created_at = {_cypher_quote(rel.get('created_at') or '')};"
        )
    return "\n".join(lines) + "\n"


def render_graph_graphml(
    items: Sequence[Mapping[str, Any]],
    relations: Sequence[Mapping[str, Any]],
    *,
    namespace: str = "default",
) -> str:
    """Render standard XML GraphML (compatible with Gephi, yEd, NetworkX, Neo4j APOC)."""
    ns = _validate_namespace(namespace)
    root = ET.Element(
        "graphml",
        attrib={"xmlns": "http://graphml.graphdrawing.org/xmlns"},
    )
    for kid, kfor, kname in (
        ("d_kind", "node", "memory_kind"),
        ("d_content", "node", "content"),
        ("d_vt", "node", "valid_time"),
        ("d_sha", "node", "content_sha256"),
        ("d_doctype", "node", "doc_type"),
        ("d_tags", "node", "tags"),
        ("d_rel", "edge", "rel_type"),
    ):
        ET.SubElement(
            root,
            "key",
            attrib={"id": kid, "for": kfor, "attr.name": kname, "attr.type": "string"},
        )
    graph = ET.SubElement(
        root,
        "graph",
        attrib={"id": _xml10_clean(f"mories_lite_{ns}"), "edgedefault": "directed"},
    )
    for it in items:
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        doc_type = str(meta.get("doc_type") or "")
        tags_str = ",".join(str(t) for t in (meta.get("tags") or [])[:20]) if isinstance(meta.get("tags"), list) else ""
        node = ET.SubElement(graph, "node", attrib={"id": _xml10_clean(it["item_id"])})
        for kid, val in (
            ("d_kind", _xml10_clean(it.get("memory_kind") or "fact")),
            ("d_content", _xml10_clean(it.get("content") or "")),
            ("d_vt", _xml10_clean(it.get("valid_time") or "")),
            ("d_sha", _xml10_clean(it.get("content_sha256") or "")),
            ("d_doctype", _xml10_clean(doc_type)),
            ("d_tags", _xml10_clean(tags_str)),
        ):
            if val or kid in ("d_kind", "d_content", "d_vt", "d_sha"):
                d = ET.SubElement(node, "data", attrib={"key": kid})
                d.text = val
    for idx, rel in enumerate(relations):
        rtype = str(rel.get("rel_type") or "")
        if rtype not in ("SUPERSEDES", "CONTRADICTS", "RELATED_TO"):
            continue
        edge = ET.SubElement(
            graph,
            "edge",
            attrib={
                "id": f"e{idx}",
                "source": _xml10_clean(rel["source_id"]),
                "target": _xml10_clean(rel["target_id"]),
            },
        )
        d = ET.SubElement(edge, "data", attrib={"key": "d_rel"})
        d.text = rtype
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def render_graph_jsonld(
    items: Sequence[Mapping[str, Any]],
    relations: Sequence[Mapping[str, Any]],
    *,
    namespace: str = "default",
) -> str:
    """Render deterministic JSON-LD graph representation."""
    by_src: Dict[str, Dict[str, List[str]]] = {}
    for rel in relations:
        rtype = str(rel.get("rel_type") or "")
        if rtype not in ("SUPERSEDES", "CONTRADICTS", "RELATED_TO"):
            continue
        by_src.setdefault(str(rel["source_id"]), {}).setdefault(rtype.lower(), []).append(
            f"urn:mories:item:{rel['target_id']}"
        )
    graph_nodes: List[Dict[str, Any]] = []
    for it in items:
        iid = str(it["item_id"])
        meta = it.get("metadata") if isinstance(it.get("metadata"), Mapping) else {}
        node: Dict[str, Any] = {
            "@id": f"urn:mories:item:{iid}",
            "@type": "MoriesItem",
            "item_id": iid,
            "namespace": str(it.get("namespace") or namespace),
            "memory_kind": str(it.get("memory_kind") or "fact"),
            "content": str(it.get("content") or ""),
            "content_sha256": str(it.get("content_sha256") or ""),
            "valid_time": str(it.get("valid_time") or ""),
        }
        if isinstance(meta.get("doc_type"), str) and meta.get("doc_type"):
            node["doc_type"] = meta["doc_type"]
        if isinstance(meta.get("tags"), list) and meta.get("tags"):
            node["tags"] = [str(t) for t in meta["tags"][:20]]
        rels = by_src.get(iid) or {}
        if rels.get("supersedes"):
            node["supersedes"] = rels["supersedes"]
        if rels.get("contradicts"):
            node["contradicts"] = rels["contradicts"]
        if rels.get("related_to"):
            node["related_to"] = rels["related_to"]
        graph_nodes.append(node)
    payload = {
        "@context": {
            "MoriesItem": "https://mories.dev/vocab#MoriesItem",
            "item_id": "https://mories.dev/vocab#itemId",
            "namespace": "https://mories.dev/vocab#namespace",
            "memory_kind": "https://mories.dev/vocab#memoryKind",
            "content": "https://schema.org/text",
            "content_sha256": "https://mories.dev/vocab#contentSha256",
            "valid_time": "https://schema.org/dateModified",
            "doc_type": "https://mories.dev/vocab#docType",
            "tags": "https://schema.org/keywords",
            "supersedes": {"@id": "https://mories.dev/vocab#supersedes", "@type": "@id"},
            "contradicts": {"@id": "https://mories.dev/vocab#contradicts", "@type": "@id"},
            "related_to": {"@id": "https://mories.dev/vocab#relatedTo", "@type": "@id"},
        },
        "@graph": graph_nodes,
    }
    return json.dumps(payload, ensure_ascii=False, indent=2, sort_keys=True) + "\n"


def export_graph_to_file(
    engine: MoriesPersonalLiteEngine,
    out_path: str | Path,
    *,
    fmt: str = "cypher",
    namespace: str = "default",
    viewer_agent_id: Optional[str] = None,
    include_superseded: bool = True,
    allow_plaintext_export: bool = False,
) -> Dict[str, Any]:
    """Export Mories Lite bi-temporal graph offline to Cypher, GraphML, or JSON-LD."""
    fmt_low = str(fmt or "cypher").strip().lower()
    if fmt_low not in SUPPORTED_GRAPH_EXPORT_FORMATS:
        raise PersonalLiteValidationError(
            f"Unsupported graph format {fmt!r}; expected {sorted(SUPPORTED_GRAPH_EXPORT_FORMATS)}"
        )
    items, rels = _collect_exportable_graph(
        engine,
        namespace=namespace,
        viewer_agent_id=viewer_agent_id,
        include_superseded=include_superseded,
        allow_plaintext_export=allow_plaintext_export,
    )
    if fmt_low == "cypher":
        rendered = render_graph_cypher(items, rels, namespace=namespace)
    elif fmt_low == "graphml":
        rendered = render_graph_graphml(items, rels, namespace=namespace)
    else:
        rendered = render_graph_jsonld(items, rels, namespace=namespace)
    target = Path(out_path).expanduser()
    _atomic_write_text(target, rendered)
    return {
        "ok": True,
        "format": fmt_low,
        "out_path": str(target.resolve()),
        "namespace": namespace,
        "nodes_exported": len(items),
        "edges_exported": len(rels),
        "bytes_written": len(rendered.encode("utf-8")),
    }


def _safe_read_graph_bytes(path: Path) -> bytes:
    _reject_symlinks_in_path(path, label="graph import path")
    open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(str(path), open_flags)
    except FileNotFoundError:
        raise PersonalLiteValidationError(f"Graph import file not found: {path}") from None
    except OSError as exc:
        raise PersonalLiteValidationError(f"Refusing to open graph import file {path}: {exc}") from exc
    fd_owned = True
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PersonalLiteValidationError(f"Graph import path must be a regular file: {path}")
        if st.st_size > MAX_GRAPH_IMPORT_BYTES:
            raise PersonalLiteValidationError(
                f"Graph import file exceeds {MAX_GRAPH_IMPORT_BYTES} bytes: {path}"
            )
        fd_owned = False
        with os.fdopen(fd, "rb") as fh:
            raw = fh.read(MAX_GRAPH_IMPORT_BYTES + 1)
        if len(raw) > MAX_GRAPH_IMPORT_BYTES:
            raise PersonalLiteValidationError(
                f"Graph import file exceeds {MAX_GRAPH_IMPORT_BYTES} bytes: {path}"
            )
        return raw
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass


def parse_graph_file(
    in_path: str | Path,
    *,
    default_kind: str = "fact",
) -> ParsedWikiBundle:
    """Parse an offline Neo4j/Graphiti/GraphML dump into `ParsedWikiBundle` (zero runtime drivers).

    Supports:
      1. Standard JSON object `{"nodes": [...], "edges"|"relationships": [...]}`
      2. Neo4j `apoc.export.json.all` JSONL (`{"type": "node", ...}` / `{"type": "relationship", ...}`)
      3. XML GraphML (`.graphml` / `.xml`, strictly rejecting DTD/XXE declarations)
    """
    p = Path(in_path).expanduser()
    raw_bytes = _safe_read_graph_bytes(p)
    bundle = ParsedWikiBundle(source_root=str(p.resolve()), profile="graph-import", files_scanned=1)
    fname = p.name

    nodes_raw: List[Dict[str, Any]] = []
    edges_raw: List[Dict[str, Any]] = []

    if p.suffix.lower() in (".graphml", ".xml") or raw_bytes.lstrip().startswith((b"<", b"\xff\xfe<\x00", b"\xfe\xff\x00<", b"\xef\xbb\xbf<")):
        root = _parse_xml_no_dtd(raw_bytes)
        ns_prefix = ""
        if root.tag.startswith("{"):
            ns_prefix = root.tag[: root.tag.index("}") + 1]
        key_names: Dict[str, str] = {}
        for k_el in root.findall(f".//{ns_prefix}key"):
            kid = k_el.attrib.get("id")
            kname = k_el.attrib.get("attr.name") or kid
            if kid and kname:
                key_names[kid] = kname
        for n_el in root.findall(f".//{ns_prefix}node")[:MAX_GRAPH_IMPORT_NODES]:
            nid = str(n_el.attrib.get("id") or "").strip()
            props: Dict[str, Any] = {}
            for d_el in n_el.findall(f"{ns_prefix}data"):
                kname = key_names.get(d_el.attrib.get("key", ""), d_el.attrib.get("key", ""))
                if kname:
                    props[kname] = (d_el.text or "").strip()
            nodes_raw.append({"id": nid, "properties": props})
        for e_el in root.findall(f".//{ns_prefix}edge")[:MAX_GRAPH_IMPORT_EDGES]:
            props = {}
            for d_el in e_el.findall(f"{ns_prefix}data"):
                kname = key_names.get(d_el.attrib.get("key", ""), d_el.attrib.get("key", ""))
                if kname:
                    props[kname] = (d_el.text or "").strip()
            edges_raw.append({
                "source": str(e_el.attrib.get("source") or "").strip(),
                "target": str(e_el.attrib.get("target") or "").strip(),
                "type": str(props.get("rel_type") or props.get("type") or props.get("label") or "RELATED_TO").strip(),
            })
    else:
        text = raw_bytes.decode("utf-8", errors="replace").strip()
        if not text:
            raise PersonalLiteValidationError(f"Empty graph import file: {p}")
        if text.startswith("{") and "\n" in text:
            # Try single JSON object first; fallback to APOC JSONL
            try:
                parsed_obj = json.loads(text)
            except json.JSONDecodeError:
                parsed_obj = None
        else:
            try:
                parsed_obj = json.loads(text)
            except json.JSONDecodeError as exc:
                raise PersonalLiteValidationError(f"Invalid JSON in graph import file: {exc}") from exc

        if isinstance(parsed_obj, Mapping):
            raw_n = parsed_obj.get("nodes") or []
            raw_e = parsed_obj.get("edges") or parsed_obj.get("relationships") or []
            if isinstance(raw_n, list):
                nodes_raw = [dict(x) for x in raw_n[:MAX_GRAPH_IMPORT_NODES] if isinstance(x, Mapping)]
            if isinstance(raw_e, list):
                edges_raw = [dict(x) for x in raw_e[:MAX_GRAPH_IMPORT_EDGES] if isinstance(x, Mapping)]
        else:
            # Neo4j APOC JSONL stream
            for lineno, line in enumerate(text.splitlines(), 1):
                s = line.strip()
                if not s:
                    continue
                try:
                    obj = json.loads(s)
                except json.JSONDecodeError as exc:
                    raise PersonalLiteValidationError(
                        f"Invalid JSONL at line {lineno} in {p}: {exc}"
                    ) from exc
                if not isinstance(obj, Mapping):
                    continue
                t = str(obj.get("type") or "").strip().lower()
                if t == "node" and len(nodes_raw) < MAX_GRAPH_IMPORT_NODES:
                    nodes_raw.append(dict(obj))
                elif t == "relationship" and len(edges_raw) < MAX_GRAPH_IMPORT_EDGES:
                    start = obj.get("start")
                    end = obj.get("end")
                    src_id = str(start.get("id") if isinstance(start, Mapping) else obj.get("source") or "").strip()
                    tgt_id = str(end.get("id") if isinstance(end, Mapping) else obj.get("target") or "").strip()
                    edges_raw.append({
                        "source": src_id,
                        "target": tgt_id,
                        "type": str(obj.get("label") or obj.get("rel_type") or "RELATED_TO").strip(),
                    })

    # Index edges by source id
    sup_by_src: Dict[str, List[str]] = {}
    con_by_src: Dict[str, List[str]] = {}
    rel_by_src: Dict[str, List[str]] = {}
    other_rels_by_src: Dict[str, List[Dict[str, str]]] = {}
    for e in edges_raw:
        src = str(e.get("source") or e.get("source_id") or "").strip().lower()
        tgt = str(e.get("target") or e.get("target_id") or "").strip().lower()
        rtype = str(e.get("type") or e.get("rel_type") or e.get("label") or "RELATED_TO").strip().upper()
        if not src or not tgt or src == tgt:
            continue
        if rtype == "SUPERSEDES":
            sup_by_src.setdefault(src, []).append(tgt)
        elif rtype == "CONTRADICTS":
            con_by_src.setdefault(src, []).append(tgt)
        elif rtype == "RELATED_TO":
            rel_by_src.setdefault(src, []).append(tgt)
        else:
            rels_list = other_rels_by_src.setdefault(src, [])
            if len(rels_list) < 16:
                rels_list.append({"type": rtype[:48], "target": tgt[:128]})

    for idx, n in enumerate(nodes_raw):
        props = dict(n.get("properties") or {}) if isinstance(n.get("properties"), Mapping) else dict(n)
        nid = str(n.get("id") or props.get("item_id") or props.get("id") or f"node-{idx}").strip()
        nid_key = nid.lower()
        content = str(
            props.get("content")
            or props.get("text")
            or props.get("fact")
            or props.get("summary")
            or props.get("description")
            or props.get("name")
            or ""
        ).strip()
        if not content:
            continue
        title = str(props.get("title") or props.get("name") or "").strip()
        if title and title.lower() not in content.lower():
            content = f"[{title}] {content}"
        content = content[:MAX_CHUNK_CHARS]

        raw_kind = str(props.get("memory_kind") or props.get("kind") or "").strip().lower()
        labels = n.get("labels") if isinstance(n.get("labels"), list) else []
        labels_low = {str(lb).lower() for lb in labels}
        if raw_kind in ALLOWED_MEMORY_KINDS:
            kind = raw_kind
        elif "decision" in labels_low:
            kind = "decision"
        elif "experience" in labels_low or "episode" in labels_low:
            kind = "experience"
        else:
            kind = default_kind if default_kind in ALLOWED_MEMORY_KINDS else "fact"

        vt = _normalize_valid_time(props.get("valid_time") or props.get("created_at") or props.get("date"))
        meta: Dict[str, Any] = {"source_file": fname, "imported_node_id": nid}
        if str(props.get("doc_type") or "").strip():
            meta["doc_type"] = str(props["doc_type"]).strip().lower()[:32]
        raw_tags = props.get("tags")
        if isinstance(raw_tags, list) and raw_tags:
            meta["tags"] = [str(t).strip()[:48] for t in raw_tags[:20] if str(t).strip()]
        elif isinstance(raw_tags, str) and raw_tags.strip():
            meta["tags"] = [t.strip()[:48] for t in raw_tags.split(",") if t.strip()][:20]
        if labels:
            meta["labels"] = [str(lb)[:48] for lb in labels[:8]]
        if nid_key in other_rels_by_src:
            meta["imported_relations"] = other_rels_by_src[nid_key]

        bundle.records.append(
            ParsedRecord(
                source_file=f"{fname}#{nid}",
                source_keys=[nid_key],
                chunk_index=0,
                content=content,
                memory_kind=kind,
                valid_time=vt,
                subject_id=str(props.get("subject_id") or "").strip() or None,
                supersedes_refs=list(dict.fromkeys(sup_by_src.get(nid_key, []))),
                contradicts_refs=list(dict.fromkeys(con_by_src.get(nid_key, []))),
                related_refs=list(dict.fromkeys(rel_by_src.get(nid_key, []))),
                metadata=meta,
            )
        )
    return bundle
