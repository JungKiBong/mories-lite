"""Mories Lite — Zero-Docker Certified Bi-Temporal Memory System of Record for AI Agents."""
from __future__ import annotations

from .c3_gate import apply_c3_search_gate, enforce_positive_intent_query
from .collab_conflict import (
    build_conflict_handoff_payload,
    detect_multi_agent_conflicts,
    normalize_agent_claim,
    resolve_multi_agent_conflicts,
)
from .conformal import (
    CALIBRATION_SCHEMA_VERSION,
    DEFAULT_CONFORMAL_MODEL,
    SplitConformalVerifier,
    load_calibration_file,
    save_calibration_file,
    split_conformal_quantile,
)
from .dream_audit import (
    audit_store_conflicts,
    detect_structural_conflict,
    extract_structured_specs,
)
from .graph_interop import (
    export_graph_to_file,
    parse_graph_file,
    render_graph_cypher,
    render_graph_graphml,
    render_graph_jsonld,
)
from .hooks import EventHookStore, evaluate_epoch_gate, validate_zero_pii_event
from .importers import ParsedRecord, ParsedWikiBundle, parse_wiki_source, parse_yaml_frontmatter
from .lifecycle import (
    compact_store,
    render_pre_compact,
    render_session_prime,
    render_setup_snippet,
    sanitize_untrusted_text,
)
from .local_ml import LocalEmbeddedConformalCertifier, LocalEmbeddedEmbedder
from .migration import (
    BUNDLE_SCHEMA_VERSION,
    export_bundle_to_file,
    import_bundle_into_lite,
    merge_lite_db,
    migrate_bundle_to_full,
    verify_bundle_integrity,
)
from .pack import (
    ALLOWED_ACCESS_MODES,
    PACK_SCHEMA_VERSION,
    PackCryptoError,
    PackSecurityError,
    create_knowledge_pack,
    generate_pack_keyfile,
    install_knowledge_pack,
    list_installed_packs,
    normalize_pack_url,
    validate_pack_manifest,
    verify_knowledge_pack,
)
from .pipeline import ingest_parsed_bundle, run_migration_pipeline
from .web_ui import (
    ALLOWED_UI_HOSTS,
    MoriesLiteUIServer,
    create_ui_server,
    get_source_document_chunks,
    render_item_html,
    render_source_html,
)
from .projects import (
    bind_directory,
    init_project,
    list_projects,
    load_bindings,
    lookup_bound_project,
    project_db_path,
    promote_item_to_personal,
    resolve_db_path,
    resolve_lite_home,
    set_project_read_only,
    unbind_directory,
    validate_project_slug,
)
from .store import (
    MoriesPersonalLiteEngine,
    PersonalLiteError,
    PersonalLiteKeyDestroyedError,
    PersonalLiteValidationError,
)
from .wiki_export import export_markdown_wiki

MoriesLiteStore = MoriesPersonalLiteEngine

__version__ = "0.9.5"

__all__ = [
    "ALLOWED_ACCESS_MODES",
    "ALLOWED_UI_HOSTS",
    "BUNDLE_SCHEMA_VERSION",
    "CALIBRATION_SCHEMA_VERSION",
    "DEFAULT_CONFORMAL_MODEL",
    "EventHookStore",
    "LocalEmbeddedConformalCertifier",
    "LocalEmbeddedEmbedder",
    "MoriesLiteStore",
    "MoriesLiteUIServer",
    "MoriesPersonalLiteEngine",
    "PACK_SCHEMA_VERSION",
    "PackCryptoError",
    "PackSecurityError",
    "ParsedRecord",
    "ParsedWikiBundle",
    "PersonalLiteError",
    "PersonalLiteKeyDestroyedError",
    "PersonalLiteValidationError",
    "SplitConformalVerifier",
    "__version__",
    "apply_c3_search_gate",
    "audit_store_conflicts",
    "bind_directory",
    "build_conflict_handoff_payload",
    "compact_store",
    "create_knowledge_pack",
    "create_ui_server",
    "detect_multi_agent_conflicts",
    "detect_structural_conflict",
    "enforce_positive_intent_query",
    "evaluate_epoch_gate",
    "export_bundle_to_file",
    "export_graph_to_file",
    "export_markdown_wiki",
    "extract_structured_specs",
    "generate_pack_keyfile",
    "get_source_document_chunks",
    "import_bundle_into_lite",
    "ingest_parsed_bundle",
    "init_project",
    "install_knowledge_pack",
    "list_installed_packs",
    "list_projects",
    "load_bindings",
    "load_calibration_file",
    "lookup_bound_project",
    "merge_lite_db",
    "migrate_bundle_to_full",
    "normalize_agent_claim",
    "normalize_pack_url",
    "parse_graph_file",
    "parse_wiki_source",
    "parse_yaml_frontmatter",
    "project_db_path",
    "promote_item_to_personal",
    "render_graph_cypher",
    "render_graph_graphml",
    "render_graph_jsonld",
    "render_item_html",
    "render_pre_compact",
    "render_session_prime",
    "render_setup_snippet",
    "render_source_html",
    "resolve_db_path",
    "resolve_lite_home",
    "resolve_multi_agent_conflicts",
    "run_migration_pipeline",
    "sanitize_untrusted_text",
    "save_calibration_file",
    "set_project_read_only",
    "split_conformal_quantile",
    "unbind_directory",
    "validate_pack_manifest",
    "validate_project_slug",
    "validate_zero_pii_event",
    "verify_bundle_integrity",
    "verify_knowledge_pack",
]
