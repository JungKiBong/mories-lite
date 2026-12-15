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
from .hooks import EventHookStore, evaluate_epoch_gate, validate_zero_pii_event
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
    migrate_bundle_to_full,
    verify_bundle_integrity,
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

__version__ = "0.6.1"

__all__ = [
    "BUNDLE_SCHEMA_VERSION",
    "CALIBRATION_SCHEMA_VERSION",
    "DEFAULT_CONFORMAL_MODEL",
    "EventHookStore",
    "LocalEmbeddedConformalCertifier",
    "LocalEmbeddedEmbedder",
    "MoriesLiteStore",
    "MoriesPersonalLiteEngine",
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
    "detect_multi_agent_conflicts",
    "detect_structural_conflict",
    "enforce_positive_intent_query",
    "evaluate_epoch_gate",
    "export_bundle_to_file",
    "export_markdown_wiki",
    "extract_structured_specs",
    "import_bundle_into_lite",
    "init_project",
    "list_projects",
    "load_bindings",
    "load_calibration_file",
    "lookup_bound_project",
    "migrate_bundle_to_full",
    "normalize_agent_claim",
    "project_db_path",
    "promote_item_to_personal",
    "render_pre_compact",
    "render_session_prime",
    "render_setup_snippet",
    "resolve_db_path",
    "resolve_lite_home",
    "resolve_multi_agent_conflicts",
    "sanitize_untrusted_text",
    "save_calibration_file",
    "split_conformal_quantile",
    "unbind_directory",
    "validate_project_slug",
    "validate_zero_pii_event",
    "verify_bundle_integrity",
]
