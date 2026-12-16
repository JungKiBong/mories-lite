# Changelog

All notable changes to **Mories Lite** (`Apache-2.0`) are documented in this file.

## [0.9.4] - 2026-12-16
### Real-World Bug Fixes (Windows CP949, Cross-Root Dedup, Free-Text `supersedes`, Large-Vault Audit)
- **Windows CP949 console crash fix (`cli.py`, `hook_waiter.py`)**: Reconfigures non-UTF-8 stdio streams to UTF-8 on entry and wraps all CLI JSON/text output in `_emit_json` / `_safe_print_text` with lossless `ensure_ascii=True` / `errors="replace"` fallbacks so Unicode/emoji output never crashes with `UnicodeEncodeError` after DB writes succeed.
- **Cross-root `--from-wiki` duplicate prevention (`pipeline.py`, `cli.py`)**: Added content-hash deduplication (`--dedup-mode content|warn|path`, default `content`) across different import roots (`/vault` vs `/vault/sub`), reusing existing active `item_id`s, reporting `items_deduped_by_content` and `duplicate_warnings`, and previewing `planned_dedup_skips` in `--dry-run`.
- **Free-text `supersedes` resolution & honest `--dry-run` parity (`pipeline.py`)**: Added deterministic 3-tier reference resolution (exact key → NFKC normalized slug with parenthetical stripping → unique unambiguous substring) across both the current bundle and existing active DB items; `--dry-run` runs the exact same resolver and reports `planned_relations` (resolvable), `declared_relations`, `planned_unresolved_relations`, and `unresolved_refs`.
- **Large-vault conflict audit (`dream_audit.py`, `pipeline.py`, `cli.py`)**: Raised default audit bounds from `max_items=2,000` / `max_pairs=25,000` to `max_items=10,000` / `max_pairs=100,000` with explicit `--max-items` / `--max-pairs` (`0 = unlimited`), added `total_candidates`, and replaced coarse polarity buckets with subject-keyed opposite-polarity bucketing so 4,000+ item wikis audit cleanly without truncation.

## [0.9.3] - 2026-12-16
### Bug Fixes & Hardening
- **UTF-8 BOM (`\ufeff`) & trailing-space frontmatter fix (`importers.py`)**: Decoded local Markdown files with `utf-8-sig`, stripped leading `\ufeff` in `parse_yaml_frontmatter` and `body_start_line` computation, and permitted trailing spaces after `---` fences so Windows/Obsidian/Notion BOM exports parse YAML frontmatter and H1 headings cleanly.
- **Single-file import parity guards (`importers.py`)**: Enforced dotfile, sensitive ancestor directory (`secrets/`, `credentials/`, `.ssh/`, etc.), and allowed-extension checks in single-file mode to match directory-walk security.
- **Full multiline PEM & token redaction (`store.py`)**: Expanded `_SENSITIVE_VALUE_RE` to cover complete multiline PEM private key bodies plus `pypi-`, `github_pat_`, `glpat-`, `hf_`, and `sk_live_`/`sk_test_` tokens.

## [0.9.2] - 2026-12-16
### Security & Reliability Hardening (Full-Codebase Audit)
- **`[CRITICAL]` HMAC owner binding (`hooks.py`)**: Enforced `canonical_obj["owner"] = owner` *after* copying v1.3+ payload fields and rejected any payload containing an embedded `"owner"` key during `_verify_rows`, closing cross-tenant HMAC forgery.
- **`[CRITICAL]` Scoped MCP `wiki_export` & managed cleanup (`mcp_server.py`, `wiki_export.py`)**: Confined MCP `mories_lite_index(action="wiki_export")` strictly under `MORIES_LITE_WIKI_EXPORT_ROOT` (default `<lite_home>/wiki_exports`) and restricted orphan `topics/*.md` deletion strictly to directories carrying a `.mories-wiki-managed` marker.
- **`[HIGH]` SQLite `hook_waiter` Fail-Closed (`hook_waiter.py`)**: Fail-Closed (`HookFatalError`, exit 3) on corrupted JSON, missing/invalid `event_mac`, `"owner"` spoof key, or `hook_id`/`project` mismatch in SQLite mode (both normal and tail-probe queries); added `2 MiB` HTTP read caps, ancestor symlink checks on cursor files, and `flock`-guarded monotonic auto-mode cursor writes.
- **`[HIGH]` Reference-counted MCP engine pool (`mcp_server.py`)**: Replaced bare LRU eviction with `_borrow_engine()` refcounting so concurrent requests across `> 4` projects never close an in-use SQLite engine.
- **`[HIGH]` Honest GDPR WAL truncate reporting (`store.py`, `lifecycle.py`)**: Checked actual `(busy, log, checkpointed)` tuple from `PRAGMA wal_checkpoint(TRUNCATE)` with brief retries instead of hardcoding `wal_truncated=True`.
- **`[HIGH]` GDPR `subject_id` scrubbing on Knowledge Packs (`pack.py`, `migration.py`)**: Stripped `subject_id` on pack export and forced `subject_id=None` on external pack imports/merges; URL-encoded and validated `full_id` in `migrate_bundle_to_full`.
- **`[HIGH]` Korean/CJK BM25 recall & C3 gate fixes (`store.py`, `c3_gate.py`)**: Bypassed `unicode61`-only FTS5 fast-path for CJK/Hangul queries so Korean Josa/compound nouns always hit bilingual BM25; refined Positive-Intent Guard to allow benign queries (`"python try except"`, `"skip list"`, `"setup without docker"`, `"화재 피해 규모"`) while catching curly-apostrophe `"don’t"`, `"instead of"`, `"빼고"`; added transitive multi-hop `SUPERSEDES` BFS hydration, deduplication, and hydrated `CONFLICT_HOLD` propagation.
- **`[HIGH]` Scoped handoff ACK & bounded 0-LLM audit (`store.py`, `dream_audit.py`)**: Applied `from_agent`/`conversation_id` filters to `poll_handoffs(ack_up_to_seq=...)`; replaced unbounded `O(N^2)` audit loop with inverted bucket indexing and `max_items`/`max_pairs` caps (`audit_truncated` flag); fixed `localhost:8080`/`127.0.0.1:8080` port detection and string `labels` anchor checks.
- **`[MEDIUM]` Defense-in-depth fixes**: Encrypted `working_state.topic` in crypto mode; checked item visibility before returning `state="purged"` in `get_item()`; moved `remember()` `request_id` idempotency check inside `BEGIN IMMEDIATE`; switched `hooks.py` writes to `BEGIN IMMEDIATE` + `0700`/`0600` permissions; enforced `use_safetensors=True` by default for local HF models + ancestor symlink validation; added `model_name`/`pair_order`/`alpha` validation in `conformal.py`; scoped `mories-lite serve` `MORIES_LITE_CRYPTO` to explicit `--crypto`; added legacy `mories_lite.db` support in `web_ui.py`; added `flock` to `projects.py` bindings; pruned `secrets/` dirs and allowed 0-indented YAML lists in `importers.py`; surfaced `audit_skipped_encrypted` in `render_pre_compact`.

### Documentation
- Refactored `README.md` and `README_KO.md` with 1:1 symmetry, above-the-fold 30-second Quickstart, honest positioning comparison table, collapsible benchmark details, `Explicit Non-Goals`, and dedicated `CHANGELOG.md`.

## [0.9.1] - 2026-12-16
- Added read-only **Migrate Docs / Vault** tab (`Obsidian` / `LLM-Wiki` / `R&D` / `CLAUDE.md` / `Neo4j`) to `mories-lite ui` with client-side `webkitdirectory` folder preview (0 bytes uploaded, 5,000-file sampling cap, auto-profile detection) and live Chromium Playwright E2E verification.

## [0.9.0] - 2026-12-16
- Added `mories.knowledge_pack.v1` standard and `mories-lite pack create | verify | install | list` CLI with safe-by-default exclusion of `working_state` and `experience` logs, opt-in handover/cherry-pick flags, pinned public-IP SSRF/DNS-rebinding protection, and read-only Visual Pack Composer in `mories-lite ui`.
- Upgraded bundled `skills/mories-lite/SKILL.md` with GitHub pack verification/install discipline and mandatory provenance citations.

## [0.8.0] - 2026-12-15
- Added read-only `.db` merging (`mories-lite merge-db`), `import --source-pack`, and pure-stdlib loopback-only read-only local Web Dashboard (`mories-lite ui`).

## [0.7.0] - 2026-12-15
- Upgraded default recall to bilingual EN/KO Okapi BM25 + canonical priority + 0-bit private-item FTS5 isolation.
- Added 0-LLM Obsidian / LLM-Wiki / R&D / `CLAUDE.md` migration pipeline, zero-frontmatter extraction (tables, LaTeX, units, figures, DOI/patents, line provenance), `RELATED_TO` 1–2 hop graph recall, and offline Neo4j/Cypher/GraphML/JSON-LD interop.

## [0.6.0] - 2026-12-15
- Added per-project isolated SQLite databases (`project init|bind|unbind`, `projects`, `promote`), 0-LLM lifecycle hooks (`prime`, `pre-compact`, `setup`, `compact`), 0-token pull hooks CLI (`hook`), and 1-command `migrate --from-project`.

## [0.5.0] - 2026-12-14
- Initial Apache-2.0 open-source release: Zero-Docker SQLite WAL + FTS5 store, Anti-Pink-Elephant guard, C3 bi-temporal pruning, Split-Conformal NLI certification, AES-256-GCM DEK crypto-shredding, 0-LLM self-audit, Markdown Wiki View, and 7-tool stdio FastMCP server.
