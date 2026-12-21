# Changelog

All notable changes to **Mories Lite** (`Apache-2.0`) are documented in this file.

## [0.10.4] - 2026-12-21
### Bugfix: Windows `AttributeError: module 'os' has no attribute 'fchmod'`
- **Guarded all `os.fchmod(fd, 0o600)` calls with `if hasattr(os, "fchmod"):`** across [store.py](src/mories_lite/store.py) (`_precreate_db_file_0600`), [sources.py](src/mories_lite/sources.py) (`_write_sources_unlocked`), and [sync.py](src/mories_lite/sync.py) (`_write_atomic_0600_json`), fixing immediate startup crashes on Windows Python where `os.fchmod` does not exist.
- **Permanent regression & static guard (`tests/test_ephemeral_and_fuzzy.py`)**: Simulates missing `os.fchmod` across `MoriesLiteStore`, `register_source`, and `_write_atomic_0600_json`, and statically verifies zero unguarded `os.fchmod(` calls anywhere in `src/mories_lite/*.py`.

## [0.10.3] - 2026-12-20
### Dual-Server Coexistence Routing, Repeated-Failure Anti-Mistake Loop & Non-Destructive Rule Hygiene
- **Local-First vs Full-First Coexistence Routing (`mcp_server.py`, `lifecycle.py`, `cli.py`, `SKILL.md`, `README*.md`, `docs/USER_GUIDE*.md`)**:
  - Embedded explicit coexistence rules in FastMCP `instructions` and `SKILL.md` when both Mories Lite (`mories_lite_*`) and Mories Full (`mories_*`) are active in the same session: Personal/local memory, Obsidian wikis, local Knowledge Packs, encrypted email vaults, and `capture_id` log captures → **Mories Lite (Local-First)**; Shared/team/project durable System-of-Record memory → **Mories Full (Full-First)**; never split writes across both.
  - Added read-only `detect_dual_mcp_coexistence()` to `mories-lite doctor` (inspects only server key names across `claude-code`, `cursor`, `codex`, `hermes`; non-symlink, zero secret/path exposure).
- **Anti-Mistake Repeated-Failure Highlighting & 3-Line Checkpoint (`ephemeral.py`, `lifecycle.py`)**:
  - `get_ephemeral_activity_summary()` now aggregates repeated non-zero failures (`pytest(exit=1,x2)`) and surfaces a `Repeated failures` hint inside `<untrusted_session_activity>` on `prime` and `pre-compact`.
  - `render_pre_compact()` now includes an explicit **3-line anti-mistake checkpoint** reminding agents to promote up to 3 reusable facts or error workarounds into `remember` / `working_state.discovered_rules` before compaction.
- **Non-Destructive Rule Bloat & Stale-Decision Hygiene (`dream_audit.py`, `lifecycle.py`)**:
  - Added read-only 0-LLM `hygiene` diagnostics to `audit_store_conflicts()` and `render_pre_compact()` reporting `active_decisions_count`, `decision_bloat_warning` (`> 25`), `stale_decisions_count` (`> 90` days), and non-destructive review advisories (never auto-deletes or mutates active memories).

## [0.10.2] - 2026-12-19
### Hermes Agent Setup (`mories-lite setup hermes`) & Apache-2.0 `NOTICE`
- **Hermes Agent MCP & Skill Setup (`lifecycle.py`, `cli.py`, `README*.md`)**:
  - Added `hermes` to `SUPPORTED_SETUP_CLIENTS` and `mories-lite setup hermes [--project <slug>]`, emitting a print-only `~/.hermes/config.yaml` `mcp_servers:` JSON + copy-pasteable `yaml_snippet` alongside the `~/.hermes/skills/mories-lite/SKILL.md` installation command (Zero-Docker / Zero-Qdrant memory backend for Hermes Agent).
- **License Hygiene & Documentation (`NOTICE`, `README*.md`)**:
  - Added standard Apache-2.0 `NOTICE` attribution file and updated README comparison tables with 5 differentiators, `PostToolUse` hooks, and v0.10.x CLI commands.

## [0.10.1] - 2026-12-19
### Retrieval, Storage & Usage Quality Hardening (Independent Quality Red-Team Audit)
- **Full `camelCase` / `PascalCase` / `snake_case` & Long-FQN Retrieval Parity (`store.py`, `corpus_rag.py`)**:
  - Fixed `_tokenize_bm25_memory()` lowercasing before `tokenize_corpus_text()`, added FTS5 camelCase token augmentation (`_fts5_augment_camel_tokens` + one-time `fts5_tokenizer_version='v2_camel'` rebuild on writable DBs + `_build_fts5_query`), and upgraded `_tokenize_simple()` (Stage-1 prefilter & lineage candidates) to split camelCase/`_` cleanly without emitting `'_'` junk tokens.
  - Widened `_ALNUM_TOKEN_RE` to 256 chars (capping emitted tokens at 64 chars) so 65+ char Java/Python FQNs (e.g., `com.example.security.web.authentication.UsernamePasswordValidator`) split cleanly into searchable leaf terms.
  - Preserved insertion (newest-first) order in `OkapiBM25Index.search(..., fuzzy=True)` and raised per-doc trigram limit from `1024` to `4096`.
  - Updated `detect_corpus_auto_lane()` to include `doc_type="report"` and CJK character-length routing (`median_chars >= 500`).
- **Bi-Temporal C3 Hydration Completeness (`store.py`)**:
  - Fixed `corpus` lane `c3_mode="prune_and_hydrate"` silently returning `[]` when a query matched only superseded items (now forwards `sup_witnesses` to `apply_c3_search_gate` when `ood_logit_floor is None` so active replacements hydrate cleanly).
  - Extended FTS5 fast-path `SUPERSEDES` peer hydration & internal C3 DAG traversal from 3 hops to **16 hops** (matching `c3_gate.py`) so >=4-hop update chains never surface stale intermediate versions.
  - Aligned empty-abstention `track3_c3` keys with `c3_gate.py` (`pruned_item_ids`, `hydrated_replacement_ids`) and made `MoriesLiteStore.recall(..., retrieval_lane="ephemeral")` fail closed with an explicit error directing callers to `search_ephemeral_captures()` / MCP / CLI.
- **Lossless Large-Log Capture, Focused Error Snippets & 2 MiB `PostToolUse` Hooks (`ephemeral.py`, `cli.py`)**:
  - Upgraded `chunk_ephemeral_text()` with dynamic target/max chunk scaling (up to `6,400`/`8,192` chars) so multi-MB dense or blank-line-rich logs fit inside 512 chunks without tail drop, full-text pytest/trace format detection, and timestamped/multi-language `_ERROR_LINE_RE` (`ERROR`/`FATAL`/`CRITICAL`, `*Error:`, `--- FAIL:`, `FAIL `, `error[E...]:`).
  - Added focused error/intent snippet windowing (`±3` context lines around hits with `... (N lines omitted) ...`) so multiple distinct failures fit cleanly inside 4 KB while full chunks remain 100% lossless in SQLite.
  - Raised `MAX_TRACK_EVENT_STDIN_BYTES` to `2 MiB`, added `is_error`/`isError` -> `exit_code=1`, added `&&`/`;`/pipe-to-`capture` and `uv run`/`poetry run` shell metadata parsing, and eliminated double JSON parsing in `cli.py`.
  - Indexed capture `title` alongside chunk content, allowed unscoped CLI captures (`session_id=''`) to be queried from the same agent's active `session_id` while preserving cross-session isolation, and returned `capture_status="not_found_or_expired"` on missing/expired `capture_id` (even when sidecar DB does not yet exist).
- **Session Priming Budget Balance & CLI `search` (`lifecycle.py`, `cli.py`, `mcp_server.py`)**:
  - Placed `[AUDIT ALERT]` immediately after `## Header` in `render_session_prime()`, added line-bounded sub-budgets balancing `Working State`, `Active Truth`, and `Personal Guardrails`, and counted `active_items_shown` strictly from actually emitted lines.
  - Added `mories-lite search <query>` CLI subcommand supporting both canonical memories (`--lane auto|memory|corpus`) and ephemeral captures (`--capture-id` / `--lane ephemeral`) with fail-closed crypto guards, and updated MCP `instructions` & `mories_lite_status(project=...)` source scoping.

## [0.10.0] - 2026-12-18
### Disposable Ephemeral Capture Offloading, Metadata-Only `PostToolUse` Hook & Code-Aware Fuzzy Recall
- **Disposable Ephemeral Sidecar (`ephemeral.py`, `cli.py`, `mcp_server.py`, `web_ui.py`)**:
  - Added `mories-lite capture --intent <query>` (`capture_output()`): pipes bulky stdout (pytest traces, build logs, JSON/CSV dumps, markdown) into an isolated disposable SQLite sidecar (`<lite_home>/ephemeral/<slug>.db`, `0700` dir, `0600` DB/`-wal`/`-shm`, `PRAGMA trusted_schema=OFF`, `mode=ro` + `query_only=ON` on reads) and returns compact `<untrusted_recalled_memory>` intent snippets + `capture_id` (90%+ context-window savings on bulky logs with zero RCE and zero pollution of main SoR DBs or Knowledge Packs; works even on `read_only=1` packs).
  - Re-query stored captures directly through the existing **7-tool MCP** surface via `mories_lite_search(query="...", capture_id="cap_...")` or `retrieval_lane="ephemeral"` (respecting `MORIES_LITE_ALLOWED_PROJECTS`, `MORIES_LITE_LOCK_PROJECT`, and strict `agent_id`/`session_id` isolation).
  - Pre-write deterministic redaction scrubs PEM keys, API/GitHub/AWS tokens, JWTs, DB/HTTPS URL credentials, RRNs, credit cards, JSON/config secret assignments (including quoted spaces), CLI secret flags, and `Bcc:` headers before touching disk.
  - **Fail-closed crypto guard**: Refuses plaintext ephemeral capture/event persistence on `crypto_enabled=True` DBs (including `MORIES_LITE_CRYPTO=1`, `lite_deks`, `require_kek`, or `ENC_V1:` rows) unless `--allow-plaintext-ephemeral` / `allow_plaintext_ephemeral=True` is explicitly passed.
  - Added live `ephemeral_telemetry` (`bytes_offloaded`, `bytes_returned`, `estimated_tokens_saved`, `savings_pct`, `active_captures`, `events_recorded`) to `mories-lite status`, `mories_lite_status`, and Web UI `/api/overview`, plus `mories-lite compact --purge-ephemeral` (works even on `read_only=1` main DBs).
- **Non-Blocking Metadata-Only `PostToolUse` Activity Tracking (`ephemeral.py`, `lifecycle.py`, `cli.py`)**:
  - Added `mories-lite track-event` (`record_passive_tool_event()`): fast zero-SQLite skip path for noisy read-only tools, 60-second edit coalescing, and strict metadata-only persistence (relative file paths, exit codes, git subcommands, test runner binary names, memory-write tool names — **never raw command arguments or raw stderr text**).
  - `mories-lite setup claude-code` now emits the non-blocking `PostToolUse` hook alongside `SessionStart` (`prime`) and `PreCompact` (`pre-compact`).
  - `render_session_prime` surfaces recent edits, failures, and live `capture_id`s inside a strictly separate `<untrusted_session_activity>` block (capped within `max_chars`, placed after `</untrusted_recalled_memory>`, with XML breakout neutralization and `viewer_agent_id` / `MORIES_LITE_AGENT_ID` scoping); `render_pre_compact` also includes `session_activity`.
- **Code Identifier Splitting & Scoped 3-Gram Fallback (`corpus_rag.py`, `store.py`, `mcp_server.py`)**:
  - Added always-on case-aware `camelCase` / `PascalCase` / `snake_case` sub-token indexing in `tokenize_corpus_text()` (skipping pure hex hashes >= 16 chars).
  - Added bounded deterministic ASCII 3-gram substring fallback (always active on `ephemeral` captures; opt-in via `fuzzy=True` on main `memory` / `corpus` lanes so default OOD precision and EN/KO BM25 accuracy remain 100% preserved).

## [0.9.9] - 2026-12-18
### Bugfix: Windows Python 3.13 MCP / Worker-Thread `numpy` Import Deadlock
- **Eliminated top-level `numpy` import in `corpus_rag.py`**: Removed module-level `import numpy as np` so BM25 tokenization and default `local_ml_mode="off"` search never load `numpy` C extensions at all.
- **Worker-thread C-extension import guard (`corpus_rag.py`, `store.py`)**: Added `_get_numpy_if_safe()` in `corpus_rag.rank_dense_vectors()` and matching worker-thread guard in `store._cosine_scores()` so calling dense cosine scoring from a background thread (`asyncio.to_thread` in MCP or `ThreadingHTTPServer` in Web UI) never triggers a first-time `import numpy` (falling back seamlessly to built-in pure-stdlib cosine scoring when `numpy` is not already loaded).
- **Main-thread pre-import in `mcp_server.py`**: Pre-imports pure-stdlib `corpus_rag` on module load and pre-imports `numpy` safely on the main thread before `mcp.run()` only when `MORIES_LITE_LOCAL_ML` (`auto`/`embedded`) or `MORIES_LITE_EMBEDDING_URL` is configured.
- **Regression test (`tests/test_mail_and_security.py`)**: Added isolated subprocess test verifying `corpus_rag` load, `asyncio.to_thread(store.recall, ...)`, and background-thread cosine scoring complete cleanly with `"numpy" not in sys.modules`.

## [0.9.8] - 2026-12-17
### Privacy-First 0-LLM Email Graph Pipeline, Cloud-LLM MCP Firewall, Fail-Closed KEK & Domain-Sharded Service Sample
- **Cloud-LLM MCP Firewall & Core Security Hardening (`mcp_server.py`, `web_ui.py`, `store.py`, `pack.py`, `projects.py`, `cli.py`)**:
  - Added `MORIES_LITE_ALLOWED_PROJECTS` comma-separated MCP project allowlist (enforced across `list_projects`, `switch_project`, per-call `project=...`, and embedded `web_ui.py`; rejects combining with `MORIES_LITE_DB_PATH` fail-closed; completely hides private/email vaults from cloud LLMs).
  - Added `MORIES_LITE_MCP_DISABLE_EXPORT=1` blocking both `mories_lite_export` and `wiki_export` over MCP.
  - Added `mories-lite kek-init --out <path>` (atomic `0o600` temp + `os.replace`), single-fd `O_NOFOLLOW`/`fstat(S_ISREG)` `MORIES_LITE_KEK_FILE` loader, and persisted `lite_meta.require_kek='1'` (plus `_db_has_kek_wrapped_deks` & `_unwrap_dek_bytes` fail-closed guards).
  - Hardened `pack create` to refuse `personal.db` / `mories_lite.db` / `store_role='personal'`, auto-exclude email/confidential/untrusted items and `thread:` `working_state`s, and fail closed on secrets/JWT/DB-URI/RRN/card/Bcc leaks in content or `working_state`. Hardened `promote_item_to_personal` to reject untrusted origins and strip `bcc_local_only`.
- **Storage-Agnostic 0-LLM Email Graph & Privacy Pipeline (`mail_pipeline.py`, `cli.py`, `examples/mail_adapter/`)**:
  - Added pure-stdlib 3-stage pipeline (`Source Adapter -> process_mail_batch(IR) -> MailSink(LiteMailSink / Full-ready IR)`) supporting `mories.mail_message.v1` JSONL `stdin` pipes (`--from-jsonl -`, zero disk temp files for encrypted corporate mail readers) plus hardened `.eml`, `.mbox`, and `Maildir` parsers (bounded depth/parts/bytes/messages, safe HTML→text stripping scripts & tracking pixels).
  - Includes JWZ/RFC 5256 threading, Korean+English quoted/forwarded body decomposition (delta-only storage), inverted-index 5-gram shingle containment matching for headerless forwards, 2-axis rule classification (`Scope x Intent`), RFC 8601 fail-closed `trust_tier` Anti-IPI/Anti-Spoofing gate (blocking untrusted `SUPERSEDES` and `working_state` poisoning), `Bcc` isolation (`bcc_local_only`), PII/secret redaction, opaque `subject_id` hashing, and 0-LLM `mories-lite mail-digest`.
- **Domain-Sharded Multi-Agent Service Sample & Docs (`examples/domain_service/`, `README*.md`, `docs/USER_GUIDE*.md`, `SKILL.md`)**:
  - Added runnable read-mostly domain-sharded service sample (`server.py` + 3 SHA-256-verified sample packs: `hr-policy`, `security-policy`, `approval-flow`), Personal vs Lite Service vs Mories Full enterprise guides, and updated `SKILL.md` with the email adapter & firewall protocol.

## [0.9.7] - 2026-12-17
### Bi-Temporal Knowledge Pack In-Place Upgrade (`--upgrade`), Revision History (`pack history`) & Rollback Backups
- **In-place bi-temporal pack upgrades (`pack.py`, `cli.py`)**:
  - Added `mories-lite pack install <source> --upgrade [--max-backups 5] [--force]` (`upgrade_knowledge_pack`): upgrades an installed knowledge pack in place inside a single DB — unchanged clauses stay untouched (0 writes), modified clauses link `new --SUPERSEDES--> old` (3-tier matching: exact `imported_from_lite_item_id`, `(source_file, heading)`, and `source_file`, safe under `v1 → v2 → v1` rollbacks via monotonic revision-scoped `request_id`), and abolished clauses are revoked cleanly (hidden from current recall while preserved for `as_of` point-in-time queries).
  - First-time `--upgrade` installs cleanly if the target DB does not yet exist; re-running on identical artifact SHA-256 is a zero-write no-op (`already_up_to_date: true`).
  - Safely unlocks & restores `read_only` in `finally:` for isolated `read_only` reference pack DBs while refusing to lock `personal.db` or writable non-isolated DBs and refusing to inject unrelated packs into an existing `read_only` DB.
  - Preserves logical `item_id=orig_id` inside SQLite `pack.db` builds (`_write_clean_sqlite_pack`) to match `json_bundle` format for Pass-A ID matching across pack versions.
- **Automatic SQLite online rollback snapshots & revision history (`pack.py`, `cli.py`)**:
  - Automatically captures a WAL-consistent single-file SQLite online backup (`0o600`, zero `-wal` dependency) under `~/.mories/lite/backups/<project>/` before mutating the target DB, pruning oldest copies beyond `--max-backups` (default 5).
  - Added `mories-lite pack history [--project <slug>] [--pack-name <name>]` (`get_pack_history`) reporting revision timelines from `lite_meta["pack_history:*"]` (storing only `backup_filename`, zero host paths) alongside available rollback backups.

## [0.9.6] - 2026-12-17
### Multi-Wiki Incremental Sync (Local · GitHub · S3/MinIO/R2), Zero-Write Watcher & Complete EN/KO User Guides
- **Multi-Wiki Source Registry & 3 Pure-Stdlib Adapters (`sources.py`, `pack.py`, `importers.py`)**:
  - Added 0-secret `~/.mories/lite/sources.json` registry (`0o600`, `flock`, atomic write, fail-closed `_SENSITIVE_VALUE_RE` + `userinfo@` checks) with `mories-lite source add|list|show|remove`.
  - **`LocalWikiAdapter`**: Non-symlink `os.scandir` walk with scan/depth/file caps (`is_complete` flag) and shared `is_safe_wiki_relpath` security filtering.
  - **`GitHubWikiAdapter` (`github://owner/repo[@ref][/subpath]`)**: Pure-stdlib REST API with `If-None-Match` (`304 Not Modified` = 0 rate-limit cost), monorepo subpath subtree SHA resolution, git symlink (`mode=120000`) skipping, `raw+json` `/git/blobs/{sha}` fetch, and `max_redirects=0` token leak protection.
  - **`S3WikiAdapter` (`s3://bucket[/prefix]`)**: Pure-stdlib AWS SigV4 (`boto3`-free, supports AWS S3, MinIO, Cloudflare R2, NCP, GCS S3-Interop, IPv6 `[::1]:9000`), path-style auto-detection, pre-parse UTF-16 & `<!DOCTYPE`/`<!ENTITY` XML bomb blocking, pagination loop breaker, `max_redirects=0` with `x-amz-bucket-region` hints, and permanent IMDS/link-local SSRF blocking even under `--allow-private-endpoint`.
  - Indirect Read-Only credentials only (`--auth-env`, `--token-file`, `--env-prefix`, `--creds-file` with `O_NOFOLLOW`, `0o600`, and owner UID checks).
- **Atomic Incremental Sync Engine (`sync.py`, `store.py`, `cli.py`)**:
  - Added `lite_sync_files` table + single-transaction `apply_sync_file_delta(...)` with monotonic `file_rev` (prevents `SUPERSEDES` cycles on `git revert`), strictly linear `O(N)` chunk `SUPERSEDES`/`revoke` transitions, exact-hash 1:1 same-source rename preservation, same-source scoped frontmatter linking, and hard-blocked revocations whenever `is_complete=False`.
  - Scoped multi-wiki `source_file` (`<source_id>/<rel_path>`) prevents `README.md` collisions in shared project DBs and integrates directly with `mories-lite show` and Web UI `/source`.
  - Added `mories-lite sync <name|--all> [--dry-run] [--audit]` and `mories-lite prime --sync [--sync-timeout 5.0]`.
- **Zero-Write Idle Background Watcher & Read-Only UI Integration (`sync.py`, `web_ui.py`, `mcp_server.py`)**:
  - Added zombie-free `mories-lite watch [run|start|status|stop]` using kernel `fcntl.flock` (`.watch.lock`) + `0o600` `.watch.stop` token sentinel (zero PID-reuse mis-kills), 2-phase 5-second local edit/delete stability debounce, and **Zero-Write Idle Polls** (0 DB/WAL/state writes when unchanged).
  - Added read-only **Synced Wiki Sources** sidebar card, 4th **Sync Multi-Wiki** read-only command builder tab, and `source:<id>`/`source_uri` provenance badges in `web_ui.py` (0 secrets, 0 host absolute paths), plus opaque integer `synced_sources_count` / `watch_running` in `mories_lite_status` (7-tool MCP invariant preserved).
- **Complete Bilingual User Guides (`docs/USER_GUIDE.md`, `docs/USER_GUIDE_KO.md`)**:
  - Added end-to-end human-friendly English and Korean guides covering installation, agent memory, session branching, R&D docs & DB original viewer, per-project isolation, Obsidian/LLM-Wiki migration, multi-wiki local/GitHub/S3 auto-sync, online DB switching, encrypted Knowledge Packs, and Web UI walkthrough.

## [0.9.5] - 2026-12-17
### Read-Only & Encrypted Knowledge Packs, Online Multi-DB Switching, DB Original Viewer & Web UI Upgrade
- **Read-only Knowledge Pack guardrail (`store.py`, `lifecycle.py`, `projects.py`, `pack.py`, `cli.py`, `web_ui.py`)**:
  - Enforced `lite_meta.read_only` inside `MoriesPersonalLiteEngine._write_tx()` (double-checked before and inside `BEGIN IMMEDIATE`), `remember`, `compact_store`, and `install_knowledge_pack` while preserving `promote` into `personal.db`.
  - Added provider `access_mode` (`read_only` | `read_write`) to `pack create --read-only`; `read_only` packs auto-install as isolated `projects/<slug>.db` (`0o600` SQLite with `read_only=1` so FTS5, Web UI, `show`, and `list_projects` work immediately) and block accidental re-export unless `--force` is passed.
  - Added local owner lock/unlock commands (`mories-lite project lock|unlock <slug>`, refusing `personal`), `[RO]` badges in Web UI, and `read_only` metadata across `list_projects`, `switch_project`, and `status`.
- **Opt-in `MLPK1` AEAD transit/hosting encryption (`pack_crypto.py`, `pack.py`, `cli.py`)**:
  - Added pure opt-in `AES-256-GCM` pack encryption (`pip install "mories-lite[crypto]"`; core stays pure stdlib) with `mories-lite pack keygen --out <keyfile>` (`raw256`, `0o600`), bounded `scrypt` passphrase mode (`maxmem=64 MiB`), canonical AAD binding `(schema_version, pack_name, version, namespace, access_mode, inner_format)`, and KDF cross-checks.
  - Never accepts keys on CLI argv or MCP; fails fast (`pack_key_required`) before `init_project` in non-TTY shells, refuses `--key-file` without `--encrypt`, and refuses `--key-file` inside `--out`.
- **Curated Knowledge DB Gate (`pack.py`, `cli.py`, `SKILL.md`)**:
  - Stamped `lite_meta.pack_kind='knowledge_pack'` and `pack_access_mode` into exported `pack.db` files; rejects arbitrary non-pack `.db` files without `manifest.json` unless `--allow-raw-db` is explicitly passed (v0.9.4 manifested packs remain 100% backward compatible).
- **Online Multi-DB Switching & Upgraded Web UI (`mcp_server.py`, `cli.py`, `web_ui.py`)**:
  - Added `list_projects` and `switch_project` actions to `mories_lite_index` (preserving the strict 7-tool MCP surface invariant) plus `pack install --as-project <slug>`.
  - Added embedded daemon-thread UI (`serve --with-ui`) and zombie-free lifecycle commands (`mories-lite ui start|status|stop`) with `0o600` `ui.state.json` and `X-Mories-UI-Token` authenticated `/api/health`.
  - Upgraded Web UI with a pure-SVG interactive Knowledge Graph (fixing missing hit-to-hit edges), Korean/English (`KO`/`EN`) i18n, Light/Dark theme, and `--read-only`/`--encrypt` pack composer options.
- **DB Original-Content Viewer (`web_ui.py`, `cli.py`, `SKILL.md`)**:
  - Added `/item/<id>`, `/source`, `/api/source`, and serverless `mories-lite show <item_id|--source <file>>` so citations render stored DB text cleanly even if original local Markdown files moved or were deleted.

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
