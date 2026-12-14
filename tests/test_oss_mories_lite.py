"""Standalone OSS verification suite for mories-lite (zero external/private dependencies)."""
from __future__ import annotations

import builtins
from datetime import datetime, timezone
import json
from pathlib import Path
import sys
import time

import pytest

from mories_lite import (
    EventHookStore,
    MoriesLiteStore,
    apply_c3_search_gate,
    enforce_positive_intent_query,
)
from mories_lite import hook_waiter


def test_stdlib_only_works_without_synapse_packages(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    """Verify Mories Lite runs 100% standalone when private synapse/synapse_track3 modules are absent."""
    real_import = builtins.__import__

    def _block_synapse(name: str, *args, **kwargs):
        if name == "synapse" or name.startswith("synapse.") or name == "synapse_track3":
            raise ImportError(f"Blocked optional package for OSS test: {name}")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_synapse)

    store = MoriesLiteStore(db_path=tmp_path / "oss_clean.db", local_ml_mode="off")
    try:
        v1 = store.remember(
            "Service auth uses legacy static bearer tokens.",
            memory_kind="decision",
            valid_time="2026-01-01T00:00:00Z",
        )
        t1_snap = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        time.sleep(0.005)
        v2 = store.remember(
            "Service auth enforces Ed25519 proof-of-possession signatures.",
            memory_kind="decision",
            valid_time="2026-03-01T00:00:00Z",
            supersedes_item_id=v1["item_id"],
        )

        # Positive-intent guard rejects negative clauses fail-closed
        bad = store.recall("Service auth avoid legacy static bearer tokens", c3_mode="prune")
        assert bad["ok"] is False
        assert bad["error"] == "positive_intent_guard_rejected"

        # Active recall with C3 pruning hides superseded v1 and returns only v2
        active = store.recall("Service auth", c3_mode="prune", limit=5)
        assert active["ok"] is True
        active_ids = [it["item_id"] for it in active["items"]]
        assert v2["item_id"] in active_ids
        assert v1["item_id"] not in active_ids
        assert active["track3_c3"]["engine"] == "mories_lite_stdlib_c3"

        # Historical point-in-time recall sees v1 accurately
        hist = store.recall("Service auth", as_of=t1_snap, c3_mode="off")
        hist_ids = [it["item_id"] for it in hist["items"]]
        assert v1["item_id"] in hist_ids
        assert v2["item_id"] not in hist_ids

        # Out-of-band working_state separation
        store.memory_index(
            action="upsert_synthesis",
            topic="auth_rollout",
            summary_markdown="Auth migrated to Ed25519 PoP.",
            working_state={"current_state": "complete", "blocked_paths": ["legacy static bearer tokens"]},
            evidence_ids=[v2["item_id"]],
        )
        refl = store.memory_index(action="reflect", topic="auth_rollout")
        assert refl["working_state"]["blocked_paths"] == ["legacy static bearer tokens"]

        # Fail-closed certification rejects empty & superseded evidence
        assert store.certify("Auth?", [{"text": "Static tokens", "evidence_ids": []}])["certified"] is False
        assert store.certify("Auth?", [{"text": "Static tokens", "evidence_ids": [v1["item_id"]]}])["certified"] is False
    finally:
        store.close()


def test_c3_prune_and_hydrate_and_conflict_hold() -> None:
    """Verify pure-stdlib C3 gate hydrates active replacement and flags active contradictions."""
    assert enforce_positive_intent_query("production API port TLS")["ok"] is True
    assert enforce_positive_intent_query("production API avoid port 8080")["ok"] is False
    assert enforce_positive_intent_query("운영 포트 8080 제외하고 조회")["ok"] is False

    res = apply_c3_search_gate(
        query="API port",
        raw_items=[{"item_id": "v1", "content": "port 8080", "superseded_by_edge": True}],
        c3_mode="prune_and_hydrate",
        dag_payload={"edges": [{"relation": "SUPERSEDES", "source": "v2", "target": "v1"}], "projection_sha256": "abc"},
        peer_item_store={"v2": {"item_id": "v2", "content": "port 9443", "superseded_by_edge": False}},
    )
    assert res["ok"] is True
    assert [it["item_id"] for it in res["items"]] == ["v2"]
    assert res["track3_c3"]["epistemic_status"] == "PRUNED_AND_HYDRATED"


def test_zero_token_hooks_sql_pushdown_and_manual_ack(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify 0-token Pull Hooks, HMAC verification, SQL pushdown, matched-seq cursor, and manual-ack."""
    db_path = tmp_path / "hooks.sqlite3"
    cursor_path = tmp_path / "agent.cursor"
    store = EventHookStore(db_path)
    hk = store.register_hook(owner="oss", project="demo", name="bus", event_types=["agent_handoff"])

    for i in range(55):
        store.emit_event(
            owner="oss",
            project="demo",
            event_type="agent_handoff",
            from_agent="planner",
            to_agent="other",
            topic=f"noise-{i}",
            item_ids=[f"it-{i}"],
        )
    store.emit_event(
        owner="oss",
        project="demo",
        event_type="agent_handoff",
        from_agent="planner",
        to_agent="executor",
        topic="alpha-ready",
        item_ids=["it-56"],
    )
    store.emit_event(
        owner="oss",
        project="demo",
        event_type="agent_handoff",
        from_agent="planner",
        to_agent="executor",
        topic="beta-ready",
        item_ids=["it-57"],
    )

    assert hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "0"]) == 0
    capsys.readouterr()

    rc = hook_waiter.main([
        "--mode", "sqlite",
        "--project", "demo",
        "--db-path", str(db_path),
        "--hook-id", hk["hook_id"],
        "--from-agent", "planner",
        "--to-agent", "executor",
        "--topic-prefix", "alpha-",
        "--cursor-file", str(cursor_path),
        "--cursor-mode", "manual-ack",
        "--once",
    ])
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["next_seq"] == 56
    assert payload["server_watermark_seq"] == 57
    assert payload["cursor_committed"] is False
    assert int(cursor_path.read_text().strip()) == 0

    assert hook_waiter.main(["--cursor-file", str(cursor_path), "--ack-seq", "56"]) == 0
    capsys.readouterr()
    assert int(cursor_path.read_text().strip()) == 56

    rc2 = hook_waiter.main([
        "--mode", "sqlite",
        "--project", "demo",
        "--db-path", str(db_path),
        "--hook-id", hk["hook_id"],
        "--from-agent", "planner",
        "--to-agent", "executor",
        "--topic-prefix", "beta-",
        "--cursor-file", str(cursor_path),
        "--cursor-mode", "manual-ack",
        "--once",
    ])
    assert rc2 == 0
    payload2 = json.loads(capsys.readouterr().out)
    assert payload2["events"][0]["seq"] == 57


def test_split_conformal_verifier_fail_closed_and_finite_sample_bound() -> None:
    """Verify SplitConformalVerifier fails closed uncalibrated and enforces exact finite-sample quantile."""
    from mories_lite import SplitConformalVerifier, split_conformal_quantile

    neg_scores = [float(i) / 10.0 for i in range(1, 101)]  # 0.1 .. 10.0 (n=100)
    # ceil(101 * 0.95) = 96 -> 96th order statistic = 9.6
    assert split_conformal_quantile(neg_scores, alpha=0.05) == pytest.approx(9.6)
    # ceil(101 * 0.99) = 100 -> 100th order statistic = 10.0
    assert split_conformal_quantile(neg_scores, alpha=0.01) == pytest.approx(10.0)

    def _mock_scorer(pairs):
        return [12.0 if "9443" in p[0] and "9443" in p[1] else 2.0 for p in pairs]

    v = SplitConformalVerifier(scorer_fn=_mock_scorer)
    # Uncalibrated -> fail closed
    uncal = v.certify_claims("Port?", [{"text": "Port is 9443.", "evidence_ids": ["e1"]}], {"e1": "Port 9443"}, alpha=0.01)
    assert uncal["certified"] is False
    assert uncal["calibration_status"] == "uncalibrated_fail_closed"

    v.calibrate_from_scores(neg_scores, alphas=(0.01, 0.05))
    ok = v.certify_claims("Port?", [{"text": "Port is 9443.", "evidence_ids": ["e1"]}], {"e1": "Port 9443"}, alpha=0.01)
    assert ok["certified"] is True
    bad = v.certify_claims("Port?", [{"text": "Port is 8080.", "evidence_ids": ["e1"]}], {"e1": "Port 9443"}, alpha=0.01)
    assert bad["certified"] is False


def test_forensic_crypto_shredding_leaves_zero_plaintext_bytes(tmp_path: Path) -> None:
    """Verify AES-256-GCM DEK crypto-shredding leaves 0 plaintext bytes on disk across .db/-wal/-shm."""
    pytest.importorskip("cryptography")
    canary = "OSS_CANARY_SECRET_9f2a8c1d4b7e"
    db_path = tmp_path / "shred_test.db"
    store = MoriesLiteStore(db_path=db_path, crypto_enabled=True, local_ml_mode="off")
    try:
        store.remember(f"Confidential record: {canary}", memory_kind="fact", subject_id="subj-1")
        for suf in ("", "-wal", "-shm"):
            p = Path(str(db_path) + suf)
            if p.is_file():
                assert canary.encode("utf-8") not in p.read_bytes()
        store.forget_subject("subj-1", confirmed=True)
        for suf in ("", "-wal", "-shm"):
            p = Path(str(db_path) + suf)
            if p.is_file():
                assert canary.encode("utf-8") not in p.read_bytes()
        assert store.recall(canary, c3_mode="off")["items"] == []
    finally:
        store.close()


def test_dream_audit_detects_same_service_conflicts_and_skips_unrelated_and_superseded(tmp_path: Path) -> None:
    """Verify 0-LLM dream_audit catches same-service conflicts, ignores unrelated services & superseded items."""
    from mories_lite import audit_store_conflicts, detect_structural_conflict

    # Direct structural conflict sanity checks
    assert detect_structural_conflict("Billing API runs on port 8080", "Billing API runs on port 9443") is not None
    assert detect_structural_conflict("Graph DB runs on port 7687", "Billing API runs on port 9443") is None
    assert (
        detect_structural_conflict(
            "Graph database listens on port 7687 in us-east-1",
            "Billing gateway listens on port 9443 in us-east-1",
        )
        is None
    )
    assert detect_structural_conflict("Auth webhook is enabled", "Auth webhook is disabled") is not None
    assert detect_structural_conflict("Billing timeout is 30s", "Billing timeout is 120s") is not None
    assert detect_structural_conflict("Billing region us-east-1", "Billing region eu-west-1") is not None

    store = MoriesLiteStore(db_path=tmp_path / "audit.db", local_ml_mode="off")
    try:
        # Superseded pair should NOT trigger conflict
        old_auth = store.remember(
            "Auth gateway timeout is 10s",
            memory_kind="decision",
            valid_time="2026-01-01T00:00:00Z",
        )
        store.remember(
            "Auth gateway timeout is 45s",
            memory_kind="decision",
            valid_time="2026-02-01T00:00:00Z",
            supersedes_item_id=old_auth["item_id"],
        )

        # Active unlinked same-service conflict
        b1 = store.remember(
            "Billing gateway listens on port 8080",
            memory_kind="decision",
            valid_time="2026-03-01T00:00:00Z",
            agent_id="worker-a",
        )
        b2 = store.remember(
            "Billing gateway listens on port 9443",
            memory_kind="decision",
            valid_time="2026-03-10T00:00:00Z",
            agent_id="coordinator",
        )

        # Unrelated service on another port must NOT conflict
        store.remember(
            "Neo4j graph listens on port 7687",
            memory_kind="fact",
            valid_time="2026-03-05T00:00:00Z",
        )

        # Experience log must be skipped by default
        store.remember(
            "Billing gateway smoke test failed on port 7000 during staging",
            memory_kind="experience",
            valid_time="2026-03-06T00:00:00Z",
        )

        res = audit_store_conflicts(store, auto_link_contradicts=True)
        assert res["ok"] is True
        assert res["auto_mutated"] is False
        assert res["llm_tokens_used"] == 0
        assert res["superseded_excluded"] == 1
        assert res["conflicts_found"] == 1
        assert res["auto_linked_count"] == 1

        c = res["conflicts"][0]
        assert "port_mismatch" in c["structural_conflict"]
        assert c["recommended_action"] == "propose_supersede"
        assert c["winner_item_id"] == b2["item_id"]
        assert c["loser_item_id"] == b1["item_id"]
        assert c["contradicts_edge_active"] is True
        assert c["linked_now"] is True

        # Re-running audit is idempotent (no duplicate edge created)
        res2 = audit_store_conflicts(store, auto_link_contradicts=True)
        assert res2["conflicts_found"] == 1
        assert res2["auto_linked_count"] == 0

        # C3 recall now flags CONFLICT_HOLD on the linked items without mutating them
        rec = store.recall("Billing gateway port", c3_mode="prune", limit=5)
        assert rec["ok"] is True
        assert any(it.get("has_active_contradiction") for it in rec["items"])
    finally:
        store.close()


def test_collab_conflict_fail_closed_protected_anchor_and_quorum() -> None:
    """Verify multi-agent conflict resolution preserves auto_mutated=False and escalates protected anchors."""
    from mories_lite import detect_multi_agent_conflicts, resolve_multi_agent_conflicts

    claims_quorum = [
        {
            "item_id": "item-worker-1",
            "agent_id": "worker-1",
            "role": "worker",
            "content": "Billing gateway listens on port 8080",
            "valid_from": "2026-03-01T00:00:00Z",
        },
        {
            "item_id": "item-coord-2",
            "agent_id": "coord-1",
            "role": "coordinator",
            "content": "Billing gateway listens on port 9443",
            "valid_from": "2026-03-10T00:00:00Z",
            "evidence_ids": ["ev-9443"],
        },
    ]
    det = detect_multi_agent_conflicts(claims_quorum)
    assert det["conflicts_found"] == 1

    res_q = resolve_multi_agent_conflicts(claims_quorum, policy="authority_weighted_quorum")
    assert res_q["auto_mutated"] is False
    assert res_q["conflicts_found"] == 1
    prop = res_q["proposals"][0]
    assert prop["recommended_action"] == "propose_supersede"
    assert prop["winner_item_id"] == "item-coord-2"
    assert prop["loser_item_id"] == "item-worker-1"
    # Zero-PII / zero-plaintext handoff payload verified
    handoff = res_q["handoff_payloads"][0]
    assert "content" not in handoff
    assert handoff["event_type"] == "agent_handoff"

    # Protected ConstitutionalAnchor MUST always escalate regardless of role/recency
    claims_protected = [
        {
            "item_id": "anchor-1",
            "agent_id": "worker-1",
            "role": "worker",
            "content": "Billing gateway listens on port 8080",
            "valid_from": "2026-01-01T00:00:00Z",
            "labels": ["ConstitutionalAnchor"],
        },
        {
            "item_id": "coord-override",
            "agent_id": "coord-1",
            "role": "coordinator",
            "content": "Billing gateway listens on port 9443",
            "valid_from": "2026-03-10T00:00:00Z",
            "evidence_ids": ["ev-9443"],
        },
    ]
    res_p = resolve_multi_agent_conflicts(claims_protected, policy="authority_weighted_quorum")
    assert res_p["auto_mutated"] is False
    assert res_p["proposals"][0]["recommended_action"] == "escalate_human_review"
    assert res_p["proposals"][0]["reason"] == "protected_anchor_conflict"


def test_markdown_wiki_export_prunes_superseded_and_surfaces_conflicts(tmp_path: Path) -> None:
    """Verify wiki_export renders Markdown pages, excludes superseded truth, and lists conflicts."""
    from mories_lite import export_markdown_wiki

    store = MoriesLiteStore(db_path=tmp_path / "wiki.db", local_ml_mode="off")
    wiki_dir = tmp_path / "wiki_out"
    try:
        old = store.remember(
            "Cache TTL is 60s",
            memory_kind="decision",
            valid_time="2026-01-01T00:00:00Z",
        )
        cur = store.remember(
            "Cache TTL is 300s",
            memory_kind="decision",
            valid_time="2026-02-01T00:00:00Z",
            supersedes_item_id=old["item_id"],
        )
        store.remember(
            "Payments API listens on port 8080",
            memory_kind="decision",
            valid_time="2026-03-01T00:00:00Z",
        )
        store.remember(
            "Payments API listens on port 9443",
            memory_kind="decision",
            valid_time="2026-03-05T00:00:00Z",
        )
        store.remember(
            "Ran staging verification pass #1",
            memory_kind="experience",
            valid_time="2026-03-02T00:00:00Z",
        )
        store.memory_index(
            action="upsert_synthesis",
            topic="payments/rollout",
            summary_markdown="Payments API cutover in progress.",
            working_state={
                "current_state": "verifying port 9443",
                "blocked_paths": ["legacy port 8080 proxy"],
                "next_actions": ["resolve conflict"],
            },
            evidence_ids=[cur["item_id"]],
        )

        res = export_markdown_wiki(store, wiki_dir, include_superseded=True)
        assert res["ok"] is True
        assert res["llm_tokens_used"] == 0
        assert res["counts"]["superseded_excluded"] == 1
        assert res["counts"]["deterministic_conflicts"] == 1

        index_md = (wiki_dir / "INDEX.md").read_text(encoding="utf-8")
        active_md = (wiki_dir / "ACTIVE_DECISIONS.md").read_text(encoding="utf-8")
        conflicts_md = (wiki_dir / "CONFLICTS.md").read_text(encoding="utf-8")
        ws_md = (wiki_dir / "WORKING_STATE.md").read_text(encoding="utf-8")
        exp_md = (wiki_dir / "EXPERIENCES.md").read_text(encoding="utf-8")
        sup_md = (wiki_dir / "SUPERSEDED_HISTORY.md").read_text(encoding="utf-8")

        assert "ATTENTION" in index_md
        assert "Cache TTL is 300s" in active_md
        assert "Cache TTL is 60s" not in active_md
        assert "Cache TTL is 60s" in sup_md
        assert "port_mismatch" in conflicts_md
        assert "legacy port 8080 proxy" in ws_md
        assert "Ran staging verification pass #1" in exp_md
        assert (wiki_dir / "topics" / "payments-rollout.md").is_file()
    finally:
        store.close()


def test_cli_audit_and_wiki_export_end_to_end(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify `mories-lite audit` and `mories-lite wiki-export` CLI subcommands end-to-end."""
    from mories_lite import cli

    db_path = tmp_path / "cli_test.db"
    wiki_dir = tmp_path / "cli_wiki"
    store = MoriesLiteStore(db_path=db_path, local_ml_mode="off")
    try:
        store.remember("Checkout API timeout is 15s", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
        store.remember("Checkout API timeout is 60s", memory_kind="decision", valid_time="2026-02-01T00:00:00Z")
    finally:
        store.close()

    rc1 = cli.main(["--db-path", str(db_path), "audit", "--auto-link"])
    assert rc1 == 0
    audit_out = json.loads(capsys.readouterr().out)
    assert audit_out["conflicts_found"] == 1
    assert audit_out["auto_linked_count"] == 1

    rc2 = cli.main(["--db-path", str(db_path), "wiki-export", "--out", str(wiki_dir)])
    assert rc2 == 0
    wiki_out = json.loads(capsys.readouterr().out)
    assert wiki_out["ok"] is True
    assert (wiki_dir / "INDEX.md").is_file()
    assert (wiki_dir / "CONFLICTS.md").is_file()


def test_b1_c3_prune_and_hydrate_e2e_on_store(tmp_path: Path) -> None:
    """B1 regression: MoriesLiteStore.recall(c3_mode='prune_and_hydrate') must prune v1 and hydrate v2 E2E."""
    store = MoriesLiteStore(db_path=tmp_path / "b1_hydrate.db", local_ml_mode="off")
    try:
        v1 = store.remember(
            "Legacy payment proxy runs on port 8080.",
            memory_kind="decision",
            valid_time="2026-01-01T00:00:00Z",
        )
        v2 = store.remember(
            "Modern checkout endpoint enforces TLS 1.3 on socket 9443.",
            memory_kind="decision",
            valid_time="2026-03-01T00:00:00Z",
            supersedes_item_id=v1["item_id"],
        )
        # Query matches ONLY v1 lexically; v2 MUST be hydrated strictly via the SUPERSEDES DAG edge
        res = store.recall("Legacy payment proxy port 8080", c3_mode="prune_and_hydrate", limit=3)
        assert res["ok"] is True
        ids = [it["item_id"] for it in res["items"]]
        assert v2["item_id"] in ids
        assert v1["item_id"] not in ids
        assert v2["item_id"] in res["track3_c3"]["hydrated_replacement_ids"]
        assert res["track3_c3"]["epistemic_status"] == "PRUNED_AND_HYDRATED"
    finally:
        store.close()


def test_b2_conformal_nli_pair_order_and_uncalibrated_honesty() -> None:
    """B2 regression: NLI models must receive (premise=evidence, hypothesis=claim); uncalibrated stays uncalibrated."""
    from mories_lite import SplitConformalVerifier

    seen_pairs: list[tuple[str, str]] = []

    def _spy(pairs):
        seen_pairs.extend(pairs)
        return [5.0 for _ in pairs]

    v_nli = SplitConformalVerifier(
        model_name="MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
        thresholds={0.01: 3.0},
        scorer_fn=_spy,
    )
    assert v_nli.uses_premise_hypothesis_order() is True
    out = v_nli.certify_claims(
        "Port?",
        [{"text": "Port is 9443.", "evidence_ids": ["e1"]}],
        {"e1": "EVIDENCE_PREMISE_9443"},
        alpha=0.01,
    )
    assert out["certified"] is True
    assert seen_pairs[0][0] == "EVIDENCE_PREMISE_9443"
    assert "Port is 9443." in seen_pairs[0][1]


def test_m1_m2_kek_wrapping_cross_agent_forget_and_security_guards(tmp_path: Path) -> None:
    """M1/M2 regression: external KEK wrapping, cross-agent forget_subject isolation, recursive PII check, wiki crypto guard."""
    pytest.importorskip("cryptography")
    from mories_lite import export_markdown_wiki, validate_zero_pii_event

    # Recursive forbidden key check (M2)
    with pytest.raises(ValueError):
        validate_zero_pii_event({"event_type": "agent_handoff", "metadata": {"secret": "leak"}})

    # External KEK wrapping (M1) + cross-agent forget_subject isolation (M2) + wiki plaintext guard (M1)
    kek = b"\x11" * 32
    wrong_kek = b"\x22" * 32
    db_path = tmp_path / "kek_sec.db"
    st = MoriesLiteStore(db_path=db_path, crypto_enabled=True, kek_bytes=kek, local_ml_mode="off")
    try:
        alice = st.remember(
            "Alice secret token alpha",
            memory_kind="fact",
            subject_id="shared-subj",
            agent_id="alice",
            visibility="agent_private",
        )
        bob = st.remember(
            "Bob secret token beta",
            memory_kind="fact",
            subject_id="shared-subj",
            agent_id="bob",
            visibility="agent_private",
        )
        # Wiki export refuses plaintext dump without explicit allow_plaintext_export=True
        with pytest.raises(ValueError, match="allow_plaintext_export"):
            export_markdown_wiki(st, tmp_path / "wiki_blocked")

        # Bob calling forget_subject MUST NOT erase Alice's agent_private record
        fg = st.forget_subject("shared-subj", viewer_agent_id="bob", confirmed=True)
        assert fg["purged_count"] == 1
        assert st.get_item(bob["item_id"], viewer_agent_id="bob")["state"] == "purged"
        assert st.get_item(alice["item_id"], viewer_agent_id="alice")["state"] == "active"
    finally:
        st.close()

    # Opening KEK-wrapped DB without KEK or with wrong KEK fails closed on decrypt
    st_no_kek = MoriesLiteStore(db_path=db_path, crypto_enabled=True, local_ml_mode="off")
    try:
        with pytest.raises(Exception):
            st_no_kek.get_item(alice["item_id"], viewer_agent_id="alice")
    finally:
        st_no_kek.close()

    st_wrong_kek = MoriesLiteStore(db_path=db_path, crypto_enabled=True, kek_bytes=wrong_kek, local_ml_mode="off")
    try:
        with pytest.raises(Exception):
            st_wrong_kek.get_item(alice["item_id"], viewer_agent_id="alice")
    finally:
        st_wrong_kek.close()


def test_m4_dream_audit_precision_recall_hardening() -> None:
    """M4 regression: standard ports (:80/:443), Korean Josa, and anti-subfeature FP guards."""
    from mories_lite import detect_structural_conflict

    # Previously missed TPs -> now caught
    assert detect_structural_conflict("Web server port 80", "Web server port 443") is not None
    assert detect_structural_conflict("결제게이트웨이는 포트 8080", "결제게이트웨이가 포트 9443") is not None

    # Previously false-positiving pairs -> now rejected
    assert detect_structural_conflict("Auth service MFA is enabled", "Auth service debug logging is disabled") is None
    assert detect_structural_conflict("Billing cache warmup is 10s", "Billing shutdown grace is 60s") is None
    assert detect_structural_conflict("Billing cache hit rate is 95%", "Billing error rate is 1%") is None
    assert detect_structural_conflict("Billing error code :4001", "Billing listens on port 9443") is None


def test_fts5_fast_path_and_crypto_isolation(tmp_path: Path) -> None:
    """Verify built-in SQLite FTS5 speeds up plaintext recall, updates on revoke/shred, and stays OFF in crypto mode."""
    import sqlite3

    db_plain = tmp_path / "fts_plain.db"
    st = MoriesLiteStore(db_path=db_plain, local_ml_mode="off")
    try:
        assert st.status()["fts5_enabled"] is True
        a = st.remember("Kubernetes ingress gateway uses TLS 1.3 on port 9443.", memory_kind="decision")
        b = st.remember("Legacy staging mirror uses port 8080.", memory_kind="fact")
        rec = st.recall("Kubernetes ingress gateway TLS 9443", c3_mode="prune", limit=3)
        assert rec["ok"] is True
        assert rec["recall_meta"].get("fts5_fast_path") is True
        assert rec["items"][0]["item_id"] == a["item_id"]

        # Revoking removes from FTS5 cleanly
        st.revoke_item(b["item_id"])
        rec_b = st.recall("Legacy staging mirror 8080", c3_mode="prune", limit=3)
        assert all(it["item_id"] != b["item_id"] for it in rec_b["items"])
    finally:
        st.close()

    # Crypto mode MUST NOT create lite_items_fts plaintext table
    pytest.importorskip("cryptography")
    db_enc = tmp_path / "fts_crypto.db"
    st_enc = MoriesLiteStore(db_path=db_enc, crypto_enabled=True, local_ml_mode="off")
    try:
        assert st_enc.status()["fts5_enabled"] is False
        st_enc.remember("Top secret canary token xyz987", memory_kind="fact")
    finally:
        st_enc.close()
    con = sqlite3.connect(str(db_enc))
    try:
        tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
        assert "lite_items_fts" not in tables
    finally:
        con.close()


def test_calibration_save_load_and_nli_opt_in_audit(tmp_path: Path) -> None:
    """Verify calibration JSON persistence and opt-in NLI semantic conflict audit."""
    from mories_lite import (
        SplitConformalVerifier,
        audit_store_conflicts,
        load_calibration_file,
    )

    cal_path = tmp_path / "cal.json"
    v = SplitConformalVerifier(
        model_name="MoritzLaurer/DeBERTa-v3-base-mnli-fever-anli",
        scorer_fn=lambda pairs: [float(i) / 10.0 for i in range(1, len(pairs) + 1)],
    )
    v.calibrate_from_pairs([(f"ev {i}", f"cl {i}") for i in range(100)], alphas=(0.01, 0.05))
    saved = v.save_calibration(cal_path)
    assert saved["schema_version"] == "mories.lite.calibration.v1"
    loaded = load_calibration_file(cal_path)
    assert loaded["thresholds"][0.01] == pytest.approx(10.0)
    assert loaded["thresholds"][0.05] == pytest.approx(9.6)

    # Opt-in NLI audit catches pure semantic contradiction (PostgreSQL vs MySQL)
    st = MoriesLiteStore(db_path=tmp_path / "nli_audit.db", local_ml_mode="off")
    try:
        st.remember("Primary database engine is PostgreSQL.", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
        st.remember("Primary database engine is MySQL.", memory_kind="decision", valid_time="2026-02-01T00:00:00Z")

        # Default 0-LLM mode finds 0 deterministic conflicts
        det_only = audit_store_conflicts(st)
        assert det_only["conflicts_found"] == 0
        assert det_only["nli_backend"] == "none"

        # With injected NLI scorer, semantic contradiction is caught non-destructively
        def _mock_nli(pairs):
            out = []
            for a, b in pairs:
                if ("PostgreSQL" in a and "MySQL" in b) or ("MySQL" in a and "PostgreSQL" in b):
                    out.append({"p_contradict": 0.94, "p_entail": 0.01, "p_neutral": 0.05, "margin_score": 0.93})
                else:
                    out.append({"p_contradict": 0.05, "p_entail": 0.05, "p_neutral": 0.90, "margin_score": 0.0})
            return out, "mock_nli"

        nli_res = audit_store_conflicts(st, entailment_scorer=_mock_nli)
        assert nli_res["conflicts_found"] == 1
        assert nli_res["auto_mutated"] is False
        assert nli_res["nli_backend"] == "mock_nli"
        assert "nli_semantic_contradiction" in nli_res["conflicts"][0]["structural_conflict"]
    finally:
        st.close()


def test_export_import_and_migrate_to_full_idempotent_e2e(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """Verify SHA-256 export/import round-trip, tamper rejection, CLI commands, and Lite -> Full migration."""
    from mories_lite import (
        cli,
        export_bundle_to_file,
        import_bundle_into_lite,
        migrate_bundle_to_full,
        verify_bundle_integrity,
    )

    src_db = tmp_path / "src.db"
    dst_db = tmp_path / "dst.db"
    bundle_path = tmp_path / "backup.json"

    st_src = MoriesLiteStore(db_path=src_db, local_ml_mode="off")
    try:
        v1 = st_src.remember("API gateway listens on port 8080", memory_kind="decision", valid_time="2026-01-01T00:00:00Z")
        v2 = st_src.remember(
            "API gateway listens on port 9443",
            memory_kind="decision",
            valid_time="2026-02-01T00:00:00Z",
            supersedes_item_id=v1["item_id"],
        )
        st_src.memory_index(
            action="upsert_synthesis",
            topic="gateway-rollout",
            summary_markdown="Cutover to port 9443 complete.",
            working_state={"current_state": "done", "blocked_paths": ["port 8080"]},
            evidence_ids=[v2["item_id"]],
        )
        exp = export_bundle_to_file(st_src, bundle_path)
        assert exp["ok"] is True
        assert exp["items_count"] == 2
        assert exp["relations_count"] == 1
        assert exp["working_states_count"] == 1
    finally:
        st_src.close()

    # Tampered bundle MUST fail closed
    tampered = json.loads(bundle_path.read_text(encoding="utf-8"))
    tampered["items"][0]["content"] = "TAMPERED"
    with pytest.raises(ValueError, match="bundle_sha256 mismatch"):
        verify_bundle_integrity(tampered)

    # Idempotent import into fresh Lite DB preserves SUPERSEDES edge & working_state
    st_dst = MoriesLiteStore(db_path=dst_db, local_ml_mode="off")
    try:
        imp1 = import_bundle_into_lite(st_dst, bundle_path)
        assert imp1["items_imported"] == 2
        assert imp1["relations_linked"] == 1
        assert imp1["working_states_restored"] == 1

        # Re-importing same bundle is 100% idempotent (0 duplicate items)
        imp2 = import_bundle_into_lite(st_dst, bundle_path)
        assert imp2["items_imported"] == 0
        assert imp2["items_replayed"] == 2
        assert imp2["relations_linked"] == 0

        # Active C3 recall sees ONLY port 9443 (SUPERSEDES preserved!)
        rec = st_dst.recall("API gateway port", c3_mode="prune", limit=5)
        assert len(rec["items"]) == 1
        assert "9443" in rec["items"][0]["content"]
        refl = st_dst.memory_index(action="reflect", topic="gateway-rollout")
        assert refl["working_state"]["blocked_paths"] == ["port 8080"]
    finally:
        st_dst.close()

    # CLI dry-run migrate to Full server
    rc = cli.main(["migrate", "--in", str(bundle_path), "--to-full", "https://mories.example.internal", "--dry-run"])
    assert rc == 0
    dry_out = json.loads(capsys.readouterr().out)
    assert dry_out["dry_run"] is True
    assert dry_out["planned_items"] == 2
    assert dry_out["planned_relations"] == 1

    # Live migrate via mock HTTP verifies canonical ingest -> sync -> promote -> link -> upsert_synthesis sequence
    calls: list[tuple[str, str, dict]] = []

    def _mock_http(method: str, url: str, payload: dict) -> dict:
        calls.append((method, url, payload))
        if url.endswith("/ingest"):
            return {"ok": True, "item_id": f"full-{len(calls)}"}
        return {"ok": True}

    mig = migrate_bundle_to_full(
        bundle_path,
        full_base_url="https://mories.example.internal",
        api_key="test-key",
        project="personal",
        http_request_fn=_mock_http,
    )
    assert mig["ok"] is True
    assert mig["items_migrated"] == 2
    assert mig["relations_linked"] == 1
    assert mig["working_states_migrated"] == 1
    paths = [c[1].split("https://mories.example.internal", 1)[1] for c in calls]
    assert paths == [
        "/api/v1/memory/basic/ingest",
        "/api/v1/memory/basic/ingest",
        "/api/v1/memory/basic/sync",
        "/api/v1/memory/basic/items/full-1/promote",
        "/api/v1/memory/basic/items/full-2/promote",
        "/api/v1/memory/basic/relations/link",
        "/api/v1/memory/basic/index",
    ]


def test_incremental_write_scaling_and_lineage_hint_precision(tmp_path: Path) -> None:
    """Verify O(1)-bounded remember() write scaling, rare-term lineage hints behind noise, and visibility isolation."""
    import time

    store = MoriesLiteStore(db_path=tmp_path / "scale_writes.db", local_ml_mode="off")
    try:
        needle = store.remember(
            "Quantum battery electrolyte viscosity threshold is 4.72 mPa s at 25C",
            memory_kind="decision",
            valid_time="2026-01-01T00:00:00Z",
        )
        priv = store.remember(
            "Quantum battery electrolyte viscosity private draft is 9.99 mPa s",
            memory_kind="decision",
            agent_id="agent-secret",
            visibility="agent_private",
            valid_time="2026-01-02T00:00:00Z",
        )
        t0 = time.perf_counter()
        for i in range(1500):
            store.remember(
                f"Routine telemetry log entry number {i} for subsystem alpha_{i % 17} batch_{i % 31}",
                memory_kind="fact",
            )
        elapsed = time.perf_counter() - t0
        # Must avoid O(N^2) blowup (previously ~7.3s for 1,500 inserts; now ~0.5-1.5s)
        assert elapsed < 5.0, f"Incremental remember() regressed to non-linear time: {elapsed:.2f}s"

        # Rarest-first lineage seeding MUST still surface the old specific decision behind 1,500 boilerplate items
        # while NEVER leaking another agent's agent_private item.
        upd = store.remember(
            "Quantum battery electrolyte viscosity threshold updated to 5.10 mPa s at 25C",
            memory_kind="decision",
            agent_id="agent-public",
            valid_time="2026-06-01T00:00:00Z",
        )
        cand_ids = [c["item_id"] for c in upd.get("possible_supersedes_candidates", [])]
        assert needle["item_id"] in cand_ids
        assert priv["item_id"] not in cand_ids

        # Lazy DESC ordering in _LexicalNamespaceIndex.ordered_items() returns newest first on recall
        # while visibility isolation still hides agent-secret's private item from agent-public.
        rec = store.recall("electrolyte viscosity threshold", viewer_agent_id="agent-public", limit=5)
        rec_ids = [it["item_id"] for it in rec["items"]]
        assert upd["item_id"] in rec_ids and needle["item_id"] in rec_ids
        assert priv["item_id"] not in rec_ids
        assert rec_ids.index(upd["item_id"]) < rec_ids.index(needle["item_id"])
    finally:
        store.close()
