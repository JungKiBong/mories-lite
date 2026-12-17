#!/usr/bin/env python3
"""Generate 3 reproducible, read-only sample domain Knowledge Packs for Mories Lite.

Domains:
  1. `hr-policy`       (인사규정: core hours, domestic/overseas travel cap with v1->v2 SUPERSEDES, annual leave)
  2. `security-policy` (보안규정: laptop export approval, API key rotation with v1->v2 SUPERSEDES, AI tool policy)
  3. `approval-flow`   (결재절차: expense authority tiers, overseas/security exception sign-off, emergency incident rule)

Run:
  python examples/domain_service/build_sample_packs.py
"""
from __future__ import annotations

from pathlib import Path
import shutil
import sys
import tempfile

try:
    from mories_lite import MoriesLiteStore, create_knowledge_pack, verify_knowledge_pack
except ModuleNotFoundError:  # Allow running directly from a fresh git clone without pip install
    _repo_src = Path(__file__).resolve().parents[2] / "src"
    if _repo_src.is_dir():
        sys.path.insert(0, str(_repo_src))
    from mories_lite import MoriesLiteStore, create_knowledge_pack, verify_knowledge_pack


def _build_pack(
    out_root: Path,
    *,
    pack_name: str,
    title: str,
    description: str,
    tags: list[str],
    populate_fn,
) -> dict:
    pack_dir = out_root / pack_name
    if pack_dir.exists():
        shutil.rmtree(pack_dir)
    with tempfile.TemporaryDirectory(prefix=f"mories_sample_{pack_name}_") as td:
        tmp_db = Path(td) / f"{pack_name}.db"
        store = MoriesLiteStore(db_path=tmp_db, local_ml_mode="off")
        try:
            populate_fn(store)
            res = create_knowledge_pack(
                store,
                pack_dir,
                pack_name=pack_name,
                version="2.0.0",
                title=title,
                description=description,
                author="Mories Lite Sample Pack",
                license_spdx="Apache-2.0",
                tags=tags,
                access_mode="read_only",
                artifact_format="sqlite",
                with_readme=True,
            )
        finally:
            store.close()
    verified = verify_knowledge_pack(str(pack_dir))
    assert verified["ok"] is True and verified["access_mode"] == "read_only"
    return {
        "pack_name": pack_name,
        "items": int(verified.get("planned_items") or 0),
        "sha256": str(verified.get("artifact_sha256") or "")[:16],
    }


def _populate_hr(store: MoriesLiteStore) -> None:
    store.remember(
        "[HR Policy / Core Hours] Core working hours are 10:00 to 16:00 KST (코어 근무시간 10:00~16:00, 주 40시간 유연근무제).",
        item_id="hr_core_hours",
        memory_kind="decision",
        valid_time="2026-01-01T00:00:00Z",
        metadata={
            "source_file": "hr/working_hours.md",
            "heading": "Core Hours",
            "line_start": 10,
            "line_end": 18,
            "doc_type": "decision",
            "tags": ["hr", "working-hours", "flex-time"],
        },
    )
    v1_lodging = store.remember(
        "[HR Policy / Travel Cap v1] Domestic business trip lodging cap is 150,000 KRW per night (국내 출장 숙박비 상한 1박 15만원, 2025년 구규정).",
        item_id="hr_travel_lodging_v1",
        memory_kind="decision",
        valid_time="2025-01-01T00:00:00Z",
        metadata={
            "source_file": "hr/travel_expense.md",
            "heading": "Domestic Lodging Cap",
            "line_start": 22,
            "line_end": 30,
            "doc_type": "decision",
            "tags": ["hr", "travel", "lodging", "expense"],
        },
    )
    store.remember(
        "[HR Policy / Travel Cap v2] Domestic business trip lodging cap is 200,000 KRW per night; overseas cap is 320 USD per night (국내 출장 숙박비 상한 1박 20만원, 해외 출장 1박 320 USD, 2026년 개정).",
        item_id="hr_travel_lodging_v2",
        memory_kind="decision",
        valid_time="2026-06-01T00:00:00Z",
        supersedes_item_id=v1_lodging["item_id"],
        metadata={
            "source_file": "hr/travel_expense.md",
            "heading": "Domestic Lodging Cap",
            "line_start": 22,
            "line_end": 34,
            "doc_type": "decision",
            "tags": ["hr", "travel", "lodging", "expense"],
        },
    )
    store.remember(
        "[HR Policy / Annual Leave] Employees receive 15 paid annual leave days in year 1; half-day (4h) and 2-hour leave units are permitted (연차 15일 기본 부여, 반차·2시간 반반차 사용 가능).",
        item_id="hr_annual_leave",
        memory_kind="decision",
        valid_time="2026-01-01T00:00:00Z",
        metadata={
            "source_file": "hr/leave_policy.md",
            "heading": "Annual Leave",
            "line_start": 5,
            "line_end": 16,
            "doc_type": "decision",
            "tags": ["hr", "leave", "pto"],
        },
    )


def _populate_security(store: MoriesLiteStore) -> None:
    store.remember(
        "[Security Policy / Laptop Export] Taking a company laptop overseas requires InfoSec pre-approval 3 business days prior and full-disk encryption (해외 출장 시 사내 노트북 반출은 3영업일 전 보안팀 사전 승인 및 디스크 암호화 필수).",
        item_id="sec_laptop_export",
        memory_kind="decision",
        valid_time="2026-01-01T00:00:00Z",
        metadata={
            "source_file": "security/device_policy.md",
            "heading": "Laptop Export Approval",
            "line_start": 12,
            "line_end": 25,
            "doc_type": "decision",
            "tags": ["security", "laptop", "overseas", "encryption"],
        },
    )
    v1_key = store.remember(
        "[Security Policy / API Key Rotation v1] Production API keys must be rotated every 180 days (운영 API 키 180일 주기 교체, 2025년 구규정).",
        item_id="sec_api_rotation_v1",
        memory_kind="decision",
        valid_time="2025-01-01T00:00:00Z",
        metadata={
            "source_file": "security/credential_policy.md",
            "heading": "API Key Rotation",
            "line_start": 40,
            "line_end": 48,
            "doc_type": "decision",
            "tags": ["security", "api-key", "rotation", "credentials"],
        },
    )
    store.remember(
        "[Security Policy / API Key Rotation v2] Production API keys must be rotated every 90 days; never commit credentials to Git or paste keys into AI chat (운영 API 키 90일 주기 교체, Git 커밋 및 AI 채팅창 키 붙여넣기 전면 금지).",
        item_id="sec_api_rotation_v2",
        memory_kind="decision",
        valid_time="2026-04-01T00:00:00Z",
        supersedes_item_id=v1_key["item_id"],
        metadata={
            "source_file": "security/credential_policy.md",
            "heading": "API Key Rotation",
            "line_start": 40,
            "line_end": 54,
            "doc_type": "decision",
            "tags": ["security", "api-key", "rotation", "credentials"],
        },
    )
    store.remember(
        "[Security Policy / AI Tools] External cloud LLM tools may receive only non-confidential Top-K excerpts; confidential R&D specs require on-premise LLM or approved masking proxy (외부 클라우드 AI는 비기밀 최소 조각만 허용, 기밀 R&D 문서는 온프레미스 LLM 또는 마스킹 프록시 필수).",
        item_id="sec_ai_tools",
        memory_kind="decision",
        valid_time="2026-05-01T00:00:00Z",
        metadata={
            "source_file": "security/ai_governance.md",
            "heading": "External AI Tool Governance",
            "line_start": 1,
            "line_end": 20,
            "doc_type": "decision",
            "tags": ["security", "ai", "llm", "dlp"],
        },
    )


def _populate_approval(store: MoriesLiteStore) -> None:
    store.remember(
        "[Approval Flow / Expense Tiers] Expense approval authority: <= 500,000 KRW Team Lead; 500,001 to 3,000,000 KRW Department Head; > 3,000,000 KRW VP/CFO (경비 전결권: 50만원 이하 팀장, 300만원 이하 실장/본부장, 300만원 초과 임원/CFO).",
        item_id="app_expense_tiers",
        memory_kind="decision",
        valid_time="2026-01-01T00:00:00Z",
        metadata={
            "source_file": "approval/expense_authority.md",
            "heading": "Expense Approval Authority",
            "line_start": 8,
            "line_end": 22,
            "doc_type": "decision",
            "tags": ["approval", "expense", "authority", "finance"],
        },
    )
    store.remember(
        "[Approval Flow / Overseas & Security Exceptions] Overseas business trips and security exception requests require dual sign-off: Department Head + InfoSec Lead (해외 출장 및 보안 예외 승인은 소속 본부장 + 정보보안팀장 공동 결재 필수).",
        item_id="app_overseas_security",
        memory_kind="decision",
        valid_time="2026-02-01T00:00:00Z",
        metadata={
            "source_file": "approval/exception_signoff.md",
            "heading": "Overseas & Security Exception Sign-Off",
            "line_start": 15,
            "line_end": 28,
            "doc_type": "decision",
            "tags": ["approval", "overseas", "security", "signoff"],
        },
    )
    store.remember(
        "[Approval Flow / Emergency Incident] During P0/P1 production incidents, on-call engineers may act first and file retrospective approval within 24 hours (P0/P1 긴급 장애 시 온콜 엔지니어 선조치 후 24시간 이내 사후 결재 상신).",
        item_id="app_emergency_incident",
        memory_kind="decision",
        valid_time="2026-01-01T00:00:00Z",
        metadata={
            "source_file": "approval/emergency_ops.md",
            "heading": "P0/P1 Emergency Action",
            "line_start": 1,
            "line_end": 12,
            "doc_type": "decision",
            "tags": ["approval", "incident", "emergency", "p0"],
        },
    )


def main() -> None:
    packs_root = Path(__file__).resolve().parent / "packs"
    packs_root.mkdir(parents=True, exist_ok=True)
    built = [
        _build_pack(
            packs_root,
            pack_name="hr-policy",
            title="Sample Corporate HR Policy Pack (인사규정 샘플)",
            description="Read-only sample HR policy pack demonstrating bi-temporal SUPERSEDES (v1->v2 lodging cap) and line provenance.",
            tags=["sample", "hr", "policy"],
            populate_fn=_populate_hr,
        ),
        _build_pack(
            packs_root,
            pack_name="security-policy",
            title="Sample Corporate Security Policy Pack (보안규정 샘플)",
            description="Read-only sample InfoSec policy pack demonstrating device export rules, API key rotation (v1->v2 SUPERSEDES), and AI governance.",
            tags=["sample", "security", "policy"],
            populate_fn=_populate_security,
        ),
        _build_pack(
            packs_root,
            pack_name="approval-flow",
            title="Sample Corporate Approval Flow Pack (결재절차 샘플)",
            description="Read-only sample approval authority pack covering expense tiers, dual sign-offs, and P0/P1 incident post-approval.",
            tags=["sample", "approval", "workflow"],
            populate_fn=_populate_approval,
        ),
    ]
    for b in built:
        print(f"BUILT {b['pack_name']}: {b['items']} items (sha256={b['sha256']}...)")


if __name__ == "__main__":
    main()
