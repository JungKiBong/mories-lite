#!/usr/bin/env python3
"""Zero-Temp-File Corporate Mail Adapter Template (`mories.mail_message.v1` JSONL -> stdin pipe).

Replace `iter_proprietary_corp_mails()` with your private local corporate mail reader.
NEVER write decrypted plaintext `.eml`/`.txt` temp files to disk — emit JSONL directly to `stdout`
and pipe into `mories-lite mail-ingest --from-jsonl -` backed by a KEK-encrypted SQLite DB.

Example (run with built-in synthetic dummy emails):
  python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
    mories-lite --kek-file ~/.mories_keys/corp-mail.kek --require-kek \
    mail-ingest --project my-corp-mail --from-jsonl - \
    --me me@corp.internal --internal-domain corp.internal --dry-run
"""
from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Dict, Iterable, Iterator

SCHEMA_VERSION = "mories.mail_message.v1"


def iter_proprietary_corp_mails(*, since: str = "") -> Iterator[Dict[str, Any]]:
    """Replace this stub with your private corporate mail reader (returns decrypted dicts in RAM only)."""
    demo_records = [
        {
            "id": "corp-2026-1001",
            "message_id": "<notice-2026-101@corp.internal>",
            "in_reply_to": "",
            "references": [],
            "date": "2026-12-10T09:00:00+09:00",
            "sender": "sec-office@corp.internal",
            "to": ["me@corp.internal", "all-staff@corp.internal"],
            "cc": [],
            "bcc": ["audit-team@corp.internal"],
            "subject": "[공문] 보안-2026-101 4분기 보안 점검 요청",
            "body": "2026-12-20까지 부서별 엔드포인트 암호화 점검표를 제출 부탁드립니다.",
            "internal_verified": True,
            "official_doc_no": "보안-2026-101",
        },
        {
            "id": "corp-2026-1002",
            "message_id": "<notice-2026-101-v2@corp.internal>",
            "in_reply_to": "<notice-2026-101@corp.internal>",
            "references": ["<notice-2026-101@corp.internal>"],
            "date": "2026-12-12T10:30:00+09:00",
            "sender": "sec-office@corp.internal",
            "to": ["me@corp.internal"],
            "cc": [],
            "bcc": [],
            "subject": "[공문] 보안-2026-101 개정 - 제출 기한 2026-12-24 연장 안내",
            "body": "제출 기한을 2026-12-24까지 연장합니다.",
            "internal_verified": True,
            "official_doc_no": "보안-2026-101",
        },
        {
            "id": "corp-2026-1003",
            "message_id": "<fwd-2026-1003@corp.internal>",
            "in_reply_to": "",
            "references": [],
            "date": "2026-12-14T14:00:00+09:00",
            "sender": "lead@corp.internal",
            "to": ["me@corp.internal"],
            "cc": ["pm@corp.internal"],
            "bcc": [],
            "subject": "전달: 보안 점검표 2026-12-22까지 검토 요청",
            "body": (
                "우리 팀 점검표 취합해서 2026-12-22까지 회신 부탁드립니다.\n"
                "-----원본 메시지-----\n"
                "보낸 사람: sec-office@corp.internal\n"
                "제목: [공문] 보안-2026-101 4분기 보안 점검 요청\n"
                "2026-12-20까지 부서별 엔드포인트 암호화 점검표를 제출 부탁드립니다.\n"
            ),
            "internal_verified": True,
            "official_doc_no": "",
        },
    ]
    for rec in demo_records:
        if since and str(rec.get("date") or "") < since:
            continue
        yield rec


def to_mories_mail_v1(rec: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a proprietary record into the standard `mories.mail_message.v1` JSONL contract."""
    return {
        "schema": SCHEMA_VERSION,
        "source_ref": f"corp-mail://{rec['id']}",
        "message_id": rec.get("message_id") or "",
        "in_reply_to": rec.get("in_reply_to") or "",
        "references": list(rec.get("references") or []),
        "sent_at": rec.get("date") or "",
        "from": rec.get("sender") or "",
        "to": list(rec.get("to") or []),
        "cc": list(rec.get("cc") or []),
        # Keep Bcc strictly in the dedicated `bcc` field (NEVER concatenate into `body_text`!)
        "bcc": list(rec.get("bcc") or []),
        "subject": rec.get("subject") or "",
        "body_text": rec.get("body") or "",
        "body_html": rec.get("html"),
        "attachments": list(rec.get("attachments") or []),
        # Only set internal_verified=True for messages authenticated by your corporate mail server
        "auth_results": {"internal_verified": bool(rec.get("internal_verified", False))},
        "extra": {
            k: v
            for k, v in (("official_doc_no", rec.get("official_doc_no")),)
            if v
        },
    }


def emit_jsonl(records: Iterable[Dict[str, Any]]) -> int:
    count = 0
    for rec in records:
        sys.stdout.write(json.dumps(to_mories_mail_v1(rec), ensure_ascii=False) + "\n")
        count += 1
    sys.stdout.flush()
    return count


def main() -> int:
    ap = argparse.ArgumentParser(description="Zero-temp-file corporate mail -> mories.mail_message.v1 JSONL pipe")
    ap.add_argument("--since", default="", help="Optional ISO date filter (e.g. 2026-12-01)")
    ap.add_argument("--demo", action="store_true", help="Emit built-in synthetic dummy emails")
    args = ap.parse_args()
    if not args.demo:
        sys.stderr.write(
            "Replace iter_proprietary_corp_mails() with your private reader, or pass --demo to test with synthetic emails.\n"
        )
        return 2
    emit_jsonl(iter_proprietary_corp_mails(since=args.since))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
