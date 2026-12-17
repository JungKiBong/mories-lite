# Read-Mostly Domain-Sharded Multi-Agent Service Sample (`Mories Lite`)

This runnable example demonstrates how to build a **low-cost, high-throughput, read-mostly corporate Q&A / multi-agent service** using **Mories Lite** with zero central DB infrastructure.

> **한국어 요약**: 인사규정(`hr-policy`), 보안규정(`security-policy`), 결재절차(`approval-flow`)를 **독립 읽기전용(`read_only`) SQLite 지식 팩**으로 분리해 두고, 앞단 라우터가 사용자 역할(`role`)과 질문 의도에 따라 해당 도메인 DB만 조회하는 실행 가능한 샘플 서비스입니다.

---

## Architecture

```text
Web / Chat Users (10 ~ 1,000+ QPS across replicated app servers)
        │
        ▼
DomainAgentRouter (Role Check + Domain Routing)
   ├── hr-policy/pack.db        [RO]  (working hours, v1->v2 travel cap, annual leave)
   ├── security-policy/pack.db  [RO]  (laptop export, v1->v2 API key rotation, AI DLP)
   └── approval-flow/pack.db    [RO]  (expense authority tiers, dual sign-off, P0 incident)
        ▲
        └── Updated per domain via `mories-lite pack install <URL> --upgrade` (or `sync`)
```

### Why It Scales on Mories Lite
1. **Domain Sharding**: Small per-domain DBs keep BM25 retrieval `< 0.5 ms` with zero cross-domain noise.
2. **Horizontal Read Replication**: Replicate the read-only `.db` packs onto every web/agent server's local SSD — zero DB network hops, zero connection pool exhaustion, zero DB server cost.
3. **DB-Level Role Isolation**: `employee` accesses `hr-policy` + `approval-flow`; `manager` / `security_admin` also accesses `security-policy`.
4. **Bi-Temporal Accuracy**: Both `hr-policy` and `security-policy` include real `v1 -> v2` `SUPERSEDES` edges (`150,000 -> 200,000 KRW`, `180 -> 90 days`) — current recall leaks `0%` stale clauses.

---

## Run in 5 Seconds (Zero Extra Dependencies)

```bash
# 1) Run the built-in EN/KO multi-domain demo (no server port needed)
python examples/domain_service/server.py --demo

# 2) Or start the local HTTP API on 127.0.0.1:8088
python examples/domain_service/server.py --port 8088

# 3) Query via curl
curl -s "http://127.0.0.1:8088/api/domains?role=manager"
curl -s "http://127.0.0.1:8088/api/ask?q=lodging+cap&role=employee"
curl -s "http://127.0.0.1:8088/api/ask?q=API+key+rotation&role=security_admin"
```

### Try Installing These Sample Packs Directly From GitHub!
Each folder under `packs/` is a genuine SHA-256-sealed `read_only` Mories Knowledge Pack:
```bash
mories-lite pack verify 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy'
mories-lite pack install 'https://github.com/JungKiBong/mories-lite/tree/main/examples/domain_service/packs/hr-policy' --upgrade
```

### Mounting in FastAPI (Multi-Worker Production Pattern)
```python
from pathlib import Path
from fastapi import FastAPI, HTTPException
from examples.domain_service.server import DomainAgentRouter

app = FastAPI()
router = DomainAgentRouter(Path("examples/domain_service/packs"))

@app.get("/api/ask")
def ask(q: str, domain: str = "auto", role: str = "employee", as_of: str | None = None):
    try:
        return router.ask(q, domain=domain, role=role, as_of=as_of)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
# Run: uvicorn app:app --workers 4
```

---

## When to Upgrade to Mories Full (Enterprise Boundary)

Use **Mories Lite** when your service is **read-mostly** (95–99% reads, periodic domain pack upgrades/wiki sync, DB-level role routing, `<= ~20k–50k` items per domain).

Upgrade to **Mories Full** (`mories-lite migrate --from-project <slug> --to-full <url>`) when you need:
- **High-concurrency shared writes** from many users across multiple app servers (PostgreSQL MVCC)
- **Document / row-level multi-tenant RBAC** & centralized enterprise audit trails / KMS
- **Cross-domain multi-hop graph reasoning & conflict audits** across domains in one Neo4j graph
- **100k–10M+ dense vector ANN search** (`pgvector`) & high-availability multi-node scaling
