# Privacy-First Corporate Mail Pipe Template (`mories.mail_message.v1`)

> **Zero Temp Plaintext Files · 0-LLM Ingestion · KEK-Wrapped AES-256-GCM Vault · Cloud LLM Firewall**

This example shows how to connect a **proprietary encrypted corporate mail reader** (or standard `.eml` / `.mbox` / `Maildir`) to Mories Lite without ever exposing real emails to cloud LLMs or writing decrypted temp files to disk.

## 5-Second End-to-End Walkthrough (Synthetic Dummy Emails)

```bash
# 1) Create a 0600 external AES-256 KEK outside your DB and Git repo
mories-lite kek-init --out /tmp/demo-corp.kek

# 2) Initialize a KEK-enforced encrypted personal mail DB
mories-lite --crypto --kek-file /tmp/demo-corp.kek --require-kek \
  project init demo-corp-mail

# 3) Pipe decrypted records via RAM stdin (0 temp files on disk!)
python examples/mail_adapter/corp_mail_adapter_template.py --demo | \
  mories-lite --kek-file /tmp/demo-corp.kek --require-kek \
  mail-ingest --project demo-corp-mail --from-jsonl - \
  --me me@corp.internal --internal-domain corp.internal

# 4) View 0-LLM local digest (v1 notice auto-pruned by v2 SUPERSEDES, active requests + deadlines surfaced)
mories-lite --kek-file /tmp/demo-corp.kek --require-kek \
  mail-digest --project demo-corp-mail --allow-plaintext-stdout

# 5) Firewall cloud LLMs (Claude Code / OpenCode / Codex) so they NEVER see your mail vault
#    Set in your cloud-agent MCP env:
#      MORIES_LITE_ALLOWED_PROJECTS="work-code,company-hr"
#      MORIES_LITE_MCP_DISABLE_EXPORT="1"
```

## Letting Claude Code / OpenCode Build Your Adapter Safely

**Never paste real corporate emails or decryption keys into a cloud LLM chat.**  
Show the agent only your existing reader's **code interface** (or 1 synthetic dummy record) plus [`corp_mail_adapter_template.py`](corp_mail_adapter_template.py). Once generated, the adapter runs **100% locally via `stdin` pipe (0 bytes sent to cloud LLMs)**.
