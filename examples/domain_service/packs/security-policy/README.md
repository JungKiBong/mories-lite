# Sample Corporate Security Policy Pack (보안규정 샘플)

Read-only sample InfoSec policy pack demonstrating device export rules, API key rotation (v1->v2 SUPERSEDES), and AI governance.

- **Pack Name**: `security-policy`
- **Version**: `2.0.0`
- **Access Mode**: `read_only`
- **Author**: Mories Lite Sample Pack
- **License**: `Apache-2.0`
- **Artifact**: `pack.db` (`sqlite`, `176128` bytes)
- **SHA-256**: `45d456f60b765effee51dcb0ffc58602a9efa382e7f3b200831914d4396f7f9b`
- **Contents**: `4` active shared items, `1` graph edges, `0` working_state checkpoints
- **Tags**: `sample`, `security`, `policy`

## Install into Mories Lite

```bash
# 1. Preview & verify SHA-256 without modifying your local memory
mories-lite pack verify '<this-repo-url-or-folder>'
mories-lite pack install '<this-repo-url-or-folder>' --dry-run

# 2. Merge as tagged reference knowledge (pack:security-policy)
mories-lite pack install '<this-repo-url-or-folder>'
```
