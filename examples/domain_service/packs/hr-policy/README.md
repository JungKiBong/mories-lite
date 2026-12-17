# Sample Corporate HR Policy Pack (인사규정 샘플)

Read-only sample HR policy pack demonstrating bi-temporal SUPERSEDES (v1->v2 lodging cap) and line provenance.

- **Pack Name**: `hr-policy`
- **Version**: `2.0.0`
- **Access Mode**: `read_only`
- **Author**: Mories Lite Sample Pack
- **License**: `Apache-2.0`
- **Artifact**: `pack.db` (`sqlite`, `176128` bytes)
- **SHA-256**: `d66c6910448b7dcf084426825600221f10c4f50990e981cdd1dd344fe224bf2e`
- **Contents**: `4` active shared items, `1` graph edges, `0` working_state checkpoints
- **Tags**: `sample`, `hr`, `policy`

## Install into Mories Lite

```bash
# 1. Preview & verify SHA-256 without modifying your local memory
mories-lite pack verify '<this-repo-url-or-folder>'
mories-lite pack install '<this-repo-url-or-folder>' --dry-run

# 2. Merge as tagged reference knowledge (pack:hr-policy)
mories-lite pack install '<this-repo-url-or-folder>'
```
