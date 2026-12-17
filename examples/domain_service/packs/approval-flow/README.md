# Sample Corporate Approval Flow Pack (결재절차 샘플)

Read-only sample approval authority pack covering expense tiers, dual sign-offs, and P0/P1 incident post-approval.

- **Pack Name**: `approval-flow`
- **Version**: `2.0.0`
- **Access Mode**: `read_only`
- **Author**: Mories Lite Sample Pack
- **License**: `Apache-2.0`
- **Artifact**: `pack.db` (`sqlite`, `176128` bytes)
- **SHA-256**: `059cae4055d31a2b4936943a676682bbeaad81948748732888b1d60e6c03f24e`
- **Contents**: `3` active shared items, `0` graph edges, `0` working_state checkpoints
- **Tags**: `sample`, `approval`, `workflow`

## Install into Mories Lite

```bash
# 1. Preview & verify SHA-256 without modifying your local memory
mories-lite pack verify '<this-repo-url-or-folder>'
mories-lite pack install '<this-repo-url-or-folder>' --dry-run

# 2. Merge as tagged reference knowledge (pack:approval-flow)
mories-lite pack install '<this-repo-url-or-folder>'
```
