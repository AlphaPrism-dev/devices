# devices

Content-addressed Sony camera firmware identity database, hardware capabilities, and support status.

- **Maintainer:** TBD (Org owner: `@ivica00`)
- **Extracted from:** [`AlphaPrism-dev/prism-research`](https://github.com/AlphaPrism-dev/prism-research) (`src/a6400/targets/bodies/`, `tools/fw_profiles/`) with full Git history preserved.

## Principles
- Identities are defined by measured content hashes (SHA-256), never guessed from model names or platform families.
- Facts only: no hook-site tables (those live in `prism-loader`) and **never** firmware bytes.
