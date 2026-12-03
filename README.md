# Secret & API Leak Scanner (`secret-leak-scanner`)

An AI Agent Skill compatible with **GitHub Copilot**, **Claude Code**, **Cursor**, and other `SKILL.md`-enabled agents. It scans every non-binary file in a workspace for exposed API keys, tokens, passwords, database connection strings, private keys, and `.env` hygiene issues—automatically masking all detected values.

## Features
- **Zero-Friction Fallback Chain:** Runs `scripts/scan_secrets.py` (Python) first, falls back to `scripts/scan_secrets.js` (Node.js) if Python is unavailable, and falls back to manual pattern inspection if neither runtime is present.
- **Secret Masking by Default:** Never prints raw credentials in full (`gsk_****WXYZ`).
- **Placeholder & Entropy Filtering:** Distinguishes real/high-entropy credentials from obvious dummy strings (`FAKE`, `YOUR_API_KEY_HERE`, `EXAMPLE`).
- **Git Hygiene Verification:** Checks `.gitignore` coverage and warns if `.env*` files risk accidental commits.

## Repository Structure

```text
secret-leak-scanner/
├── SKILL.md                    # Core agent instructions and workflow
├── references/
│   └── secret-patterns.md      # Provider regex patterns and rules
├── scripts/
│   ├── scan_secrets.py         # Zero-dependency Python scanner
│   └── scan_secrets.js         # Zero-dependency Node.js fallback scanner
├── README.md
├── SECURITY.md
└── LICENSE.md