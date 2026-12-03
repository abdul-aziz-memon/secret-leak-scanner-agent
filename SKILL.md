---
name: secret-leak-scanner
description: Exhaustively scans every file in a repository or directory for hardcoded API keys, tokens, passwords, private keys, database URIs, and high-entropy secrets. Use when the user asks to scan for secrets, check for API key leaks, audit credentials, or verify a repo before pushing or open-sourcing.
---

# Secret & API Leak Scanner

## Objective
Inspect every relevant file in the target workspace to detect exposed credentials, hardcoded secrets, leaked API tokens, private keys, and accidental `.env` or config exposures—without ever printing raw secret values in full.

## Rules & Safety
- **Never expose full secrets:** Mask every detected credential in your report (show only the first 4 and last 4 characters, e.g., `sk_live_****9a2f`).
- **Do not modify files automatically:** Report findings and provide exact remediation steps unless the user explicitly asks you to patch the files.
- **Skip binary/build artifacts only:** Ignore `.git/`, `node_modules/`, `__pycache__/`, `.next/`, `dist/`, `build/`, and binary media/archives, but scan **all** source code, config files, `.env*`, CI/CD workflows, Dockerfiles, scripts, and documentation files.
- **Transparent fallback reporting:** Always state which scanner path ran (`Python script`, `Node.js script`, or `Manual fallback`) and clearly report if automated script tests could not run due to missing runtimes or dependencies.

## Workflow
1. **Fallback Chain for Automated Scan:**
   - **Attempt 1 (Python):** Try running `python3 scripts/scan_secrets.py .` (or `python scripts/scan_secrets.py .`) on the target directory.
   - **Attempt 2 (Node.js):** If Python fails or is unavailable, run `node scripts/scan_secrets.js .`.
   - **Attempt 3 (Manual Fallback):** If both Python and Node.js fail or are unavailable, proceed with manual file and pattern inspection using `references/secret-patterns.md` and editor/agent search tools, and explicitly note in the report that automated script scans could not be executed because Python and Node.js were unavailable or missing dependencies.
2. **Contextual & Manual Verification:**
   - Inspect every candidate flagged by the script (or found manually) to separate real/suspicious secrets from obvious test placeholders (such as strings containing `FAKE`, `YOUR_API_KEY_HERE`, or `EXAMPLE`).
   - Check high-risk files manually: `.env`, `.env.local`, `.env.production`, `.gitignore` (verify `.env*` is ignored), `docker-compose.yml`, `.github/workflows/*`, `firebase.json`, `wrangler.toml`, and client-side JS/HTML files.
3. **Classify Severity:**
   - **Critical:** Live cloud/payment/AI/database credentials (`AWS`, `Stripe live`, `OpenAI/Anthropic/Groq/Gemini`, `GitHub PAT`, `PRIVATE KEY` blocks, database URLs with embedded passwords).
   - **High:** Webhook secrets, JWT signing secrets, SMTP/email passwords, OAuth client secrets, or `.env` files tracked by Git.
   - **Medium:** Hardcoded internal URLs with tokens, weak default passwords, or suspicious high-entropy strings in non-test files.
   - **Low / Info:** Test/sandbox keys, obvious `FAKE`/placeholder strings worth hardening, or `.env` missing from `.gitignore`.
4. **Generate Actionable Report:**
   - Output the structured report below with exact file paths, line numbers, masked values, scan method status, and step-by-step rotation/remediation guidance.

## Output Format

### Scan Summary
- **Files Scanned:** `<count>`
- **Scanner Mode Used:** `<Python (scan_secrets.py) | Node.js (scan_secrets.js) | Manual Fallback (automated scripts unavailable)>`
- **Findings:** `<Critical> Critical | <High> High | <Medium> Medium | <Low> Low`
- **Git Hygiene Check:** `<Status of Git repo, .gitignore, and tracked .env files>`

### Detailed Findings
List confirmed leaks and notable candidate strings (clearly separating verified/high-risk secrets from `FAKE`/placeholder strings):
- **Location:** `<file_path>:<line_number>`
- **Masked Value:** `<first4>****<last4>`
- **Assessment:** `<Risk or placeholder status>`
- **Fix:** `<Actionable fix>`

### Remediation & Prevention Checklist
- Provide exact commands and rules to protect secrets, configure `.gitignore`, check Git status/ignore rules, and rotate/purge any real exposed credentials.