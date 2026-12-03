```markdown
# Security Policy

## Scope & Safe Handling
`secret-leak-scanner` is designed strictly for defensive auditing of local repositories and codebases.

- **No Network Exfiltration:** Neither `scan_secrets.py` nor `scan_secrets.js` makes external network requests. All file scanning happens locally.
- **Automatic Redaction:** Detected credentials are masked in output reports (`first4****last4`) to reduce accidental shoulder-surfing or log exposure.
- **Test Safely:** Never commit real API keys, tokens, or `.env` files to test this skill. Always use clearly labeled dummy placeholders (such as `FAKE` or `EXAMPLE`).

## Reporting a Vulnerability
If you discover a security bug, bypass, or false-negative issue in `secret-leak-scanner`:
1. Do **not** post real credentials in public issues.
2. Open a GitHub Security Advisory or contact **AbdulAziz Memon** via [github.com/abdul-aziz-memon](https://github.com/abdul-aziz-memon) OR gmail: xantrailstudio@gmail.com with reproduction steps and sample dummy patterns.