# Secret Detection Reference

## High-Confidence Provider Patterns
- **AWS Access Key ID:** `AKIA[0-9A-Z]{16}` or `ASIA[0-9A-Z]{16}`
- **Google / Gemini / Firebase API Key:** `AIza[0-9A-Za-z\-_]{35}`
- **OpenAI API Key:** `sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}`
- **Anthropic API Key:** `sk-ant-api03-[A-Za-z0-9_-]{20,}`
- **Groq API Key:** `gsk_[A-Za-z0-9]{20,}`
- **GitHub Token:** `gh[pousr]_[A-Za-z0-9_]{36,}` or `github_pat_[A-Za-z0-9_]{22,}`
- **Stripe Secret / Webhook Key:** `(?:sk|rk)_(?:live|test)_[0-9a-zA-Z]{24,}` or `whsec_[0-9a-zA-Z]{24,}`
- **Slack Token / Webhook:** `xox[baprs]-[0-9a-zA-Z-]{10,}` or `https://hooks\.slack\.com/services/[A-Za-z0-9_/]+`
- **Telegram Bot Token:** `[0-9]{8,10}:[A-Za-z0-9_-]{35}`
- **Twilio Account / Auth:** `SK[0-9a-fA-F]{32}`
- **Private Keys (PEM / SSH / PGP):** `-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----`
- **Database Connection Strings with Credentials:** `(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s]+:[^@\s]+@[^\s]+`
- **Bearer / Basic Auth Headers:** `Authorization:\s*(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{16,}`

## Generic High-Risk Assignment Patterns
Flag assignments to variable names containing `secret`, `password`, `passwd`, `pwd`, `api_key`, `apikey`, `access_token`, `auth_token`, `private_key`, `client_secret`, or `jwt_secret` when assigned a literal string of 12+ characters. Note whether the string contains obvious test/placeholder markers (`fake`, `example`, `dummy`, `placeholder`, `your_`, `changeme`, `xxxx`).