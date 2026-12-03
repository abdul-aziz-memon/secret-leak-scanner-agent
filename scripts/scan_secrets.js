#!/usr/bin/env node
/** Zero-dependency Node.js secret & API leak scanner for repositories. */

const fs = require("fs");
const path = require("path");

const SKIP_DIRS = new Set([
  ".git", "node_modules", "__pycache__", ".next", "dist", "build",
  ".venv", "venv", "env", ".idea", ".vscode", "coverage", ".turbo"
]);

const BINARY_EXTS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
  ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz",
  ".woff", ".woff2", ".ttf", ".eot", ".exe", ".dll", ".so", ".pyc"
]);

const RULES = [
  { name: "AWS Access Key ID", severity: "Critical", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "Google / Gemini API Key", severity: "Critical", regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g },
  { name: "OpenAI API Key", severity: "Critical", regex: /\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: "Anthropic API Key", severity: "Critical", regex: /\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b/g },
  { name: "Groq API Key", severity: "Critical", regex: /\bgsk_[A-Za-z0-9]{12,}\b/g },
  { name: "GitHub Token", severity: "Critical", regex: /\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { name: "Stripe Secret Key", severity: "Critical", regex: /\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b/g },
  { name: "Stripe Test Key", severity: "Low", regex: /\b(?:sk|rk)_test_[0-9a-zA-Z]{24,}\b/g },
  { name: "Slack Token", severity: "High", regex: /\bxox[baprs]-[0-9a-zA-Z-]{10,}\b/g },
  { name: "Private Key Header", severity: "Critical", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g },
  { name: "Database URI with Password", severity: "Critical", regex: /\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s'"]+:[^@\s'"]+@[^\s'"]+/g },
  {
    name: "Hardcoded Credential Assignment",
    severity: "High",
    regex: /\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|password|passwd)\b\s*[:=]\s*['"]([A-Za-z0-9_\-./+=]{12,})['"]/gi
  }
];

const PLACEHOLDERS = ["fake", "example", "placeholder", "your_", "changeme", "dummy", "sample", "test_", "xxxx", "12345"];

function entropy(str) {
  if (!str) return 0;
  const freq = {};
  for (const ch of str) freq[ch] = (freq[ch] || 0) + 1;
  const len = str.length;
  return Object.values(freq).reduce((sum, count) => {
    const p = count / len;
    return sum - p * Math.log2(p);
  }, 0);
}

function mask(val) {
  if (!val || val.length <= 8) return "****";
  return `${val.slice(0, 4)}****${val.slice(-4)}`;
}

function isPlaceholder(val) {
  const low = val.toLowerCase();
  return PLACEHOLDERS.some((p) => low.includes(p));
}

function scan(rootDir) {
  const findings = [];
  let filesScanned = 0;

  function walk(current) {
    let entries;
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (!SKIP_DIRS.has(entry.name)) walk(path.join(current, entry.name));
        continue;
      }

      const fullPath = path.join(current, entry.name);
      const ext = path.extname(entry.name).toLowerCase();
      if (BINARY_EXTS.has(ext)) continue;

      let stat;
      try {
        stat = fs.statSync(fullPath);
        if (!stat.isFile() || stat.size > 1_500_000) continue;
      } catch {
        continue;
      }

      let content;
      try {
        content = fs.readFileSync(fullPath, "utf8");
      } catch {
        continue;
      }

      filesScanned += 1;
      const relPath = path.relative(rootDir, fullPath).replace(/\\/g, "/");
      const lines = content.split(/\r?\n/);

      lines.forEach((line, idx) => {
        for (const rule of RULES) {
          rule.regex.lastIndex = 0;
          let match;
          while ((match = rule.regex.exec(line)) !== null) {
            const raw = match[1] || match[0];
            const placeholder = isPlaceholder(raw);
            if (rule.name === "Hardcoded Credential Assignment" && entropy(raw) < 3.0) continue;
            findings.push({
              type: rule.name,
              severity: placeholder ? "Low" : rule.severity,
              likely_placeholder: placeholder,
              file: relPath,
              line: idx + 1,
              masked: mask(raw)
            });
          }
        }
      });
    }
  }

  walk(rootDir);
  return {
    scanner: "node",
    files_scanned: filesScanned,
    total_findings: findings.length,
    findings
  };
}

const target = path.resolve(process.argv[2] || ".");
console.log(JSON.stringify(scan(target), null, 2));