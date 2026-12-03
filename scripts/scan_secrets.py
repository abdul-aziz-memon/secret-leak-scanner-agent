#!/usr/bin/env python3
"""Zero-dependency Python secret & API leak scanner for repositories."""

import json
import math
import os
import re
import sys
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "__pycache__", ".next", "dist", "build",
    ".venv", "venv", "env", ".idea", ".vscode", "coverage", ".turbo"
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg",
    ".mp4", ".mp3", ".wav", ".pdf", ".zip", ".tar", ".gz",
    ".woff", ".woff2", ".ttf", ".eot", ".exe", ".dll", ".so", ".pyc"
}

RULES = [
    ("AWS Access Key ID", "Critical", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Google / Gemini API Key", "Critical", re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")),
    ("OpenAI API Key", "Critical", re.compile(r"\bsk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}\b")),
    ("Anthropic API Key", "Critical", re.compile(r"\bsk-ant-api03-[A-Za-z0-9_-]{20,}\b")),
    ("Groq API Key", "Critical", re.compile(r"\bgsk_[A-Za-z0-9]{12,}\b")),
    ("GitHub Token", "Critical", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{36,}|github_pat_[A-Za-z0-9_]{22,})\b")),
    ("Stripe Secret Key", "Critical", re.compile(r"\b(?:sk|rk)_live_[0-9a-zA-Z]{24,}\b")),
    ("Stripe Test Key", "Low", re.compile(r"\b(?:sk|rk)_test_[0-9a-zA-Z]{24,}\b")),
    ("Slack Token", "High", re.compile(r"\bxox[baprs]-[0-9a-zA-Z-]{10,}\b")),
    ("Private Key Header", "Critical", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("Database URI with Password", "Critical", re.compile(r"\b(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]+@[^\s'\"]+")),
    ("Hardcoded Credential Assignment", "High", re.compile(
        r"(?i)\b(?:api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|jwt[_-]?secret|password|passwd)\b\s*[:=]\s*['\"]([A-Za-z0-9_\-./+=]{12,})['\"]"
    )),
]

PLACEHOLDER_WORDS = ("fake", "example", "placeholder", "your_", "changeme", "dummy", "sample", "test_", "xxxx", "12345")


def shannon_entropy(data: str) -> float:
    if not data:
        return 0.0
    counts = {c: data.count(c) for c in set(data)}
    length = len(data)
    return -sum((count / length) * math.log2(count / length) for count in counts.values())


def mask_secret(val: str) -> str:
    if len(val) <= 8:
        return "****"
    return f"{val[:4]}****{val[-4:]}"


def is_placeholder(val: str) -> bool:
    low = val.lower()
    return any(p in low for p in PLACEHOLDER_WORDS)


def scan_directory(root: Path) -> dict:
    findings = []
    files_scanned = 0

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for filename in filenames:
            filepath = Path(dirpath) / filename
            if filepath.suffix.lower() in BINARY_EXTS:
                continue
            try:
                if filepath.stat().st_size > 1_500_000:
                    continue
                content = filepath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            files_scanned += 1
            rel_path = str(filepath.relative_to(root)).replace("\\", "/")

            for line_no, line in enumerate(content.splitlines(), start=1):
                for rule_name, severity, pattern in RULES:
                    for match in pattern.finditer(line):
                        raw = match.group(1) if match.lastindex else match.group(0)
                        placeholder = is_placeholder(raw)
                        if rule_name == "Hardcoded Credential Assignment" and shannon_entropy(raw) < 3.0:
                            continue
                        findings.append({
                            "type": rule_name,
                            "severity": "Low" if placeholder else severity,
                            "likely_placeholder": placeholder,
                            "file": rel_path,
                            "line": line_no,
                            "masked": mask_secret(raw),
                        })

    return {
        "scanner": "python",
        "files_scanned": files_scanned,
        "total_findings": len(findings),
        "findings": findings,
    }


if __name__ == "__main__":
    target = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    result = scan_directory(target)
    print(json.dumps(result, indent=2))