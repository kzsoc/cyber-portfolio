#!/usr/bin/env python3
"""Secrets scanner — ищет ключи/токены/пароли в файлах и git-репозиториях.

Использование:
    python3 scan.py /путь/к/репо
    python3 scan.py /путь/к/репо --redact
    python3 scan.py /путь/к/репо --json
"""

import argparse
import json
import math
import re
import sys
from pathlib import Path

# --- Паттерны -------------------------------------------------------------
# (название, скомпилированный regex, важность)
PATTERNS = [
    ("AWS Access Key", re.compile(r"\b(AKIA[0-9A-Z]{16})\b"), "high"),
    ("GitHub PAT", re.compile(r"\b(ghp_[A-Za-z0-9]{36})\b"), "high"),
    ("GitHub OAuth", re.compile(r"\b(gho_[A-Za-z0-9]{36})\b"), "high"),
    ("Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{10,})\b"), "high"),
    ("Private Key Block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"), "high"),
    ("Google API Key", re.compile(r"\b(AIza[0-9A-Za-z_\-]{35})\b"), "high"),
    ("Stripe Secret Key", re.compile(r"\b(sk_live_[0-9a-zA-Z]{24,})\b"), "high"),
    ("Generic Secret Assignment", re.compile(
        r"(?i)\b(?:password|passwd|secret|api_?key|token)\b\s*[:=]\s*[\"']?([^\s\"',;]{6,})"), "medium"),
]

SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
MAX_FILE_SIZE = 1_000_000  # 1 MB
MIN_ENTROPY = 3.0          # порог для generic-секретов

STOPWORDS = {"password", "secret", "token", "apikey", "example", "changeme",
             "your_*,", "none", "null", "true", "false", "integer", "string"}


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def mask(value: str) -> str:
    if len(value) <= 8:
        return "*" * len(value)
    return value[:4] + "*" * (len(value) - 8) + value[-4:]


def scan_file(path: Path, redact: bool):
    findings = []
    try:
        if path.stat().st_size > MAX_FILE_SIZE:
            return findings
        text = path.read_text(encoding="utf-8", errors="ignore")
    except (OSError, PermissionError):
        return findings

    for lineno, line in enumerate(text.splitlines(), 1):
        for name, rx, severity in PATTERNS:
            for m in rx.finditer(line):
                value = m.group(1) if m.groups() else m.group(0)
                # фильтр мусора для generic-паттерна
                if name.startswith("Generic"):
                    low = value.strip("\"'").lower()
                    if low in STOPWORDS:
                        continue
                    if shannon_entropy(value) < MIN_ENTROPY:
                        continue
                shown = mask(value) if redact else value
                findings.append({
                    "file": str(path),
                    "line": lineno,
                    "type": name,
                    "severity": severity,
                    "value": shown,
                })
    return findings


def iter_files(root: Path):
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip"}:
            continue
        yield p


def main():
    ap = argparse.ArgumentParser(description="Secrets scanner")
    ap.add_argument("path", help="каталог или файл для скана")
    ap.add_argument("--redact", action="store_true", help="маскировать найденные ключи")
    ap.add_argument("--json", action="store_true", help="вывод в JSON")
    args = ap.parse_args()

    root = Path(args.path).expanduser().resolve()
    if not root.exists():
        sys.exit(f"нет такого пути: {root}")

    files = [root] if root.is_file() else list(iter_files(root))
    findings = []
    for f in files:
        findings.extend(scan_file(f, redact=args.redact))

    if args.json:
        print(json.dumps(findings, ensure_ascii=False, indent=2))
    elif not findings:
        print(f"Сканировано файлов: {len(files)}")
        print("Секретов не найдено.")
    else:
        print(f"Сканировано файлов: {len(files)}")
        print(f"Найдено: {len(findings)}\n")
        for f in findings:
            rel = f["file"]
            print(f"[{f['severity'].upper():6}] {f['type']}")
            print(f"         {rel}:{f['line']}")
            print(f"         {f['value']}\n")

    # exit code 1 если найдено — удобно для CI
    sys.exit(1 if findings else 0)


if __name__ == "__main__":
    main()
