# Secrets Scanner

This script is made for catching passwords, secret data, and so on.

## How to run

```bash
python3 tools/secrets-scanner/scan.py <path to project>
```

You need to specify the path to the project where you want to use it in order to get data.

## What it does

The script scans everything inside the project or path, and then outputs the data — if it finds something, it will print the password or data.

## Options

```bash
# With masking of found keys (full key is not exposed)
python3 tools/secrets-scanner/scan.py <path> --redact

# JSON output (convenient for CI)
python3 tools/secrets-scanner/scan.py <path> --json
```

The script works with any project.

## What it searches for

- AWS keys
- GitHub PAT / OAuth tokens
- Slack tokens
- Google API keys
- Stripe keys
- Private keys (SSH/RSA)
- Passwords and secrets like `password = ...`

## Example output

```
Scanned files: 6
Found: 3

[HIGH  ] AWS Access Key
         config.py:1
         AKIA************MPLE
```

Keys are masked so the full secret does not end up in a report or log.

## Notes

- Exit code is `1` if secrets are found, `0` otherwise — can be used in CI.
- Generic secrets are filtered by stopwords and Shannon entropy to reduce noise.
