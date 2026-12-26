# Bounty Guard

**Security Scanner CLI for Bounty Hunters**

Scan repositories for exposed secrets, vulnerable dependencies, and risky file permissions before you place a bid on trybounty.ai. Built to help you assess technical risk fast — so you bid smarter, not just lower.

## Why this matters for bounty hunting

Before you bid on a bounty, you should know:
- Are there API keys, tokens, or passwords committed in the code?
- Are dependencies outdated or known-vulnerable?
- Are there world-writable files or overly permissive configs?

Bounty Guard answers these in seconds, giving you a risk report you can attach to your bid message.

## Install

```bash
git clone https://github.com/ihzamahendra182-bit/bounty-guard.git
cd bounty-guard
npm install
```

## Usage

```bash
# Scan a repository (default: current directory)
node src/index.js scan

# Scan a specific path
node src/index.js scan /path/to/repo

# Output JSON report
node src/index.js scan --json > report.json
```

## What it scans

| Check | What it looks for |
|-------|-------------------|
| Exposed secrets | API keys, tokens, passwords, private keys in source files |
| Vulnerable deps | Outdated packages with known issues (package-lock.json) |
| File permissions | World-writable files, executable scripts without shebang |
| Config risks | `.env` files committed, debug mode enabled, CORS wildcard |

## Output

```
=== Bounty Guard Scan Report ===
Target: .
Files scanned: 47
Secrets found: 3 (HIGH)
Vulnerable deps: 1 (MEDIUM)
Permission issues: 2 (LOW)
Risk score: 7.2 / 10
```

See `REPORT.md` for a full example.

## License

MIT — free to use, fork, and modify.