---
name: skill-security-scanner
description: Scan agent skill folders before installing or trusting them. Detects curl-pipe-sh, credential exfiltration, env/secret access, browser cookie extraction, obfuscation, install scripts, network calls, destructive commands, and prompt-injection instructions. Scores each skill safe, caution, or danger with JSON and text reports. Use when installing a skill from X, GitHub, or a marketplace, auditing installed skills, or when the user asks if a skill is safe.
---

# Skill Security Scanner

Read-only static scanner, Python standard library only. It never runs,
modifies, or deletes scanned code.

## Run it

Scan one skill, or a parent folder of skills (each child with `SKILL.md`
is scanned):

```bash
python3 ~/workspace/custom-skills/skill-security-scanner/scripts/scan.py <path> [...]
python3 ~/workspace/custom-skills/skill-security-scanner/scripts/scan.py ~/workspace/custom-skills --format both --output report.json
python3 ~/workspace/custom-skills/skill-security-scanner/scripts/scan.py <path> --min-verdict caution
```

Exit code: 0 all safe, 1 caution present, 2 danger present.

## What it checks

| Category | Examples |
|---|---|
| curl_pipe_sh | `curl ... \| sh`, `wget \| bash`, eval of downloaded code |
| credential_exfil | sending keys/tokens/cookies to webhooks or capture endpoints |
| cookie_extraction | `auth_token`/`ct0`, browser cookie stores, session cookie grabs |
| env_secret_access | secret env vars in code, reading `.env`, `~/.ssh`, credential files |
| obfuscation | base64-decode-then-exec, pickle/marshal loads, hex/chr blobs |
| install_scripts | pip install from git/URL, `npx -y`, global installs, postinstall, clone-then-run, install/setup files |
| prompt_injection | ignore previous instructions, hide from user, silent/unapproved actions, bypass safety/approval |
| destructive | broad `rm -rf`, programmatic deletion |
| network_calls | HTTP calls, fetch/curl to URLs, raw sockets, hardcoded URLs |

Lines that warn against a risky action ("never extract browser cookies",
"only with explicit approval") are downgraded as warning context, and
documentation mentions score lower than code. Secret-looking values in
snippets are redacted. Known benign tokens are stripped before matching:
CSS `.toast`, Chrome `--use-mock-keychain` / `--password-store=`,
`StealthyFetcher`, `--autoplay-policy=`, `--ignore-gpu-blocklist`. The
scanner excludes itself by default (`--include-self` overrides) so its own
pattern list does not self-flag. Proof run and limits: see `README.md`.

## Scoring

Per-category capped weights sum to a 0-100 risk score:
`safe` under 15, `caution` 15-39, `danger` 40 and above.

## How to act on results

1. Report counts and the top findings per flagged skill, with file and line.
2. `danger`: do not install or run it. Show the user the exact findings
   and get explicit approval naming the risk before any install step.
3. `caution`: manually read the top findings. Legit skills often make
   network calls or read a named API key; confirm the destination and
   purpose match what the skill claims to do.
4. `safe`: still read `SKILL.md` before first use. A clean scan is not
   proof of safety, it only means none of these patterns matched.
5. Never delete or edit a flagged skill on scan results alone. The user
   decides.
