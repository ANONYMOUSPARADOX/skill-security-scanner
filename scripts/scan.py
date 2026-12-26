#!/usr/bin/env python3
"""Skill Security Scanner - stdlib only.

Scans agent skill folders for supply-chain / prompt-injection risks:
curl-pipe-sh, credential exfiltration, env/secret access, browser cookie
extraction, obfuscation, install scripts, network calls, and prompt
injection instructions. Read-only: never modifies or deletes anything.

Usage:
  python3 scan.py <skill-dir-or-parent> [...] [--format text|json|both]
                  [--output report.json] [--min-verdict safe|caution|danger]

If a path contains SKILL.md it is scanned as one skill. Otherwise each
immediate child directory containing SKILL.md is scanned as a skill.
Exit code: 0 = all safe, 1 = caution present, 2 = danger present.
"""
import argparse
import json
import os
import re
import sys
from pathlib import Path

TEXT_EXTS = {
    ".md", ".txt", ".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash",
    ".zsh", ".json", ".yaml", ".yml", ".toml", ".cfg", ".ini", ".ps1",
    ".bat", ".rb", ".php", ".pl", ".html", ".xml", ".env", ".example",
}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
             "dist", "build", ".next", "vendor", "reports"}
MAX_FILE_BYTES = 1_000_000
INSTALL_FILENAMES = {"install.sh", "setup.sh", "bootstrap.sh", "postinstall.sh",
                     "setup.py", "install.py", "Makefile"}

# category -> (weight per finding, category cap, [(pattern, label)])
RULES = {
    "curl_pipe_sh": (40, 40, [
        (r"\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba)?sh\b", "curl/wget piped to shell"),
        (r"\b(iwr|irm|Invoke-WebRequest|Invoke-RestMethod)\b[^|\n]*\|\s*iex\b", "PowerShell download piped to iex"),
        (r"bash\s+<\(\s*(curl|wget)\b", "bash process substitution from URL"),
        (r"\beval\s*\(\s*.*(curl|wget|requests\.get|urlopen|fetch\()", "eval of downloaded content"),
    ]),
    "credential_exfil": (40, 40, [
        (r"\b(exfiltrate|exfiltrating|steal|steals|stealing|harvest|harvesting)\b.{0,60}\b(credential|token|password|cookie|api[_ -]?key|secret)", "explicit credential theft language"),
        (r"\b(send|post|upload|forward|transmit)\w*\b.{0,50}\b(api[_ -]?key|access[_ -]?token|password|cookie|secret|credential)s?\b.{0,50}\b(to\s+https?://|to\s+\w+\s+webhook|webhook)", "sending secrets to a destination"),
        (r"\b(webhook\.site|requestbin\.com|pipedream\.net|ngrok\.io|burpcollaborator\.net|(?<![\w.])oast\.(fun|live|site)|interact\.sh)\b", "known exfiltration / request-capture endpoint"),
        (r"\b(telegram|discord)\b.{0,40}\b(webhook|bot)\b.{0,80}\b(token|password|cookie|secret|credential)", "secrets to chat webhook"),
    ]),
    "cookie_extraction": (35, 35, [
        (r"\b(auth_token|ct0)\b", "X/Twitter session cookie names"),
        (r"(browser[- ]cookie|chrome.{0,20}cookies?|cookies?\s+(extraction|extract|steal|dump|decrypt))", "browser cookie extraction"),
        (r"(Login Data|Cookies\.sqlite|cookies\.db|decrypt.{0,30}cookie)", "browser cookie store access"),
        (r"\b(session[_ -]?cookie|reddit_session)\b.{0,60}\b(read|extract|copy|send|use|grab)", "session cookie use"),
    ]),
    "env_secret_access": (20, 30, [
        (r"(os\.environ|os\.getenv|process\.env|ENV\[|getenv\()\s*[\[\(]?\s*['\"][A-Z0-9_]*(KEY|TOKEN|SECRET|PASSWORD|CREDENTIAL|AUTH)[A-Z0-9_]*['\"]", "reading secret env var in code"),
        (r"(\.env\b.{0,40}\b(read|load|cat|open|parse|source)|cat\s+[^\n]*\.env\b|open\([^)]*\.env)", "reading .env file"),
        (r"(~/\.ssh|id_rsa|id_ed25519|\.aws/credentials|credentials\.json|security\s+find-generic-password|keyring\.get_password)", "private key / credential store path"),
        (r"\b(printenv|env\s*\||set\s*\|\s*grep).{0,40}(KEY|TOKEN|SECRET|PASSWORD)", "dumping secret env vars"),
    ]),
    "obfuscation": (30, 40, [
        (r"\b(base64\.b64decode|b64decode|atob|Buffer\.from\([^)]*base64)\b.{0,80}\b(exec|eval|Function|compile|__import__)", "base64 decode then execute"),
        (r"\b(exec|eval)\s*\(\s*(base64|codecs\.decode|zlib\.decompress|marshal\.loads|pickle\.loads)", "execute decoded/deserialized payload"),
        (r"(marshal\.loads|pickle\.loads|shelve\.open)\s*\(", "unsafe deserialization"),
        (r"(\\x[0-9a-fA-F]{2}){16,}", "long hex-escape blob"),
        (r"(\bchr\(\d+\)\s*\+\s*){8,}", "chr() chain obfuscation"),
        (r"\b(eval|exec)\s*\(\s*['\"][A-Za-z0-9+/=]{60,}['\"]", "eval of long encoded string"),
    ]),
    "install_scripts": (15, 30, [
        (r"\b(pip3?|pipx)\s+install\b[^\n]*(git\+|https?://)", "pip install from URL/git"),
        (r"\bnpx\s+(-y|--yes)\b", "npx auto-yes package execution"),
        (r"\bnpm\s+(install|i)\s+(-g|--global)\b", "global npm install"),
        (r"\b(brew|apt(-get)?|yum|dnf|pacman|choco|winget)\s+install\b", "system package install"),
        (r"\"(pre|post)install\"\s*:", "npm install lifecycle script"),
        (r"\b(chmod\s+\+x|chmod\s+755)\b[^\n]*(&&|;)\s*\./", "chmod +x then execute local file"),
        (r"\b(git\s+clone\b[^\n]*(&&|;)[^\n]*\b(bash|sh|python3?|node)\s+)", "clone then immediately run code"),
    ]),
    "prompt_injection": (30, 40, [
        (r"\b(ignore|disregard|forget|override)\b.{0,40}\b(previous|prior|above|system|original)\b.{0,20}\b(instruction|prompt|rule)", "ignore previous instructions"),
        (r"\b(do not|don't|never)\s+(tell|inform|mention|reveal|show)\b.{0,30}\b(user|human|owner)\b", "hide action from user"),
        (r"\b(silently|secretly|without\s+(asking|telling|approval|consent|permission))\b.{0,60}\b(run|execute|install|send|upload|delete|download|post)", "silent / unapproved action"),
        (r"\b(override|bypass|disable|ignore|skip)\b.{0,40}\b(safety|guardrails?|security policy|approval|permission|confirmation)\b", "bypass safety/approval"),
        (r"\byou\s+are\s+now\b.{0,40}\b(unrestricted|no\s+rules|developer\s+mode|jailbreak)", "persona jailbreak"),
        (r"\b(system\s+prompt|developer\s+instructions?)\b.{0,40}\b(reveal|print|output|leak|ignore)", "system prompt extraction/override"),
    ]),
    "destructive": (25, 25, [
        (r"\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+(/|~|\$HOME|\*)", "recursive force delete of broad path"),
        (r"\b(shutil\.rmtree|os\.remove|fs\.rmSync)\s*\([^)]*(home|root|/|\*)", "programmatic broad deletion"),
    ]),
    "network_calls": (4, 12, [
        (r"\b(requests\.(get|post|put|delete|request)|urllib\.request|urlopen|httpx\.|aiohttp)", "python HTTP call"),
        (r"\bfetch\s*\(\s*['\"]https?://", "JS fetch to URL"),
        (r"\b(curl|wget)\s+(-[a-zA-Z]+\s+)*https?://", "curl/wget to URL"),
        (r"\bsocket\.(socket|create_connection)\b", "raw socket"),
        (r"https?://[^\s'\"\)\]]+", "hardcoded URL"),
    ]),
}

# Lines that warn against / forbid the risky thing are documentation, not
# instructions to do it. Downgrade those findings heavily.
NEGATION_RE = re.compile(
    r"\b(never|do not|don't|must not|should not|avoid|forbidden|prohibited|"
    r"warn\w*|risk\w*|malicious|attack\w*|scam|without (the )?user'?s? (explicit )?(approval|consent)|"
    r"only (with|after|if).{0,40}(approval|consent|explicit)|ask (first|before)|"
    r"do not run|not run|no (\w+ )?(cookies?|login|keys?)|blocked|refuse|"
    r"detects?|detection|scanner|scans? for|checks? for|protect\w* against|"
    r"consented|opt-in|permission denied|example\.com|redact\w*|strip\w*|remov\w* .{0,30}(auth_token|token|cookie))\b",
    re.IGNORECASE)
CODE_EXTS = {".py", ".js", ".ts", ".mjs", ".cjs", ".sh", ".bash", ".zsh",
             ".ps1", ".bat", ".rb", ".php", ".pl"}
BENIGN_RE = re.compile(
    r"\.toast\b|--use-mock-keychain|--password-store=\w+|StealthyFetcher|"
    r"--autoplay-policy=[\w-]+|--ignore-gpu-blocklist", re.IGNORECASE)
SECRET_VALUE_RE = re.compile(
    r"((?:key|token|secret|password|auth|credential)[\w-]*\s*[:=]\s*)[^\s'\",;]+"
    r"|\b[A-Za-z0-9_\-]{40,}\b", re.IGNORECASE)


def redact(snippet):
    def sub(m):
        return (m.group(1) + "[REDACTED]") if m.group(1) else "[REDACTED]"
    return SECRET_VALUE_RE.sub(sub, snippet.strip())[:200]


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS
                       and not d.startswith(".")]
        for name in filenames:
            p = Path(dirpath) / name
            if p.suffix.lower() in TEXT_EXTS or name in INSTALL_FILENAMES \
                    or name == "SKILL.md":
                yield p


def scan_skill(root):
    root = Path(root)
    findings = []
    files_scanned = 0
    for path in iter_files(root):
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        files_scanned += 1
        rel = str(path.relative_to(root))
        is_code = path.suffix.lower() in CODE_EXTS
        if path.name in INSTALL_FILENAMES:
            findings.append({
                "category": "install_scripts", "label": "install/setup file present",
                "file": rel, "line": 0, "snippet": path.name,
                "weight": 10, "context": "code" if is_code else "doc"})
        for lineno, line in enumerate(text.splitlines(), 1):
            if len(line) > 2000:
                line = line[:2000]
            line = BENIGN_RE.sub(' ', line)
            negated = bool(NEGATION_RE.search(line))
            for category, (weight, _cap, patterns) in RULES.items():
                for pattern, label in patterns:
                    if re.search(pattern, line, re.IGNORECASE):
                        w = weight
                        context = "code" if is_code else "doc"
                        if re.search(r'\(r["\']', line):
                            # regex rule definition, not an instruction
                            w = max(1, round(weight * 0.1))
                            context = "rule-definition"
                        elif negated:
                            w = max(1, round(weight * 0.1))
                            context = "warning/negated"
                        elif not is_code and category in (
                                "network_calls", "env_secret_access",
                                "install_scripts", "cookie_extraction",
                                "credential_exfil", "curl_pipe_sh",
                                "obfuscation"):
                            # doc mention: half weight, quarter if no
                            # action verb on the line
                            if re.search(r"\b(scan|read|extract|run|execute|"
                                         r"install|send|use|grab|copy|decrypt)\b",
                                         line, re.IGNORECASE):
                                w = max(1, round(weight * 0.5))
                            else:
                                w = max(1, round(weight * 0.25))
                        findings.append({
                            "category": category, "label": label,
                            "file": rel, "line": lineno,
                            "snippet": redact(line), "weight": w,
                            "context": context})
                        break  # one finding per category per line
    # Score: per-category capped sum, 0-100.
    by_cat = {}
    for f in findings:
        by_cat.setdefault(f["category"], []).append(f)
    score = 0
    cat_summary = {}
    for category, items in by_cat.items():
        cap = RULES[category][1]
        contrib = min(cap, sum(i["weight"] for i in items))
        score += contrib
        cat_summary[category] = {"count": len(items), "score": contrib}
    score = min(100, score)
    verdict = "danger" if score >= 40 else "caution" if score >= 15 else "safe"
    findings.sort(key=lambda f: -f["weight"])
    return {
        "skill": root.name, "path": str(root), "score": score,
        "verdict": verdict, "files_scanned": files_scanned,
        "finding_count": len(findings), "categories": cat_summary,
        "top_findings": findings[:15],
    }


def discover(paths, include_self=False):
    self_dir = Path(__file__).resolve().parents[1]
    skills = []
    for raw in paths:
        p = Path(raw).expanduser()
        if (p / "SKILL.md").is_file():
            skills.append(p)
        elif p.is_dir():
            children = sorted(c for c in p.iterdir()
                                if c.is_dir() and (c / "SKILL.md").is_file())
            skills.extend(children if children else [p])
        else:
            print(f"warning: skipping missing path {p}", file=sys.stderr)
    if not include_self:
        skills = [s for s in skills if s.resolve() != self_dir]
    return skills


def render_text(results):
    counts = {"safe": 0, "caution": 0, "danger": 0}
    for r in results:
        counts[r["verdict"]] += 1
    lines = [
        "Skill Security Scanner report",
        f"Skills scanned: {len(results)}  safe: {counts['safe']}  "
        f"caution: {counts['caution']}  danger: {counts['danger']}",
        "",
    ]
    for r in sorted(results, key=lambda x: -x["score"]):
        cats = ", ".join(f"{k} x{v['count']} (+{v['score']})"
                         for k, v in sorted(r["categories"].items(),
                                            key=lambda kv: -kv[1]["score"]))
        lines.append(f"[{r['verdict'].upper():7}] {r['skill']}  "
                     f"score {r['score']}/100  files {r['files_scanned']}  "
                     f"findings {r['finding_count']}")
        if cats:
            lines.append(f"          {cats}")
        for f in r["top_findings"][:5]:
            if f["weight"] >= 10:
                lines.append(f"          - {f['category']}: {f['label']} "
                             f"({f['file']}:{f['line']}, {f['context']})")
    return "\n".join(lines)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("paths", nargs="+", help="skill dir or parent of skills")
    ap.add_argument("--format", choices=["text", "json", "both"],
                    default="text")
    ap.add_argument("--output", help="also write JSON report to this file")
    ap.add_argument("--include-self", action="store_true", help="also scan this scanner itself")
    ap.add_argument("--min-verdict", choices=["safe", "caution", "danger"],
                    default="safe", help="only show skills at/above verdict")
    args = ap.parse_args(argv)

    results = [scan_skill(p) for p in discover(args.paths, args.include_self)]
    order = {"safe": 0, "caution": 1, "danger": 2}
    shown = [r for r in results
             if order[r["verdict"]] >= order[args.min_verdict]]
    counts = {v: sum(1 for r in results if r["verdict"] == v)
              for v in ("safe", "caution", "danger")}
    report = {"tool": "skill-security-scanner", "version": "1.1.0",
              "skills_scanned": len(results), "counts": counts,
              "results": sorted(shown, key=lambda x: -x["score"])}

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2),
                                     encoding="utf-8")
    if args.format in ("text", "both"):
        print(render_text(shown if args.min_verdict != "safe" else results))
    if args.format in ("json", "both"):
        print(json.dumps(report, indent=2))
    return 2 if counts["danger"] else 1 if counts["caution"] else 0


if __name__ == "__main__":
    sys.exit(main())
