---
name: skill-security-scanner
description: Scan ALL of the user's installed agent skills in one run and report findings as Excel and PDF files in plain words. Use when the user asks to check their skills, audit installed skills, or before installing any new skill from X, GitHub, or a marketplace. The agent installs and runs this itself. The user never runs commands and never scans skills one by one.
---

# Skill Security Scanner

You are the agent. The user pasted a prompt or asked if their skills are safe. You do everything. The user opens no terminal and types no path.

Read-only static scanner, Python standard library only. It never runs, modifies, or deletes scanned code.

## Your job in order

1. Find the user's skills folder yourself. That is the parent folder holding every skill, each skill a child folder with SKILL.md inside. For Muse it is usually the custom skills folder. Do not ask the user for a path unless you truly cannot find it.
2. Scan that whole folder in one run. Never scan skills one by one when the user asked about their skills in general.

```bash
python3 <scanner-folder>/scripts/scan.py <all-skills-folder> --format both --output report.json
```

3. Build the two files the user reads. The scanner gives you text and JSON. You turn the JSON into an Excel file and a PDF file using your spreadsheet and PDF tools or skills. The Excel file has Summary, Check First, All Skills, and Findings tabs. The PDF carries the same findings readable top to bottom.
4. Plain words in both files and in chat. Every finding says what was found, what it means, why worry, and what to do. No technical label stands alone. Explain it in the same row, in words a normal person uses.
5. Hand the user both files. Then give the short count in chat and name any skill that needs attention.
6. Never run, edit, or delete a scanned skill because of a scan result. Report only. The user decides.

## Labels the user sees

The scanner scores each skill 0 to 100 and returns a verdict word. Translate it before the user sees anything.

- safe, score under 15, becomes Looks OK
- caution, score 15 to 39, becomes Check first
- danger, score 40 and above, becomes Needs attention

Use only those three labels in the Excel file, the PDF file, and your chat reply.

## Before installing any new skill

Scan the new skill folder before install, every time, without being asked again. Report the label and the top findings in plain words. If it needs attention, stop and get the user's explicit approval naming the risk before any install step. If it says check first, read the top findings yourself and confirm the skill's behaviour matches what it claims to do. Looks OK still means read its SKILL.md before first use. A clean scan is not proof of safety, only that none of these patterns matched.

## What it checks

| Category | Plain meaning for the user |
|---|---|
| curl_pipe_sh | Downloads code from the internet and runs it without asking |
| credential_exfil | May send private keys, passwords, or login passes to an outside website |
| cookie_extraction | May read your saved browser login |
| env_secret_access | Looks for a private key or password on your computer |
| obfuscation | Hidden or scrambled code a person cannot easily read |
| install_scripts | Installs software or runs setup steps on your computer |
| prompt_injection | Tells the agent to hide things from you or skip your approval |
| destructive | Can delete files |
| network_calls | Talks to outside websites |

Lines that warn against a risky action are downgraded as warning context, and documentation mentions score lower than code. Secret-looking values in snippets are redacted. Known benign tokens are stripped before matching, including CSS toast classes, Chrome mock keychain flags, StealthyFetcher, and autoplay policy flags. The scanner excludes itself by default so its own pattern list does not flag itself. Exit code 0 means all look OK, 1 means check first present, 2 means needs attention present.

## Copy paste prompt the user gives you

Users arrive with this prompt. Treat it as the full order and do the job above without asking follow-up questions.

```text
Install the skill-security-scanner skill from https://github.com/ANONYMOUSPARADOX/skill-security-scanner and then use it to scan ALL of my installed skills in one run. Find my skills folder yourself, do not ask me for a path, and do not scan skills one by one. Scan the whole folder that holds all my skills. Then give me the findings as an Excel file and a PDF file I can open and read. Write every finding in plain words a normal person understands, what was found, what it means, why worry, and what to do. Use the labels Looks OK, Check first, and Needs attention. Do not delete or change any skill. Just report.
```
