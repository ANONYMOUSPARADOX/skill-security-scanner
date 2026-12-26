# Skill Security Scanner

Your agent checks all your skills for you. You do not run anything yourself. You do not open a terminal. You paste one prompt, your agent installs this scanner, scans every skill you already have in one run, and hands you the findings as an Excel file and a PDF file in plain words.

It never runs a scanned skill. It never changes or deletes your files.

## Copy paste this prompt to your agent

Copy the whole block below and paste it to Muse, or to any agent that can install skills and run code on your computer.

```text
Install the skill-security-scanner skill from https://github.com/ANONYMOUSPARADOX/skill-security-scanner and then use it to scan ALL of my installed skills in one run. Find my skills folder yourself, do not ask me for a path, and do not scan skills one by one. Scan the whole folder that holds all my skills. Then give me the findings as an Excel file and a PDF file I can open and read. Write every finding in plain words a normal person understands, what was found, what it means, why worry, and what to do. Use the labels Looks OK, Check first, and Needs attention. Do not delete or change any skill. Just report.
```

That is all you do. Your agent does the rest.

## What your agent does after you paste it

1. It installs this scanner as a skill, the same way it installs any other skill.
2. It finds the folder where all your skills live. For Muse that is usually your custom skills folder. Other agents keep skills in their own skills folder. Your agent already knows where yours is.
3. It runs the scanner once on that whole folder. Every skill inside gets checked in that one run. Nobody scans skills one by one.
4. It turns the results into an Excel file and a PDF file and gives you both files to open.
5. It tells you the short version in chat. How many skills look OK, how many to check first, and which ones need attention.

## What you get back

You get two files.

- The Excel file has a Summary tab, a Check First tab, an All Skills tab, and a Findings tab. The Findings tab explains every finding in plain words. What was found, what it means, why worry, and what to do.
- The PDF file says the same thing in a form you can read top to bottom or send to someone.

The sample-findings folder in this repo holds a real Excel file and a real PDF file from scanning 74 skills, so you can see exactly what your files will look like.

## How to read your result

- Looks OK means nothing worrying was found. Keep using it, and still read its SKILL.md once.
- Check first means something needs your eyes. The file explains what it means and what to do. Many good skills land here for honest reasons, like asking for a private key to do their job.
- Needs attention means stop and read before you trust it. Ask your agent to explain that skill in plain words, or remove it. Your agent will not delete anything without your word.

## Instructions for the agent

Agent, this part is for you. The user will not run commands. You do everything.

1. Install this repo as a skill in the user's skills folder. Read SKILL.md in this repo and follow it.
2. Find the user's skills folder yourself. Scan the parent folder that holds all skills, in one run, like this.

```bash
python3 <scanner-folder>/scripts/scan.py <all-skills-folder> --format both --output report.json
```

3. The scanner writes text and JSON. You turn that JSON into the two files the user asked for. Build an Excel file with Summary, Check First, All Skills, and Findings tabs, and a PDF with the same findings. If your environment has spreadsheet and PDF tools or skills, use them. Plain words everywhere. Every finding row says what was found, what it means, why worry, and what to do. No technical label stands alone without a plain explanation next to it.
4. Use these labels in everything the user sees. Safe becomes Looks OK. Caution becomes Check first. Danger becomes Needs attention. Do not use other label words for these three results.
5. Hand the user both files, then give the short count in chat and name any skill that needs attention.
6. Never run, edit, or delete a scanned skill because of a scan result. Report only. The user decides.
7. Before installing any new skill for the user later, scan it first with this scanner and report the result in the same plain words. That is the standing habit this skill exists for.

## What the scanner looks for

- Commands that download and run code from the internet without asking
- Code that may read your saved browser login
- Code that looks for private keys, passwords, or secret files
- Hidden or scrambled code that is hard for a person to read
- Install commands that add software to the whole computer
- Instructions that tell the agent to hide things from you or skip your approval
- Code that deletes files or sends data to outside websites

## Honest limits

The scanner reads patterns in files. A clean result is not proof a skill is safe. A worrying result is not proof a skill is bad. Some good skills need a private key or an install step for honest reasons. Read the findings and decide with your own eyes.

## Requirements

An agent that can install skills and run Python 3. The scanner itself needs no extra packages, no account, no login, and no internet for scanning. Your agent uses whatever spreadsheet and PDF tools it already has to build your two files.
