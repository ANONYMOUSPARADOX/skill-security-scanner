# Skill Security Scanner

Check an agent skill before you install it. This scanner reads the skill files and tells you in plain words if anything needs a closer look. It never runs the skill. It never changes or deletes your files.

## How to test your skills step by step

### Step 1. Download this scanner

Click the green Code button on GitHub and choose Download ZIP. Unzip it anywhere on your computer.

You can also clone it if you use Git.

```bash
git clone https://github.com/ANONYMOUSPARADOX/skill-security-scanner.git
cd skill-security-scanner
```

### Step 2. Find the skill you want to test

A skill is usually one folder with a file named SKILL.md inside it. Do not install the skill yet. Keep it in its own folder.

Example. You downloaded a skill called my-new-skill. Its folder sits in your Downloads.

### Step 3. Run the scanner on that one skill

Open a terminal in the scanner folder and run this.

```bash
python3 scripts/scan.py ~/Downloads/my-new-skill
```

Replace the path with the real place of your skill folder. On Windows use python instead of python3 if python3 does not work.

### Step 4. Or test all your skills at once

Point the scanner at the folder that holds all your skills. It checks every skill inside.

```bash
python3 scripts/scan.py ~/workspace/custom-skills --format both --output report.json
```

### Step 5. Read the result in plain words

- Looks OK means nothing worrying was found. You can install it, and still read its SKILL.md first.
- Check first means something needs your eyes before install. The report explains what it means, why it matters, and what to do.
- Needs attention means do not install yet. Read the findings, ask the publisher, or skip the skill.

### Step 6. Open the sample findings

The sample-findings folder holds a real Excel file and a real PDF file from testing 74 skills. Open the Excel file and look at the Findings tab. Every finding says what was found, what it means, why worry, and what to do. That is the same style you should expect when you read your own results.

## What the scanner looks for

- Commands that download and run code from the internet without asking you
- Code that may read your saved browser login
- Code that looks for private keys, passwords, or secret files
- Hidden or scrambled code that is hard for a person to read
- Install commands that add software to your whole computer
- Instructions that tell the agent to hide things from you or skip your approval
- Code that deletes files or sends data to outside websites

## Honest limits

This scanner reads patterns in files. A clean result is not proof a skill is safe. A worrying result is not proof a skill is bad. Some good skills need a private key or an install step for honest reasons. Read the findings, read SKILL.md, and decide with your own eyes.

## Requirements

Python 3. No extra packages. No account. No login. No internet needed for scanning.
