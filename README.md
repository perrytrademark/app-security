# app-security

A security audit skill for AI coding agents (Claude Code, Codex and others that read `SKILL.md`). It scans the live site, reads the code and the database rules, proves what it finds, and reports the problems by severity in plain words. It changes nothing until you choose what to fix.

Covers Next.js, Astro, Laravel/Filament, Supabase, Cloudflare, Stripe, Flutter and AI features. The general checklist works for other stacks too.

> Only audit sites and apps you own or have permission to test.

## Install

Needs Python 3 for the live scan. No packages to install.

**With the skills CLI** (needs Node.js):

```bash
npx skills add perrytrademark/app-security -g
```

`-g` installs it for all your projects. Leave it out to install only in the current one.

**By hand:**

```bash
git clone https://github.com/perrytrademark/app-security.git
mkdir -p ~/.claude/skills
cp -r app-security/skills/security-audit ~/.claude/skills/
```

For Codex use `~/.codex/skills/`. On Windows, run these in Git Bash. Restart the agent afterwards.

## Use

Ask in your own words, in any language:

- "Run a security audit on this project. The live site is https://example.com"
- "Is this app safe to launch?"
- "Check our Supabase policies"

In Claude Code you can also type `/security-audit`.

You get:

1. A verdict: safe to launch or not, and why.
2. Findings from Critical to Low, with the file and line, how an attacker would use it, and the smallest fix.
3. A checklist: OK, Problem, N/A or Not checked.
4. What was not checked, and the tests only you can do.

Then say which findings to fix.

## Run the tools on their own

**Live scan.** About 70 read-only requests: exposed files, source maps, cookies, headers, CORS, debug pages.

```bash
python -X utf8 skills/security-audit/scripts/live_scan.py https://example.com
```

Add `--json` for JSON and `--api https://api.example.com/health` for an API on another address. Exit code: 0 no failures, 1 failures found, 2 site unreachable.

**Supabase check.** Paste [`supabase_audit.sql`](skills/security-audit/scripts/supabase_audit.sql) into the SQL editor. It reads only the database's own settings, never your rows. Every result is something to confirm, not a verdict.

## What's inside

| File | What it does |
|---|---|
| [`SKILL.md`](skills/security-audit/SKILL.md) | The rules and steps the agent follows |
| [`references/checklist.md`](skills/security-audit/references/checklist.md) | 28 checks: access, money, secrets, input, setup |
| [`references/stacks.md`](skills/security-audit/references/stacks.md) | Known traps per framework and service |
| [`scripts/live_scan.py`](skills/security-audit/scripts/live_scan.py) | Live site scanner |
| [`scripts/supabase_audit.sql`](skills/security-audit/scripts/supabase_audit.sql) | Read-only Supabase check |

## Privacy

The scanner connects to the address you give it, and to any address that site redirects to or loads source maps from. It sends no results anywhere. Package checks such as `npm audit` send package names and versions to the registry. The code your agent reads goes to your AI provider, as in any other session.

An audit report is a map of your holes: keep it out of public repos.

## Limits

An audit lowers the risk, it doesn't prove an app is safe. For real payments or sensitive data, get a professional penetration test too.

## Credits

`live_scan.py` is an unmodified copy of the scanner from [benavlabs/vibe-check](https://github.com/benavlabs/vibe-check), under the [MIT License](skills/security-audit/scripts/LICENSE-vibe-check.txt).
