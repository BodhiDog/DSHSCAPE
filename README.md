# DSHSCAPE

**English** | [简体中文](README_zh.md)

DSHSCAPE stands for **D**eepSeek **H**arness **S**essions **C**onverter (to Codex) **A**nd **P**rivacy **E**liminator.

It contains two local scripts: one converts DeepSeek Harness sessions to Codex format, and one produces privacy-sanitized copies. Neither script uploads or publishes anything.

## Scripts

### `dsh_to_codex.py` — Convert

Converts local DeepSeek Harness (DSH) v4 session logs into Codex rollout JSONL.

- Reads `DSH_HOME/sessions` (default `~/.dsh/sessions`) and writes to `--out`.
- Excludes sessions whose working directory is a folder named `chat`.
- Includes subagent and side-chat logs by default; use `--root-only` for main conversations only.
- Keeps prompts, reasoning, tool calls/results, and optionally images. Harness-only events and system prompts are omitted.
- Never modifies the original DSH logs.
- **The converted output is raw and uncleaned.**

Without `--out`, output goes to the native Codex home (`CODEX_HOME` or `~/.codex`). For a separate test copy, pass `--out ./codex-raw`.

### `privacy_eliminator.py` — Scrub

Reads converted Codex JSONL and writes sanitized copies to a new folder. The original input is not changed.

- Replaces private identifiers with consistent placeholders: UUIDs, session/device IDs, personal GitHub accounts/repositories, local usernames, project paths and names, emails, phone numbers, tokens, private IPs, MAC addresses and machine names.
- Removes or neutralizes sensitive software/usage lines (remote tools, proxies, cloud storage, games, shortcuts, registry Run entries).
- Coarsens precise timestamps to dates.
- Removes embedded images by default. Use `--keep-images` only if you will inspect every image yourself.
- Writes `sessions/sanitized/session-0001.jsonl`, ... and a counts-only `privacy_report.json`.
- This is a strong deterministic filter, **not a guarantee of complete anonymity**. Always read the sanitized output before publishing.

## Requirements

- Python 3.10+
- Node.js with multi-frame Zstandard support for compressed DSH logs (tested with Node.js v26.15; older versions may only decode the first frame)
- `commontraces` only if you plan to upload/publish

No Python packages need to be installed. The scripts work on Windows, macOS and Linux.

## Quick start (macOS / Linux)

```bash
# Optional: show estimated output size without writing files
python3 dsh_to_codex.py --estimate

# 1. Convert DSH sessions to raw Codex JSONL
python3 dsh_to_codex.py --out ./codex-raw

# 2. Create sanitized copies
python3 privacy_eliminator.py ./codex-raw -o ./codex-clean

# 3. Point commontraces at the sanitized copies
export CODEX_HOME="$PWD/codex-clean"
commontraces list --agent codex --since 6mo -n 100
```

On Windows PowerShell, use `python` instead of `python3` and set the environment variable with:

```powershell
$env:CODEX_HOME = (Resolve-Path .\codex-clean).Path
```

Useful options: `dsh_to_codex.py --root-only`, `--exclude-folder NAME`, `--no-images`, `--overwrite`; `privacy_eliminator.py --dry-run`, `--keep-images`, `--github-user ACCOUNT`, `--extra-term TEXT`, `--extra-software-term TEXT`, `--overwrite`.

## Before publishing

Only upload a reviewed file produced by `privacy_eliminator.py`, not `codex-raw`:

```bash
commontraces prep <number-or-path> --json
# Read the returned review file, every line of the cleaned file, and every image.
commontraces upload "<path-to-cleaned-file>" --publish --yes --json \
  --title "What the agent was asked to do" \
  --notes "What worked, what failed, and any known omissions" \
  --outcome worked
```

Omit `--publish --yes` to upload a private draft first. Published commontraces entries are public domain (CC0).
