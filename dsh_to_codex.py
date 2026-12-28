#!/usr/bin/env python3
"""Convert DeepSeek Harness (DSH) v4 session logs to Codex rollout JSONL.

This is a local format converter, not a redactor. The output contains the same
user text, reasoning, tool calls, tool results, paths, and optionally images as
the source log. Clean and review any output before sharing it.

By default, every DSH log outside a folder named "chat" is converted, including
subagent and side-chat logs. Use --root-only to skip those child logs. Output
goes to the native Codex home (CODEX_HOME, or ~/.codex), which commontraces
discovers without any extra configuration:

    ~/.codex/sessions/YYYY/MM/DD/rollout-<utc>-<dsh-session-id>.jsonl

Use --out for a separate CODEX_HOME. The original DSH logs are opened read-only.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import shutil
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable


class ConversionError(RuntimeError):
    """The DSH record or environment cannot be converted."""


# DSH's default persistence uses concatenated, independently compressed Zstandard
# frames. Node's zstdDecompressSync handles those frames; it ships with DSH.
_NODE_DECOMPRESS = (
    'const fs=require("node:fs"),z=require("node:zlib");'
    'process.stdout.write(z.zstdDecompressSync(fs.readFileSync(0)));'
)
_LOG_NAME = re.compile(r"^session(?:\.v(\d+))?\.jsonl(?:\.zstd)?$")
_HUMAN_SOURCE = "user"
_NON_ROOT_ORIGINS = {"subagent", "side"}
_DEFAULT_EXCLUDED_FOLDERS = ("chat",)


@dataclass
class DshLog:
    path: Path
    rows: list[dict[str, Any]]
    header: dict[str, Any]

    @property
    def session_id(self) -> str:
        return str(self.header.get("id") or self.path.parent.name)

    @property
    def version(self) -> int:
        return int(self.header.get("version") or 0)

    @property
    def events(self) -> list[dict[str, Any]]:
        return self.rows[1:]

    @property
    def titles(self) -> list[str]:
        return [
            str((event.get("data") or {}).get("title") or "")
            for event in self.events
            if event.get("type") == "session/title" and (event.get("data") or {}).get("title")
        ]

    @property
    def title(self) -> str:
        return self.titles[-1] if self.titles else ""

    @property
    def created_ms(self) -> int:
        return int(self.header.get("createdAt") or 0)


@dataclass
class ConversionStats:
    user_messages: int = 0
    assistant_messages: int = 0
    reasoning_blocks: int = 0
    tool_calls: int = 0
    tool_results: int = 0
    tool_errors: int = 0
    images_embedded: int = 0
    images_omitted: int = 0
    file_placeholders: int = 0
    dropped_internal_messages: Counter[str] = field(default_factory=Counter)
    warnings: list[str] = field(default_factory=list)


def _decompress_zstd(data: bytes) -> bytes:
    node = os.environ.get("DSH_NODE_EXECUTABLE") or shutil.which("node")
    if not node:
        raise ConversionError(
            "DSH log is Zstandard-compressed, but Node was not found. "
            "Set DSH_NODE_EXECUTABLE or use an uncompressed session.vN.jsonl file."
        )
    proc = subprocess.run(
        [node, "-e", _NODE_DECOMPRESS],
        input=data,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
    )
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise ConversionError(f"Zstandard decompression failed: {detail or 'unknown node error'}")
    return proc.stdout


def read_dsh_log(path: Path) -> DshLog:
    """Read one DSH JSONL or JSONL.zstd log without modifying it."""
    path = path.resolve()
    raw = path.read_bytes()
    if path.suffix == ".zstd" or raw.startswith(b"\x28\xb5\x2f\xfd"):
        raw = _decompress_zstd(raw)
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ConversionError(f"{path}: not valid UTF-8: {exc}") from exc
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ConversionError(f"{path}:{lineno}: invalid JSON: {exc}") from exc
        if not isinstance(obj, dict):
            raise ConversionError(f"{path}:{lineno}: expected a JSON object")
        rows.append(obj)
    if not rows or rows[0].get("type") != "session":
        raise ConversionError(f"{path}: not a DSH session log (missing session header)")
    return DshLog(path=path, rows=rows, header=rows[0])


def discover_log_paths(dsh_home: Path) -> list[Path]:
    """Return the highest canonical generation for each DSH session."""
    selected: dict[Path, tuple[int, Path]] = {}
    root = dsh_home / "sessions"
    if not root.is_dir():
        return []
    for path in root.rglob("session*.jsonl*"):
        match = _LOG_NAME.fullmatch(path.name)
        if not match or not path.is_file():
            continue
        version = int(match.group(1) or 0)
        directory = path.parent
        previous = selected.get(directory)
        if previous is None or version > previous[0]:
            selected[directory] = (version, path)
    return sorted((path for _, path in selected.values()), key=lambda p: p.name)


def _iso(ms: int | float | None) -> str:
    if not ms:
        return "1970-01-01T00:00:00.000Z"
    return (
        datetime.fromtimestamp(float(ms) / 1000, tz=timezone.utc)
        .isoformat(timespec="milliseconds")
        .replace("+00:00", "Z")
    )


def _event_time(event: dict[str, Any], header: dict[str, Any]) -> int:
    value = event.get("time")
    return int(value if isinstance(value, (int, float)) else header.get("createdAt") or 0)


def _text_of_text_blocks(blocks: Iterable[dict[str, Any]]) -> str:
    """DSH joins textual blocks with one newline when composing model text."""
    return "\n".join(
        str(block.get("text"))
        for block in blocks
        if isinstance(block, dict) and isinstance(block.get("text"), str) and block["text"]
    )


def _attachment_bytes(attachments_root: Path, block: dict[str, Any]) -> tuple[str, bytes] | None:
    attachment = block.get("attachment") or {}
    attachment_id = attachment.get("attachmentId")
    if not isinstance(attachment_id, str) or not attachment_id.startswith("sha256:"):
        return None
    digest = attachment_id.split(":", 1)[1].lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        return None
    # Layout verified against DSH's attachment store: the leaf name is the
    # complete digest, while the parent directory is its first two hex chars.
    path = attachments_root / "v1" / "objects" / digest[:2] / digest
    try:
        data = path.read_bytes()
    except OSError:
        return None
    return str(attachment.get("mediaType") or ""), data


def _content_blocks_for_codex(
    blocks: Iterable[dict[str, Any]],
    *,
    attachments_root: Path,
    include_images: bool,
    stats: ConversionStats,
    where: str,
) -> list[dict[str, Any]]:
    """Translate DSH text/image/file blocks to Codex input/output content items."""
    output: list[dict[str, Any]] = []
    for block in blocks:
        if not isinstance(block, dict):
            stats.warnings.append(f"{where}: ignored a non-object content block")
            continue
        kind = block.get("type")
        if kind == "text":
            text = block.get("text")
            if isinstance(text, str) and text:
                output.append({"type": "input_text", "text": text})
        elif kind == "image":
            if not include_images:
                stats.images_omitted += 1
                output.append({"type": "input_text", "text": "[image omitted during conversion]"})
                continue
            found = _attachment_bytes(attachments_root, block)
            if not found:
                stats.images_omitted += 1
                stats.warnings.append(f"{where}: image attachment bytes were not available")
                output.append({"type": "input_text", "text": "[image unavailable at conversion]"})
                continue
            media_type, raw = found
            if not media_type.startswith("image/"):
                stats.images_omitted += 1
                stats.warnings.append(f"{where}: attachment was not an image ({media_type or 'unknown'})")
                output.append({"type": "input_text", "text": "[image unavailable at conversion]"})
                continue
            encoded = base64.b64encode(raw).decode("ascii")
            output.append({"type": "input_image", "image_url": f"data:{media_type};base64,{encoded}"})
            stats.images_embedded += 1
        elif kind == "file":
            name = str((block.get("attachment") or {}).get("name") or "unnamed file")
            # Codex image attachments are carried as data URLs. Other DSH file bytes
            # are not reproduced here; keep a visible marker showing where they were.
            output.append({"type": "input_text", "text": f"[file attached: {name}]"})
            stats.file_placeholders += 1
        else:
            stats.warnings.append(f"{where}: ignored unsupported content block type {kind!r}")
    return output


def _is_root_session(log: DshLog) -> bool:
    header = log.header
    return not header.get("parentSession") and header.get("origin") not in _NON_ROOT_ORIGINS


def _in_excluded_folder(cwd: Any, excluded_folders: Iterable[str]) -> bool:
    """Whether a cwd is the named folder or is below it, case-insensitively."""
    parts = [part.casefold() for part in re.split(r"[\\/]+", str(cwd or "")) if part]
    excluded = {name.strip().strip("\\/").casefold() for name in excluded_folders if name.strip()}
    return any(part in excluded for part in parts)


def convert_session(
    log: DshLog,
    *,
    attachments_root: Path,
    include_images: bool = True,
    include_agent_messages: bool = False,
) -> tuple[list[dict[str, Any]], ConversionStats]:
    """Return canonical Codex rollout rows and conversion statistics."""
    if log.version not in (3, 4):
        raise ConversionError(f"{log.path}: unsupported DSH session format version {log.version}")
    header = log.header
    stats = ConversionStats()
    created = int(header.get("createdAt") or 0)
    title = log.title
    rows: list[dict[str, Any]] = []

    def add(timestamp: int, row_type: str, payload: dict[str, Any]) -> None:
        rows.append({"timestamp": _iso(timestamp), "type": row_type, "payload": payload})

    add(
        created,
        "session_meta",
        {
            "id": log.session_id,
            "timestamp": _iso(created),
            "cwd": header.get("cwd"),
            "originator": "deepseek-harness",
            "cli_version": f"dsh-session-v{log.version}",
            "source": "dsh",
            "title": title,
            "dshOrigin": header.get("origin"),
            "parentSession": header.get("parentSession"),
        },
    )

    model: str | None = None
    model_provider: str | None = None

    def set_model(timestamp: int, candidate: Any, provider: Any = None) -> None:
        nonlocal model, model_provider
        if not isinstance(candidate, str) or not candidate or candidate == model:
            return
        model = candidate
        model_provider = str(provider) if provider else model_provider
        # from_codex() reads the model only from turn_context rows.
        add(timestamp, "turn_context", {"model": model, "model_provider": model_provider})

    for event in log.events:
        timestamp = _event_time(event, header)
        kind = event.get("type")
        data = event.get("data") or {}

        if kind == "model/selection":
            set_model(timestamp, data.get("model"), data.get("provider"))
            continue
        if kind == "request/context":
            set_model(timestamp, data.get("model"), data.get("provider"))
            continue

        if kind == "user/message":
            source_kind = str((data.get("source") or {}).get("kind") or "")
            # A subagent's initial task arrives as an agent-message. For root
            # sessions those are internal teammate notifications, not human turns.
            allow_agent_prompt = include_agent_messages and not _is_root_session(log)
            if source_kind != _HUMAN_SOURCE and not (
                allow_agent_prompt and source_kind == "agent-message"
            ):
                stats.dropped_internal_messages[source_kind or "unspecified"] += 1
                continue
            content = _content_blocks_for_codex(
                data.get("content") or [],
                attachments_root=attachments_root,
                include_images=include_images,
                stats=stats,
                where=f"{log.session_id} user seq {event.get('seq')}",
            )
            if content:
                rows.append(
                    {
                        "timestamp": _iso(timestamp),
                        "type": "response_item",
                        "payload": {"type": "message", "role": "user", "content": content},
                    }
                )
                stats.user_messages += 1
            continue

        if kind == "assistant/message":
            message = data.get("message") or {}
            source = message.get("source") or {}
            if model is None:
                set_model(timestamp, source.get("model"), source.get("provider"))
            blocks = message.get("content") or []
            stats.assistant_messages += 1
            reasoning = _text_of_text_blocks(
                block for block in blocks if isinstance(block, dict) and block.get("type") == "reasoning"
            )
            text = _text_of_text_blocks(
                block for block in blocks if isinstance(block, dict) and block.get("type") == "text"
            )
            if reasoning:
                stats.reasoning_blocks += 1
                add(
                    timestamp,
                    "response_item",
                    {
                        "type": "reasoning",
                        "summary": [{"type": "summary_text", "text": reasoning}],
                    },
                )
            if text:
                add(
                    timestamp,
                    "response_item",
                    {
                        "type": "message",
                        "role": "assistant",
                        "content": [{"type": "output_text", "text": text}],
                    },
                )
            for block in blocks:
                if not isinstance(block, dict) or block.get("type") != "tool-call":
                    continue
                arguments = block.get("arguments")
                if not isinstance(arguments, str):
                    arguments = json.dumps(arguments if arguments is not None else {}, ensure_ascii=False)
                call_id = block.get("id") or f"dsh-seq-{event.get('seq')}-{stats.tool_calls + 1}"
                add(
                    timestamp,
                    "response_item",
                    {
                        "type": "function_call",
                        "name": block.get("name") or "tool",
                        "arguments": arguments,
                        "call_id": call_id,
                    },
                )
                stats.tool_calls += 1
            continue

        if kind == "tool/result":
            message = data.get("message") or {}
            call_id = message.get("toolCallId") or (message.get("source") or {}).get("callId")
            if not call_id:
                stats.warnings.append(f"{log.session_id}: tool result without a call id was skipped")
                continue
            output = _content_blocks_for_codex(
                message.get("content") or [],
                attachments_root=attachments_root,
                include_images=include_images,
                stats=stats,
                where=f"{log.session_id} tool result seq {event.get('seq')}",
            )
            if message.get("isError"):
                stats.tool_errors += 1
                output.insert(0, {"type": "input_text", "text": "[tool error]"})
            add(
                timestamp,
                "response_item",
                {"type": "function_call_output", "call_id": call_id, "output": output},
            )
            stats.tool_results += 1

    return rows, stats


def _safe_id(session_id: str) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", session_id).strip("-")
    return cleaned[:160] or "dsh-session"


def output_path_for(out_root: Path, log: DshLog) -> Path:
    created = log.created_ms or int((log.events[0].get("time") if log.events else 0) or 0)
    moment = datetime.fromtimestamp(created / 1000, tz=timezone.utc)
    stamp = moment.strftime("%Y-%m-%dT%H-%M-%S")
    return (
        out_root
        / "sessions"
        / moment.strftime("%Y")
        / moment.strftime("%m")
        / moment.strftime("%d")
        / f"rollout-{stamp}-{_safe_id(log.session_id)}.jsonl"
    )


def _write_jsonl_atomic(path: Path, rows: Iterable[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("w", encoding="utf-8", newline="\n") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False, separators=(",", ":")))
            handle.write("\n")
    os.replace(temporary, path)


def _select_title(log: DshLog) -> str:
    if log.title:
        return log.title
    for event in log.events:
        if event.get("type") != "user/message":
            continue
        data = event.get("data") or {}
        if (data.get("source") or {}).get("kind") != _HUMAN_SOURCE:
            continue
        text = _text_of_text_blocks(
            block for block in data.get("content") or [] if isinstance(block, dict)
        )
        if text:
            return re.sub(r"\s+", " ", text).strip()[:100]
    return "(untitled DSH session)"


def _matches(log: DshLog, selector: str) -> bool:
    needle = selector.strip().lower()
    if not needle:
        return False
    return needle in log.session_id.lower() or needle in log.title.lower()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Convert all local DeepSeek Harness v4 sessions outside folders named "
            "'chat' to Codex rollout JSONL in the native Codex home. Read-only on "
            "DSH logs; the output is raw, uncleaned data."
        )
    )
    parser.add_argument(
        "selectors",
        nargs="*",
        help="optional DSH session id/prefix or title substring filters; omit to convert all eligible sessions",
    )
    parser.add_argument("--all", action="store_true", help="explicitly select all eligible sessions (the default)")
    subagents = parser.add_mutually_exclusive_group()
    subagents.add_argument(
        "--root-only",
        dest="root_only",
        action="store_true",
        help="skip subagent and side-chat logs; convert only root sessions",
    )
    subagents.add_argument(
        "--include-subagents",
        dest="root_only",
        action="store_false",
        help="include subagent and side-chat logs (default; kept for compatibility)",
    )
    parser.set_defaults(root_only=False)
    parser.add_argument(
        "--exclude-folder",
        action="append",
        default=None,
        metavar="NAME",
        help="exclude sessions whose cwd is NAME or below it; repeatable; replaces the default 'chat'",
    )
    parser.add_argument("--list", action="store_true", help="list matching sessions without writing anything")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON for listing/conversion")
    parser.add_argument("--no-images", action="store_true", help="replace embedded images with a text marker")
    parser.add_argument(
        "--estimate",
        action="store_true",
        help="convert in memory and report total output bytes/MiB without writing files",
    )
    parser.add_argument("--overwrite", action="store_true", help="replace an existing converted file")
    parser.add_argument(
        "--dsh-home",
        type=Path,
        default=Path(os.environ.get("DSH_HOME") or (Path.home() / ".dsh")),
        help="DSH home containing sessions/ and attachments/ (default: DSH_HOME or ~/.dsh)",
    )
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(os.environ.get("CODEX_HOME") or (Path.home() / ".codex")),
        help="output root to use as CODEX_HOME (default: CODEX_HOME or ~/.codex)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = _build_parser().parse_args(argv)
    if args.selectors and args.all:
        raise SystemExit("Give session selectors or --all, not both. Omit both to convert all eligible sessions.")

    dsh_home = args.dsh_home.expanduser().resolve()
    attachments_root = dsh_home / "attachments"
    excluded_folders = args.exclude_folder if args.exclude_folder is not None else list(_DEFAULT_EXCLUDED_FOLDERS)
    paths = discover_log_paths(dsh_home)
    selected: list[DshLog] = []
    skipped_reasons: Counter[str] = Counter()

    for path in paths:
        try:
            log = read_dsh_log(path)
        except ConversionError as exc:
            skipped_reasons[str(exc)] += 1
            continue
        if _in_excluded_folder(log.header.get("cwd"), excluded_folders):
            skipped_reasons["excluded folder: " + ", ".join(excluded_folders)] += 1
            continue
        if args.root_only and not _is_root_session(log):
            skipped_reasons["subagent/side session (--root-only)"] += 1
            continue
        if args.selectors and not any(_matches(log, selector) for selector in args.selectors):
            continue
        if log.version not in (3, 4):
            skipped_reasons[f"history format v{log.version}; only v3/v4 events are supported"] += 1
            continue
        selected.append(log)

    if not selected:
        if args.json:
            print(json.dumps({"sessions": [], "skipped": skipped_reasons}, ensure_ascii=False, indent=2))
        else:
            print("No matching DSH sessions.", file=sys.stderr)
        return 1

    if args.list:
        listing = []
        for log in selected:
            listing.append(
                {
                    "id": log.session_id,
                    "title": _select_title(log),
                    "origin": log.header.get("origin") or "root",
                    "created": _iso(log.created_ms),
                    "cwd": log.header.get("cwd"),
                    "version": log.version,
                    "path": str(log.path),
                }
            )
        if args.json:
            print(json.dumps({"sessions": listing, "skipped": skipped_reasons}, ensure_ascii=False, indent=2))
        else:
            for item in listing:
                print(f"{item['id']}\t{item['created']}\t{item['origin']}\t{item['title']}")
        return 0

    results = []
    ok = True
    estimated_bytes = 0
    estimated_rows = 0
    for log in selected:
        rows, stats = convert_session(
            log,
            attachments_root=attachments_root,
            include_images=not args.no_images,
            include_agent_messages=not args.root_only,
        )
        if not (stats.user_messages or stats.assistant_messages or stats.tool_calls or stats.tool_results):
            skipped_reasons[f"{log.session_id}: no human, assistant, or tool messages"] += 1
            continue
        if args.estimate:
            size = sum(
                len(json.dumps(row, ensure_ascii=False, separators=(",", ":")).encode("utf-8")) + 1
                for row in rows
            )
            estimated_bytes += size
            estimated_rows += len(rows)
            results.append(
                {
                    "id": log.session_id,
                    "title": _select_title(log),
                    "rows": len(rows),
                    "estimated_bytes": size,
                    "images_embedded": stats.images_embedded,
                    "warnings": stats.warnings,
                }
            )
            continue
        target = output_path_for(args.out.expanduser().resolve(), log)
        if target.exists() and not args.overwrite:
            skipped_reasons[f"{log.session_id}: output exists (use --overwrite)"] += 1
            ok = False
            continue
        try:
            _write_jsonl_atomic(target, rows)
        except OSError as exc:
            stats.warnings.append(f"could not write {target}: {exc}")
            ok = False
            continue
        results.append(
            {
                "id": log.session_id,
                "title": _select_title(log),
                "source": str(log.path),
                "source_version": log.version,
                "output": str(target),
                "codex_rows": len(rows),
                "stats": {key: value for key, value in vars(stats).items() if key != "dropped_internal_messages"},
                "dropped_internal_messages": dict(stats.dropped_internal_messages),
            }
        )
    if args.estimate:
        report = {
            "estimated": True,
            "files": len(results),
            "rows": estimated_rows,
            "bytes": estimated_bytes,
            "MiB": round(estimated_bytes / 1048576, 2),
            "items": results,
            "skipped": skipped_reasons,
        }
        if args.json:
            print(json.dumps(report, ensure_ascii=False, indent=2))
        else:
            print(
                f"Estimated output: {len(results)} files, {estimated_rows} rows, "
                f"{estimated_bytes:,} bytes ({estimated_bytes / 1048576:.2f} MiB). Nothing was written."
            )
            for item in results:
                for warning in item["warnings"]:
                    print(f"  warning: {warning}", file=sys.stderr)
            for reason, count in skipped_reasons.items():
                print(f"Skipped {count}: {reason}", file=sys.stderr)
        return 0 if results else 1
    report = {"converted": results, "skipped": skipped_reasons}
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for item in results:
            s = item["stats"]
            print(f"Converted {item['id']} -> {item['output']}")
            print(
                f"  {s['user_messages']} user messages, {s['assistant_messages']} assistant events, "
                f"{s['reasoning_blocks']} reasoning blocks, {s['tool_calls']} tool calls, "
                f"{s['tool_results']} tool results, {s['images_embedded']} images embedded"
            )
            for warning in s["warnings"]:
                print(f"  warning: {warning}", file=sys.stderr)
        for reason, count in skipped_reasons.items():
            print(f"Skipped {count}: {reason}", file=sys.stderr)
    return 0 if ok and results else 1


if __name__ == "__main__":
    raise SystemExit(main())
