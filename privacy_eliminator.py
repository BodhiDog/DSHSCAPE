#!/usr/bin/env python3
"""Scrub identifying personal/device data from converted DSH->Codex traces.

This is a deterministic, local pre-publication scrubber for the Codex rollout
JSONL files made by dsh_to_codex.py. It does not contact the network, DSH, or
commontraces. It never changes the input directory. Instead it writes sanitized
copies, with sanitized file names, under an isolated CODEX_HOME:

    <output>/sessions/sanitized/session-0001.jsonl
    ...
    <output>/privacy_report.json

The report contains counts only--never the values that were removed. The
script prints one progress line for each session and a totals table at the end.

What is removed or replaced by default
--------------------------------------
* Whole lines of installed-software / remote-access / proxy / VPN / cloud /
  game / drawing-tablet output, plus Windows Recent, Start Menu shortcuts,
  registry Run/RunOnce entries and .lnk listings. One neutral marker replaces
  each removed line.
* Embedded images are replaced with a text marker, because a text scrubber
  cannot inspect what is drawn in a screenshot. Pass --keep-images to preserve
  them, but then you must inspect every picture yourself before publishing.
* Raw Windows profile/user names in paths, plus the current OS user name and
  computer name when they occur as standalone identifiers.
* Exact worktree paths (generic C:\\privacy-redacted\\project-NNNNN paths keep
  commontraces folder grouping without exposing the original folder).
* Distinctive local project/repository names learned from those worktrees.
* GitHub owner/account and repository components only for personal accounts
  inferred from a local project/repository name match (or supplied with
  --github-user). Unrelated public dependency/help links are left readable.
* UUIDs, deviceId UUIDs (with a DEVICE_ID placeholder when the key is known),
  "session-<uuid>" ids, and OpenCode-style ses_... ids. Clearly public content
  IDs / published software GUIDs are kept. One value consistently maps to one
  numbered placeholder throughout the run.
* Text timestamps with a precise clock time are coarsened to a calendar date
  (removing the clock time but keeping logs readable). Codex row timestamps are
  coarsened to midnight UTC so the row shape remains valid.
* Emails, context-qualified Chinese mobile numbers, Chinese resident-ID-shaped
  numbers, common API-key/token shapes, URL user:password info, MAC addresses,
  context-confirmed private IPv4 addresses and DESKTOP-/LAPTOP- style machine names.

It cannot know every personal detail. Names, addresses, unusual secrets, new
software names, image content and context-specific identifiers still need a
manual read before publishing. Use --extra-term for additional names/values
and --extra-software-term for additional personal software names.

Only the Python standard library is needed. Run it with conda py312, e.g.:

    python privacy_eliminator.py C:\\path\\to\\.codex -o .codex-private

Then point commontraces at the *sanitized* root:

    $env:CODEX_HOME = (Resolve-Path .codex-private).Path
    commontraces list --agent codex --since 6mo --json
"""

from __future__ import annotations

import argparse
import getpass
import ipaddress
import json
import os
import re
import socket
import sys
from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable


# ---------------------------------------------------------------------------
# Built-in categories
# ---------------------------------------------------------------------------

# These are matched against each physical line of a string. A match removes the
# whole line, not just the brand token. That is deliberate: the surrounding
# install path, version, shortcut or process list is part of the device profile.
_REMOTE_ACCESS = [
    r"\bAnyDesk\b", r"\bAweSun\b", r"\bSunlogin\b", r"向日葵(?:远程)?(?:控制|协助)?",
    r"\bToDesk\b", r"\bTeamViewer\b", r"\bRustDesk\b", r"\bSplashtop\b",
    r"\bChrome Remote Desktop\b", r"\bRealVNC\b", r"\bTightVNC\b", r"\bUltraVNC\b",
    r"\bRadmin(?: VPN)?\b", r"\bHamachi\b", r"\bLogMeIn\b", r"\bGoToMyPC\b",
    r"\bParsec\b", r"\bSupremo\b", r"\bZoho Assist\b", r"\bScreenConnect\b",
    r"\bConnectWise Control\b", r"\bMeshCentral\b", r"\bDWService\b",
]
_PROXY_VPN = [
    r"\bClash Verge(?: Rev)?\b", r"\bclash-verge(?:-rev)?\b", r"\bClash for Windows\b",
    r"\bClash Meta\b", r"\bClash Nyanpasu\b", r"\bMihomo\b", r"\bv2rayN\b",
    r"\bv2ray(?:-core)?\b", r"\bXray(?:-core)?\b", r"\bsing-box\b", r"\bShadowsocks(?:R)?\b",
    r"\bShadowrocket\b", r"\bTrojan-GFW\b", r"\bHiddify\b", r"\bNekoray\b",
    r"\bNekoBox\b", r"\bQuantumult\b", r"\bWireGuard\b", r"\bOpenVPN\b",
    r"\bTailscale\b", r"\bZeroTier\b", r"\bSoftEther\b", r"\bFortiClient\b",
    r"\bSangfor\b", r"\bEasyConnect\b", r"\bAnyConnect\b", r"\bGlobalProtect\b",
    r"\bCloudflare WARP\b", r"\bProxifier\b", r"\bProxyman\b",
]
_PERSONAL_SOFTWARE = [
    # Cloud storage / backup
    r"百度网盘", r"\bBaiduNetdisk\b", r"\bBaiduYunGuanjia\b", r"\bBaiduYunKernel\b",
    r"\bba[il]dunetdisk\b", r"阿里云盘", r"\bAliyunDrive\b", r"\baDrive\b",
    r"\b115网盘\b", r"天翼云盘", r"腾讯微云", r"坚果云", r"\bNutstore\b",
    r"夸克网盘", r"迅雷网盘", r"迅雷(?:加速)?", r"\bThunder Network\b",
    r"\bGoogle Drive\b", r"\bGoogleDriveFS\b", r"\bDropbox\b", r"\bOneDrive\b",
    r"\biCloud(?: Drive)?\b", r"\bMEGAsync\b", r"\bMegaSync\b", r"\bpCloud\b",
    r"\bNextcloud\b", r"\bownCloud\b", r"\bSeafile\b", r"123云盘", r"\b123Pan\b",
    # Games / launchers
    r"\bSteam(?:Client)?\b", r"\bEpic Games(?: Launcher)?\b", r"\bEpicGamesLauncher\b",
    r"\bWeGame\b", r"\bXbox(?:Game)?\b", r"\bEA Desktop\b", r"\bEA app\b",
    r"\bUbisoft Connect\b", r"\bUplay\b", r"\bBattle\.net\b", r"\bGOG Galaxy\b",
    r"\bMinecraft\b", r"\.minecraft\b", r"\bRiot Client\b", r"\bLeague of Legends\b",
    r"英雄联盟", r"原神", r"\bGenshin Impact\b", r"\bHoYoPlay\b", r"\bmiHoYo\b",
    r"崩坏", r"\bHonkai\b", r"\bStar Rail\b", r"绝区零", r"\bZenless\b",
    r"网易游戏", r"腾讯游戏", r"完美世界竞技平台", r"5E对战平台",
    r"\bWallpaper Engine\b", r"\bHMCL\b", r"\.hmcl\b",
    # Drawing tablets
    r"\bWacom\b", r"\bHuion\b", r"\bXP[- ]?PEN\b", r"\bXPPen\b", r"\bGaomon\b",
    r"高漫", r"绘王", r"数位板",
]
_SOFTWARE_RE = re.compile("|".join(f"(?:{term})" for term in _REMOTE_ACCESS + _PROXY_VPN + _PERSONAL_SOFTWARE), re.IGNORECASE)

_RECENT_OR_AUTORUN_RE = re.compile(
    r"(?i)(?:"
    r"\\Recent\\|/Recent/|RecentDocs|AutomaticDestinations|CustomDestinations|JumpLists?|"
    r"Start Menu\\Programs|/Start Menu/Programs/|开始菜单[\\/]+程序|"
    r"CurrentVersion[\\/]+(?:Run|RunOnce|RunOnceEx|Explorer[\\/]+Run)\b|"
    r"最近使用的(?:文件|项目|应用)|最近打开(?:的)?文件|快速访问|Recent Items"
    r")"
)
_LNK_RE = re.compile(r"(?i)\.lnk\b")

_SOFTWARE_LINE_MARKER = "[PRIVATE_SOFTWARE_OR_USAGE_LINE_REMOVED]"
_IMAGE_MARKER = "[EMBEDDED_IMAGE_REMOVED_BY_PRIVACY_ELIMINATOR]"


# ---------------------------------------------------------------------------
# High-confidence string identifiers
# ---------------------------------------------------------------------------

_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_SESSION_UUID_RE = re.compile(
    r"(?i)\bsession-([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b"
)
_SES_ID_RE = re.compile(r"\bses_[A-Za-z0-9]{6,}\b")
_DEVICE_ID_RE = re.compile(
    r"(?i)(\bdevice[ _-]?id\b[^{}\r\n0-9a-f]{0,14})([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})"
)
_EMAIL_RE = re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b")
_PHONE_RE = re.compile(
    r"(?<!\d)(?:\+?86[-\s]?)?"
    r"(?:1[3-9]\d[-\s]\d{4}[-\s]\d{4}|1[3-9]\d{9})"
    r"(?!\d)"
)
_PHONE_CONTEXT_RE = re.compile(
    r"(?i)(?:\b(?:phone|mobile|telephone|tel|cell|whatsapp|contact)\b|手机(?:号码|号)?|电话|联系电话|联系方式|手机号)\s*[:：=]?\s*$"
)
_CN_ID_RE = re.compile(r"(?<!\d)[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx](?!\d)")
_MAC_RE = re.compile(r"(?i)\b(?=[0-9a-f:-]*[a-f])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b|\b(?=[0-9a-f-]*[a-f])(?:[0-9a-f]{2}-){5}[0-9a-f]{2}\b")
_IPV4_RE = re.compile(r"(?<![\w.-])(?:\d{1,3}\.){3}\d{1,3}(?![\w.-])")
_HOSTNAME_RE = re.compile(r"(?i)\b(?:DESKTOP|LAPTOP|WIN)-[A-Z0-9]{5,}\b")
_PRIVATE_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16")
)

_URL_USERINFO_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)([^/\s:@]+)(?::([^/\s@]*))?@")
_SECRET_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("GITHUB_TOKEN", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")),
    ("API_KEY", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{16,}\b")),
    ("CLOUD_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    ("SLACK_TOKEN", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("BEARER_TOKEN", re.compile(r"(?i)(\bBearer\s+)(?!\[)([A-Za-z0-9._~+/-]{16,}=*)")),
    ("COOKIE_HEADER", re.compile(r"(?im)^(\s*(?:Cookie|Set-Cookie)\s*:\s*).+$")),
]
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.DOTALL)

_ISO_FULL_RE = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?$"
)
_TEXT_TIMESTAMP_RE = re.compile(
    r"(?<![0-9A-Za-z])"
    r"\d{4}[-/]\d{1,2}[-/]\d{1,2}"
    r"[T ]"
    r"\d{1,2}:\d{2}(?::\d{2}(?:\.\d+)?)?"
    r"(?:Z|[+-]\d{2}:?\d{2})?"
    r"(?![0-9A-Za-z])"
)
_TEXT_CN_TIMESTAMP_RE = re.compile(
    r"\d{4}年\d{1,2}月\d{1,2}日\s*\d{1,2}[:：]\d{2}(?:[:：]\d{2})?"
)

_WIN_USER_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])(?P<prefix>[A-Z]:[\\/]+Users[\\/]+)(?P<user>[^\\/\s\"'<>|:]+)"
)
_POSIX_USER_RE = re.compile(
    r"(?<![A-Za-z0-9])/(?:home|Users)/(?P<user>[^/\s\"'<>:]+)"
)
_SYNTHETIC_WORKTREE_RE = re.compile(r"(?i)^C:\\privacy-redacted\\project-\d{5}$")
_BRACKET_PLACEHOLDER_RE = re.compile(r"^\[[A-Z][A-Z0-9_]*_\d+\]$")
_SYSTEM_USER_NAMES = {"public", "default", "default user", "all users", "defaultuser0", "administrator", "guest"}

_GENERIC_PROJECT_NAMES = {
    "documents", "downloads", "desktop", "workspace", "project", "projects", "code", "source",
    "src", "app", "apps", "tools", "temp", "tmp", "home", "users", "user", "physics", "research",
    "notes", "chat", "data", "repo", "repos", "scripts", "python", "coding", "vibecoding", "study",
    "studies", "school", "work", "workdir", "linux", "windows", "node_modules", ".git", "文档", "下载",
    "桌面", "项目", "代码", "工作区", "学习", "研究",
}
_PROJECT_PATH_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9])[A-Z]:[\\/]+"
    r"(?:VibeCoding|Projects|repos|Repositories)[\\/]+"
    r"([A-Za-z0-9_\u4e00-\u9fff][A-Za-z0-9_ \-\u4e00-\u9fff]{0,39})"
)
_PROJECT_NAME_STOPWORDS = {
    "a", "an", "and", "another", "are", "as", "at", "backup", "by", "codex", "contains",
    "directory", "does", "export", "file", "files", "for", "from", "has", "have", "in", "is",
    "it", "its", "not", "of", "on", "only", "or", "outside", "path", "paths", "project", "that",
    "the", "this", "to", "was", "with", "workspace",
}
_PUBLIC_UUID_CONTEXT_RE = re.compile(
    r"(?i)(?:assets\.super\.so/|stackoverflow\.com/revisions/|\bUpgradeCode\b|\bProductCode\b|"
    r"\bComponentCode\b|supportedOS\s+Id|Windows\.Terminal\.)"
)

# GitHub URL path segments that are not account names.
_GITHUB_RESERVED = {
    "about", "account", "apps", "blog", "business", "client", "code-security", "collections",
    "contact", "contributors", "customer-stories", "dashboard", "discussions", "education",
    "enterprise", "events", "explore", "features", "home", "identity", "issues", "join",
    "login", "logout", "marketplace", "mobile", "new", "notifications", "organizations", "orgs",
    "packages", "partners", "pricing", "pull", "register", "security", "settings", "site",
    "sponsors", "stars", "team", "terms", "topics", "trending", "users", "why-github", "repos",
}
_GH_API_RE = re.compile(r"(?i)(api\.github\.com/repos/)([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)")
_GH_RAW_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])((?:raw\.githubusercontent\.com|codeload\.github\.com)/)"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]+)"
)
_GH_SCP_RE = re.compile(
    r"(?i)git@github\.com:([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]+)"
)
_GH_WEB_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])((?:www\.)?github\.com/)"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9_.-]+)"
)
_GH_PROFILE_RE = re.compile(
    r"(?i)(?<![A-Za-z0-9.-])((?:www\.)?github\.com/)"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))(?![A-Za-z0-9_./-])"
)


def _alternation(terms: Iterable[str]) -> str:
    return "|".join(f"(?:{term})" for term in terms)


def _strip_repo_suffix(repo: str) -> tuple[str, str]:
    suffix = ""
    while repo and repo[-1] in ".,;:!?":
        suffix = repo[-1] + suffix
        repo = repo[:-1]
    if repo.lower().endswith(".git"):
        suffix = ".git" + suffix
        repo = repo[:-4]
    return repo, suffix


def _iter_strings(value: Any) -> Iterable[str]:
    """Strings in a decoded row, skipping image bytes."""
    if isinstance(value, str):
        if not value.startswith("data:image/"):
            yield value
    elif isinstance(value, list):
        for item in value:
            yield from _iter_strings(item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key == "image_url" and isinstance(item, str) and item.startswith("data:image/"):
                continue
            yield from _iter_strings(item)


class RedactionState:
    """Stable placeholders and count-only reporting for one run."""

    def __init__(self) -> None:
        self._by_key: dict[tuple[str, str], str] = {}
        self._label_by_key: dict[tuple[str, str], str] = {}
        self._numbers: Counter[str] = Counter()
        self.total: Counter[str] = Counter()
        self.current: Counter[str] = Counter()

    def begin_file(self) -> None:
        self.current = Counter()

    def count(self, label: str, amount: int = 1) -> None:
        self.current[label] += amount
        self.total[label] += amount

    def tag(
        self,
        label: str,
        value: str,
        *,
        casefold: bool = True,
        template: str | None = None,
        family: str | None = None,
    ) -> str:
        key = (family or label, value.casefold() if casefold else value)
        existing = self._by_key.get(key)
        if existing is not None:
            self.count(self._label_by_key[key])
            return existing
        self._numbers[label] += 1
        placeholder = (template or f"[{label}_{{n}}]").format(n=self._numbers[label])
        self._by_key[key] = placeholder
        self._label_by_key[key] = label
        self.count(label)
        return placeholder

    @staticmethod
    def is_placeholder(value: str) -> bool:
        return bool(_BRACKET_PLACEHOLDER_RE.fullmatch(value) or _SYNTHETIC_WORKTREE_RE.fullmatch(value))


@dataclass
class FileResult:
    ordinal: int
    output: str
    input_records: int = 0
    output_records: int = 0
    changes: Counter[str] = None  # type: ignore[assignment]
    removed_lines: int = 0
    images_removed: int = 0

    def __post_init__(self) -> None:
        if self.changes is None:
            self.changes = Counter()


@dataclass
class ScrubConfig:
    keep_images: bool = False
    extra_terms: list[str] = None  # type: ignore[assignment]
    extra_software_terms: list[str] = None  # type: ignore[assignment]
    github_users: list[str] = None  # type: ignore[assignment]

    def __post_init__(self) -> None:
        self.extra_terms = list(self.extra_terms or [])
        self.extra_software_terms = list(self.extra_software_terms or [])
        self.github_users = list(self.github_users or [])


def _project_name(cwd: str) -> str | None:
    if _SYNTHETIC_WORKTREE_RE.fullmatch(cwd.strip()):
        return None
    parts = [part for part in re.split(r"[\\/]+", cwd.strip()) if part]
    if len(parts) < 2:
        return None
    name = parts[-1]
    if len(name) < 6 or name.casefold() in _GENERIC_PROJECT_NAMES or name.startswith("["):
        return None
    if re.fullmatch(r"[A-Za-z]:", name):
        return None
    return name


def _plausible_path_project(raw: str) -> str | None:
    name = raw.strip(" -")
    if len(name) < 4 or name.casefold() in _GENERIC_PROJECT_NAMES or name.startswith("["):
        return None
    words = name.split()
    if len(words) > 3:
        return None
    if len(words) > 1 and any(word.casefold() in _PROJECT_NAME_STOPWORDS for word in words):
        return None
    return name


def _path_pattern(path: str) -> re.Pattern[str] | None:
    parts = [part for part in re.split(r"[\\/]+", path.strip()) if part]
    if len(parts) < 2:
        return None
    body = r"[\\/]+".join(re.escape(part) for part in parts)
    if path.startswith(("/", "\\")):
        body = r"[\\/]+" + body
    try:
        return re.compile(body, re.IGNORECASE)
    except re.error:
        return None


def _scan_inputs(paths: list[Path]) -> tuple[set[str], set[str], set[tuple[str, str]], set[str]]:
    """Read metadata and identifying references; return cwds, titles, pairs and path projects."""
    cwds: set[str] = set()
    titles: set[str] = set()
    pairs: set[tuple[str, str]] = set()
    path_projects: set[str] = set()
    for path in paths:
        with path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if not isinstance(obj, dict):
                    continue
                if obj.get("type") == "session_meta":
                    payload = obj.get("payload") or {}
                    cwd, title = payload.get("cwd"), payload.get("title")
                    if isinstance(cwd, str) and cwd and not _SYNTHETIC_WORKTREE_RE.fullmatch(cwd):
                        cwds.add(cwd)
                    if isinstance(title, str) and title and not RedactionState.is_placeholder(title):
                        titles.add(title)
                for text in _iter_strings(obj):
                    if "github" in text.lower() or "git@github.com" in text.lower():
                        pairs.update(_github_pairs(text))
                    if "VibeCoding" in text or "Projects" in text or "repos" in text or "Repositories" in text:
                        for match in _PROJECT_PATH_RE.finditer(text):
                            name = _plausible_path_project(match.group(1))
                            if name:
                                path_projects.add(name)
    return cwds, titles, pairs, path_projects


def _github_pairs(text: str) -> set[tuple[str, str]]:
    found: set[tuple[str, str]] = set()
    for rx in (_GH_API_RE, _GH_RAW_RE, _GH_SCP_RE, _GH_WEB_RE):
        for match in rx.finditer(text):
            if rx in (_GH_API_RE, _GH_RAW_RE, _GH_WEB_RE):
                owner, repo = match.group(2), match.group(3)
            else:
                owner, repo = match.group(1), match.group(2)
            repo, _ = _strip_repo_suffix(repo)
            if owner.casefold() not in _GITHUB_RESERVED and repo:
                found.add((owner, repo))
    return found


def _build_literal_rules(
    cwds: set[str], titles: set[str], pairs: set[tuple[str, str]], path_projects: set[str], config: ScrubConfig
) -> tuple[list[tuple[str, str, re.Pattern[str]]], list[str], list[str], list[tuple[str, re.Pattern[str]]], set[str]]:
    """Return literal replacement rules and environment identifiers."""
    names = {name for cwd in cwds if (name := _project_name(cwd))}
    base_names = set(names)
    for candidate in sorted(path_projects, key=lambda value: (len(value), value.casefold())):
        # A variant such as "ShiguangPoster ACL" is already covered by replacing
        # its shortest base name. Add the shortest genuinely new candidate first.
        if any(base.casefold() in candidate.casefold() for base in base_names):
            continue
        if any(existing.casefold() in candidate.casefold() for existing in names):
            continue
        names.add(candidate)
    project_names = sorted(names, key=len, reverse=True)
    project_cf = {name.casefold() for name in project_names}
    personal_owners = {
        owner.casefold(): owner
        for owner, repo in pairs
        if repo.casefold() in project_cf and owner.casefold() not in _GITHUB_RESERVED
    }
    for account in config.github_users:
        if account and account.casefold() not in _GITHUB_RESERVED:
            personal_owners.setdefault(account.casefold(), account)
    personal_owner_keys = set(personal_owners)
    personal_repos = {
        repo for owner, repo in pairs if owner.casefold() in personal_owner_keys and len(repo) >= 4
    }

    # More specific (longer) strings win; the RedactionState shares a placeholder
    # for the same spelling even when it is discovered in two categories.
    literal_pairs: dict[str, tuple[str, str]] = {}
    for name in personal_repos:
        literal_pairs.setdefault(name.casefold(), (name, "REPOSITORY"))
    for name in project_names:
        literal_pairs.setdefault(name.casefold(), (name, "PROJECT"))
    for owner in sorted(personal_owners.values(), key=len, reverse=True):
        literal_pairs.setdefault(owner.casefold(), (owner, "GITHUB_USER"))
    for term in config.extra_terms:
        if term:
            literal_pairs.setdefault(term.casefold(), (term, "PRIVATE_TERM"))
    literal_rules = [
        (original, label, re.compile(re.escape(original), re.IGNORECASE))
        for original, label in sorted(literal_pairs.values(), key=lambda pair: len(pair[0]), reverse=True)
    ]

    local_users: list[str] = []
    try:
        local_users.append(getpass.getuser())
    except Exception:
        pass
    local_users.extend([Path.home().name, os.environ.get("USERNAME") or "", os.environ.get("USER") or ""])
    local_users = [
        name for name in dict.fromkeys(local_users)
        if len(name) >= 3 and name.casefold() not in _SYSTEM_USER_NAMES and not name.startswith("[")
    ]

    hostnames: list[str] = []
    for candidate in (os.environ.get("COMPUTERNAME") or "", os.environ.get("HOSTNAME") or ""):
        if len(candidate) >= 4 and candidate not in hostnames:
            hostnames.append(candidate)
    try:
        candidate = socket.gethostname()
        if len(candidate) >= 4 and candidate not in hostnames:
            hostnames.append(candidate)
    except OSError:
        pass

    worktree_rules: list[tuple[str, re.Pattern[str]]] = []
    for cwd in sorted(cwds, key=len, reverse=True):
        if not _SYNTHETIC_WORKTREE_RE.fullmatch(cwd):
            pattern = _path_pattern(cwd)
            if pattern:
                worktree_rules.append((cwd, pattern))
    return literal_rules, local_users, hostnames, worktree_rules, personal_owner_keys


class TextScrubber:
    def __init__(self, state: RedactionState, config: ScrubConfig, literal_rules, local_users, hostnames, worktree_rules, personal_owners) -> None:
        self.state = state
        self.config = config
        self.literal_rules = literal_rules
        self.hostnames = hostnames
        self.personal_owners = set(personal_owners)
        self.local_users = local_users
        self.local_user_re = []
        for name in sorted(local_users, key=len, reverse=True):
            # Standalone names only. The path regexes below explicitly handle
            # malformed concatenations such as "C:UsersBodhi...".
            self.local_user_re.append(
                (name, re.compile(rf"(?<![A-Za-z0-9_]){re.escape(name)}(?![A-Za-z0-9_])", re.IGNORECASE))
            )
        self.worktree_rules = worktree_rules
        software_terms = _alternation([re.escape(term) for term in config.extra_software_terms if term])
        self.software_re = (
            re.compile(_SOFTWARE_RE.pattern + "|" + software_terms, re.IGNORECASE)
            if software_terms else _SOFTWARE_RE
        )

    def _worktree(self, cwd: str) -> str:
        return self.state.tag(
            "WORKTREE", cwd, template=r"C:\privacy-redacted\project-{n:05d}"
        )

    def remove_sensitive_lines(self, text: str) -> str:
        if "\n" not in text and "\r" not in text:
            lines = [text]
        else:
            lines = text.splitlines(keepends=True)
        changed = False
        out: list[str] = []
        for line in lines:
            ending = ""
            body = line
            if body.endswith("\r\n"):
                body, ending = body[:-2], "\r\n"
            elif body.endswith(("\n", "\r")):
                body, ending = body[:-1], body[-1:]
            if self._sensitive_line(body):
                out.append(_SOFTWARE_LINE_MARKER + ending)
                self.state.count("SOFTWARE_OR_USAGE_LINES_REMOVED")
                changed = True
            else:
                out.append(line)
        return "".join(out) if changed else text

    def _sensitive_line(self, line: str) -> bool:
        if self.software_re.search(line):
            return True
        if _RECENT_OR_AUTORUN_RE.search(line):
            return True
        if _LNK_RE.search(line):
            return True
        return False

    def scrub_github(self, text: str) -> str:
        state = self.state

        def api(match: re.Match[str]) -> str:
            owner, repo = match.group(2), match.group(3)
            repo, suffix = _strip_repo_suffix(repo)
            if owner.casefold() not in self.personal_owners or owner.casefold() in _GITHUB_RESERVED or not repo:
                return match.group(0)
            return match.group(1) + state.tag("GITHUB_USER", owner) + "/" + state.tag("REPOSITORY", repo, family="name") + suffix

        def raw(match: re.Match[str]) -> str:
            owner, repo = match.group(2), match.group(3)
            repo, suffix = _strip_repo_suffix(repo)
            if owner.casefold() not in self.personal_owners or owner.casefold() in _GITHUB_RESERVED or not repo:
                return match.group(0)
            return match.group(1) + state.tag("GITHUB_USER", owner) + "/" + state.tag("REPOSITORY", repo, family="name") + suffix

        def scp(match: re.Match[str]) -> str:
            owner, repo = match.group(1), match.group(2)
            repo, suffix = _strip_repo_suffix(repo)
            if owner.casefold() not in self.personal_owners or owner.casefold() in _GITHUB_RESERVED or not repo:
                return match.group(0)
            return "git@github.com:" + state.tag("GITHUB_USER", owner) + "/" + state.tag("REPOSITORY", repo, family="name") + suffix

        def web(match: re.Match[str]) -> str:
            owner, repo = match.group(2), match.group(3)
            repo, suffix = _strip_repo_suffix(repo)
            if owner.casefold() not in self.personal_owners or owner.casefold() in _GITHUB_RESERVED or not repo:
                return match.group(0)
            return match.group(1) + state.tag("GITHUB_USER", owner) + "/" + state.tag("REPOSITORY", repo, family="name") + suffix

        def profile(match: re.Match[str]) -> str:
            owner = match.group(2)
            if owner.casefold() not in self.personal_owners or owner.casefold() in _GITHUB_RESERVED:
                return match.group(0)
            return match.group(1) + state.tag("GITHUB_USER", owner)

        text = _GH_API_RE.sub(api, text)
        text = _GH_RAW_RE.sub(raw, text)
        text = _GH_SCP_RE.sub(scp, text)
        text = _GH_WEB_RE.sub(web, text)
        text = _GH_PROFILE_RE.sub(profile, text)
        return text

    def scrub_user_paths(self, text: str) -> str:
        state = self.state

        def win(match: re.Match[str]) -> str:
            user = match.group("user")
            if user.startswith("[") or user.casefold() in _SYSTEM_USER_NAMES:
                return match.group(0)
            return match.group("prefix") + state.tag("LOCAL_USER", user)

        def posix(match: re.Match[str]) -> str:
            user = match.group("user")
            if user.startswith("[") or user.casefold() in _SYSTEM_USER_NAMES:
                return match.group(0)
            prefix = "/home/" if "/home/" in match.group(0) else "/Users/"
            return prefix + state.tag("LOCAL_USER", user)

        text = _WIN_USER_RE.sub(win, text)
        text = _POSIX_USER_RE.sub(posix, text)
        # Some logs lose the separators in a JSON-escaped path, leaving
        # "C:UsersBodhi.dsh..." with no boundary before the name. Catch those
        # explicit concatenations without globally matching the name in prose.
        for name in sorted(self.local_users, key=len, reverse=True):
            pattern = re.compile(
                rf"(?i)([A-Z]:[\\/]*Users[\\/]*){re.escape(name)}(?=[.\\/\s\"']|$)"
            )
            text = pattern.sub(
                lambda match, value=name: match.group(1) + state.tag("LOCAL_USER", value),
                text,
            )
        return text

    def scrub_text(self, text: str) -> str:
        if not text:
            return text
        state = self.state
        if text.startswith("data:image/"):
            if self.config.keep_images:
                return text
            state.count("EMBEDDED_IMAGES_REMOVED")
            return _IMAGE_MARKER
        text = self.remove_sensitive_lines(text)

        # URL userinfo/password before email addresses.
        text = _URL_USERINFO_RE.sub(lambda m: m.group(1) + state.tag("URL_CREDENTIAL", m.group(2) + ":" + (m.group(3) or "")), text)
        if "PRIVATE KEY" in text:
            text = _PRIVATE_KEY_RE.sub(lambda m: state.tag("PRIVATE_KEY", m.group(0), casefold=False), text)
        for label, rx in _SECRET_PATTERNS:
            if label == "BEARER_TOKEN":
                text = rx.sub(lambda m: m.group(1) + state.tag(label, m.group(2), casefold=False), text)
            elif label == "COOKIE_HEADER":
                text = rx.sub(lambda m: m.group(1) + state.tag(label, m.group(0), casefold=False), text)
            else:
                text = rx.sub(lambda m, lab=label: state.tag(lab, m.group(0), casefold=False), text)

        text = _EMAIL_RE.sub(lambda m: state.tag("EMAIL", m.group(0)), text)
        text = _CN_ID_RE.sub(lambda m: state.tag("CN_ID_NUMBER", m.group(0).upper(), casefold=False), text)

        def phone(match: re.Match[str]) -> str:
            raw = match.group(0)
            before = text[max(0, match.start() - 36):match.start()]
            # A bare 11-digit token can be a line number, offset, hash fragment
            # or generated number. Redact only a phone-shaped value: +86 prefix,
            # separators (e.g. 138-1234-5678 / 138 1234 5678), or a nearby label.
            has_phone_prefix = raw.lstrip().startswith("+")
            has_separators = bool(re.search(r"\d[-\s]\d", raw))
            if not (has_phone_prefix or has_separators or _PHONE_CONTEXT_RE.search(before)):
                return raw
            digits = re.sub(r"\D", "", raw)
            if len(digits) == 13 and digits.startswith("86"):
                digits = digits[2:]
            return state.tag("PHONE", digits)

        text = _PHONE_RE.sub(phone, text)

        # Learned worktrees first, then GitHub URL components, then named projects/accounts.
        for cwd, pattern in self.worktree_rules:
            text = pattern.sub(lambda _m, value=cwd: self._worktree(value), text)
        text = self.scrub_github(text)
        for original, label, pattern in self.literal_rules:
            text = pattern.sub(
                lambda _m, value=original, lab=label: state.tag(lab, value, family="name" if lab in {"PROJECT", "REPOSITORY"} else None),
                text,
            )
        text = self.scrub_user_paths(text)
        for name, pattern in self.local_user_re:
            text = pattern.sub(lambda _m, value=name: state.tag("LOCAL_USER", value), text)
        for host in self.hostnames:
            text = re.sub(re.escape(host), lambda _m, value=host: state.tag("DEVICE_NAME", value), text, flags=re.IGNORECASE)
        text = _HOSTNAME_RE.sub(lambda m: state.tag("DEVICE_NAME", m.group(0), casefold=False), text)

        # DeviceId first so the UUID gets the more descriptive placeholder.
        def device_uuid(match: re.Match[str]) -> str:
            return match.group(1) + state.tag("DEVICE_ID", match.group(2), casefold=False, family="identifier")

        text = _DEVICE_ID_RE.sub(device_uuid, text)
        text = _SESSION_UUID_RE.sub(lambda m: state.tag("SESSION_ID", m.group(1), casefold=False, family="identifier"), text)
        text = _SES_ID_RE.sub(lambda m: state.tag("SESSION_ID", m.group(0), casefold=False, family="identifier"), text)
        def bare_uuid(match: re.Match[str]) -> str:
            window = text[max(0, match.start() - 70):min(len(text), match.end() + 70)]
            # Public content IDs and published software compatibility GUIDs are
            # readable technical identifiers, not personal data.
            if _PUBLIC_UUID_CONTEXT_RE.search(window):
                return match.group(0)
            return state.tag("UUID", match.group(0), casefold=False, family="identifier")

        text = _UUID_RE.sub(bare_uuid, text)

        def ipv4(match: re.Match[str]) -> str:
            raw = match.group(0)
            try:
                addr = ipaddress.ip_address(raw)
            except ValueError:
                return raw
            if addr.is_loopback or addr.is_unspecified:
                return raw
            # ipaddress.is_private also includes special-purpose ranges such as
            # 0.0.0.0/8 and documentation networks, which are not evidence of a
            # user's LAN. Restrict to actual home/office/link-local ranges.
            if any(addr in network for network in _PRIVATE_NETWORKS):
                before = text[max(0, match.start() - 24):match.start()]
                after = text[match.end():match.end() + 24]
                # 10.x.x.x is both a private network and a common software
                # version prefix (for example libcurand-10.4.4.72). For that
                # ambiguous /8, require network syntax or a nearby network label.
                # Other private ranges (192.168/16, 172.16/12, 169.254/16, ...)
                # are much less likely to be version strings.
                if raw.startswith("10."):
                    network_syntax = (
                        before.endswith(("://", "//", "@"))
                        or bool(re.match(r":\d+", after))
                        or bool(re.match(r"/\d{1,2}(?:\D|$)", after))
                        or bool(
                            re.search(
                                r"(?i)(?:\b(?:host|hostname|address|addr|gateway|nameserver|dns|server|client|peer|bind|listen|proxy|endpoint|target|source|destination|subnet|netmask|router|ssh|ping)\b|(?:ip|ipv4)\s+address)\s*[:=]?\s*[\"']?\s*$",
                                before,
                            )
                        )
                    )
                    if not network_syntax:
                        return raw
                # Version pins such as opencv==10.0.0.1 are not network addresses.
                if re.search(r"(?:==|~=|>=|<=|!=|\bversion\s+|\bver\.?\s+|\bv)\s*$", before, re.IGNORECASE):
                    return raw
                return state.tag("PRIVATE_IP", raw, casefold=False)
            return raw

        text = _IPV4_RE.sub(ipv4, text)
        text = _MAC_RE.sub(lambda m: state.tag("MAC_ADDRESS", m.group(0).lower()), text)

        # Remove the precise clock time but keep a readable calendar date.
        # Dates alone are already left unchanged. This prevents a wall of opaque
        # timestamp placeholders in logs while still blurring the usage timeline.
        def date_only_cn(match: re.Match[str]) -> str:
            raw = match.group(0)
            found = re.match(r"(\d{4})年(\d{1,2})月(\d{1,2})日", raw)
            if not found:
                return raw
            state.count("TIMESTAMP")
            return f"{found.group(1)}年{int(found.group(2)):02d}月{int(found.group(3)):02d}日"

        def date_only(match: re.Match[str]) -> str:
            raw = match.group(0)
            found = re.match(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})", raw)
            if not found:
                return raw
            state.count("TIMESTAMP")
            return f"{found.group(1)}-{int(found.group(2)):02d}-{int(found.group(3)):02d}"

        text = _TEXT_CN_TIMESTAMP_RE.sub(date_only_cn, text)
        text = _TEXT_TIMESTAMP_RE.sub(date_only, text)
        return text


def _coarsen_iso_timestamp(value: str, state: RedactionState) -> str:
    if not _ISO_FULL_RE.fullmatch(value):
        return value
    try:
        moment = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return value
    coarse = moment.astimezone(timezone.utc).strftime("%Y-%m-%dT00:00:00Z")
    if coarse != value:
        state.count("TIMESTAMP_FIELDS_BLURRED")
    return coarse


def _scrub_value(value: Any, scrubber: TextScrubber, *, key: str | None = None) -> Any:
    state = scrubber.state
    if isinstance(value, str):
        if key == "timestamp" and _ISO_FULL_RE.fullmatch(value):
            return _coarsen_iso_timestamp(value, state)
        return scrubber.scrub_text(value)
    if isinstance(value, list):
        return [_scrub_value(item, scrubber) for item in value]
    if not isinstance(value, dict):
        return value

    # Images: bytes are opaque to a text scrubber. Replace the whole block so no
    # stand-in data URL or image binary is carried into the sanitized copy.
    image_url = value.get("image_url")
    if value.get("type") in {"input_image", "image_url"} or (
        isinstance(image_url, str) and image_url.startswith("data:image/")
    ):
        if not scrubber.config.keep_images:
            state.count("EMBEDDED_IMAGES_REMOVED")
            return {"type": "input_text", "text": _IMAGE_MARKER}
        return value

    result: dict[str, Any] = {}
    is_meta = value.get("type") == "session_meta" and isinstance(value.get("payload"), dict)
    for item_key, item_value in value.items():
        if is_meta and item_key == "payload":
            payload = dict(item_value)
            if isinstance(payload.get("title"), str) and payload["title"] and not RedactionState.is_placeholder(payload["title"]):
                payload["title"] = state.tag("SESSION_TITLE", payload["title"], casefold=False)
            if isinstance(payload.get("cwd"), str) and payload["cwd"] and not RedactionState.is_placeholder(payload["cwd"]):
                payload["cwd"] = scrubber.state.tag(
                    "WORKTREE", payload["cwd"], template=r"C:\privacy-redacted\project-{n:05d}"
                )
            result[item_key] = _scrub_value(payload, scrubber)
        else:
            result[item_key] = _scrub_value(item_value, scrubber, key=item_key)
    return result


def _find_inputs(input_root: Path) -> list[Path]:
    if input_root.is_file():
        return [input_root]
    return sorted(input_root.rglob("*.jsonl"))


def _printable_output_name(index: int) -> str:
    return f"sessions/sanitized/session-{index:04d}.jsonl"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Create sanitized, renamed Codex-format copies of DSH-converted traces.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "The input directory is never modified. Point CODEX_HOME at the output directory.\n"
            "Default images are removed because a text scrubber cannot inspect screenshots.\n"
            "Always read the sanitized output and images (if kept) before publishing."
        ),
    )
    parser.add_argument("input", nargs="?", type=Path, default=Path(".codex"), help="Codex home containing sessions/ (default: ./.codex)")
    parser.add_argument("-o", "--output", type=Path, default=Path(".codex-private"), help="new CODEX_HOME for sanitized copies (default: ./.codex-private)")
    parser.add_argument("--overwrite", action="store_true", help="replace an existing privacy_report.json and same-numbered sanitized files")
    parser.add_argument("--keep-images", action="store_true", help="keep embedded images (you must inspect them manually before publishing)")
    parser.add_argument("--dry-run", action="store_true", help="analyze every session and print counts; write nothing")
    parser.add_argument("--extra-term", action="append", default=[], metavar="TEXT", help="extra personal name/repo string to replace globally (repeatable)")
    parser.add_argument("--extra-software-term", action="append", default=[], metavar="TEXT", help="extra personal software name whose lines should be removed (repeatable, literal)")
    parser.add_argument("--github-user", action="append", default=[], metavar="ACCOUNT", help="known personal GitHub account to redact in its URLs and as a bare name (repeatable)")
    parser.add_argument("--quiet", action="store_true", help="print only the final summary/report")
    return parser


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    args = _build_parser().parse_args(argv)
    input_root = args.input.expanduser().resolve()
    output_root = args.output.expanduser().resolve()
    if not input_root.exists():
        raise SystemExit(f"Input not found: {input_root}")
    if output_root == input_root or input_root in output_root.parents or output_root in input_root.parents:
        raise SystemExit("Input and output must be separate, non-nested directories.")
    if output_root.exists() and any(output_root.iterdir()) and not args.overwrite and not args.dry_run:
        raise SystemExit(f"Output directory is not empty: {output_root}\nChoose a new --output or pass --overwrite.")

    paths = _find_inputs(input_root)
    if not paths:
        raise SystemExit(f"No .jsonl files found under {input_root}")
    config = ScrubConfig(
        keep_images=args.keep_images,
        extra_terms=args.extra_term,
        extra_software_terms=args.extra_software_term,
        github_users=args.github_user,
    )

    cwds, titles, pairs, path_projects = _scan_inputs(paths)
    literal_rules, local_users, hostnames, worktree_rules, personal_owners = _build_literal_rules(
        cwds, titles, pairs, path_projects, config
    )
    state = RedactionState()
    scrubber = TextScrubber(state, config, literal_rules, local_users, hostnames, worktree_rules, personal_owners)

    sanitized_dir = output_root / "sessions" / "sanitized"
    if not args.dry_run:
        sanitized_dir.mkdir(parents=True, exist_ok=True)

    results: list[FileResult] = []
    total_lines_removed = 0
    total_images_removed = 0
    skipped_files = 0

    for index, path in enumerate(paths, 1):
        state.begin_file()
        result = FileResult(ordinal=index, output=_printable_output_name(index))
        output_path = sanitized_dir / f"session-{index:04d}.jsonl"
        temp_path = output_path.with_name(output_path.name + ".tmp")
        out_handle = None
        try:
            if not args.dry_run:
                out_handle = temp_path.open("w", encoding="utf-8", newline="\n")
            with path.open("r", encoding="utf-8") as source:
                for line_no, line in enumerate(source, 1):
                    if not line.strip():
                        continue
                    try:
                        original = json.loads(line)
                    except json.JSONDecodeError:
                        raise SystemExit(f"{path.name}:{line_no}: invalid JSON; refusing to guess")
                    result.input_records += 1
                    clean = _scrub_value(original, scrubber)
                    if isinstance(clean, dict):
                        # Re-coarsen metadata fields if a tool payload happened to use a
                        # timestamp-shaped string; this also keeps reruns idempotent.
                        meta = clean.get("payload") if clean.get("type") == "session_meta" else None
                        if isinstance(meta, dict) and isinstance(meta.get("timestamp"), str):
                            meta["timestamp"] = _coarsen_iso_timestamp(meta["timestamp"], state)
                    if out_handle is not None:
                        out_handle.write(json.dumps(clean, ensure_ascii=False, separators=(",", ":")) + "\n")
                    result.output_records += 1
            if out_handle is not None:
                out_handle.close()
                out_handle = None
                os.replace(temp_path, output_path)
        except Exception:
            if out_handle is not None:
                out_handle.close()
            try:
                temp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        result.changes = +state.current
        result.removed_lines = state.current.get("SOFTWARE_OR_USAGE_LINES_REMOVED", 0)
        result.images_removed = state.current.get("EMBEDDED_IMAGES_REMOVED", 0)
        total_lines_removed += result.removed_lines
        total_images_removed += result.images_removed
        results.append(result)
        if not args.quiet:
            changed = sum(result.changes.values())
            print(
                f"[{index:03d}/{len(paths):03d}] {result.output}: "
                f"{changed} redactions; {result.removed_lines} software/usage lines removed; "
                f"{result.images_removed} images removed"
            )

    # Report only counts and sanitized output names. Never put removed values in it.
    report = {
        "tool": "privacy_eliminator.py",
        "mode": "dry-run" if args.dry_run else "sanitized-copy",
        "sessions": len(results),
        "records": sum(item.output_records for item in results),
        "images_kept": bool(args.keep_images),
        "totals": dict(sorted(state.total.items())),
        "sessions_with_changes": sum(1 for item in results if item.changes),
        "files": [
            {
                "sanitized_file": item.output,
                "records": item.output_records,
                "changes": dict(sorted(item.changes.items())),
            }
            for item in results
        ],
    }
    if not args.dry_run:
        report_path = output_root / "privacy_report.json"
        with report_path.open("w", encoding="utf-8", newline="\n") as handle:
            json.dump(report, handle, ensure_ascii=False, indent=2)
            handle.write("\n")

    print("\n=== privacy_eliminator summary ===")
    print(f"sessions processed: {len(results)}")
    print(f"records processed: {report['records']}")
    print(f"software/usage lines removed: {total_lines_removed}")
    print(f"embedded images removed: {total_images_removed}")
    print(f"sessions with at least one change: {report['sessions_with_changes']}")
    for label, count in sorted(state.total.items()):
        print(f"  {label}: {count}")
    if args.keep_images:
        print("WARNING: --keep-images was used. Inspect every embedded image before publishing.")
    if args.dry_run:
        print("DRY RUN: nothing was written.")
        print("Next run without --dry-run to create:", output_root)
    else:
        print("Sanitized CODEX_HOME:", output_root)
        print("Counts-only report:", output_root / "privacy_report.json")
        print("The original export was not changed. Verify the sanitized output, then stop using the raw export for sharing.")
        print("Manual review is still required: this script cannot recognize every personal detail or reason about context.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
