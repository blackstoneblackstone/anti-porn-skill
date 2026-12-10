#!/usr/bin/env python3
"""Strictly read-only macOS privacy & adult-content audit scanner.

Scans local directories, mounted data volumes (optional), browser histories,
downloaders, chat caches, media players, Photos metadata, AI/notes directories,
trash, and shell history using pure Python 3 standard library without modifying,
moving, deleting, or locking any scanned file or database.
"""

from __future__ import annotations

import argparse
import ctypes
import dataclasses
import datetime as dt
import html
import json
import os
import plistlib
import re
import sqlite3
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterable
from urllib.parse import quote, urlparse


SKILL_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = SKILL_ROOT / "references" / "rules.json"

XATTR_NOFOLLOW = 0x0001
MAX_IN_MEMORY_SQLITE_BYTES = 150 * 1024 * 1024  # 150 MiB
MAX_TEXT_SCAN_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_TORRENT_BYTES = 10 * 1024 * 1024  # 10 MiB
DEFAULT_MAGIC_MIN_BYTES = 50 * 1024 * 1024  # 50 MiB
CHAT_LARGE_VIDEO_BYTES = 20 * 1024 * 1024  # 20 MiB
SUSPICIOUS_FOLDER_LARGE_VIDEO_BYTES = 50 * 1024 * 1024  # 50 MiB

MAGNET_RE = re.compile(r"magnet:\?xt=urn:btih:[A-Za-z0-9]{32,40}[^\s\"'<>]*", re.IGNORECASE)
URL_RE = re.compile(r"https?://[^\s\"'<>)\]]+", re.IGNORECASE)

_LIBC: ctypes.CDLL | None = None
_LIBC_INIT_DONE = False


@dataclasses.dataclass
class Finding:
    tier: str  # "high" | "medium" | "low_info"
    category: str
    path: str
    title: str
    reason: str
    size_bytes: int = 0
    item_count: int = 1
    recommended_action: str = ""
    details: dict[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return dataclasses.asdict(self)


@dataclasses.dataclass
class ScanContext:
    rules: "RuleEngine"
    home: Path
    out_dir: Path
    excluded_paths: list[Path]
    mode: str
    include_volumes: bool
    deep_magic: bool
    scan_text: bool
    magic_min_bytes: int
    redact: bool
    include_network_volumes: bool = False
    excluded_prefixes: tuple[str, ...] = ()
    findings: list[Finding] = dataclasses.field(default_factory=list)
    permission_denied: list[dict[str, str]] = dataclasses.field(default_factory=list)
    skipped_volumes: list[dict[str, str]] = dataclasses.field(default_factory=list)
    scanned_roots: list[str] = dataclasses.field(default_factory=list)
    stats: dict[str, int] = dataclasses.field(default_factory=lambda: defaultdict(int))

    def __post_init__(self) -> None:
        prefixes: list[str] = []
        for p in self.excluded_paths:
            prefixes.append(str(p))
            try:
                res = str(p.resolve())
                if res not in prefixes:
                    prefixes.append(res)
            except OSError:
                pass
            # Handle macOS /var -> /private/var alias in reverse too
            s = str(p)
            if s.startswith("/private/var/"):
                alias = s[len("/private"):]
                if alias not in prefixes:
                    prefixes.append(alias)
        self.excluded_prefixes = tuple(prefixes)

    def is_excluded_str(self, path_str: str) -> bool:
        for prefix in self.excluded_prefixes:
            if path_str == prefix or path_str.startswith(prefix + "/"):
                return True
        return False

    def is_excluded(self, target: Path) -> bool:
        if self.is_excluded_str(str(target)):
            return True
        try:
            resolved = str(target.resolve())
        except OSError:
            return False
        return self.is_excluded_str(resolved)

    def record_permission_denied(self, path: Path, scanner: str, err: str) -> None:
        self.permission_denied.append(
            {"path": str(path), "scanner": scanner, "error": err}
        )

    def add_finding(self, finding: Finding) -> None:
        self.findings.append(finding)


def format_bytes(num_bytes: int) -> str:
    if num_bytes <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    val = float(num_bytes)
    for unit in units:
        if val < 1024.0 or unit == units[-1]:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{num_bytes} B"


def redact_text(value: str, enabled: bool) -> str:
    if not enabled or not value:
        return value
    if len(value) <= 8:
        return value[:2] + "***"
    return value[:4] + "..." + value[-4:]


def redact_path(path_str: str, enabled: bool) -> str:
    if not enabled:
        return path_str
    p = Path(path_str)
    if not p.name:
        return path_str
    return str(p.parent / redact_text(p.name, True))


def _get_libc_getxattr():
    global _LIBC, _LIBC_INIT_DONE
    if _LIBC_INIT_DONE:
        return getattr(_LIBC, "getxattr", None) if _LIBC else None
    _LIBC_INIT_DONE = True
    try:
        lib = ctypes.CDLL("/usr/lib/libSystem.B.dylib")
        fn = lib.getxattr
        fn.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.c_void_p,
            ctypes.c_size_t,
            ctypes.c_uint32,
            ctypes.c_int,
        ]
        fn.restype = ctypes.c_ssize_t
        _LIBC = lib
        return fn
    except Exception:
        _LIBC = None
        return None


def read_wherefroms_xattr(path: Path) -> list[str]:
    """Read macOS com.apple.metadata:kMDItemWhereFroms safely via libc getxattr."""
    fn = _get_libc_getxattr()
    if fn is None:
        return []
    try:
        path_b = os.fsencode(str(path))
        attr_b = b"com.apple.metadata:kMDItemWhereFroms"
        size = fn(path_b, attr_b, None, 0, 0, XATTR_NOFOLLOW)
        if size <= 0 or size > 1024 * 1024:
            return []
        buf = ctypes.create_string_buffer(size)
        read_sz = fn(path_b, attr_b, buf, size, 0, XATTR_NOFOLLOW)
        if read_sz <= 0:
            return []
        parsed = plistlib.loads(buf.raw[:read_sz])
        if isinstance(parsed, list):
            return [str(x) for x in parsed if isinstance(x, str) and x.strip()]
    except Exception:
        return []
    return []


def open_sqlite_readonly(path: Path) -> sqlite3.Connection | None:
    """Open an SQLite database strictly read-only without creating -wal/-shm files."""
    if not path.is_file():
        return None
    try:
        size = path.stat().st_size
    except OSError:
        return None

    if size <= MAX_IN_MEMORY_SQLITE_BYTES and hasattr(sqlite3.Connection, "deserialize"):
        try:
            with open(path, "rb") as f:
                data = f.read()
            conn = sqlite3.connect(":memory:")
            conn.deserialize(data)
            return conn
        except (OSError, sqlite3.Error):
            pass

    try:
        uri = f"file:{quote(str(path))}?mode=ro&immutable=1"
        return sqlite3.connect(uri, uri=True)
    except sqlite3.Error:
        return None


def _bdecode_at(data: bytes, idx: int) -> tuple[Any, int]:
    if idx >= len(data):
        raise ValueError("Unexpected EOF in bencode")
    ch = data[idx : idx + 1]
    if ch == b"i":
        end = data.index(b"e", idx + 1)
        return int(data[idx + 1 : end]), end + 1
    if ch == b"l":
        out = []
        idx += 1
        while idx < len(data) and data[idx : idx + 1] != b"e":
            val, idx = _bdecode_at(data, idx)
            out.append(val)
        return out, idx + 1
    if ch == b"d":
        out_d: dict[bytes, Any] = {}
        idx += 1
        while idx < len(data) and data[idx : idx + 1] != b"e":
            key, idx = _bdecode_at(data, idx)
            val, idx = _bdecode_at(data, idx)
            if isinstance(key, bytes):
                out_d[key] = val
        return out_d, idx + 1
    if ch.isdigit():
        colon = data.index(b":", idx)
        length = int(data[idx:colon])
        start = colon + 1
        end = start + length
        if end > len(data):
            raise ValueError("Truncated bencode byte string")
        return data[start:end], end
    raise ValueError(f"Invalid bencode token at {idx}")


def parse_torrent_metadata(path: Path) -> dict[str, Any]:
    """Extract torrent name, file names, and tracker URLs purely read-only."""
    try:
        if path.stat().st_size > MAX_TORRENT_BYTES:
            return {}
        raw = path.read_bytes()
        obj, _ = _bdecode_at(raw, 0)
        if not isinstance(obj, dict):
            return {}
        info = obj.get(b"info") or {}
        names: list[str] = []
        if isinstance(info, dict):
            raw_name = info.get(b"name.utf-8") or info.get(b"name")
            if isinstance(raw_name, bytes):
                names.append(raw_name.decode("utf-8", errors="replace"))
            files = info.get(b"files")
            if isinstance(files, list):
                for entry in files[:200]:
                    if isinstance(entry, dict):
                        parts = entry.get(b"path.utf-8") or entry.get(b"path")
                        if isinstance(parts, list):
                            names.append(
                                "/".join(
                                    p.decode("utf-8", errors="replace")
                                    for p in parts
                                    if isinstance(p, bytes)
                                )
                            )
        trackers: list[str] = []
        ann = obj.get(b"announce")
        if isinstance(ann, bytes):
            trackers.append(ann.decode("utf-8", errors="replace"))
        ann_list = obj.get(b"announce-list")
        if isinstance(ann_list, list):
            for tier in ann_list:
                if isinstance(tier, list):
                    for url_b in tier:
                        if isinstance(url_b, bytes):
                            trackers.append(url_b.decode("utf-8", errors="replace"))
        return {"names": names, "trackers": trackers}
    except Exception:
        return {}


def detect_video_magic(path: Path) -> str | None:
    """Check first 16 bytes for common video container signatures."""
    try:
        with open(path, "rb") as f:
            header = f.read(16)
    except OSError:
        return None
    if len(header) < 12:
        return None
    if header[4:8] == b"ftyp":
        return "MP4/MOV (ftyp)"
    if header[:4] == b"\x1a\x45\xdf\xa3":
        return "MKV/WebM (EBML)"
    if header[:4] == b"RIFF" and header[8:12] == b"AVI ":
        return "AVI (RIFF)"
    if header[:4] == b"FLV\x01":
        return "FLV"
    if header[:8] == b"\x30\x26\xb2\x75\x8e\x66\xcf\x11":
        return "WMV/ASF"
    return None


def is_mpeg_ts_sync(path: Path) -> bool:
    try:
        with open(path, "rb") as f:
            buf = f.read(377)
        return len(buf) >= 189 and buf[0] == 0x47 and buf[188] == 0x47
    except OSError:
        return False


def extract_strings_from_plist_obj(obj: Any, out: list[str], limit: int = 2000) -> None:
    if len(out) >= limit:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, bytes):
        if b"/" in obj or b"http" in obj or len(obj) < 256:
            decoded = obj.decode("utf-8", errors="ignore")
            if decoded:
                out.append(decoded)
    elif isinstance(obj, list):
        for item in obj:
            extract_strings_from_plist_obj(item, out, limit)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            extract_strings_from_plist_obj(k, out, limit)
            extract_strings_from_plist_obj(v, out, limit)


class RuleEngine:
    def __init__(self, rules_data: dict[str, Any]) -> None:
        self.raw = rules_data
        fp_prefixes = {p.upper() for p in rules_data.get("jav_false_positive_prefixes", [])}
        jav_prefixes = sorted(
            {p.upper() for p in rules_data.get("jav_prefixes", []) if p.upper() not in fp_prefixes},
            key=len,
            reverse=True,
        )
        if jav_prefixes:
            joined = "|".join(re.escape(p) for p in jav_prefixes)
            self.jav_re = re.compile(
                rf"(?<![A-Za-z0-9])(?:{joined})[-_]?\d{{3,5}}(?![A-Za-z0-9]|\.\d+s\b)",
                re.IGNORECASE,
            )
        else:
            self.jav_re = None
        self.fc2_re = re.compile(
            r"(?<![A-Za-z0-9])FC2[-_]?PPV[-_]?\d{5,8}(?![A-Za-z0-9])",
            re.IGNORECASE,
        )

        domains_raw = [d.lower().strip() for d in rules_data.get("domains", []) if d.strip()]
        self.host_domains = sorted({d for d in domains_raw if "/" not in d}, key=len, reverse=True)
        self.url_path_patterns = sorted({d for d in domains_raw if "/" in d}, key=len, reverse=True)
        self.url_only_domains = {
            d.lower().strip() for d in rules_data.get("high_confidence_url_only_domains", [])
        }
        if self.host_domains:
            dom_joined = "|".join(re.escape(d) for d in self.host_domains)
            self.domain_re = re.compile(
                rf"(?:^|[^a-z0-9.-])((?:[a-z0-9-]+\.)?(?:{dom_joined}))(?=$|[^a-z0-9.-])",
                re.IGNORECASE,
            )
        else:
            self.domain_re = None

        self.high_cn_jp = [
            t.lower()
            for t in (
                rules_data.get("keywords_high_cn", []) + rules_data.get("keywords_high_jp", [])
            )
            if t.strip()
        ]
        high_en = sorted(
            {t.lower() for t in rules_data.get("keywords_high_en", []) if t.strip()},
            key=len,
            reverse=True,
        )
        self.high_en_re = (
            re.compile(
                rf"(?<![A-Za-z0-9])(?:{'|'.join(re.escape(t) for t in high_en)})(?![A-Za-z0-9])",
                re.IGNORECASE,
            )
            if high_en
            else None
        )

        ctx_terms = [t.lower() for t in rules_data.get("keywords_context", []) if t.strip()]
        self.ctx_non_ascii = [t for t in ctx_terms if not t.isascii()]
        ctx_ascii = sorted({t for t in ctx_terms if t.isascii()}, key=len, reverse=True)
        self.ctx_ascii_re = (
            re.compile(
                rf"(?<![A-Za-z0-9])(?:{'|'.join(re.escape(t) for t in ctx_ascii)})(?![A-Za-z0-9])",
                re.IGNORECASE,
            )
            if ctx_ascii
            else None
        )

        self.suspicious_folder_names = {
            n.lower() for n in rules_data.get("suspicious_folder_names", [])
        }
        exts = rules_data.get("extensions", {})
        self.video_exts = {e.lower() for e in exts.get("video", [])}
        self.image_exts = {e.lower() for e in exts.get("image", [])}
        self.archive_exts = {e.lower() for e in exts.get("archive", [])}
        self.encrypted_exts = {e.lower() for e in exts.get("encrypted_container", [])}
        self.torrent_exts = {e.lower() for e in exts.get("torrent", [])}
        self.comic_exts = {e.lower() for e in exts.get("comic_ebook", [])}
        self.text_exts = {e.lower() for e in exts.get("text_note", [])}
        self.code_ignore_exts = {e.lower() for e in exts.get("code_ignore", [])}
        self.excluded_dir_names = set(rules_data.get("excluded_dir_names", []))

    @classmethod
    def from_file(cls, path: Path) -> "RuleEngine":
        with open(path, "r", encoding="utf-8") as f:
            return cls(json.load(f))

    def match_text(
        self,
        text: str,
        *,
        is_url: bool = False,
        media_context: bool = False,
        image_context: bool = False,
    ) -> dict[str, Any]:
        """Classify a filename, URL, or title into high/medium/none with matched signals."""
        if not text:
            return {"tier": None, "reasons": [], "domains": [], "jav_ids": []}

        lowered = text.lower()
        high_reasons: list[str] = []
        medium_reasons: list[str] = []
        matched_domains: list[str] = []
        matched_jav: list[str] = []

        if self.fc2_re:
            for m in self.fc2_re.finditer(text):
                matched_jav.append(m.group(0).upper())
        if self.jav_re:
            for m in self.jav_re.finditer(text):
                matched_jav.append(m.group(0).upper())
        if matched_jav:
            matched_jav = list(dict.fromkeys(matched_jav))
            high_reasons.append(f"JAV番号: {', '.join(matched_jav[:3])}")

        if self.domain_re:
            for m in self.domain_re.finditer(lowered):
                dom = m.group(1).lower()
                # Check if this domain requires URL context
                root_match = any(
                    dom == u or dom.endswith("." + u) for u in self.url_only_domains
                )
                if root_match and not is_url:
                    continue
                matched_domains.append(dom)
        for pat in self.url_path_patterns:
            if pat in lowered:
                matched_domains.append(pat)
        if matched_domains:
            matched_domains = list(dict.fromkeys(matched_domains))
            high_reasons.append(f"敏感域名: {', '.join(matched_domains[:3])}")

        for kw in self.high_cn_jp:
            if kw in lowered:
                high_reasons.append(f"关键词: {kw}")
                break

        if self.high_en_re:
            m = self.high_en_re.search(lowered)
            if m:
                high_reasons.append(f"英文关键词: {m.group(0)}")

        if MAGNET_RE.search(text):
            high_reasons.append("磁力链接 (magnet)")

        ctx_hits: list[str] = []
        for kw in self.ctx_non_ascii:
            if kw in lowered:
                ctx_hits.append(kw)
        if self.ctx_ascii_re:
            for m in self.ctx_ascii_re.finditer(lowered):
                ctx_hits.append(m.group(0))
        ctx_hits = list(dict.fromkeys(ctx_hits))

        if high_reasons:
            return {
                "tier": "high",
                "reasons": high_reasons + ([f"上下文词: {', '.join(ctx_hits[:2])}"] if ctx_hits else []),
                "domains": matched_domains,
                "jav_ids": matched_jav,
            }

        if ctx_hits:
            if media_context or len(ctx_hits) >= 2:
                medium_reasons.append(f"上下文敏感词: {', '.join(ctx_hits[:3])}")
                return {
                    "tier": "medium",
                    "reasons": medium_reasons,
                    "domains": matched_domains,
                    "jav_ids": matched_jav,
                }
            if image_context and len(ctx_hits) >= 1 and any(
                w in ctx_hits for w in ("nude", "naked", "boobs", "tits", "pussy", "cock", "dick", "私房", "裸", "18+", "r18", "r-18")
            ):
                medium_reasons.append(f"图片敏感词: {', '.join(ctx_hits[:3])}")
                return {
                    "tier": "medium",
                    "reasons": medium_reasons,
                    "domains": matched_domains,
                    "jav_ids": matched_jav,
                }

        return {"tier": None, "reasons": [], "domains": matched_domains, "jav_ids": matched_jav}


def is_ts_video_file(path: Path, dir_filenames: set[str], rules: RuleEngine) -> bool:
    """Distinguish HLS MPEG-TS video segments from TypeScript source files."""
    if any(marker in dir_filenames for marker in ("package.json", "tsconfig.json")):
        return False
    if any(fn.lower().endswith(".m3u8") for fn in dir_filenames):
        return True
    return is_mpeg_ts_sync(path)


def is_app_installer_mount(vol: Path) -> bool:
    """Detect mounted read-only app installer DMGs (e.g. contains *.app and Applications link)."""
    try:
        entries = list(vol.iterdir())
    except OSError:
        return False
    has_app = any(e.name.endswith(".app") for e in entries)
    has_apps_link = any(e.name == "Applications" and e.is_symlink() for e in entries)
    return has_app and has_apps_link


NETWORK_FS_TYPES = {"smbfs", "nfs", "afpfs", "webdav", "osxfuse", "macfuse"}
BUNDLE_DIR_SUFFIXES = (
    ".app",
    ".photoslibrary",
    ".framework",
    ".kext",
    ".bundle",
    ".xcarchive",
    ".xcodeproj",
    ".xcworkspace",
    ".lproj",
)
CODE_REPO_MARKERS = frozenset({".git", "package.json", "pyproject.toml", "Cargo.toml", "go.mod"})
LEGIT_FTYP_OR_PARTIAL_EXTS = frozenset(
    {
        ".m4a",
        ".m4b",
        ".m4p",
        ".m4r",
        ".lrf",
        ".heic",
        ".heif",
        ".avif",
        ".cr3",
        ".partial",
        ".part",
        ".crdownload",
        ".download",
    }
)


def get_mount_fs_types() -> dict[str, str]:
    """Return mapping of mountpoint -> filesystem type from macOS `mount`."""
    mapping: dict[str, str] = {}
    try:
        res = subprocess.run(["mount"], capture_output=True, text=True, check=False, timeout=5)
        for line in res.stdout.splitlines():
            m = re.search(r" on (.+?) \(([^,)]+)", line)
            if m:
                mapping[m.group(1)] = m.group(2).lower()
    except Exception:
        pass
    return mapping


def discover_valid_volumes(ctx: ScanContext) -> list[Path]:
    volumes_dir = Path("/Volumes")
    if not volumes_dir.is_dir():
        return []
    valid: list[Path] = []
    mount_fs = get_mount_fs_types()
    try:
        entries = sorted(volumes_dir.iterdir(), key=lambda p: p.name)
    except OSError as exc:
        ctx.record_permission_denied(volumes_dir, "volumes", str(exc))
        return []

    for vol in entries:
        if vol.is_symlink():
            ctx.skipped_volumes.append({"path": str(vol), "reason": "符号链接（如 Macintosh HD）"})
            continue
        if not vol.is_dir():
            continue
        fstype = mount_fs.get(str(vol), "")
        if fstype in NETWORK_FS_TYPES and not ctx.include_network_volumes:
            ctx.skipped_volumes.append(
                {
                    "path": str(vol),
                    "reason": f"网络共享卷 ({fstype})，默认跳过（可用 --include-network-volumes 启用）",
                }
            )
            continue
        if "TimeMachine" in vol.name or "Time Machine" in vol.name or (vol / "Backups.backupdb").exists():
            ctx.skipped_volumes.append({"path": str(vol), "reason": "Time Machine 备份卷"})
            continue
        if is_app_installer_mount(vol):
            ctx.skipped_volumes.append({"path": str(vol), "reason": "应用安装镜像挂载 (.dmg)"})
            continue
        if ctx.is_excluded(vol):
            ctx.skipped_volumes.append({"path": str(vol), "reason": "用户排除路径"})
            continue
        valid.append(vol)
    return valid


def scan_filesystem_root(root: Path, ctx: ScanContext, *, skip_library: bool = False) -> None:
    if not root.exists() or ctx.is_excluded(root):
        return
    ctx.scanned_roots.append(str(root))
    rules = ctx.rules
    home_str = str(ctx.home)

    # Iterative stack of (dirpath, in_code_repo) using os.scandir to avoid redundant stat/resolve syscalls
    stack: list[tuple[Path, bool]] = [(root, False)]
    while stack:
        dirpath, parent_in_code_repo = stack.pop()
        dirpath_str = str(dirpath)
        if ctx.is_excluded_str(dirpath_str):
            continue

        try:
            with os.scandir(dirpath) as it:
                entries = list(it)
        except OSError as exc:
            ctx.record_permission_denied(dirpath, "filesystem", exc.strerror or str(exc))
            continue

        entry_names = {e.name for e in entries}
        is_repo_subdir = dirpath != root and dirpath_str != home_str
        in_code_repo = parent_in_code_repo or (is_repo_subdir and bool(entry_names & CODE_REPO_MARKERS))

        sub_dirs: list[Path] = []
        file_entries: list[os.DirEntry[str]] = []

        for entry in entries:
            name = entry.name
            try:
                if entry.is_symlink():
                    continue
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                continue

            if is_dir:
                if name in rules.excluded_dir_names:
                    continue
                if skip_library and dirpath_str == home_str and name == "Library":
                    continue
                if name.endswith(BUNDLE_DIR_SUFFIXES):
                    continue
                if ctx.is_excluded_str(entry.path):
                    continue
                sub_dirs.append(Path(entry.path))
            else:
                file_entries.append(entry)

        # Push in reverse order so traversal remains deterministic
        for sub in reversed(sub_dirs):
            stack.append((sub, in_code_repo))

        dir_name_lower = dirpath.name.lower()
        in_suspicious_dir = dir_name_lower in rules.suspicious_folder_names

        # Collapse HLS .ts segment directories
        ts_entries = [e for e in file_entries if e.name.lower().endswith(".ts")]
        has_m3u8 = any(name.lower().endswith(".m3u8") for name in entry_names)
        if len(ts_entries) >= 5 and (has_m3u8 or is_ts_video_file(Path(ts_entries[0].path), entry_names, rules)):
            total_ts_size = 0
            for e in ts_entries:
                try:
                    total_ts_size += e.stat(follow_symlinks=False).st_size
                except OSError:
                    pass
            res = rules.match_text(dirpath_str, media_context=True)
            tier = res["tier"] or ("medium" if in_suspicious_dir else "low_info")
            reasons = res["reasons"] or [f"检测到 {len(ts_entries)} 个 HLS 视频分片 (.ts)"]
            ctx.add_finding(
                Finding(
                    tier=tier,
                    category="disk_hls_bundle",
                    path=dirpath_str,
                    title=f"HLS 视频分片目录: {redact_text(dirpath.name, ctx.redact)} ({len(ts_entries)} 个分片)",
                    reason="; ".join(reasons),
                    size_bytes=total_ts_size,
                    item_count=len(ts_entries),
                    recommended_action="确认视频内容后决定删除或移入加密映像",
                )
            )
            file_entries = [e for e in file_entries if not e.name.lower().endswith(".ts")]

        matched_images_in_dir: list[tuple[Path, int, str, list[str]]] = []
        suspicious_dir_large_videos: list[tuple[Path, int]] = []

        for entry in file_entries:
            fpath_str = entry.path
            if ctx.is_excluded_str(fpath_str):
                continue
            fn = entry.name
            ctx.stats["files_scanned"] += 1
            if ctx.stats["files_scanned"] % 100000 == 0:
                print(
                    f"[progress] scanned {ctx.stats['files_scanned']} files, {len(ctx.findings)} findings so far...",
                    file=sys.stderr,
                    flush=True,
                )

            try:
                st = entry.stat(follow_symlinks=False)
            except OSError as exc:
                ctx.record_permission_denied(Path(fpath_str), "filesystem", exc.strerror or str(exc))
                continue
            size = st.st_size
            fpath = Path(fpath_str)
            ext = fpath.suffix.lower()

            # Encrypted disk containers (.dmg only flagged if name/folder is suspicious)
            if ext in rules.encrypted_exts:
                res = rules.match_text(fn, media_context=True)
                if ext == ".dmg" and res["tier"] is None and not in_suspicious_dir and not dirpath.name.startswith("."):
                    continue
                tier = res["tier"] or "medium"
                reasons = res["reasons"] or ["本地加密容器/磁盘映像（可能存放隐藏隐私）"]
                ctx.add_finding(
                    Finding(
                        tier=tier,
                        category="encrypted_container",
                        path=fpath_str,
                        title=f"加密容器/映像: {redact_text(fn, ctx.redact)}",
                        reason="; ".join(reasons),
                        size_bytes=size,
                        recommended_action="自行确认容器内用途，如需隐藏请确保强密码与文件名脱敏",
                    )
                )
                continue

            # Torrent files: inspect bencode payload too
            if ext == ".torrent":
                res = rules.match_text(fn, media_context=True)
                meta = parse_torrent_metadata(fpath)
                meta_text = " ".join(meta.get("names", []) + meta.get("trackers", []))
                meta_res = rules.match_text(meta_text, is_url=True, media_context=True)
                tier = (
                    "high"
                    if "high" in (res["tier"], meta_res["tier"])
                    else ("medium" if "medium" in (res["tier"], meta_res["tier"]) else None)
                )
                if tier:
                    reasons = list(dict.fromkeys(res["reasons"] + meta_res["reasons"]))
                    ctx.add_finding(
                        Finding(
                            tier=tier,
                            category="torrent_file",
                            path=fpath_str,
                            title=f"种子文件: {redact_text(fn, ctx.redact)}",
                            reason="; ".join(reasons),
                            size_bytes=size,
                            recommended_action="删除种子文件（即使删了视频，种子内仍含片名）",
                            details={"torrent_names": meta.get("names", [])[:3]},
                        )
                    )
                continue

            is_ts_vid = ext == ".ts" and is_ts_video_file(fpath, entry_names, rules)
            is_video = (ext in rules.video_exts and ext != ".ts") or is_ts_vid
            is_image = ext in rules.image_exts
            is_archive = ext in rules.archive_exts
            is_comic = ext in rules.comic_exts
            is_text = ext in rules.text_exts
            is_code = ext in rules.code_ignore_exts and not is_ts_vid

            media_context = is_video or is_archive or is_comic or in_suspicious_dir
            res = rules.match_text(fn, media_context=media_context, image_context=is_image)

            # Check macOS kMDItemWhereFroms xattr selectively on media/archives
            check_xattr = (is_video or is_archive or is_comic) or (
                is_image and not in_code_repo and size >= 100 * 1024
            )
            if check_xattr and res["tier"] != "high":
                wherefroms = read_wherefroms_xattr(fpath)
                if wherefroms:
                    wf_res = rules.match_text(" ".join(wherefroms), is_url=True, media_context=True)
                    if wf_res["tier"] == "high":
                        res = {
                            "tier": "high",
                            "reasons": wf_res["reasons"] + ["来源元数据 kMDItemWhereFroms 命中"],
                            "domains": wf_res["domains"],
                            "jav_ids": wf_res["jav_ids"],
                        }

            # Disguised video magic detection
            if (
                ctx.deep_magic
                and not is_video
                and not is_image
                and not is_archive
                and not is_code
                and ext not in LEGIT_FTYP_OR_PARTIAL_EXTS
                and size >= ctx.magic_min_bytes
            ):
                magic = detect_video_magic(fpath)
                if magic:
                    ctx.add_finding(
                        Finding(
                            tier="high",
                            category="disguised_video",
                            path=fpath_str,
                            title=f"伪装后缀视频 ({magic}): {redact_text(fn, ctx.redact)}",
                            reason=f"扩展名为 {ext or '(无)'}，文件头为真实视频格式 {magic}",
                            size_bytes=size,
                            recommended_action="高度疑似故意改名隐藏的视频，建议核实后隐藏或删除",
                        )
                    )
                    continue

            if res["tier"] in ("high", "medium"):
                if is_code:
                    continue

                if is_image:
                    matched_images_in_dir.append((fpath, size, res["tier"], res["reasons"]))
                    continue

                category = (
                    "disk_video"
                    if is_video
                    else ("disk_archive" if is_archive else ("disk_comic" if is_comic else "disk_file"))
                )
                ctx.add_finding(
                    Finding(
                        tier=res["tier"],
                        category=category,
                        path=fpath_str,
                        title=redact_text(fn, ctx.redact),
                        reason="; ".join(res["reasons"]),
                        size_bytes=size,
                        recommended_action="彻底删除，或移入加密 APFS 映像隐藏",
                    )
                )
                continue

            if in_suspicious_dir and is_video and size >= SUSPICIOUS_FOLDER_LARGE_VIDEO_BYTES:
                suspicious_dir_large_videos.append((fpath, size))

            # Optional text scan outside code repositories
            if ctx.scan_text and not in_code_repo and is_text and size <= MAX_TEXT_SCAN_BYTES:
                try:
                    content = fpath.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    content = ""
                if content:
                    magnets = MAGNET_RE.findall(content)
                    urls = URL_RE.findall(content)
                    url_res = rules.match_text(" ".join(urls[:200]), is_url=True, media_context=True)
                    jav_hits = rules.jav_re.findall(content) if rules.jav_re else []
                    fc2_hits = rules.fc2_re.findall(content) if rules.fc2_re else []
                    all_jav = list(dict.fromkeys([*jav_hits, *fc2_hits]))
                    reasons: list[str] = []
                    if magnets:
                        reasons.append(f"含 {len(magnets)} 条磁力链接")
                    if url_res["domains"]:
                        reasons.append(f"含成人域名链接: {', '.join(url_res['domains'][:3])}")
                    if len(all_jav) >= 2:
                        reasons.append(f"含 {len(all_jav)} 个番号记录")
                    if reasons:
                        ctx.add_finding(
                            Finding(
                                tier="high",
                                category="text_list",
                                path=fpath_str,
                                title=f"文本清单/链接: {redact_text(fn, ctx.redact)}",
                                reason="; ".join(reasons),
                                size_bytes=size,
                                recommended_action="核对后删除文本内的敏感链接或整份文件",
                            )
                        )

        # Collapse large matched image sets in one folder (> 15 images)
        if len(matched_images_in_dir) > 15:
            total_img_size = sum(item[1] for item in matched_images_in_dir)
            has_high = any(item[2] == "high" for item in matched_images_in_dir)
            sample_reasons = list(
                dict.fromkeys(r for item in matched_images_in_dir[:5] for r in item[3])
            )
            ctx.add_finding(
                Finding(
                    tier="high" if has_high else "medium",
                    category="disk_image_set",
                    path=dirpath_str,
                    title=f"疑似图集目录: {redact_text(dirpath.name, ctx.redact)} ({len(matched_images_in_dir)} 张图片)",
                    reason="; ".join(sample_reasons[:3]),
                    size_bytes=total_img_size,
                    item_count=len(matched_images_in_dir),
                    recommended_action="打包加密或删除整个图集目录",
                )
            )
        else:
            for fpath, size, tier, reasons in matched_images_in_dir:
                ctx.add_finding(
                    Finding(
                        tier=tier,
                        category="disk_image",
                        path=str(fpath),
                        title=redact_text(fpath.name, ctx.redact),
                        reason="; ".join(reasons),
                        size_bytes=size,
                        recommended_action="删除或移入加密映像/系统隐藏相簿",
                    )
                )

        if suspicious_dir_large_videos:
            total_v_size = sum(v[1] for v in suspicious_dir_large_videos)
            ctx.add_finding(
                Finding(
                    tier="medium",
                    category="suspicious_folder",
                    path=dirpath_str,
                    title=f"伪装名称目录「{dirpath.name}」含大体积视频 ({len(suspicious_dir_large_videos)} 个)",
                    reason=f"目录名「{dirpath.name}」常见于隐藏用途，且内含 >=50MB 视频文件",
                    size_bytes=total_v_size,
                    item_count=len(suspicious_dir_large_videos),
                    recommended_action="抽样核实是否为隐私视频",
                )
            )


def _aggregate_browser_hits(
    ctx: ScanContext,
    browser_name: str,
    profile: str,
    db_path: Path,
    rows: Iterable[tuple[str, str, int, str]],
) -> None:
    """Group URL history hits by domain to keep reports concise and actionable."""
    by_domain: dict[str, dict[str, Any]] = {}
    for url, title, visits, last_seen in rows:
        res = ctx.rules.match_text(f"{url} {title}", is_url=True, media_context=True)
        if res["tier"] != "high":
            continue
        parsed = urlparse(url)
        dom = parsed.netloc.lower() or (res["domains"][0] if res["domains"] else "unknown")
        bucket = by_domain.setdefault(
            dom,
            {"visits": 0, "urls": 0, "latest": "", "samples": [], "reasons": res["reasons"]},
        )
        bucket["visits"] += max(1, int(visits or 1))
        bucket["urls"] += 1
        if last_seen and last_seen > bucket["latest"]:
            bucket["latest"] = last_seen
        sample = title.strip() or url
        if sample and sample not in bucket["samples"] and len(bucket["samples"]) < 3:
            bucket["samples"].append(redact_text(sample[:80], ctx.redact))

    for dom, info in by_domain.items():
        ctx.add_finding(
            Finding(
                tier="high",
                category="browser_history",
                path=str(db_path),
                title=f"{browser_name} ({profile}) 历史访问: {dom}",
                reason=f"命中 {info['urls']} 个页面、累计约 {info['visits']} 次访问（{'; '.join(info['reasons'][:2])}）",
                item_count=info["urls"],
                recommended_action=f"在 {browser_name} 中搜索并删除域名「{dom}」的历史记录",
                details={"latest": info["latest"], "samples": info["samples"]},
            )
        )


def _webkit_ts_to_iso(webkit_us: int | float | None) -> str:
    if not webkit_us:
        return ""
    try:
        epoch = dt.datetime(1601, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(
            microseconds=int(webkit_us)
        )
        return epoch.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def _cocoa_ts_to_iso(cocoa_sec: int | float | None) -> str:
    if not cocoa_sec:
        return ""
    try:
        epoch = dt.datetime(2001, 1, 1, tzinfo=dt.timezone.utc) + dt.timedelta(
            seconds=float(cocoa_sec)
        )
        return epoch.astimezone().strftime("%Y-%m-%d %H:%M")
    except Exception:
        return ""


def scan_chromium_profile(browser_name: str, profile_dir: Path, ctx: ScanContext) -> None:
    profile = profile_dir.name
    history_db = profile_dir / "History"
    if history_db.exists():
        conn = open_sqlite_readonly(history_db)
        if conn is None:
            ctx.record_permission_denied(history_db, f"browser:{browser_name}", "无法读取 SQLite")
        else:
            try:
                cur = conn.cursor()
                rows = []
                for url, title, visit_count, last_visit in cur.execute(
                    "SELECT url, COALESCE(title, ''), visit_count, last_visit_time FROM urls"
                ):
                    rows.append((url or "", title or "", visit_count or 1, _webkit_ts_to_iso(last_visit)))
                _aggregate_browser_hits(ctx, browser_name, profile, history_db, rows)

                try:
                    for target_path, tab_url in cur.execute(
                        "SELECT COALESCE(target_path, ''), COALESCE(tab_url, '') FROM downloads"
                    ):
                        res = ctx.rules.match_text(
                            f"{target_path} {tab_url}", is_url=True, media_context=True
                        )
                        if res["tier"] == "high":
                            ctx.add_finding(
                                Finding(
                                    tier="high",
                                    category="browser_download_history",
                                    path=str(history_db),
                                    title=f"{browser_name} ({profile}) 下载记录: {redact_path(target_path or tab_url, ctx.redact)}",
                                    reason="; ".join(res["reasons"]),
                                    recommended_action=f"在 {browser_name} 下载记录中移除该条目",
                                )
                            )
                except sqlite3.Error:
                    pass
            except sqlite3.Error as exc:
                ctx.record_permission_denied(history_db, f"browser:{browser_name}", str(exc))
            finally:
                conn.close()

    bookmarks_file = profile_dir / "Bookmarks"
    if bookmarks_file.is_file():
        try:
            bm_data = json.loads(bookmarks_file.read_text(encoding="utf-8", errors="ignore"))
        except OSError as exc:
            ctx.record_permission_denied(bookmarks_file, f"browser:{browser_name}", str(exc))
            return
        except json.JSONDecodeError:
            return

        root_labels = {
            "bookmark_bar": "书签栏",
            "other": "其他书签",
            "synced": "移动设备书签",
        }

        def walk_bm(node: Any, trail: list[str], is_root: bool = False) -> None:
            if not isinstance(node, dict):
                return
            if node.get("type") == "url":
                url = str(node.get("url", ""))
                name = str(node.get("name", ""))
                res = ctx.rules.match_text(f"{url} {name}", is_url=True, media_context=True)
                if res["tier"] == "high":
                    folder_path = " / ".join(trail) if trail else "书签"
                    ctx.add_finding(
                        Finding(
                            tier="high",
                            category="browser_bookmark",
                            path=str(bookmarks_file),
                            title=f"{browser_name} ({profile}) [{folder_path}] {redact_text(name or url, ctx.redact)}",
                            reason="; ".join(res["reasons"]),
                            recommended_action=f"在 {browser_name} 书签管理器中删除该书签",
                            details={"folder": folder_path, "url": url if not ctx.redact else redact_text(url, True)},
                        )
                    )
                return
            next_trail = trail
            if not is_root and node.get("name"):
                next_trail = [*trail, str(node["name"])]
            for child in node.get("children", []) or []:
                walk_bm(child, next_trail, is_root=False)

        roots = bm_data.get("roots", {}) if isinstance(bm_data, dict) else {}
        if isinstance(roots, dict):
            for rk, rv in roots.items():
                label = root_labels.get(rk, str(rk))
                walk_bm(rv, [label], is_root=True)


def scan_safari(ctx: ScanContext, safari_dir: Path | None = None) -> None:
    sdir = safari_dir or (ctx.home / "Library" / "Safari")
    if not sdir.exists():
        return
    hist_db = sdir / "History.db"
    if hist_db.exists():
        conn = open_sqlite_readonly(hist_db)
        if conn is None:
            ctx.record_permission_denied(
                hist_db, "browser:Safari", "可能缺少 macOS 完全磁盘访问权限 (Full Disk Access)"
            )
        else:
            try:
                rows = []
                sql = """
                    SELECT hi.url, COALESCE(hv.title, ''), hi.visit_count, hv.visit_time
                    FROM history_items hi
                    LEFT JOIN history_visits hv ON hv.history_item = hi.id
                """
                for url, title, vc, vt in conn.execute(sql):
                    rows.append((url or "", title or "", vc or 1, _cocoa_ts_to_iso(vt)))
                _aggregate_browser_hits(ctx, "Safari", "Default", hist_db, rows)
            except sqlite3.Error as exc:
                ctx.record_permission_denied(hist_db, "browser:Safari", str(exc))
            finally:
                conn.close()

    for plist_name, cat, label in (
        ("Bookmarks.plist", "browser_bookmark", "Safari 书签"),
        ("Downloads.plist", "browser_download_history", "Safari 下载记录"),
    ):
        pfile = sdir / plist_name
        if pfile.exists():
            try:
                data = plistlib.loads(pfile.read_bytes())
                strings: list[str] = []
                extract_strings_from_plist_obj(data, strings)
                hits = 0
                for s in strings:
                    if "http" in s or "/" in s:
                        res = ctx.rules.match_text(s, is_url=True, media_context=True)
                        if res["tier"] == "high":
                            hits += 1
                if hits:
                    ctx.add_finding(
                        Finding(
                            tier="high",
                            category=cat,
                            path=str(pfile),
                            title=f"{label} 命中 {hits} 条记录",
                            reason="plist 中包含匹配敏感域名或关键词的条目",
                            item_count=hits,
                            recommended_action="在 Safari 中清理对应书签或下载列表",
                        )
                    )
            except OSError as exc:
                ctx.record_permission_denied(pfile, "browser:Safari", str(exc))
            except Exception:
                pass


def scan_firefox_profile(browser_name: str, profile_dir: Path, ctx: ScanContext) -> None:
    places = profile_dir / "places.sqlite"
    if not places.exists():
        return
    conn = open_sqlite_readonly(places)
    if conn is None:
        ctx.record_permission_denied(places, f"browser:{browser_name}", "无法读取 places.sqlite")
        return
    try:
        rows = []
        for url, title, vc in conn.execute(
            "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 1) FROM moz_places"
        ):
            rows.append((url or "", title or "", vc or 1, ""))
        _aggregate_browser_hits(ctx, browser_name, profile_dir.name, places, rows)
    except sqlite3.Error as exc:
        ctx.record_permission_denied(places, f"browser:{browser_name}", str(exc))
    finally:
        conn.close()


def scan_browsers(ctx: ScanContext) -> None:
    scan_safari(ctx)

    app_support = ctx.home / "Library" / "Application Support"
    chromium_bases = [
        ("Chrome", app_support / "Google" / "Chrome"),
        ("Chrome Beta", app_support / "Google" / "Chrome Beta"),
        ("Edge", app_support / "Microsoft Edge"),
        ("Brave", app_support / "BraveSoftware" / "Brave-Browser"),
        ("Arc", app_support / "Arc" / "User Data"),
        ("Vivaldi", app_support / "Vivaldi"),
        ("Opera", app_support / "com.operasoftware.Opera"),
        ("Ego Browser", app_support / "Ego"),
    ]
    for bname, base in chromium_bases:
        if not base.is_dir():
            continue
        try:
            candidates = [p for p in base.iterdir() if p.is_dir() and (p.name == "Default" or p.name.startswith("Profile "))]
        except OSError as exc:
            ctx.record_permission_denied(base, f"browser:{bname}", str(exc))
            continue
        for prof in candidates:
            scan_chromium_profile(bname, prof, ctx)

    for bname, ff_root in (
        ("Firefox", app_support / "Firefox" / "Profiles"),
        ("Zen", app_support / "zen" / "Profiles"),
    ):
        if ff_root.is_dir():
            try:
                for prof in ff_root.iterdir():
                    if prof.is_dir():
                        scan_firefox_profile(bname, prof, ctx)
            except OSError as exc:
                ctx.record_permission_denied(ff_root, f"browser:{bname}", str(exc))


def scan_downloaders(ctx: ScanContext) -> None:
    app_support = ctx.home / "Library" / "Application Support"
    containers = ctx.home / "Library" / "Containers"
    targets = [
        ("qBittorrent BT_backup", app_support / "qBittorrent" / "BT_backup"),
        ("Transmission Torrents", app_support / "Transmission" / "Torrents"),
        ("Aria2", ctx.home / ".aria2"),
        ("Motrix", app_support / "Motrix"),
        ("Folx", app_support / "Folx"),
        ("迅雷 Thunder", app_support / "Thunder"),
        ("迅雷 Container", containers / "com.xunlei.Thunder"),
        ("PikPak", app_support / "PikPak"),
    ]
    for label, path in targets:
        if path.exists():
            scan_filesystem_root(path, ctx)


def scan_chat_caches(ctx: ScanContext) -> None:
    lib = ctx.home / "Library"
    chat_roots: list[tuple[str, Path]] = [
        ("Telegram Desktop", lib / "Application Support" / "Telegram Desktop"),
        ("WeChat", lib / "Containers" / "com.tencent.xinWeChat" / "Data" / "Library" / "Application Support" / "com.tencent.xinWeChat"),
        ("QQ", lib / "Containers" / "com.tencent.qq" / "Data" / "Library" / "Application Support" / "QQ"),
        ("Discord", lib / "Application Support" / "discord" / "Cache"),
        ("WhatsApp", lib / "Group Containers" / "group.net.whatsapp.WhatsApp.shared"),
    ]
    gc = lib / "Group Containers"
    if gc.is_dir():
        try:
            for item in gc.iterdir():
                if item.is_dir() and "Telegram" in item.name:
                    chat_roots.append((f"Telegram ({item.name})", item))
        except OSError as exc:
            ctx.record_permission_denied(gc, "chat_caches", str(exc))

    for app_label, root in chat_roots:
        if not root.exists():
            continue
        large_videos: list[tuple[Path, int]] = []
        for dirpath_str, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
            dirpath = Path(dirpath_str)
            dirnames[:] = [d for d in dirnames if not (dirpath / d).is_symlink()]
            for fn in filenames:
                fpath = dirpath / fn
                if fpath.is_symlink():
                    continue
                try:
                    size = fpath.lstat().st_size
                except OSError:
                    continue
                ext = fpath.suffix.lower()
                is_vid = ext in ctx.rules.video_exts and ext != ".ts"
                res = ctx.rules.match_text(fn, media_context=is_vid or ext in ctx.rules.archive_exts)
                if res["tier"] in ("high", "medium"):
                    ctx.add_finding(
                        Finding(
                            tier=res["tier"],
                            category="chat_cache",
                            path=str(fpath),
                            title=f"{app_label} 缓存: {redact_text(fn, ctx.redact)}",
                            reason="; ".join(res["reasons"]),
                            size_bytes=size,
                            recommended_action=f"在 {app_label} 内清理对应聊天记录与媒体缓存",
                        )
                    )
                elif is_vid and size >= CHAT_LARGE_VIDEO_BYTES:
                    large_videos.append((fpath, size))

        if large_videos:
            total_sz = sum(s for _, s in large_videos)
            ctx.add_finding(
                Finding(
                    tier="medium",
                    category="chat_large_video_cache",
                    path=str(root),
                    title=f"{app_label} 存在 {len(large_videos)} 个大体积缓存视频 (>=20MB)",
                    reason="聊天软件本地视频多为随机命名，需用户自行核对内容是否涉隐私",
                    size_bytes=total_sz,
                    item_count=len(large_videos),
                    recommended_action=f"在 {app_label}「存储空间管理」中查看并清理",
                )
            )


def scan_media_players(ctx: ScanContext) -> None:
    lib = ctx.home / "Library"
    app_support = lib / "Application Support"
    prefs = lib / "Preferences"

    # watch_later folders (IINA / MPV)
    watch_dirs = [
        ("IINA watch_later", app_support / "com.colliderli.iina" / "watch_later"),
        ("MPV watch_later", ctx.home / ".config" / "mpv" / "watch_later"),
        ("MPV state watch_later", ctx.home / ".local" / "state" / "mpv" / "watch_later"),
    ]
    for label, wdir in watch_dirs:
        if not wdir.is_dir():
            continue
        try:
            for item in wdir.iterdir():
                if not item.is_file():
                    continue
                try:
                    txt = item.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                res = ctx.rules.match_text(f"{item.name} {txt}", is_url=True, media_context=True)
                if res["tier"] in ("high", "medium"):
                    ctx.add_finding(
                        Finding(
                            tier=res["tier"],
                            category="player_history",
                            path=str(item),
                            title=f"{label} 记录: {redact_text(item.name, ctx.redact)}",
                            reason="; ".join(res["reasons"]),
                            size_bytes=item.stat().st_size,
                            recommended_action="在播放器中清除播放进度/历史记录",
                        )
                    )
        except OSError as exc:
            ctx.record_permission_denied(wdir, "media_players", str(exc))

    # Player preference plists
    for label, ppath in (
        ("IINA 偏好/最近播放", prefs / "com.colliderli.iina.plist"),
        ("VLC 偏好/最近播放", prefs / "org.videolan.vlc.plist"),
        ("QuickTime 最近播放", prefs / "com.apple.QuickTimePlayerX.plist"),
    ):
        if ppath.is_file():
            try:
                obj = plistlib.loads(ppath.read_bytes())
                strings: list[str] = []
                extract_strings_from_plist_obj(obj, strings)
                hits = [s for s in strings if ctx.rules.match_text(s, is_url=True, media_context=True)["tier"] == "high"]
                if hits:
                    ctx.add_finding(
                        Finding(
                            tier="high",
                            category="player_history",
                            path=str(ppath),
                            title=f"{label} 命中 {len(hits)} 条路径/URL",
                            reason="播放器 plist 仍保留历史文件路径或 URL",
                            item_count=len(hits),
                            recommended_action="在对应播放器菜单点击「清除最近打开的项目」",
                        )
                    )
            except OSError as exc:
                ctx.record_permission_denied(ppath, "media_players", str(exc))
            except Exception:
                pass

    # macOS sharedfilelist (.sfl2 / .sfl3)
    sfl_root = app_support / "com.apple.sharedfilelist"
    if sfl_root.is_dir():
        for dirpath_str, _, filenames in os.walk(sfl_root, followlinks=False):
            for fn in filenames:
                if not (fn.endswith(".sfl2") or fn.endswith(".sfl3")):
                    continue
                fpath = Path(dirpath_str) / fn
                try:
                    raw = fpath.read_bytes()
                    # Extract printable UTF-8 / ASCII path segments safely
                    ascii_chunks = re.findall(rb"/Users/[^\x00-\x1f\"']{4,260}", raw)
                    hits = 0
                    for chunk in ascii_chunks:
                        s = chunk.decode("utf-8", errors="ignore")
                        if ctx.rules.match_text(s, media_context=True)["tier"] == "high":
                            hits += 1
                    if hits:
                        ctx.add_finding(
                            Finding(
                                tier="high",
                                category="recent_items_sfl",
                                path=str(fpath),
                                title=f"系统最近使用列表 ({fn}) 命中 {hits} 条记录",
                                reason="macOS SharedFileList 仍保留过往文件访问路径",
                                item_count=hits,
                                recommended_action="在 Finder 或对应软件菜单执行「清除最近项目」",
                            )
                        )
                except OSError:
                    pass


def scan_photos_and_icloud(ctx: ScanContext) -> None:
    photos_libs: list[Path] = []
    default_lib = ctx.home / "Pictures" / "Photos Library.photoslibrary"
    if default_lib.exists():
        photos_libs.append(default_lib)
    pics = ctx.home / "Pictures"
    if pics.is_dir():
        try:
            for item in pics.iterdir():
                if item.name.endswith(".photoslibrary") and item not in photos_libs:
                    photos_libs.append(item)
        except OSError:
            pass

    for plib in photos_libs:
        db = plib / "database" / "Photos.sqlite"
        if not db.exists():
            continue
        conn = open_sqlite_readonly(db)
        if conn is None:
            ctx.record_permission_denied(
                db, "photos", "无法读取 Photos.sqlite（可能需要开启完全磁盘访问权限）"
            )
            continue
        try:
            hidden_count = 0
            try:
                row = conn.execute(
                    "SELECT COUNT(*) FROM ZASSET WHERE ZISHIDDEN = 1 AND ZTRASHEDSTATE = 0"
                ).fetchone()
                if row:
                    hidden_count = int(row[0] or 0)
            except sqlite3.Error:
                pass
            if hidden_count > 0:
                ctx.add_finding(
                    Finding(
                        tier="low_info",
                        category="photos_hidden_album",
                        path=str(plib),
                        title=f"系统照片库「已隐藏」相簿中有 {hidden_count} 个项目",
                        reason="提示您核查「照片 -> 已隐藏」相簿（需在照片 App 内查看确认）",
                        item_count=hidden_count,
                        recommended_action="打开 macOS「照片」App 检查「已隐藏」与「最近删除」相簿",
                    )
                )

            # Check original filenames in ZADDITIONALASSETATTRIBUTES
            matched_names = 0
            try:
                for (orig_name,) in conn.execute(
                    "SELECT COALESCE(ZORIGINALFILENAME, '') FROM ZADDITIONALASSETATTRIBUTES"
                ):
                    if orig_name and ctx.rules.match_text(orig_name, media_context=True)["tier"] == "high":
                        matched_names += 1
            except sqlite3.Error:
                pass
            if matched_names > 0:
                ctx.add_finding(
                    Finding(
                        tier="high",
                        category="photos_metadata",
                        path=str(db),
                        title=f"系统照片库原文件名命中 {matched_names} 个高置信度项目",
                        reason="Photos.sqlite 中的 ZORIGINALFILENAME 匹配敏感特征",
                        item_count=matched_names,
                        recommended_action="在「照片」App 内搜索对应文件名并删除（别忘清空「最近删除」）",
                    )
                )
        finally:
            conn.close()

    icloud_dir = ctx.home / "Library" / "Mobile Documents"
    if icloud_dir.exists() and ctx.mode == "full":
        scan_filesystem_root(icloud_dir, ctx)


def scan_ai_and_notes(ctx: ScanContext) -> None:
    # Apple Notes
    notes_db = ctx.home / "Library" / "Group Containers" / "group.com.apple.notes" / "NoteStore.sqlite"
    if notes_db.exists():
        conn = open_sqlite_readonly(notes_db)
        if conn is None:
            ctx.record_permission_denied(
                notes_db, "apple_notes", "无法读取备忘录数据库（可能缺少完全磁盘访问权限）"
            )
        else:
            try:
                hits = 0
                for (title,) in conn.execute(
                    "SELECT COALESCE(ZTITLE1, '') FROM ZICCLOUDSYNCINGOBJECT WHERE ZTITLE1 IS NOT NULL"
                ):
                    if ctx.rules.match_text(title, media_context=True)["tier"] == "high":
                        hits += 1
                if hits:
                    ctx.add_finding(
                        Finding(
                            tier="high",
                            category="apple_notes",
                            path=str(notes_db),
                            title=f"Apple 备忘录标题命中 {hits} 条敏感记录",
                            reason="备忘录标题匹配高置信度规则",
                            item_count=hits,
                            recommended_action="在系统「备忘录」App 内检查并清理（含最近删除）",
                        )
                    )
            except sqlite3.Error:
                pass
            finally:
                conn.close()

    # Common local AI image gen & roleplay directories
    ai_candidates = [
        ctx.home / "ComfyUI",
        ctx.home / "stable-diffusion-webui",
        ctx.home / "Fooocus",
        ctx.home / "SillyTavern",
        ctx.home / "Library" / "Containers" / "com.liuliu.draw-things" / "Data" / "Documents",
    ]
    for adir in ai_candidates:
        if adir.exists():
            scan_filesystem_root(adir, ctx)


def scan_trash_shell_and_caches(ctx: ScanContext, valid_volumes: list[Path]) -> None:
    trash_dirs = [ctx.home / ".Trash"] + [v / ".Trashes" for v in valid_volumes]
    for tdir in trash_dirs:
        if not tdir.exists():
            continue
        scan_filesystem_root(tdir, ctx)

    for sh_name in (".zsh_history", ".bash_history"):
        sh_file = ctx.home / sh_name
        if not sh_file.is_file():
            continue
        try:
            lines = sh_file.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError as exc:
            ctx.record_permission_denied(sh_file, "shell_history", str(exc))
            continue
        matched_lines = 0
        for line in lines:
            if ctx.rules.match_text(line, is_url=True, media_context=True)["tier"] == "high":
                matched_lines += 1
        if matched_lines:
            ctx.add_finding(
                Finding(
                    tier="high",
                    category="shell_history",
                    path=str(sh_file),
                    title=f"终端历史 {sh_name} 命中 {matched_lines} 行敏感命令或 URL",
                    reason="命令历史中包含成人站点 URL、磁力链接或敏感文件名",
                    item_count=matched_lines,
                    recommended_action=f"手动编辑或清理 ~/{sh_name} 中的对应行",
                )
            )

    # QuickLook cache reminder (informational only)
    darwin_cache = os.environ.get("TMPDIR", "")
    # Compute standard Darwin user cache dir sibling if available
    cache_candidates = list((ctx.home / "Library" / "Caches").glob("com.apple.QuickLook*"))
    if darwin_cache:
        p = Path(darwin_cache).parent / "C" / "com.apple.QuickLook.thumbnailcache"
        if p.exists():
            cache_candidates.append(p)
    for ql in cache_candidates:
        if ql.exists():
            total = 0
            for dp, _, fns in os.walk(ql, followlinks=False):
                for fn in fns:
                    try:
                        total += (Path(dp) / fn).lstat().st_size
                    except OSError:
                        pass
            if total > 0:
                ctx.add_finding(
                    Finding(
                        tier="low_info",
                        category="quicklook_cache",
                        path=str(ql),
                        title=f"QuickLook 缩略图缓存存在 ({format_bytes(total)})",
                        reason="Finder 预览过的图片/视频缩略图可能残留在系统预览缓存中",
                        size_bytes=total,
                        recommended_action="删完敏感文件后，可在终端运行 `qlmanage -r cache` 刷新清空缩略图缓存",
                    )
                )


def run_scan(ctx: ScanContext, custom_roots: list[Path] | None = None, with_app_scanners: bool = False) -> None:
    valid_volumes = discover_valid_volumes(ctx) if ctx.include_volumes else []

    if custom_roots is not None:
        for r in custom_roots:
            scan_filesystem_root(r, ctx)
        if not with_app_scanners:
            return
    else:
        if ctx.mode == "full":
            scan_filesystem_root(ctx.home, ctx, skip_library=True)
        else:
            for folder in ("Desktop", "Downloads", "Documents", "Movies", "Pictures", "Music"):
                scan_filesystem_root(ctx.home / folder, ctx)
            # Also scan top-level dot directories in ~ (e.g. ~/.hidden), excluding known code/cache dirs
            try:
                for entry in ctx.home.iterdir():
                    if (
                        entry.name.startswith(".")
                        and entry.is_dir()
                        and not entry.is_symlink()
                        and entry.name not in ctx.rules.excluded_dir_names
                        and entry.name not in {".Trash", ".aria2", ".config", ".local", ".cache", ".npm", ".zsh_sessions"}
                    ):
                        scan_filesystem_root(entry, ctx)
            except OSError:
                pass

        for vol in valid_volumes:
            scan_filesystem_root(vol, ctx)

    scan_browsers(ctx)
    scan_downloaders(ctx)
    scan_chat_caches(ctx)
    scan_media_players(ctx)
    scan_photos_and_icloud(ctx)
    scan_ai_and_notes(ctx)
    scan_trash_shell_and_caches(ctx, valid_volumes)


def build_report_payload(ctx: ScanContext, elapsed_sec: float) -> dict[str, Any]:
    tier_counts = {"high": 0, "medium": 0, "low_info": 0}
    tier_bytes = {"high": 0, "medium": 0, "low_info": 0}
    for f in ctx.findings:
        tier_counts[f.tier] = tier_counts.get(f.tier, 0) + 1
        tier_bytes[f.tier] = tier_bytes.get(f.tier, 0) + f.size_bytes

    dedup_perm: list[dict[str, str]] = []
    seen_perm: set[tuple[str, str]] = set()
    for pd in ctx.permission_denied:
        key = (pd.get("path", ""), pd.get("scanner", ""))
        if key not in seen_perm:
            seen_perm.add(key)
            dedup_perm.append(pd)

    return {
        "generated_at": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
        "mode": ctx.mode,
        "read_only": True,
        "elapsed_seconds": round(elapsed_sec, 2),
        "scanned_roots": ctx.scanned_roots,
        "files_scanned": ctx.stats.get("files_scanned", 0),
        "summary": {
            "total_findings": len(ctx.findings),
            "counts_by_tier": tier_counts,
            "bytes_by_tier": tier_bytes,
            "total_size_human": format_bytes(sum(tier_bytes.values())),
        },
        "findings": [f.to_dict() for f in ctx.findings],
        "permission_denied": dedup_perm,
        "skipped_volumes": ctx.skipped_volumes,
    }


def render_markdown_report(payload: dict[str, Any]) -> str:
    s = payload["summary"]
    counts = s["counts_by_tier"]
    b_tier = s["bytes_by_tier"]

    lines: list[str] = [
        "# macOS 隐私与敏感内容只读审计报告",
        "",
        f"- **生成时间**：{payload['generated_at']}",
        f"- **扫描模式**：`{payload['mode']}`（严格只读：未修改或删除任何文件）",
        f"- **扫描文件数**：{payload['files_scanned']} 个，耗时 {payload['elapsed_seconds']}s",
        f"- **发现总计**：{s['total_findings']} 项，涉及体积 **{s['total_size_human']}**",
        "",
        "## 一、风险分级总览",
        "",
        "| 风险等级 | 命中项数 | 占用体积 | 建议决策方向 |",
        "| :--- | :---: | :---: | :--- |",
        f"| 🔴 高置信度 (`high`) | {counts['high']} | {format_bytes(b_tier['high'])} | 优先确认：彻底删除或移入加密映像隐藏 |",
        f"| 🟡 中置信度疑似 (`medium`) | {counts['medium']} | {format_bytes(b_tier['medium'])} | 抽样核对后决定保留、隐藏或删除 |",
        f"| 🟢 低置信度与系统提醒 (`low_info`) | {counts['low_info']} | {format_bytes(b_tier['low_info'])} | 按提示清理系统缓存/隐藏相簿 |",
        "",
    ]

    tier_sections = [
        ("high", "## 二、🔴 高置信度发现（明确命中番号 / 成人域名 / 关键词 / 伪装视频）"),
        ("medium", "## 三、🟡 中置信度疑似（伪装目录 / 加密容器 / 聊天大视频缓存）"),
        ("low_info", "## 四、🟢 低置信度与系统残余提醒"),
    ]

    findings = payload["findings"]
    for tier_key, heading in tier_sections:
        lines.append(heading)
        lines.append("")
        subset = [f for f in findings if f["tier"] == tier_key]
        if not subset:
            lines.append("_本级别未发现命中项。_")
            lines.append("")
            continue
        lines.append("| 类别 | 条目 | 体积 | 命中原因 | 路径 | 建议动作 |")
        lines.append("| :--- | :--- | :---: | :--- | :--- | :--- |")
        for item in subset:
            sz = format_bytes(item["size_bytes"]) if item["size_bytes"] > 0 else "-"
            path_disp = item["path"].replace("|", "\\|")
            title_disp = item["title"].replace("|", "\\|")
            reason_disp = item["reason"].replace("|", "\\|")
            action_disp = item["recommended_action"].replace("|", "\\|")
            lines.append(
                f"| `{item['category']}` | {title_disp} | {sz} | {reason_disp} | `{path_disp}` | {action_disp} |"
            )
        lines.append("")

    if payload["permission_denied"]:
        lines.append("## 五、⚠️ macOS 权限盲区（未能读取的路径）")
        lines.append("")
        lines.append(
            "以下位置因 macOS TCC 权限限制无法读取。若需完整检查 Safari、照片库或微信/备忘录等，请在「系统设置 -> 隐私与安全性 -> 完全磁盘访问权限」中授权当前终端后重跑扫描："
        )
        lines.append("")
        for pd in payload["permission_denied"]:
            lines.append(f"- `{pd['path']}`（{pd['scanner']}）：{pd['error']}")
        lines.append("")

    if payload["skipped_volumes"]:
        lines.append("## 六、已跳过的挂载卷")
        lines.append("")
        for sv in payload["skipped_volumes"]:
            lines.append(f"- `{sv['path']}`：{sv['reason']}")
        lines.append("")

    lines.extend(
        [
            "## 七、决策与后续执行模板",
            "",
            "本报告仅作只读整理，**未改动任何文件**。您可以按目录或条目决定：",
            "- `[ ]` **彻底删除**（请先确认无误，再由您确认清理并清空废纸篓 + `qlmanage -r cache`）",
            "- `[ ]` **加密隐藏**（使用「磁盘工具」或 `hdiutil` 创建带强密码的 APFS 加密 `.dmg` / `.sparsebundle`，移入后删除明文）",
            "- `[ ]` **保留 / 加入白名单**（通过 `--exclude-paths` 忽略无害目录）",
            "",
        ]
    )
    return "\n".join(lines)


def render_html_report(payload: dict[str, Any]) -> str:
    """Render a 100% offline, decision-first 3-section HTML visual audit report."""
    safe_json = json.dumps(payload, ensure_ascii=False).replace("</", "<\\/")
    gen_at = html.escape(str(payload.get("generated_at", "")))
    mode = html.escape(str(payload.get("mode", "")))
    files_scanned = int(payload.get("files_scanned", 0))
    elapsed = payload.get("elapsed_seconds", 0)

    return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>macOS 隐私与敏感内容只读审计可视化报告 ({gen_at})</title>
  <style>
    :root {{
      --bg: #f8fafc; --card: #ffffff; --fg: #0f172a; --muted: #475569;
      --border: #e2e8f0; --accent: #2563eb; --danger: #dc2626; --warn: #d97706; --ok: #16a34a;
      --pill: #f1f5f9;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0b1120; --card: #111827; --fg: #f1f5f9; --muted: #94a3b8;
        --border: #1f2937; --accent: #3b82f6; --danger: #f87171; --warn: #fbbf24; --ok: #4ade80;
        --pill: #1e293b;
      }}
    }}
    * {{ box-sizing: border-box; }}
    body {{ margin: 0; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif; background: var(--bg); color: var(--fg); font-size: 14px; line-height: 1.55; }}
    .wrap {{ max-width: 1040px; margin: 0 auto; padding: 24px 16px 48px; }}
    .card {{ background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 20px; margin-bottom: 18px; }}
    .card.danger {{ border-color: var(--danger); }}
    .card.warn {{ border-color: var(--warn); }}
    h1 {{ font-size: 19px; margin: 10px 0 8px; line-height: 1.45; }}
    h2 {{ font-size: 16px; margin: 0 0 6px; }}
    .muted {{ color: var(--muted); font-size: 12px; }}
    .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; word-break: break-all; }}
    .pill {{ display: inline-block; font-size: 12px; padding: 3px 10px; border-radius: 999px; border: 1px solid var(--border); background: var(--pill); margin-right: 6px; margin-bottom: 6px; }}
    .pill.danger {{ color: var(--danger); border-color: var(--danger); }}
    .pill.warn {{ color: var(--warn); border-color: var(--warn); }}
    .pill.ok {{ color: var(--ok); border-color: var(--ok); }}
    .controls {{ display: flex; flex-wrap: wrap; gap: 8px; align-items: center; justify-content: space-between; margin: 12px 0; }}
    button {{ cursor: pointer; font-size: 12px; padding: 6px 11px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--fg); }}
    button.active {{ background: var(--accent); color: #fff; border-color: var(--accent); }}
    button.primary {{ background: var(--accent); color: #fff; border-color: var(--accent); padding: 8px 16px; font-weight: 600; }}
    input[type="search"] {{ padding: 6px 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--fg); font-size: 12px; min-width: 220px; }}
    .item {{ background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 12px 14px; margin-bottom: 10px; display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; align-items: center; }}
    .item-info {{ flex: 1 1 480px; min-width: 0; }}
    .item-title {{ font-weight: 600; margin: 4px 0; word-break: break-all; }}
    .item-actions {{ display: flex; gap: 6px; flex-wrap: wrap; }}
    .act-btn.on-delete {{ border-color: var(--danger); color: var(--danger); font-weight: 600; background: var(--card); }}
    .act-btn.on-vault {{ border-color: var(--warn); color: var(--warn); font-weight: 600; background: var(--card); }}
    .act-btn.on-keep {{ border-color: var(--ok); color: var(--ok); font-weight: 600; background: var(--card); }}
    .grid2 {{ display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(290px, 1fr)); margin-top: 12px; }}
    .grid3 {{ display: grid; gap: 12px; grid-template-columns: repeat(auto-fit, minmax(250px, 1fr)); margin-top: 12px; }}
    .box {{ background: var(--bg); border: 1px solid var(--border); border-radius: 10px; padding: 14px; text-align: left; }}
    .box h3 {{ margin: 0 0 6px; font-size: 14px; }}
    .box p {{ margin: 0 0 8px; font-size: 12px; color: var(--muted); }}
    textarea {{ width: 100%; margin-top: 10px; padding: 10px; border-radius: 8px; border: 1px solid var(--border); background: var(--bg); color: var(--fg); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; display: none; }}
  </style>
</head>
<body>
  <div class="wrap">
    <div class="card danger">
      <div><span class="pill ok">● 严格只读 · 零文件修改</span> <span class="muted mono">{gen_at} · mode={mode} · {files_scanned:,} 文件 ({elapsed}s)</span></div>
      <h1 id="verdict-headline">macOS 隐私与敏感内容只读审计可视化报告</h1>
      <div id="verdict-pills"></div>
    </div>

    <div class="card">
      <h2>一、🔴 已发现的涉黄/敏感内容与精确位置</h2>
      <div class="controls">
        <div id="cat-pills" style="display:flex;flex-wrap:wrap;gap:6px;"></div>
        <input type="search" id="search-box" placeholder="筛选文件名、目录、路径或网址..." />
      </div>
      <div id="high-list"></div>
    </div>

    <div class="card warn">
      <h2>二、⚠️ 未查找的部分（权限盲区与跳过卷）</h2>
      <div class="muted">以下受 macOS TCC 权限保护的位置未能读取。若需补扫，请在「系统设置 → 隐私与安全性 → 完全磁盘访问权限」授权终端后重跑。</div>
      <div id="blindspot-list" class="grid2"></div>
    </div>

    <div class="card">
      <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
        <div>
          <h2>三、🛠️ 处理方案（由你拍板）</h2>
          <div class="muted">可点击一键应用整体方案，或在第一部分逐条自选后生成决策清单。</div>
        </div>
        <div id="decision-readout" class="mono"></div>
      </div>
      <div class="grid3">
        <button id="plan-a" type="button" class="box">
          <h3 style="color:var(--danger);">方案 A：全部彻底删除</h3>
          <p>彻底移除全部命中条目，不留备份；若为浏览器书签且开启了同步，云端也会同步清除。</p>
          <span class="mono" style="color:var(--danger);">一键全标为「彻底删除」→</span>
        </button>
        <button id="plan-b" type="button" class="box">
          <h3 style="color:var(--warn);">方案 B：移入加密隐私目录（支持一键恢复）</h3>
          <p>先将文件或书签导出备份移入带 AES-256 密码的隐藏加密映像（.sparsebundle），再移除原位置记录；平时完全隐形，需要时挂载即可一键恢复。</p>
          <span class="mono" style="color:var(--warn);">一键全标为「移入隐私目录备份」→</span>
        </button>
        <button id="plan-c" type="button" class="box">
          <h3>方案 C：逐条混合处理</h3>
          <p>重置为待定状态，在上方第一部分逐条勾选「彻底删除 / 移入隐私目录备份 / 保留」。</p>
          <span class="mono">重置为待定，自行勾选 →</span>
        </button>
      </div>
      <div style="margin-top:14px;">
        <div style="display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:8px;">
          <span id="copy-status" class="muted"></span>
          <button id="btn-copy" type="button" class="primary">导出当前决策清单</button>
        </div>
        <textarea id="decision-output" readonly rows="8"></textarea>
      </div>
    </div>

    <details id="extra-details" class="card" style="display:none;">
      <summary style="cursor:pointer;font-weight:600;">附：中低置信度疑似与系统提醒（<span id="extra-count">0</span> 项）</summary>
      <div id="extra-list" style="margin-top:12px;"></div>
    </details>
  </div>

  <script id="audit-data" type="application/json">{safe_json}</script>
  <script>
    const DATA = JSON.parse(document.getElementById("audit-data").textContent);
    const allFindings = DATA.findings || [];
    const highItems = allFindings.map((f, idx) => ({{ f, idx }})).filter(x => x.f.tier === "high");
    const extraItems = allFindings.filter(f => f.tier !== "high");
    const pds = DATA.permission_denied || [];
    const svs = DATA.skipped_volumes || [];
    const decMap = Object.fromEntries(highItems.map(x => [x.idx, "待定"]));
    let activeCat = "ALL";

    function esc(s) {{
      return String(s ?? "").replace(/&/g,"&amp;").replace(/</g,"&lt;").replace(/>/g,"&gt;").replace(/"/g,"&quot;");
    }}
    function fmtBytes(n) {{
      if (!n || n <= 0) return "";
      const u = ["B", "KB", "MB", "GB", "TB"];
      let v = n, idx = 0;
      while (v >= 1024 && idx < u.length - 1) {{ v /= 1024; idx++; }}
      return (idx === 0 ? Math.round(v) : v.toFixed(1)) + " " + u[idx];
    }}

    document.getElementById("verdict-pills").innerHTML = `
      <span class="pill danger">🔴 高置信度发现：${{highItems.length}} 项</span>
      <span class="pill warn">⚠️ 未查找盲区：${{pds.length + svs.length}} 处（权限受限 ${{pds.length}} · 跳过卷 ${{svs.length}}）</span>
    `;

    function renderCatPills() {{
      const counts = {{}};
      highItems.forEach(({{ f }}) => {{ counts[f.category] = (counts[f.category] || 0) + 1; }});
      const list = [["ALL", `全部 (${{highItems.length}})`], ...Object.entries(counts).map(([k, v]) => [k, `${{k}} (${{v}})`])];
      const el = document.getElementById("cat-pills");
      el.innerHTML = list.map(([k, lbl]) => `<button type="button" class="${{activeCat === k ? "active" : ""}}" data-cat="${{esc(k)}}">${{esc(lbl)}}</button>`).join("");
      el.querySelectorAll("[data-cat]").forEach(b => b.onclick = () => {{ activeCat = b.dataset.cat; renderCatPills(); renderHighList(); }});
    }}

    function renderHighList() {{
      const q = document.getElementById("search-box").value.trim().toLowerCase();
      const filtered = highItems.filter(({{ f }}) => {{
        if (activeCat !== "ALL" && f.category !== activeCat) return false;
        if (!q) return true;
        const extra = f.details ? JSON.stringify(f.details) : "";
        return `${{f.title}} ${{f.path}} ${{f.reason}} ${{f.category}} ${{extra}}`.toLowerCase().includes(q);
      }});
      const el = document.getElementById("high-list");
      if (!filtered.length) {{
        el.innerHTML = '<div class="muted" style="padding:14px 0;">未发现高置信度涉黄/敏感内容。</div>';
        return;
      }}
      el.innerHTML = filtered.map(({{ f, idx }}, pos) => {{
        const cur = decMap[idx];
        const sz = fmtBytes(f.size_bytes);
        const folder = f.details && f.details.folder ? f.details.folder : "";
        const url = f.details && f.details.url ? f.details.url : "";
        return `
          <div class="item">
            <div class="item-info">
              <div>
                <span class="pill danger">#${{pos + 1}} · ${{esc(f.category)}}</span>
                ${{folder ? `<span class="pill">${{esc(folder)}}</span>` : ""}}
                ${{sz ? `<span class="pill mono">${{sz}}</span>` : ""}}
              </div>
              <div class="item-title">${{esc(f.title)}}</div>
              <div class="mono muted">${{esc(url || f.path)}}</div>
              ${{url ? `<div class="mono muted">文件：${{esc(f.path)}}</div>` : ""}}
              <div class="muted" style="margin-top:4px;">原因：${{esc(f.reason)}}</div>
            </div>
            <div class="item-actions">
              <button type="button" class="act-btn ${{cur === "彻底删除" ? "on-delete" : ""}}" data-idx="${{idx}}" data-act="彻底删除">彻底删除</button>
              <button type="button" class="act-btn ${{cur === "移入隐私目录备份" ? "on-vault" : ""}}" data-idx="${{idx}}" data-act="移入隐私目录备份">移入隐私目录备份</button>
              <button type="button" class="act-btn ${{cur === "保留" ? "on-keep" : ""}}" data-idx="${{idx}}" data-act="保留">保留</button>
            </div>
          </div>
        `;
      }}).join("");

      el.querySelectorAll("[data-idx]").forEach(b => b.onclick = () => {{
        const idx = Number(b.dataset.idx);
        decMap[idx] = decMap[idx] === b.dataset.act ? "待定" : b.dataset.act;
        renderHighList();
        renderReadout();
      }});
    }}

    function buildDecisionText() {{
      if (!highItems.length) return "本次扫描未发现高置信度涉黄/敏感内容。";
      return [
        "我的处理决定：",
        ...highItems.map(({{ f, idx }}, pos) => `- [${{decMap[idx]}}] #${{pos + 1}} (${{f.category}}) ${{f.title}} :: ${{f.path}}`)
      ].join("\\n");
    }}

    function renderReadout() {{
      const c = {{ "彻底删除": 0, "移入隐私目录备份": 0, "保留": 0, "待定": 0 }};
      Object.values(decMap).forEach(v => {{ c[v] = (c[v] || 0) + 1; }});
      document.getElementById("decision-readout").textContent =
        `已选：彻底删除 ${{c["彻底删除"]}} · 隐私目录备份 ${{c["移入隐私目录备份"]}} · 保留 ${{c["保留"]}} · 待定 ${{c["待定"]}}`;
      const box = document.getElementById("decision-output");
      if (box && box.style.display === "block") {{
        box.value = buildDecisionText();
      }}
    }}

    const blindCards = [
      ...pds.map(p => `<div class="box"><h3>${{esc(p.scanner)}}</h3><div class="mono muted">${{esc(p.path)}}</div><div style="margin-top:6px;font-size:12px;color:var(--warn);">${{esc(p.error)}}</div></div>`),
      ...svs.map(v => `<div class="box"><h3>已跳过挂载卷</h3><div class="mono muted">${{esc(v.path)}}</div><div style="margin-top:6px;font-size:12px;color:var(--muted);">${{esc(v.reason)}}</div></div>`)
    ];
    document.getElementById("blindspot-list").innerHTML = blindCards.length
      ? blindCards.join("")
      : '<div class="muted" style="margin-top:8px;">无权限盲区或跳过卷。</div>';

    if (extraItems.length) {{
      document.getElementById("extra-details").style.display = "block";
      document.getElementById("extra-count").textContent = String(extraItems.length);
      document.getElementById("extra-list").innerHTML = extraItems.map(f => `
        <div class="item">
          <div class="item-info">
            <div><span class="pill">${{esc(f.tier)}} · ${{esc(f.category)}}</span> ${{fmtBytes(f.size_bytes) ? `<span class="pill mono">${{fmtBytes(f.size_bytes)}}</span>` : ""}}</div>
            <div class="item-title">${{esc(f.title)}}</div>
            <div class="mono muted">${{esc(f.path)}}</div>
            <div class="muted">原因：${{esc(f.reason)}}</div>
          </div>
        </div>
      `).join("");
    }}

    document.getElementById("search-box").addEventListener("input", renderHighList);
    document.getElementById("plan-a").onclick = () => {{ highItems.forEach(x => decMap[x.idx] = "彻底删除"); renderHighList(); renderReadout(); }};
    document.getElementById("plan-b").onclick = () => {{ highItems.forEach(x => decMap[x.idx] = "移入隐私目录备份"); renderHighList(); renderReadout(); }};
    document.getElementById("plan-c").onclick = () => {{ highItems.forEach(x => decMap[x.idx] = "待定"); renderHighList(); renderReadout(); }};

    document.getElementById("btn-copy").onclick = async () => {{
      const btn = document.getElementById("btn-copy");
      const statusEl = document.getElementById("copy-status");
      const box = document.getElementById("decision-output");
      const text = buildDecisionText();
      box.value = text;
      box.style.display = "block";
      let copied = false;
      try {{
        if (navigator.clipboard && window.isSecureContext) {{
          await navigator.clipboard.writeText(text);
          copied = true;
        }}
      }} catch {{}}
      if (!copied) {{
        try {{
          box.focus();
          box.select();
          box.setSelectionRange(0, text.length);
          copied = document.execCommand("copy");
        }} catch {{}}
      }}
      if (copied) {{
        btn.textContent = "已复制到剪贴板 ✓";
        statusEl.textContent = "已成功复制到剪贴板，可直接粘贴发送。";
        setTimeout(() => {{ btn.textContent = "导出当前决策清单"; }}, 2000);
      }} else {{
        box.focus();
        box.select();
        box.setSelectionRange(0, text.length);
        btn.textContent = "已全选文本，请按 Cmd+C";
        statusEl.textContent = "预览容器限制自动写入剪贴板，已全选下方文本，按 Cmd+C 即可复制。";
      }}
    }};

    renderCatPills();
    renderHighList();
    renderReadout();
  </script>
</body>
</html>
"""


def run_self_test() -> int:
    """Verify core classifiers & bencode/regex rules in memory without touching user files."""
    engine = RuleEngine.from_file(DEFAULT_RULES_PATH)
    cases = [
        ("SSIS-123.mp4", True, False, "high"),
        ("FC2-PPV-1234567.mkv", True, False, "high"),
        ("国产自拍合集.mp4", True, False, "high"),
        ("RFC-2616.pdf", False, False, None),
        ("ISO-8601-spec.txt", False, False, None),
        ("JavaScript_save_nav.mp4", True, False, None),
        ("avatar.png", False, True, None),
        ("https://missav.com/ssis-123", True, False, "high"),
        ("https://example.com/docs/api", True, False, None),
        ("黑丝写真合集.zip", True, False, "medium"),
    ]
    failures: list[str] = []
    for text, media_ctx, img_ctx, expected in cases:
        is_url = text.startswith("http")
        got = engine.match_text(text, is_url=is_url, media_context=media_ctx, image_context=img_ctx)["tier"]
        if got != expected:
            failures.append(f"Case {text!r}: expected {expected!r}, got {got!r}")
    if failures:
        for f in failures:
            print("FAIL:", f, file=sys.stderr)
        return 1
    print(f"Self-test passed ({len(cases)}/{len(cases)} checks).")
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Strictly read-only macOS privacy & adult-content audit scanner."
    )
    parser.add_argument(
        "--mode",
        choices=("quick", "full"),
        default="quick",
        help="Scan mode: 'quick' (standard user dirs + all app traces) or 'full' (entire ~ + volumes + deep-magic + scan-text).",
    )
    parser.add_argument(
        "--roots",
        nargs="+",
        type=Path,
        default=None,
        help="Scan specific directory roots instead of default home folders.",
    )
    parser.add_argument(
        "--with-app-scanners",
        action="store_true",
        help="When --roots is set, also run browser/player/chat/downloader/trash scanners.",
    )
    vol_group = parser.add_mutually_exclusive_group()
    vol_group.add_argument("--include-volumes", action="store_true", help="Include mounted /Volumes/* data drives.")
    vol_group.add_argument("--no-volumes", action="store_true", help="Skip /Volumes/* even in full mode.")
    parser.add_argument(
        "--include-network-volumes",
        action="store_true",
        help="Also scan SMB/NFS/AFP network shares under /Volumes/* (skipped by default).",
    )
    parser.add_argument(
        "--deep-magic",
        action="store_true",
        help="Inspect file magic bytes on large non-video files to find disguised videos.",
    )
    parser.add_argument(
        "--magic-min-bytes",
        type=int,
        default=DEFAULT_MAGIC_MIN_BYTES,
        help=f"Minimum byte size for --deep-magic inspection (default: {DEFAULT_MAGIC_MIN_BYTES}).",
    )
    parser.add_argument(
        "--scan-text",
        action="store_true",
        help="Scan small .txt/.md/.webloc/.url files for magnet links, adult domains, or JAV lists.",
    )
    parser.add_argument(
        "--exclude-paths",
        nargs="*",
        type=Path,
        default=[],
        help="Additional directory/file paths to exclude from scanning.",
    )
    parser.add_argument(
        "--rules",
        type=Path,
        default=DEFAULT_RULES_PATH,
        help=f"Path to rules.json (default: {DEFAULT_RULES_PATH}).",
    )
    parser.add_argument(
        "--out-dir",
        type=Path,
        default=Path("./reports"),
        help="Directory to write JSON, Markdown, and HTML audit reports (default: ./reports).",
    )
    parser.add_argument(
        "--from-json",
        type=Path,
        default=None,
        help="Render an offline HTML visual report from an existing JSON audit report without re-scanning.",
    )
    parser.add_argument(
        "--redact",
        action="store_true",
        help="Mask sensitive filenames/titles in report output.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in classifier self-tests in memory and exit.",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.self_test:
        return run_self_test()

    if args.from_json is not None:
        json_src = args.from_json.resolve()
        payload = json.loads(json_src.read_text(encoding="utf-8"))
        if args.out_dir != Path("./reports"):
            out_dir = args.out_dir.resolve()
            out_dir.mkdir(parents=True, exist_ok=True)
            html_out = out_dir / json_src.with_suffix(".html").name
        else:
            html_out = json_src.with_suffix(".html")
        html_out.write_text(render_html_report(payload), encoding="utf-8")
        print(f"HTML report generated: {html_out}")
        return 0

    rules = RuleEngine.from_file(args.rules)
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    excluded = [SKILL_ROOT.resolve(), out_dir]
    for p in args.exclude_paths:
        excluded.append(p.resolve())

    include_volumes = args.include_volumes or (args.mode == "full" and not args.no_volumes)
    deep_magic = args.deep_magic or (args.mode == "full")
    scan_text = args.scan_text or (args.mode == "full")

    ctx = ScanContext(
        rules=rules,
        home=Path.home(),
        out_dir=out_dir,
        excluded_paths=excluded,
        mode=args.mode,
        include_volumes=include_volumes,
        deep_magic=deep_magic,
        scan_text=scan_text,
        magic_min_bytes=args.magic_min_bytes,
        redact=args.redact,
        include_network_volumes=args.include_network_volumes,
    )

    t0 = time.monotonic()
    run_scan(ctx, custom_roots=args.roots, with_app_scanners=args.with_app_scanners)
    elapsed = time.monotonic() - t0

    payload = build_report_payload(ctx, elapsed)
    ts = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    json_path = out_dir / f"audit-report-{ts}.json"
    md_path = out_dir / f"audit-report-{ts}.md"
    html_path = out_dir / f"audit-report-{ts}.html"

    json_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown_report(payload), encoding="utf-8")
    html_path.write_text(render_html_report(payload), encoding="utf-8")

    print(f"Scan complete ({payload['summary']['total_findings']} findings, {payload['summary']['total_size_human']}).")
    print(f"HTML report:     {html_path}")
    print(f"Markdown report: {md_path}")
    print(f"JSON report:     {json_path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
