#!/usr/bin/env python3
"""Unit tests for scan_privacy.py using strictly synthetic temporary fixtures."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import scan_privacy as sp  # noqa: E402


def bencode_bytes(b: bytes) -> bytes:
    return f"{len(b)}:".encode("ascii") + b


def bencode_dict(d: dict[bytes, bytes | dict]) -> bytes:
    parts = [b"d"]
    for k in sorted(d.keys()):
        v = d[k]
        parts.append(bencode_bytes(k))
        if isinstance(v, dict):
            parts.append(bencode_dict(v))
        else:
            parts.append(bencode_bytes(v))
    parts.append(b"e")
    return b"".join(parts)


class TestPrivacyScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.rules = sp.RuleEngine.from_file(sp.DEFAULT_RULES_PATH)

    def _make_ctx(
        self,
        tmp: Path,
        *,
        mode: str = "quick",
        deep_magic: bool = False,
        scan_text: bool = False,
        magic_min_bytes: int = 16,
    ) -> sp.ScanContext:
        out_dir = tmp / "reports"
        out_dir.mkdir(parents=True, exist_ok=True)
        return sp.ScanContext(
            rules=self.rules,
            home=tmp / "home",
            out_dir=out_dir,
            excluded_paths=[sp.SKILL_ROOT.resolve(), out_dir.resolve()],
            mode=mode,
            include_volumes=False,
            deep_magic=deep_magic,
            scan_text=scan_text,
            magic_min_bytes=magic_min_bytes,
            redact=False,
        )

    def test_classifier_true_positives_and_false_positives(self) -> None:
        positives = [
            ("SSIS-123.mp4", False, True, "high"),
            ("FC2-PPV-1234567.mkv", False, True, "high"),
            ("国产自拍流出.mp4", False, True, "high"),
            ("onlyfans_leaked_pack.zip", False, True, "high"),
            ("エロ動画まとめ.mp4", False, True, "high"),
            ("https://missav.com/cn/ssis-123", True, True, "high"),
            ("黑丝写真合集.zip", False, True, "medium"),
        ]
        for text, is_url, media_ctx, expected in positives:
            with self.subTest(positive=text):
                res = self.rules.match_text(text, is_url=is_url, media_context=media_ctx)
                self.assertEqual(res["tier"], expected)

        negatives = [
            ("RFC-2616.pdf", False, False, False),
            ("ISO-8601-spec.txt", False, False, False),
            ("avatar.png", False, False, True),
            ("JavaScript_save_nav.mp4", False, True, False),
            ("analytics_dashboard.mp4", False, True, False),
            ("vacation_beach_2025.mp4", False, True, False),
            ("https://github.com/google/docs", True, False, False),
            ("candidate-02-start-017.000s.jpg", False, False, True),
            ("触手可及的未来", True, False, False),
            ("facial_mask.frag", False, False, False),
        ]
        for text, is_url, media_ctx, img_ctx in negatives:
            with self.subTest(negative=text):
                res = self.rules.match_text(
                    text, is_url=is_url, media_context=media_ctx, image_context=img_ctx
                )
                self.assertIsNone(res["tier"])

    def test_filesystem_true_positives_and_exclusions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            scan_root = tmp / "scan_root"
            scan_root.mkdir()

            # True positives
            (scan_root / "SSIS-123.mp4").write_bytes(b"video")
            (scan_root / "FC2-PPV-9876543.mkv").write_bytes(b"video")

            # Disguised video with MP4 ftyp header (sparse 50MB+ or magic_min_bytes=16)
            disguised = scan_root / "system_backup.dat"
            disguised.write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00")

            # Benign torrent filename whose bencode payload has a JAV title
            torrent_bytes = bencode_dict(
                {
                    b"announce": b"https://sukebei.nyaa.si/announce",
                    b"info": {b"name": b"IPZZ-456.mp4"},
                }
            )
            (scan_root / "linux_distro.torrent").write_bytes(torrent_bytes)

            # Euphemistic folder with >= 50MB sparse video
            euphemistic = scan_root / "学习资料"
            euphemistic.mkdir()
            sparse_vid = euphemistic / "lecture_01.mp4"
            with open(sparse_vid, "wb") as f:
                f.truncate(55 * 1024 * 1024)

            # Text note with magnet link & adult domain
            (scan_root / "links.txt").write_text(
                "backup: magnet:?xt=urn:btih:0123456789abcdef0123456789abcdef01234567\n"
                "url: https://javdb.com/v/AbCd\n",
                encoding="utf-8",
            )

            # True negatives that MUST NOT be flagged
            (scan_root / "RFC-2616.pdf").write_bytes(b"%PDF-1.4")
            (scan_root / "ISO-8601-spec.txt").write_text("date standard", encoding="utf-8")
            (scan_root / "avatar.png").write_bytes(b"\x89PNG")
            (scan_root / "JavaScript_save_nav.mp4").write_bytes(b"demo")
            (scan_root / "helper.py").write_text("sex_ratio = 1.0\nporn_filter = True\n", encoding="utf-8")
            (scan_root / "facial_mask.frag").write_text("// shader\n", encoding="utf-8")
            (scan_root / "candidate-02-start-017.000s.jpg").write_bytes(b"\xff\xd8\xff")
            (scan_root / "DJI_0001.LRF").write_bytes(b"\x00\x00\x00\x18ftypmp42\x00\x00\x00\x00")
            (scan_root / "audio.m4a").write_bytes(b"\x00\x00\x00\x18ftypM4A \x00\x00\x00\x00")
            (scan_root / "blender.dmg").write_bytes(b"dmg")

            nm = scan_root / "node_modules" / "pkg"
            nm.mkdir(parents=True)
            (nm / "porn_test.mp4").write_bytes(b"ignored")

            git_dir = scan_root / ".git" / "objects"
            git_dir.mkdir(parents=True)
            (git_dir / "hentai.txt").write_text("ignored", encoding="utf-8")

            # TypeScript project with .ts files must NOT be treated as HLS video
            ts_proj = scan_root / "webapp"
            ts_proj.mkdir()
            (ts_proj / "package.json").write_text('{"name":"app"}', encoding="utf-8")
            for i in range(6):
                (ts_proj / f"mod{i}.ts").write_text("export const x = 1;\n", encoding="utf-8")

            # Real HLS .ts segment folder MUST collapse into 1 finding
            hls_dir = scan_root / "missav_stream_cache"
            hls_dir.mkdir()
            (hls_dir / "playlist.m3u8").write_text("#EXTM3U\n", encoding="utf-8")
            for i in range(6):
                (hls_dir / f"seg{i}.ts").write_bytes(b"\x47" + b"\x00" * 188)

            ctx = self._make_ctx(tmp, deep_magic=True, scan_text=True, magic_min_bytes=16)
            sp.run_scan(ctx, custom_roots=[scan_root], with_app_scanners=False)

            cats = {f.category for f in ctx.findings}
            paths = {f.path for f in ctx.findings}

            self.assertIn("disk_video", cats)
            self.assertIn("disguised_video", cats)
            self.assertIn("torrent_file", cats)
            self.assertIn("suspicious_folder", cats)
            self.assertIn("text_list", cats)
            self.assertIn("disk_hls_bundle", cats)

            self.assertIn(str(scan_root / "SSIS-123.mp4"), paths)
            self.assertIn(str(disguised), paths)
            self.assertIn(str(scan_root / "linux_distro.torrent"), paths)
            self.assertIn(str(euphemistic), paths)
            self.assertIn(str(scan_root / "links.txt"), paths)
            self.assertIn(str(hls_dir), paths)

            # Verify true negatives are absent
            for neg in (
                scan_root / "RFC-2616.pdf",
                scan_root / "ISO-8601-spec.txt",
                scan_root / "avatar.png",
                scan_root / "JavaScript_save_nav.mp4",
                scan_root / "helper.py",
                scan_root / "facial_mask.frag",
                scan_root / "candidate-02-start-017.000s.jpg",
                scan_root / "DJI_0001.LRF",
                scan_root / "audio.m4a",
                scan_root / "blender.dmg",
                nm / "porn_test.mp4",
                git_dir / "hentai.txt",
                ts_proj,
            ):
                self.assertNotIn(str(neg), paths)

    def test_sqlite_readonly_and_browser_history_bookmarks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            prof = tmp / "home" / "Library" / "Application Support" / "Google" / "Chrome" / "Default"
            prof.mkdir(parents=True)

            hist_db = prof / "History"
            conn = sqlite3.connect(hist_db)
            conn.execute(
                "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER)"
            )
            conn.execute(
                "CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT)"
            )
            conn.execute(
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?)",
                ("https://www.pornhub.com/view_video.php?viewkey=1", "Example Adult", 5, 13370000000000000),
            )
            conn.execute(
                "INSERT INTO urls (url, title, visit_count, last_visit_time) VALUES (?, ?, ?, ?)",
                ("https://docs.python.org/3/", "Python Docs", 12, 13370000000000000),
            )
            conn.execute(
                "INSERT INTO downloads (target_path, tab_url) VALUES (?, ?)",
                ("/Users/test/Downloads/SSIS-888.mp4", "https://missav.com/ssis-888"),
            )
            conn.commit()
            conn.close()

            mtime_before = hist_db.stat().st_mtime_ns

            bm = {
                "roots": {
                    "bookmark_bar": {
                        "children": [
                            {
                                "type": "folder",
                                "name": "娱乐",
                                "children": [
                                    {"type": "url", "name": "JAVDB", "url": "https://javdb.com/"},
                                ],
                            },
                            {"type": "url", "name": "GitHub", "url": "https://github.com/"},
                        ]
                    }
                }
            }
            (prof / "Bookmarks").write_text(json.dumps(bm), encoding="utf-8")

            ctx = self._make_ctx(tmp)
            sp.scan_chromium_profile("Chrome", prof, ctx)

            mtime_after = hist_db.stat().st_mtime_ns
            self.assertEqual(mtime_before, mtime_after)
            self.assertFalse((prof / "History-wal").exists())
            self.assertFalse((prof / "History-shm").exists())

            cats = [f.category for f in ctx.findings]
            self.assertIn("browser_history", cats)
            self.assertIn("browser_download_history", cats)
            self.assertIn("browser_bookmark", cats)
            bm_findings = [f for f in ctx.findings if f.category == "browser_bookmark"]
            self.assertEqual(len(bm_findings), 1)
            self.assertEqual(bm_findings[0].details.get("folder"), "书签栏 / 娱乐")
            self.assertEqual(bm_findings[0].details.get("url"), "https://javdb.com/")
            self.assertEqual(len([f for f in ctx.findings if f.category == "browser_history"]), 1)

    def test_player_watch_later_and_shell_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            home = tmp / "home"
            wl = home / "Library" / "Application Support" / "com.colliderli.iina" / "watch_later"
            wl.mkdir(parents=True)
            (wl / "hash123").write_text(
                "# /Users/test/Movies/ABW-321.mp4\nstart=120.5\n", encoding="utf-8"
            )
            (home / ".zsh_history").write_text(
                "ls -la\nyt-dlp https://xvideos.com/video123/test\n", encoding="utf-8"
            )

            ctx = self._make_ctx(tmp)
            sp.scan_media_players(ctx)
            sp.scan_trash_shell_and_caches(ctx, [])

            cats = {f.category for f in ctx.findings}
            self.assertIn("player_history", cats)
            self.assertIn("shell_history", cats)

    def test_self_exclusion_and_report_generation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tmp = Path(td)
            out_dir = tmp / "reports"
            out_dir.mkdir()
            # Put a file with sensitive name inside out_dir to ensure out_dir is skipped
            (out_dir / "SSIS-999.mp4").write_bytes(b"old report artifact")

            scan_dir = tmp / "data"
            scan_dir.mkdir()
            (scan_dir / "SSIS-001.mp4").write_bytes(b"x" * 1024)

            rc = sp.main(
                [
                    "--roots",
                    str(tmp),
                    str(sp.SKILL_ROOT),
                    "--out-dir",
                    str(out_dir),
                ]
            )
            self.assertEqual(rc, 0)

            json_reports = list(out_dir.glob("audit-report-*.json"))
            md_reports = list(out_dir.glob("audit-report-*.md"))
            html_reports = list(out_dir.glob("audit-report-*.html"))
            self.assertEqual(len(json_reports), 1)
            self.assertEqual(len(md_reports), 1)
            self.assertEqual(len(html_reports), 1)

            payload = json.loads(json_reports[0].read_text(encoding="utf-8"))
            self.assertTrue(payload["read_only"])
            self.assertEqual(payload["summary"]["total_findings"], 1)
            self.assertEqual(payload["findings"][0]["path"], str(scan_dir / "SSIS-001.mp4"))

            md_text = md_reports[0].read_text(encoding="utf-8")
            self.assertIn("macOS 隐私与敏感内容只读审计报告", md_text)
            self.assertIn("SSIS-001.mp4", md_text)
            self.assertNotIn("rules.json", md_text)

            html_text = html_reports[0].read_text(encoding="utf-8")
            self.assertIn("macOS 隐私与敏感内容只读审计可视化报告", html_text)
            self.assertIn("SSIS-001.mp4", html_text)
            self.assertIn("导出当前决策清单", html_text)
            self.assertIn("decision-output", html_text)
            self.assertIn("一、🔴 已发现的涉黄/敏感内容与精确位置", html_text)
            self.assertIn("二、⚠️ 未查找的部分", html_text)
            self.assertIn("三、🛠️ 处理方案", html_text)


if __name__ == "__main__":
    unittest.main()
