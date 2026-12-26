"""Regression tests for Bugsweep 2026-12-20 (Bereich #4):
Webapp Companion HTTP/ZIP security, browser draft/report state resilience,
and Store-Readiness / WACK preflight validation.
"""

from __future__ import annotations

import base64
import io
import json
import shutil
import struct
import subprocess
import sys
import tempfile
import textwrap
import threading
import unittest
import urllib.error
import urllib.request
import zipfile
import zlib
from http.server import ThreadingHTTPServer
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from MethodenAnalyser3 import set_runtime_language  # noqa: E402
from scripts import check_store_readiness, run_windows_wack  # noqa: E402
from webapp.server import (  # noqa: E402
    MAX_ZIP_MEMBER_SIZE,
    MethodenAnalyserPwaHandler,
    _extract_python_zip,
    analyze_payload,
    build_runtime_info,
)


def _make_valid_png_bytes(width: int, height: int) -> bytes:
    """Create minimal valid PNG bytes with exact IHDR dimensions."""
    sig = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ihdr_crc = struct.pack(">I", zlib.crc32(b"IHDR" + ihdr_data) & 0xFFFFFFFF)
    ihdr_chunk = struct.pack(">I", len(ihdr_data)) + b"IHDR" + ihdr_data + ihdr_crc
    raw_scanlines = b"".join(b"\x00" + (b"\x00\x00\x00" * width) for _ in range(height))
    idat_data = zlib.compress(raw_scanlines)
    idat_crc = struct.pack(">I", zlib.crc32(b"IDAT" + idat_data) & 0xFFFFFFFF)
    idat_chunk = struct.pack(">I", len(idat_data)) + b"IDAT" + idat_data + idat_crc
    iend_crc = struct.pack(">I", zlib.crc32(b"IEND") & 0xFFFFFFFF)
    iend_chunk = struct.pack(">I", 0) + b"IEND" + iend_crc
    # Pad inside tEXt chunk if < 120 bytes so st_size >= 100 checks pass
    pad_data = b"Comment\x00" + (b"MethodenAnalyserIconTest" * 5)
    pad_crc = struct.pack(">I", zlib.crc32(b"tEXt" + pad_data) & 0xFFFFFFFF)
    pad_chunk = struct.pack(">I", len(pad_data)) + b"tEXt" + pad_data + pad_crc
    return sig + ihdr_chunk + pad_chunk + idat_chunk + iend_chunk


def _craft_spoofed_size_zip(filename: str, real_payload: bytes, spoofed_size: int = 16) -> bytes:
    """Build a valid ZIP archive whose headers spoof a tiny uncompressed file_size."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(filename, real_payload)
    raw = bytearray(buf.getvalue())
    real_size = struct.pack("<I", len(real_payload))
    fake_size = struct.pack("<I", spoofed_size)
    # Replace uncompressed size in both local file header and central directory header
    replaced = bytes(raw).replace(real_size, fake_size)
    assert replaced != bytes(raw), "Failed to patch uncompressed_size in test ZIP"
    return replaced


def _craft_encrypted_flag_zip(filename: str, payload: bytes = b"print('hi')\n") -> bytes:
    """Set general purpose bit 0 (encrypted) in both local and central headers."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_STORED) as zf:
        zf.writestr(filename, payload)
    data = bytearray(buf.getvalue())
    # Local file header general purpose bit flag at offset 6..8
    assert data[:4] == b"PK\x03\x04"
    flags_local = struct.unpack_from("<H", data, 6)[0]
    struct.pack_into("<H", data, 6, flags_local | 0x1)
    # Central directory header starts at PK\x01\x02, general purpose bit flag at +8..10
    cd_idx = data.find(b"PK\x01\x02")
    assert cd_idx > 0
    flags_cd = struct.unpack_from("<H", data, cd_idx + 8)[0]
    struct.pack_into("<H", data, cd_idx + 8, flags_cd | 0x1)
    return bytes(data)


def _craft_corrupt_compressed_zip(filename: str = "broken.py", compression: int = zipfile.ZIP_DEFLATED) -> bytes:
    """Corrupt the compressed payload bytes inside a ZIP entry (Deflate / BZip2 / LZMA)."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        zf.writestr(filename, ("def f():\n    return 42\n" * 40).encode("utf-8"))
    data = bytearray(buf.getvalue())
    name_len = struct.unpack_from("<H", data, 26)[0]
    extra_len = struct.unpack_from("<H", data, 28)[0]
    payload_offset = 30 + name_len + extra_len
    for idx in range(min(8, len(data) - payload_offset - 22)):
        data[payload_offset + idx] ^= 0xFF
    return bytes(data)


class BugsweepWebappAndStorePreflightTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", 0), MethodenAnalyserPwaHandler)
        cls.port = cls.httpd.server_address[1]
        cls.httpd.runtime_info = build_runtime_info("127.0.0.1", cls.port)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls) -> None:
        cls.httpd.shutdown()
        cls.httpd.server_close()
        cls.thread.join(timeout=2)

    def _request(self, path: str, method: str = "GET", body: bytes | None = None) -> tuple[int, bytes, dict[str, str]]:
        headers = {}
        if body is not None:
            headers["Content-Type"] = "application/json"
            headers["Content-Length"] = str(len(body))
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=body,
            method=method,
            headers=headers,
        )
        try:
            with urllib.request.urlopen(req) as resp:
                return resp.status, resp.read(), dict(resp.headers.items())
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read(), dict(exc.headers.items())

    def test_bs01_static_parent_fallback_blocks_python_source_leak_and_supports_head(self) -> None:
        # Python source files, null-byte paths, dotfiles, and Windows drive-relative colons must return 404
        for forbidden_path in (
            "/server.py",
            "/__init__.py",
            "/foo%00.png",
            "/assets/icon%00.png",
            "/.env",
            "/.hidden/config.json",
            "/C:app.js",
        ):
            status, body, _ = self._request(forbidden_path, method="GET")
            self.assertEqual(status, 404, f"{forbidden_path} leaked or crashed with HTTP {status}: {body[:80]!r}")

        # Legitimate root fallback assets in webapp/ must still work
        status_ico, body_ico, _ = self._request("/favicon.ico", method="GET")
        self.assertEqual(status_ico, 200)
        self.assertGreater(len(body_ico), 0)

        status_mf, body_mf, _ = self._request("/manifest.json", method="GET")
        self.assertEqual(status_mf, 200)
        self.assertIn(b"MethodenAnalyser", body_mf)

        # HEAD requests must succeed with 200 and empty body
        for head_path in ("/api/health", "/manifest.webmanifest", "/"):
            status_h, body_h, headers_h = self._request(head_path, method="HEAD")
            self.assertEqual(status_h, 200, f"HEAD {head_path} returned {status_h}")
            self.assertEqual(body_h, b"")
            self.assertGreater(int(headers_h.get("Content-Length", "0")), 0)

    def test_bs02_translations_query_param_exact_key_and_url_decoding(self) -> None:
        # Unrelated parameter ending in 'lang=' must not shadow actual 'lang=' parameter
        status1, raw1, _ = self._request("/api/translations?fallback_lang=en&lang=es")
        self.assertEqual(status1, 200)
        payload1 = json.loads(raw1.decode("utf-8"))
        self.assertEqual(payload1["language"], "es")

        # Percent-encoded lang value (es%2DES / %20ru%20) must be decoded properly
        status2, raw2, _ = self._request("/api/translations?lang=es%2DES")
        self.assertEqual(status2, 200)
        payload2 = json.loads(raw2.decode("utf-8"))
        self.assertEqual(payload2["language"], "es")

    def test_bs03_zip_decompression_bomb_spoofed_header_and_corrupt_or_encrypted_zip_400(self) -> None:
        # 1. Spoofed small file_size in ZIP header while stream decompresses beyond MAX_ZIP_MEMBER_SIZE
        oversized_code = (b"x = 1\n" * ((MAX_ZIP_MEMBER_SIZE // 6) + 2048))
        assert len(oversized_code) > MAX_ZIP_MEMBER_SIZE
        spoofed_zip = _craft_spoofed_size_zip("bomb.py", oversized_code, spoofed_size=16)
        body_bomb = json.dumps({
            "source_kind": "zip",
            "filename": "spoofed.zip",
            "zip_base64": base64.b64encode(spoofed_zip).decode("ascii"),
        }).encode("utf-8")
        status_b, raw_b, _ = self._request("/api/analyze", method="POST", body=body_bomb)
        self.assertEqual(status_b, 400, f"Expected 400 on spoofed decompression bomb, got {status_b}: {raw_b!r}")

        # 2. Password-encrypted ZIP must return 400, not 500
        enc_zip = _craft_encrypted_flag_zip("secret.py")
        body_enc = json.dumps({
            "source_kind": "zip",
            "filename": "encrypted.zip",
            "zip_base64": base64.b64encode(enc_zip).decode("ascii"),
        }).encode("utf-8")
        status_e, raw_e, _ = self._request("/api/analyze", method="POST", body=body_enc)
        self.assertEqual(status_e, 400, f"Expected 400 on encrypted ZIP, got {status_e}: {raw_e!r}")

        # 3. Corrupted compressed streams (Deflate, BZip2, LZMA) must return 400 (not 500) and clean up partial files
        compressions = [zipfile.ZIP_DEFLATED]
        for optional_comp in (zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
            try:
                probe = io.BytesIO()
                with zipfile.ZipFile(probe, "w", compression=optional_comp) as zf:
                    zf.writestr("probe.py", b"x = 1\n")
                compressions.append(optional_comp)
            except RuntimeError:
                pass

        for comp in compressions:
            corrupt_zip = _craft_corrupt_compressed_zip("corrupt.py", compression=comp)
            body_cor = json.dumps({
                "source_kind": "zip",
                "filename": "corrupt.zip",
                "zip_base64": base64.b64encode(corrupt_zip).decode("ascii"),
            }).encode("utf-8")
            status_c, raw_c, _ = self._request("/api/analyze", method="POST", body=body_cor)
            self.assertEqual(
                status_c,
                400,
                f"Expected 400 on corrupt ZIP (compression={comp}), got {status_c}: {raw_c!r}",
            )
            with tempfile.TemporaryDirectory() as extract_dir:
                extract_root = Path(extract_dir)
                with self.assertRaises(ValueError):
                    _extract_python_zip(corrupt_zip, extract_root)
                self.assertEqual(list(extract_root.rglob("*.py")), [])

    def test_bs04_zip_rejects_windows_drive_colon_device_names_symlinks_and_collisions(self) -> None:
        unsafe_single_paths = [
            "C:escape.py",
            "pkg/alt:stream.py",
            "CON.py",
            "pkg/NUL.py",
            "COM1.py",
            "COM\xb9.py",
            "pkg/LPT\xb2.py",
            "trailing./mod.py",
        ]
        for bad_name in unsafe_single_paths:
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
                zf.writestr(bad_name, "x = 1\n")
            with self.assertRaises(ValueError, msg=f"Did not reject unsafe ZIP member {bad_name!r}"):
                analyze_payload({
                    "source_kind": "zip",
                    "filename": "bad.zip",
                    "zip_base64": base64.b64encode(buf.getvalue()).decode("ascii"),
                })

        # Unix symlink entry inside ZIP
        sym_buf = io.BytesIO()
        with zipfile.ZipFile(sym_buf, "w") as zf:
            zinfo = zipfile.ZipInfo("link.py")
            zinfo.create_system = 3
            zinfo.external_attr = (0o120777 << 16)
            zf.writestr(zinfo, "/etc/passwd")
        with self.assertRaises(ValueError, msg="Did not reject ZIP symlink member"):
            analyze_payload({
                "source_kind": "zip",
                "filename": "symlink.zip",
                "zip_base64": base64.b64encode(sym_buf.getvalue()).decode("ascii"),
            })

        # File-vs-directory and case-insensitive duplicate collisions inside ZIP
        for colliding_entries in (
            [("pkg/mod.py", "x = 1\n"), ("pkg/MOD.py", "x = 2\n")],
            [("pkg/item.py", "x = 1\n"), ("pkg/item.py/child.py", "x = 2\n")],
        ):
            cbuf = io.BytesIO()
            with zipfile.ZipFile(cbuf, "w") as zf:
                for name, src in colliding_entries:
                    zf.writestr(name, src)
            body_col = json.dumps({
                "source_kind": "zip",
                "filename": "collision.zip",
                "zip_base64": base64.b64encode(cbuf.getvalue()).decode("ascii"),
            }).encode("utf-8")
            status_col, _, _ = self._request("/api/analyze", method="POST", body=body_col)
            self.assertEqual(status_col, 400)

    def test_bs05_analyze_payload_does_not_leak_sticky_global_runtime_language(self) -> None:
        set_runtime_language("de")
        try:
            res_ja = analyze_payload({
                "code": "def helper():\n    return 1\n",
                "source_kind": "snippet",
                "filename": "demo.py",
                "lang": "ja",
            })
            self.assertIn("PYTHON コード分析 - 結果", res_ja["text_report"])

            # Subsequent request without 'lang' must NOT remain stuck in Japanese
            res_default = analyze_payload({
                "code": "def helper():\n    return 1\n",
                "source_kind": "snippet",
                "filename": "demo.py",
            })
            self.assertIn("PYTHON CODE ANALYSE - ERGEBNISSE", res_default["text_report"])
        finally:
            set_runtime_language("de")

    def test_bs06_webapp_js_preserves_draft_code_across_zip_mode_and_distinguishes_422_from_offline(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("Node.js unavailable")

        scenario = r"""
        const assert = require("node:assert/strict");
        const fs = require("node:fs");
        const vm = require("node:vm");

        class Element {
          constructor() {
            this.textContent = "";
            this.innerHTML = "";
            this.value = "";
            this.disabled = false;
            this.hidden = false;
            this.readOnly = false;
            this.accept = "";
            this.style = {};
            this.dataset = {};
            this.children = [];
            this.listeners = new Map();
            this.classNames = new Set();
            this.classList = {
              add: (...cls) => cls.forEach((c) => this.classNames.add(c)),
              remove: (...cls) => cls.forEach((c) => this.classNames.delete(c)),
              toggle: (c, force) => {
                if (force === undefined ? !this.classNames.has(c) : force) this.classNames.add(c);
                else this.classNames.delete(c);
              },
              contains: (c) => this.classNames.has(c),
            };
          }
          addEventListener(name, callback) { this.listeners.set(name, callback); }
          setAttribute() {}
          append(...items) { this.children.push(...items); }
          appendChild(item) { this.children.push(item); return item; }
          replaceChildren(...items) { this.children = items; }
          remove() {}
          click() {}
        }

        function boot(storage, fetchImpl) {
          const nodes = new Map();
          const node = (selector) => {
            if (!nodes.has(selector)) nodes.set(selector, new Element());
            return nodes.get(selector);
          };
          const localStorage = {
            getItem(key) { return Object.hasOwn(storage, key) ? storage[key] : null; },
            setItem(key, value) { storage[key] = String(value); },
            removeItem(key) { delete storage[key]; },
          };
          const context = {
            Blob,
            URL,
            console,
            document: {
              documentElement: { lang: "de" },
              title: "",
              body: new Element(),
              createElement() { return new Element(); },
              querySelector: node,
            },
            fetch: fetchImpl,
            localStorage,
            navigator: { onLine: true, standalone: false },
            Promise,
            setTimeout,
            window: { addEventListener() {}, matchMedia() { return { matches: false }; }, navigator: { standalone: false } },
          };
          vm.createContext(context);
          const app = fs.readFileSync("webapp/static/app.js", "utf8");
          vm.runInContext(`${app}\nglobalThis.__test = { setMode, analyzeCurrentSource, persistDraft };`, context);
          return { context, node };
        }

        (async () => {
          const storage = {};
          const okHealthFetch = async (url) => {
            if (String(url).startsWith("/api/health")) {
              return { ok: true, status: 200, json: async () => ({ ok: true }) };
            }
            if (String(url).startsWith("/api/analyze")) {
              return {
                ok: false,
                status: 422,
                json: async () => ({ ok: false, error: "Python-Syntaxfehler: invalid syntax (<snippet>, line 1)" }),
              };
            }
            throw new Error("unhandled fetch " + url);
          };

          const session = boot(storage, okHealthFetch);
          await new Promise((r) => setTimeout(r, 20));

          // 1. User types Python code in snippet mode, switches to zip mode, then switches back
          const userCode = "import math\nprint(math.sqrt(16))\n";
          const editor = session.node("#sourceCode");
          editor.value = userCode;
          editor.listeners.get("input")?.();

          session.context.__test.setMode("zip");
          assert.match(editor.value, /ZIP-Analyse aktiv/);
          const savedInZip = JSON.parse(storage["methodenanalyser-webapp-draft-v1"]);
          assert.equal(savedInZip.code, userCode, "Switching to ZIP mode overwrote draft code in localStorage!");

          session.context.__test.setMode("snippet");
          assert.equal(editor.value, userCode, "Switching back to snippet mode lost user's Python code!");

          // 2. HTTP 422 syntax error from reachable server must NOT report server offline
          editor.value = "def broken(:\n";
          editor.listeners.get("input")?.();
          await session.context.__test.analyzeCurrentSource();
          assert.match(session.node("#textReport").textContent, /Python-Syntaxfehler/);
          assert.notEqual(
            session.node("#connectionStatus").textContent,
            "Server nicht erreichbar",
            "HTTP 422 falsely marked local server as unreachable!",
          );
          assert.notEqual(
            session.node("#appNoticeTitle").textContent,
            "Lokaler Server fehlt",
            "HTTP 422 falsely displayed 'Lokaler Server fehlt' notice!",
          );
        })().catch((err) => {
          console.error(err.stack || err);
          process.exitCode = 1;
        });
        """
        res = subprocess.run(
            ["node", "-e", textwrap.dedent(scenario)],
            cwd=PROJECT_ROOT,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_bs07_webapp_js_restore_last_report_validates_schema_and_sets_result_state_and_avoids_innerhtml(self) -> None:
        if shutil.which("node") is None:
            self.skipTest("Node.js unavailable")

        scenario = r"""
        const assert = require("node:assert/strict");
        const fs = require("node:fs");
        const vm = require("node:vm");

        class Element {
          constructor() {
            this.textContent = "";
            this.innerHTML = "";
            this.value = "";
            this.disabled = false;
            this.hidden = false;
            this.style = {};
            this.dataset = {};
            this.children = [];
            this.listeners = new Map();
            this.classNames = new Set();
            this.classList = {
              add: (...cls) => cls.forEach((c) => this.classNames.add(c)),
              remove: (...cls) => cls.forEach((c) => this.classNames.delete(c)),
              toggle: (c, force) => {
                if (force === undefined ? !this.classNames.has(c) : force) this.classNames.add(c);
                else this.classNames.delete(c);
              },
              contains: (c) => this.classNames.has(c),
            };
          }
          addEventListener(name, callback) { this.listeners.set(name, callback); }
          setAttribute() {}
          append(...items) { this.children.push(...items); }
          appendChild(item) { this.children.push(item); return item; }
          replaceChildren(...items) { this.children = items; }
          remove() {}
          click() {}
        }

        function boot(storage) {
          const nodes = new Map();
          const node = (selector) => {
            if (!nodes.has(selector)) nodes.set(selector, new Element());
            return nodes.get(selector);
          };
          node("#downloadJson").disabled = true;
          node("#resultState").textContent = "Bereit";
          const localStorage = {
            getItem(key) { return Object.hasOwn(storage, key) ? storage[key] : null; },
            setItem(key, value) { storage[key] = String(value); },
            removeItem(key) { delete storage[key]; },
          };
          const context = {
            Blob,
            URL,
            console,
            document: {
              documentElement: { lang: "de" },
              title: "",
              body: new Element(),
              createElement() { return new Element(); },
              querySelector: node,
            },
            fetch: async () => { throw new Error("offline"); },
            localStorage,
            navigator: { onLine: true, standalone: false },
            Promise,
            setTimeout,
            window: { addEventListener() {}, matchMedia() { return { matches: false }; }, navigator: { standalone: false } },
          };
          vm.createContext(context);
          const app = fs.readFileSync("webapp/static/app.js", "utf8");
          vm.runInContext(`${app}\nglobalThis.__test = { renderMobileGuide, normalizeImportedReport, renderImportedReport };`, context);
          return { context, node };
        }

        (async () => {
          // 1. Corrupt non-schema report ('42') in localStorage must be purged and download disabled
          const badStorage = { "methodenanalyser-webapp-report-v1": "42" };
          const s1 = boot(badStorage);
          await new Promise((r) => setTimeout(r, 20));
          assert.equal(
            Object.hasOwn(badStorage, "methodenanalyser-webapp-report-v1"),
            false,
            "Corrupt report entry '42' was not removed from localStorage!",
          );
          assert.equal(s1.node("#downloadJson").disabled, true);

          // 2. Valid analyzed report with findings must update #resultState to warning/Findings
          const validStorage = {
            "methodenanalyser-webapp-report-v1": JSON.stringify({
              report: {
                schema_version: "methodenanalyser-report-v1",
                source_kind: "snippet",
                summary: { unused_imports: 1 },
                files: [],
                unused_imports: { "<snippet>": ["os"] },
                unused_definitions: {},
                missing_imports: {},
                missing_definitions: {},
                duplicate_imports: {},
                errors: [],
              },
              metadata: { origin: "analyzed" },
            }),
          };
          const s2 = boot(validStorage);
          await new Promise((r) => setTimeout(r, 20));
          assert.equal(s2.node("#resultState").classNames.has("state-warning"), true);
          assert.notEqual(s2.node("#resultState").textContent, "Bereit");

          // 3. renderMobileGuide must NOT assign unescaped innerHTML
          s2.context.__test.renderMobileGuide({
            local_only: true,
            local_url: "http://127.0.0.1:8765/",
            mobile_command: "<img src=x onerror=alert(1)>",
            candidate_urls: [],
            mobile_notes: { network: "n", android: "a", ios: "i" },
          });
          assert.equal(s2.node("#mobileGuideCommand").innerHTML, "");

          // 4. normalizeImportedReport sanitizes malformed inner finding maps and error entries
          const normalized = s2.context.__test.normalizeImportedReport({
            schema_version: "methodenanalyser-report-v1",
            source_kind: "project",
            files: [null, { path: "a.py" }],
            unused_imports: { "a.py": 123, "b.py": ["os", null] },
            errors: [null, { path: "c.py", message: "Syntaxfehler" }],
          });
          s2.context.__test.renderImportedReport(normalized, "malformed-inner.json");
          assert.deepEqual(Array.from(normalized.unused_imports["b.py"]), ["os"]);
          assert.equal(Object.hasOwn(normalized.unused_imports, "a.py"), false);
          assert.equal(normalized.errors.length, 1);
        })().catch((err) => {
          console.error(err.stack || err);
          process.exitCode = 1;
        });
        """
        res = subprocess.run(
            ["node", "-e", textwrap.dedent(scenario)],
            cwd=PROJECT_ROOT,
            text=True,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    def test_bs08_store_readiness_and_wack_preflight_icon_dimensions_version_boundary_and_dry_run(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            # Copy minimal repository store artifacts into isolated temp project
            for rel_file in (
                "pyproject.toml",
                "store_package.json",
                "PRIVACY_POLICY.md",
                "SUPPORT.md",
                "STORE_LISTING.md",
                "WINDOWS_STORE_PREP.md",
                "PORTIERUNGSPLAN.md",
                "THIRD_PARTY_LICENSES.txt",
            ):
                shutil.copy2(PROJECT_ROOT / rel_file, tmp_root / rel_file)
            shutil.copytree(PROJECT_ROOT / "locales", tmp_root / "locales")
            shutil.copytree(PROJECT_ROOT / "store_package", tmp_root / "store_package")
            shutil.copytree(PROJECT_ROOT / "store_assets", tmp_root / "store_assets")
            shutil.copytree(PROJECT_ROOT / "releases" / "windowsstore", tmp_root / "releases" / "windowsstore")

            # Baseline temp copy passes repository store readiness
            self.assertEqual(check_store_readiness._check_repository(tmp_root), [])

            # 1. Version prefix bug: 3.0.20.0 must NOT match project version 3.0.2
            pkg_path = tmp_root / "store_package.json"
            pkg_data = json.loads(pkg_path.read_text(encoding="utf-8"))
            orig_ver = pkg_data["version"]
            pkg_data["version"] = "3.0.20.0"
            pkg_path.write_text(json.dumps(pkg_data), encoding="utf-8")
            findings_ver = check_store_readiness._check_repository(tmp_root)
            self.assertTrue(
                any("does not match project version" in f for f in findings_ver),
                f"3.0.20.0 falsely matched 3.0.2: {findings_ver}",
            )
            pkg_data["version"] = orig_ver
            pkg_path.write_text(json.dumps(pkg_data), encoding="utf-8")

            # 2. Wrong PNG pixel dimensions (44x44 written to icon_310x150.png) must fail BOTH tools
            wrong_png = _make_valid_png_bytes(44, 44)
            wide_tile = tmp_root / "store_package" / "MethodenAnalyser" / "icons" / "icon_310x150.png"
            orig_tile_bytes = wide_tile.read_bytes()
            wide_tile.write_bytes(wrong_png)

            findings_icon = check_store_readiness._check_repository(tmp_root)
            self.assertTrue(
                any("icon_310x150.png" in f for f in findings_icon),
                f"check_store_readiness ignored 44x44 dimensions on icon_310x150.png: {findings_icon}",
            )

            wack_checks = run_windows_wack.run_preflight_checks(tmp_root, pkg_data)
            tile_check = next(c for c in wack_checks if c["id"] == "TILE_ICONS")
            self.assertEqual(tile_check["result"], "FAIL", f"WACK TILE_ICONS ignored wrong dimensions: {tile_check}")

            wide_tile.write_bytes(orig_tile_bytes)

            # 3. load_store_config must survive non-dict JSON in store_settings.json
            settings_path = tmp_root / "releases" / "windowsstore" / "store_settings.json"
            orig_settings = settings_path.read_text(encoding="utf-8")
            settings_path.write_text("[]", encoding="utf-8")
            loaded_cfg = run_windows_wack.load_store_config(tmp_root)
            self.assertIsInstance(loaded_cfg, dict)
            settings_path.write_text(orig_settings, encoding="utf-8")

            # 4. POLICY_10_1_3_KEYWORDS in WACK preflight must inspect all 6 Tier-2 languages
            bad_kw_cfg = dict(pkg_data)
            bad_kw_cfg["keywords_ja"] = ["a", "b", "c", "d", "e", "f", "g", "h"]  # 8 > 7
            wack_kw_checks = run_windows_wack.run_preflight_checks(tmp_root, bad_kw_cfg)
            kw_check = next(c for c in wack_kw_checks if c["id"] == "POLICY_10_1_3_KEYWORDS")
            self.assertEqual(kw_check["result"], "FAIL")

            # 5. run_windows_wack.main --dry-run must NOT write any XML file to report_dir
            dry_report_dir = tmp_root / "dry_reports"
            rc = run_windows_wack.main(["--dry-run", "--json", "--report-dir", str(dry_report_dir)])
            self.assertEqual(rc, 0)
            xml_files = list(dry_report_dir.glob("*.xml")) if dry_report_dir.exists() else []
            self.assertEqual(xml_files, [], f"--dry-run wrote XML files to disk: {xml_files}")


if __name__ == "__main__":
    unittest.main()
