from __future__ import annotations

import argparse
import base64
import binascii
import io
import ipaddress
import json
import socket
import stat
import struct
import sys
import tempfile
import threading
import zipfile
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import parse_qs, unquote, urlparse

try:
    import lzma

    _ZIP_STREAM_ERRORS: tuple[type[BaseException], ...] = (
        zlib.error,
        EOFError,
        RuntimeError,
        zipfile.BadZipFile,
        struct.error,
        lzma.LZMAError,
    )
except ImportError:  # pragma: no cover -- optional stdlib C extension
    _ZIP_STREAM_ERRORS = (
        zlib.error,
        EOFError,
        RuntimeError,
        zipfile.BadZipFile,
        struct.error,
    )

PROJECT_ROOT = Path(__file__).resolve().parents[1]
STATIC_ROOT = Path(__file__).resolve().parent / "static"
ASSETS_ROOT = PROJECT_ROOT / "store_assets"
MAX_REQUEST_SIZE = 2 * 1024 * 1024
MAX_ZIP_FILE_COUNT = 64
MAX_ZIP_MEMBER_SIZE = 512 * 1024
MAX_ZIP_TOTAL_BYTES = 2 * 1024 * 1024
ZIP_READ_CHUNK_SIZE = 65536

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from MethodenAnalyser3 import (
    _file_has_findings,
    _project_has_findings,
    analyze_project,
    analyze_source,
    build_json_report,
    generate_project_report,
    generate_report,
    get_translator,
    set_runtime_language,
)
from translator import (
    TranslationSystem,
    detect_language_from_header,
    detect_system_language,
)

LOCAL_ONLY_HOSTS = {"127.0.0.1", "::1", "localhost"}
WILDCARD_HOSTS = {"0.0.0.0", "::"}
CONTENT_TYPES_BY_SUFFIX = {
    ".css": "text/css; charset=utf-8",
    ".html": "text/html; charset=utf-8",
    ".ico": "image/x-icon",
    ".js": "text/javascript; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".png": "image/png",
    ".svg": "image/svg+xml",
    ".webmanifest": "application/manifest+json; charset=utf-8",
}
_WINDOWS_RESERVED_STEMS = {
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CLOCK$",
    "CONIN$",
    "CONOUT$",
    *(f"COM{index}" for index in range(10)),
    *(f"LPT{index}" for index in range(10)),
    *(f"{prefix}{sup}" for prefix in ("COM", "LPT") for sup in ("\xb9", "\xb2", "\xb3")),
}
_ANALYZE_LANG_LOCK = threading.RLock()


def _clean_filename(filename: Any, source_kind: str) -> str:
    if not isinstance(filename, str) or not filename.strip():
        if source_kind == "snippet":
            return "<snippet>"
        if source_kind == "zip":
            return "upload.zip"
        return "upload.py"

    clean = filename.strip().replace("\\", "/").split("/")[-1]
    if clean:
        return clean
    if source_kind == "snippet":
        return "<snippet>"
    if source_kind == "zip":
        return "upload.zip"
    return "upload.py"


def _decode_zip_bytes(encoded_zip: Any) -> bytes:
    if not isinstance(encoded_zip, str) or not encoded_zip.strip():
        raise ValueError("ZIP-Inhalt fehlt.")

    payload = encoded_zip.strip()
    if payload.startswith("data:") and "," in payload:
        payload = payload.split(",", 1)[1]

    try:
        return base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("ZIP-Inhalt ist kein gültiges Base64-Archiv.") from exc


def _validate_zip_member_parts(raw_filename: str) -> list[str]:
    if not raw_filename or any(ord(ch) < 32 for ch in raw_filename) or ":" in raw_filename:
        raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {raw_filename}")

    normalized = raw_filename.replace("\\", "/")
    if normalized.startswith("/"):
        raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {raw_filename}")

    parts = normalized.split("/")
    for part in parts:
        if part in {"", ".", ".."} or part.endswith((".", " ")):
            raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {raw_filename}")
        stem = part.split(".", 1)[0].strip().upper()
        if stem in _WINDOWS_RESERVED_STEMS:
            raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {raw_filename}")
    return parts


def _safe_zip_members(archive: zipfile.ZipFile) -> list[zipfile.ZipInfo]:
    python_members: list[zipfile.ZipInfo] = []
    seen_files_ci: set[str] = set()
    seen_dirs_ci: set[str] = set()
    total_size = 0

    for info in archive.infolist():
        if info.is_dir():
            continue

        parts = _validate_zip_member_parts(info.filename)
        file_type = stat.S_IFMT((info.external_attr >> 16) & 0xFFFF)
        if stat.S_ISLNK(file_type) or (
            file_type != 0 and not stat.S_ISREG(file_type) and not stat.S_ISDIR(file_type)
        ):
            raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {info.filename}")

        relative_path = PurePosixPath(*parts)
        if relative_path.is_absolute() or ".." in relative_path.parts:
            raise ValueError(f"Unsicherer ZIP-Pfad erkannt: {info.filename}")
        if relative_path.suffix.lower() != ".py":
            continue

        if info.flag_bits & 0x1:
            raise ValueError(f"Verschlüsseltes ZIP-Archiv wird nicht unterstützt: {info.filename}")

        ci_parts = [part.lower() for part in parts]
        ci_file = "/".join(ci_parts)
        if ci_file in seen_files_ci or ci_file in seen_dirs_ci:
            raise ValueError(f"Kollidierender ZIP-Pfad erkannt: {info.filename}")
        for depth in range(1, len(ci_parts)):
            ancestor = "/".join(ci_parts[:depth])
            if ancestor in seen_files_ci:
                raise ValueError(f"Kollidierender ZIP-Pfad erkannt: {info.filename}")

        if len(python_members) >= MAX_ZIP_FILE_COUNT:
            raise ValueError(f"ZIP enthält mehr als {MAX_ZIP_FILE_COUNT} Python-Dateien.")
        if info.file_size > MAX_ZIP_MEMBER_SIZE:
            raise ValueError(
                f"ZIP-Datei {info.filename} ist größer als {MAX_ZIP_MEMBER_SIZE // 1024} KB."
            )

        total_size += info.file_size
        if total_size > MAX_ZIP_TOTAL_BYTES:
            raise ValueError(f"ZIP enthält mehr als {MAX_ZIP_TOTAL_BYTES // 1024} KB Python-Code.")

        seen_files_ci.add(ci_file)
        for depth in range(1, len(ci_parts)):
            seen_dirs_ci.add("/".join(ci_parts[:depth]))
        python_members.append(info)

    if not python_members:
        raise ValueError("ZIP-Archiv enthält keine Python-Dateien.")

    return python_members


def _extract_python_zip(zip_bytes: bytes, target_root: Path) -> int:
    target_root = target_root.resolve()
    total_written = 0
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as archive:
        members = _safe_zip_members(archive)
        for info in members:
            parts = _validate_zip_member_parts(info.filename)
            target_path = (target_root / Path(*parts)).resolve()
            if target_root not in target_path.parents:
                raise ValueError(f"Unsicherer Zielpfad im ZIP: {info.filename}")
            target_path.parent.mkdir(parents=True, exist_ok=True)
            member_written = 0
            try:
                try:
                    src_ctx = archive.open(info, "r")
                except (*_ZIP_STREAM_ERRORS, OSError) as exc:
                    raise ValueError("ZIP-Archiv ist beschädigt oder verschlüsselt.") from exc
                with open(target_path, "wb") as dst:
                    try:
                        with src_ctx as src:
                            while True:
                                try:
                                    chunk = src.read(ZIP_READ_CHUNK_SIZE)
                                except (*_ZIP_STREAM_ERRORS, OSError) as exc:
                                    raise ValueError("ZIP-Archiv ist beschädigt oder verschlüsselt.") from exc
                                if not chunk:
                                    break
                                member_written += len(chunk)
                                if member_written > MAX_ZIP_MEMBER_SIZE:
                                    raise ValueError(
                                        f"ZIP-Datei {info.filename} ist größer als {MAX_ZIP_MEMBER_SIZE // 1024} KB."
                                    )
                                total_written += len(chunk)
                                if total_written > MAX_ZIP_TOTAL_BYTES:
                                    raise ValueError(
                                        f"ZIP enthält mehr als {MAX_ZIP_TOTAL_BYTES // 1024} KB Python-Code."
                                    )
                                dst.write(chunk)
                    except _ZIP_STREAM_ERRORS as exc:
                        raise ValueError("ZIP-Archiv ist beschädigt oder verschlüsselt.") from exc
            except ValueError:
                target_path.unlink(missing_ok=True)
                raise
        return len(members)


def _analyze_zip_payload(payload: dict[str, Any], source_kind: str) -> dict[str, Any]:
    filename = _clean_filename(payload.get("filename"), source_kind)
    zip_bytes = _decode_zip_bytes(payload.get("zip_base64"))
    if not zip_bytes:
        raise ValueError("ZIP-Archiv ist leer.")

    with tempfile.TemporaryDirectory(prefix="methodenanalyser-webapp-zip-") as tmpdir:
        extracted_count = _extract_python_zip(zip_bytes, Path(tmpdir))
        result = analyze_project(tmpdir)
        report = build_json_report(source_kind, result, source_name=filename)
        report["source"]["archive_entries"] = extracted_count
        return {
            "ok": True,
            "has_findings": _project_has_findings(result),
            "text_report": generate_project_report(result, project_name=filename),
            "report": report,
        }


def _normalize_language_code(raw_lang: str) -> str:
    base = raw_lang.strip().replace("_", "-").split("-", 1)[0].lower()
    return base if base in TranslationSystem.SUPPORTED_LANGUAGES else raw_lang.strip().lower()


def analyze_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Analyze browser-submitted Python code and return API-ready JSON."""
    lang = payload.get("lang")
    with _ANALYZE_LANG_LOCK:
        translator = get_translator()
        previous_lang = translator.get_language() if translator is not None else None
        try:
            if isinstance(lang, str) and lang.strip():
                set_runtime_language(_normalize_language_code(lang))

            source_kind = payload.get("source_kind", "snippet")
            if source_kind == "zip":
                return _analyze_zip_payload(payload, source_kind)

            code = payload.get("code")
            if not isinstance(code, str) or not code.strip():
                raise ValueError("Python-Code fehlt.")

            if source_kind not in {"snippet", "file"}:
                raise ValueError("source_kind muss 'snippet', 'file' oder 'zip' sein.")

            filename = _clean_filename(payload.get("filename"), source_kind)
            result = analyze_source(code, source_name=filename)
            report = build_json_report(source_kind, result, source_name=filename)
            return {
                "ok": True,
                "has_findings": _file_has_findings(result),
                "text_report": generate_report(result),
                "report": report,
            }
        finally:
            if previous_lang is not None:
                set_runtime_language(previous_lang)


def _resolve_under(root: Path, relative_path: str) -> Path | None:
    if not relative_path or any(ord(ch) < 32 for ch in relative_path) or ":" in relative_path:
        return None
    normalized_path = relative_path.replace("\\", "/").strip()
    if not normalized_path:
        return None
    relative = PurePosixPath(normalized_path)
    if relative.is_absolute():
        return None
    if any(part in {"", ".", ".."} or part.startswith(".") for part in relative.parts):
        return None
    try:
        resolved_root = root.resolve()
        target = root.joinpath(*relative.parts).resolve()
        target.relative_to(resolved_root)
        if target == resolved_root or not target.is_file():
            return None
    except (OSError, ValueError):
        return None
    return target


def _content_type_for_path(target: Path) -> str:
    return CONTENT_TYPES_BY_SUFFIX.get(target.suffix.lower(), "application/octet-stream")


def _discover_candidate_ipv4_addresses() -> list[str]:
    addresses: set[str] = set()

    for host_name in {socket.gethostname(), socket.getfqdn()}:
        if not host_name:
            continue
        try:
            infos = socket.getaddrinfo(host_name, None, family=socket.AF_INET, type=socket.SOCK_STREAM)
        except socket.gaierror:
            continue
        for info in infos:
            candidate = info[4][0]
            if candidate:
                addresses.add(candidate)

    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("8.8.8.8", 80))
            addresses.add(probe.getsockname()[0])
    except OSError:
        pass

    filtered: list[str] = []
    for candidate in sorted(addresses):
        try:
            parsed = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if parsed.is_loopback or parsed.is_multicast or parsed.is_unspecified:
            continue
        filtered.append(candidate)
    return filtered


def build_runtime_info(
    bind_host: str,
    bind_port: int,
    address_supplier: Any | None = None,
) -> dict[str, Any]:
    host = (bind_host or "127.0.0.1").strip() or "127.0.0.1"
    supplier = address_supplier or _discover_candidate_ipv4_addresses
    local_url = f"http://127.0.0.1:{bind_port}/"

    info: dict[str, Any] = {
        "bind_host": host,
        "bind_port": bind_port,
        "local_url": local_url,
        "local_only": host in LOCAL_ONLY_HOSTS,
        "lan_enabled": host not in LOCAL_ONLY_HOSTS,
        "mobile_ready": host not in LOCAL_ONLY_HOSTS,
        "candidate_urls": [],
        "mobile_command": f"python webapp/server.py --host 0.0.0.0 --port {bind_port}",
        "mobile_notes": {
            "network": "Nur im vertrauenswürdigen WLAN testen: Der lokale HTTP-Server hat keine Authentifizierung und kein TLS. Browser-Analyse bleibt lokal ohne Cloud.",
            "android": "Android: URL in Chrome oder Edge öffnen und bei Bedarf über das Menü als App installieren.",
            "ios": "iPhone/iPad: URL in Safari öffnen und über Teilen > Zum Home-Bildschirm sichern.",
        },
    }

    if host in WILDCARD_HOSTS:
        for candidate in supplier():
            info["candidate_urls"].append(f"http://{candidate}:{bind_port}/")
        return info

    if host not in LOCAL_ONLY_HOSTS:
        info["candidate_urls"].append(f"http://{host}:{bind_port}/")

    return info


def get_runtime_info(server: Any) -> dict[str, Any]:
    runtime_info = getattr(server, "runtime_info", None)
    if isinstance(runtime_info, dict):
        return runtime_info

    host, port = server.server_address[:2]
    return build_runtime_info(str(host), int(port))


def get_web_translations(language: str) -> dict[str, Any]:
    """Liefert den flachen UI-Katalog aus der gemeinsamen P-006-Quelle."""
    translator = TranslationSystem(_normalize_language_code(language))
    selected = translator.get_language()
    return {
        "language": selected,
        "translations": {
            key: translator.t(key)
            for key in translator.translations
            if key.startswith(("web_", "cli_"))
        },
    }


class MethodenAnalyserPwaHandler(BaseHTTPRequestHandler):
    server_version = "MethodenAnalyserPWA/0.3"

    def do_GET(self) -> None:
        self._handle_get_or_head(send_body=True)

    def do_HEAD(self) -> None:
        self._handle_get_or_head(send_body=False)

    def _handle_get_or_head(self, *, send_body: bool) -> None:
        parsed_url = urlparse(self.path)
        path = parsed_url.path
        if path == "/api/health":
            self._send_json({"ok": True, "service": "methodenanalyser-webapp"}, send_body=send_body)
            return
        if path == "/api/runtime":
            self._send_json({"ok": True, "runtime": get_runtime_info(self.server)}, send_body=send_body)
            return
        if path == "/api/translations":
            lang_values = parse_qs(parsed_url.query).get("lang", [])
            query_lang = next((item.strip() for item in lang_values if item.strip()), "")
            if query_lang:
                language = query_lang
            else:
                accept_lang = self.headers.get("Accept-Language", "")
                language = detect_language_from_header(accept_lang) or detect_system_language("de")
            self._send_json({"ok": True, **get_web_translations(language)}, send_body=send_body)
            return
        if path.startswith("/assets/"):
            asset_name = unquote(path.removeprefix("/assets/"))
            target = _resolve_under(ASSETS_ROOT, asset_name)
            self._send_file_or_404(target, send_body=send_body)
            return

        relative = "index.html" if path in {"", "/"} else unquote(path.lstrip("/"))
        target = _resolve_under(STATIC_ROOT, relative)
        if target is None:
            fallback_candidate = _resolve_under(STATIC_ROOT.parent, relative)
            if (
                fallback_candidate is not None
                and not fallback_candidate.name.startswith(".")
                and fallback_candidate.suffix.lower() in CONTENT_TYPES_BY_SUFFIX
            ):
                target = fallback_candidate
        self._send_file_or_404(target, send_body=send_body)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        if path != "/api/analyze":
            self._send_json({"ok": False, "error": "Unbekannter Endpunkt."}, status=404)
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self._send_json({"ok": False, "error": "Ungültiger Content-Length."}, status=400)
            return

        if length <= 0:
            self._send_json({"ok": False, "error": "Leerer Request."}, status=400)
            return
        if length > MAX_REQUEST_SIZE:
            # Erst den angekündigten Body verwerfen, dann antworten: Sonst schließt
            # der Server, während der Client noch sendet, und der Client sieht statt
            # der 413-Antwort einen BrokenPipeError.
            self._drain_request_body(length)
            self._send_json(
                {"ok": False, "error": "Request ist größer als 2 MB."},
                status=413,
            )
            return

        try:
            raw_body = self.rfile.read(length).decode("utf-8")
            payload = json.loads(raw_body)
            if not isinstance(payload, dict):
                raise TypeError("JSON-Body muss ein Objekt sein.")
            response = analyze_payload(payload)
        except UnicodeDecodeError as exc:
            self._send_json({"ok": False, "error": f"Request-Body ist kein gültiges UTF-8: {exc}"}, status=400)
            return
        except json.JSONDecodeError as exc:
            self._send_json({"ok": False, "error": f"Ungültiges JSON: {exc}"}, status=400)
            return
        except SyntaxError as exc:
            self._send_json({"ok": False, "error": f"Python-Syntaxfehler: {exc}"}, status=422)
            return
        except (zipfile.BadZipFile, zipfile.LargeZipFile):
            self._send_json({"ok": False, "error": "ZIP-Archiv ist beschädigt oder ungültig."}, status=400)
            return
        except (ValueError, TypeError) as exc:
            self._send_json({"ok": False, "error": str(exc)}, status=400)
            return
        except Exception as exc:  # noqa: BLE001 -- HTTP boundary converts unexpected analysis failures to a 500 response
            self._send_json({"ok": False, "error": f"Analyse fehlgeschlagen: {exc}"}, status=500)
            return

        self._send_json(response)

    def _send_file_or_404(self, target: Path | None, *, send_body: bool = True) -> None:
        if target is None:
            self._send_json({"ok": False, "error": "Datei nicht gefunden."}, status=404, send_body=send_body)
            return

        content_type = _content_type_for_path(target)
        try:
            body = target.read_bytes()
        except OSError as exc:
            self._send_json(
                {"ok": False, "error": f"Datei kann nicht gelesen werden: {exc}"},
                status=500,
                send_body=send_body,
            )
            return

        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        if target.name == "index.html":
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; connect-src 'self'",
            )
        if target.name == "service-worker.js":
            self.send_header("Cache-Control", "no-cache")
        try:
            self.end_headers()
            if send_body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass

    def _drain_request_body(self, length: int, limit: int = 4 * MAX_REQUEST_SIZE) -> None:
        """Liest einen abgelehnten Request-Body blockweise weg und verwirft ihn.

        Begrenzt auf `limit`, damit ein übergroßer Upload den lokalen Server nicht
        beschäftigt hält; darüber hinaus wird die Verbindung ohnehin geschlossen.
        """
        remaining = min(length, limit)
        while remaining > 0:
            chunk = self.rfile.read(min(65536, remaining))
            if not chunk:
                break
            remaining -= len(chunk)

    def _send_json(self, payload: dict[str, Any], status: int = 200, *, send_body: bool = True) -> None:
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        try:
            self.end_headers()
            if send_body:
                self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
            pass


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Startet den lokalen MethodenAnalyser Web/PWA-Companion.")
    parser.add_argument("--host", default="127.0.0.1", help="Host/IP für den lokalen Server")
    parser.add_argument("--port", type=int, default=8765, help="Port für den lokalen Server")
    parser.add_argument(
        "--lang",
        choices=TranslationSystem.SUPPORTED_LANGUAGES,
        default=None,
        help="Standardsprache für den lokalen Server (z. B. de, en, es, zh, ja, ru)",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.lang:
        set_runtime_language(args.lang)
    server = ThreadingHTTPServer((args.host, args.port), MethodenAnalyserPwaHandler)
    server.runtime_info = build_runtime_info(args.host, args.port)
    url = f"http://{args.host}:{args.port}/"
    print(f"MethodenAnalyser Web/PWA läuft lokal unter {url}")
    if server.runtime_info["candidate_urls"]:
        print("Mobile/WLAN-Testpfade:")
        for candidate in server.runtime_info["candidate_urls"]:
            print(f"  - {candidate}")
        print("Hinweis: LAN-Testmodus nutzt lokales HTTP ohne Authentifizierung oder TLS; nur im vertrauenswürdigen Netz verwenden.")
    elif server.runtime_info["local_only"]:
        print(f"Für Android/iOS im selben WLAN neu starten mit: {server.runtime_info['mobile_command']}")
    print("Beenden mit Strg+C.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nServer beendet.")
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
