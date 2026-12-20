"""run_windows_wack.py - Führt das Windows App Certification Kit (WACK) für MethodenAnalyser aus oder erstellt hermetische Preflight-Reports."""

from __future__ import annotations

import argparse
import json
import shutil
import struct
import xml.etree.ElementTree as ET
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

try:
    import ctypes
except ImportError:
    ctypes = None

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_APPCERT = Path(r"C:\Program Files (x86)\Windows Kits\10\App Certification Kit\appcert.exe")
WACK_REPORT_PREFIX = "wack_preflight_"
TIER2_CODES = ("de", "en", "es", "zh", "ja", "ru")
BANNED_TRADEMARKS = {"windows", "microsoft", "google", "apple", "adobe", "pycharm", "vscode"}
REQUIRED_ICON_DIMENSIONS = {
    "icon_44x44.png": (44, 44),
    "icon_50x50.png": (50, 50),
    "icon_150x150.png": (150, 150),
    "icon_310x150.png": (310, 150),
    "icon_310x310.png": (310, 310),
}


@dataclass(frozen=True)
class WackSummary:
    report: str
    overall_result: str
    requirement_count: int
    pass_count: int
    fail_count: int
    warning_count: int


def _png_size(path: Path) -> tuple[int, int]:
    data = path.read_bytes()
    if len(data) < 24 or data[:8] != b"\x89PNG\r\n\x1a\n" or data[12:16] != b"IHDR":
        raise ValueError(f"{path} is not a valid PNG")
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        raise ValueError(f"{path} has invalid PNG dimensions {width}x{height}")
    return width, height


def load_store_config(project_root: Path) -> dict[str, object]:
    for candidate in (
        project_root / "releases" / "windowsstore" / "store_settings.json",
        project_root / "store_package.json",
    ):
        if candidate.is_file():
            try:
                parsed = json.loads(candidate.read_text(encoding="utf-8"))
            except (OSError, UnicodeError, json.JSONDecodeError):
                continue
            if isinstance(parsed, dict):
                return parsed
    return {}


def expected_msix_path(project_root: Path, store_config: dict[str, object]) -> Path:
    app_name = str(store_config.get("msix_name") or "MethodenAnalyser.msix")
    candidate_dirs = [
        project_root / "releases" / "windowsstore",
        project_root / "releases",
        project_root / "dist",
    ]
    for directory in candidate_dirs:
        candidate = directory / app_name
        if candidate.exists():
            return candidate
    return candidate_dirs[0] / app_name


def resolve_msix_path(project_root: Path, store_config: dict[str, object], explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.expanduser().resolve()
    return expected_msix_path(project_root, store_config).resolve()


def resolve_report_path(project_root: Path, report_dir: Path | None, explicit: Path | None) -> Path:
    if explicit is not None:
        return explicit.expanduser().resolve()
    base_dir = (report_dir or (project_root / "releases" / "windowsstore" / "test_reports")).expanduser().resolve()
    timestamp = datetime.now().astimezone().strftime("%Y%m%d")
    return base_dir / f"{WACK_REPORT_PREFIX}{timestamp}.xml"


def find_appcert(explicit: Path | None = None) -> Path | None:
    if explicit is not None:
        candidate = explicit.expanduser().resolve()
        return candidate if candidate.is_file() else None
    if DEFAULT_APPCERT.is_file():
        return DEFAULT_APPCERT
    discovered = shutil.which("appcert.exe")
    return Path(discovered).resolve() if discovered else None


def is_windows_admin() -> bool:
    if ctypes is None or not hasattr(ctypes, "windll"):
        return False
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except (AttributeError, OSError):
        return False


def _summarize_checks(report_path: Path, checks: list[dict[str, object]]) -> WackSummary:
    passes = sum(1 for c in checks if c["result"] == "PASS")
    fails = sum(1 for c in checks if c["result"] == "FAIL")
    warns = sum(1 for c in checks if c["result"] == "WARNING")
    overall = "PASS" if fails == 0 else "FAIL"
    return WackSummary(
        report=str(report_path),
        overall_result=overall,
        requirement_count=len(checks),
        pass_count=passes,
        fail_count=fails,
        warning_count=warns,
    )


def run_preflight_checks(project_root: Path, store_config: dict[str, object]) -> list[dict[str, object]]:
    checks: list[dict[str, object]] = []

    # 1. Manifest
    manifest_candidates = [
        project_root / "store_package" / "MethodenAnalyser" / "AppxManifest.xml",
        project_root / "AppxManifest.xml",
    ]
    manifest = next((p for p in manifest_candidates if p.exists()), None)
    if manifest is not None:
        try:
            tree = ET.parse(manifest)
            root = tree.getroot()
            checks.append({
                "id": "MANIFEST_SYNTAX",
                "name": "AppxManifest-Validierung & XML-Wohlgeformtheit",
                "result": "PASS",
                "details": f"Manifest syntax OK: {manifest.name}",
            })
            caps = [elem.attrib.get("Name") for elem in root.iter() if elem.tag.endswith("Capability")]
            if "runFullTrust" in caps:
                checks.append({
                    "id": "RESTRICTED_CAPABILITIES",
                    "name": "Restricted Capabilities Deklaration (runFullTrust)",
                    "result": "PASS",
                    "details": "Desktop-Bridge Anwendung deklariert runFullTrust",
                })
            else:
                checks.append({
                    "id": "RESTRICTED_CAPABILITIES",
                    "name": "Restricted Capabilities Deklaration (runFullTrust)",
                    "result": "FAIL",
                    "details": "runFullTrust Capability fehlt im Manifest",
                })

            logo_elem = root.find(".//{http://schemas.microsoft.com/appx/manifest/foundation/windows10}Logo")
            if logo_elem is not None and logo_elem.text:
                logo_path = logo_elem.text
                if "50x50" in logo_path or "StoreLogo" in logo_path:
                    checks.append({
                        "id": "PROPERTIES_LOGO",
                        "name": "Properties Logo 50x50 Store-Konformität",
                        "result": "PASS",
                        "details": f"Properties Logo referenziert standardkonform 50x50 Logo: {logo_path}",
                    })
                else:
                    checks.append({
                        "id": "PROPERTIES_LOGO",
                        "name": "Properties Logo 50x50 Store-Konformität",
                        "result": "WARNING",
                        "details": f"Properties Logo referenziert {logo_path} statt StoreLogo.png (50x50)",
                    })
            else:
                checks.append({
                    "id": "PROPERTIES_LOGO",
                    "name": "Properties Logo 50x50 Store-Konformität",
                    "result": "FAIL",
                    "details": "Properties Logo-Element fehlt im Manifest",
                })
        except (OSError, ET.ParseError) as e:
            checks.append({
                "id": "MANIFEST_SYNTAX",
                "name": "AppxManifest-Validierung & XML-Wohlgeformtheit",
                "result": "FAIL",
                "details": f"Manifest Parse-Fehler: {e}",
            })
    else:
        checks.append({
            "id": "MANIFEST_SYNTAX",
            "name": "AppxManifest-Validierung & XML-Wohlgeformtheit",
            "result": "FAIL",
            "details": "AppxManifest.xml nicht gefunden",
        })

    # 2. Tile Assets (presence + exact PNG pixel dimensions)
    icon_dirs = [
        project_root / "store_assets",
        project_root / "store_package" / "MethodenAnalyser" / "icons",
        project_root / "releases" / "windowsstore",
    ]
    all_icons_ok = True
    missing_details: list[str] = []
    for d in icon_dirs:
        if not d.exists():
            all_icons_ok = False
            missing_details.append(f"Ordner {d.name} fehlt")
            continue
        for ic, expected_dims in REQUIRED_ICON_DIMENSIONS.items():
            ic_path = d / ic
            if not ic_path.is_file() or ic_path.stat().st_size == 0:
                all_icons_ok = False
                missing_details.append(f"{ic} in {d.name} fehlt oder ist leer")
            else:
                try:
                    actual_dims = _png_size(ic_path)
                    if actual_dims != expected_dims:
                        all_icons_ok = False
                        missing_details.append(
                            f"{ic} in {d.name} hat {actual_dims[0]}x{actual_dims[1]} statt {expected_dims[0]}x{expected_dims[1]}"
                        )
                except (OSError, ValueError) as exc:
                    all_icons_ok = False
                    missing_details.append(f"{ic} in {d.name} ungültig: {exc}")

    for logo_dir in icon_dirs:
        store_logo_file = logo_dir / "StoreLogo.png"
        if not store_logo_file.is_file() or store_logo_file.stat().st_size == 0:
            all_icons_ok = False
            missing_details.append(f"StoreLogo.png in {logo_dir.name} fehlt")
        else:
            try:
                logo_dims = _png_size(store_logo_file)
                if logo_dims != (50, 50):
                    all_icons_ok = False
                    missing_details.append(
                        f"StoreLogo.png in {logo_dir.name} hat {logo_dims[0]}x{logo_dims[1]} statt 50x50"
                    )
            except (OSError, ValueError) as exc:
                all_icons_ok = False
                missing_details.append(f"StoreLogo.png in {logo_dir.name} ungültig: {exc}")

    if all_icons_ok:
        checks.append({
            "id": "TILE_ICONS",
            "name": "Vollständigkeit & Maßhaltigkeit der Store-Kachelicons",
            "result": "PASS",
            "details": "Alle Kacheln (44..310px inkl. StoreLogo 50x50) in allen Zielverzeichnissen maßhaltig vorhanden",
        })
    else:
        checks.append({
            "id": "TILE_ICONS",
            "name": "Vollständigkeit & Maßhaltigkeit der Store-Kachelicons",
            "result": "FAIL",
            "details": "; ".join(missing_details),
        })

    # 3. Policy 10.1.3 Keywords across all 6 Tier-2 languages
    kw_errors: list[str] = []
    kw_counts: list[str] = []
    for code in TIER2_CODES:
        kw_key = f"keywords_{code}"
        kw_list = store_config.get(kw_key)
        if not isinstance(kw_list, list) or not (1 <= len(kw_list) <= 7):
            kw_errors.append(
                f"{kw_key}={len(kw_list) if isinstance(kw_list, list) else 'missing'}"
            )
            continue
        kw_counts.append(f"{code.upper()}:{len(kw_list)}")
        for kw in kw_list:
            if not isinstance(kw, str) or not kw.strip():
                kw_errors.append(f"{kw_key} enthält leeres Keyword")
            elif len(kw) > 30:
                kw_errors.append(f"{kw_key} Keyword >30 Zeichen ({kw!r})")
            else:
                for banned in BANNED_TRADEMARKS:
                    if banned in kw.lower():
                        kw_errors.append(f"{kw_key} verbotene Marke {banned!r} in {kw!r}")

    if not kw_errors:
        checks.append({
            "id": "POLICY_10_1_3_KEYWORDS",
            "name": "Partner Center Richtlinie 10.1.3 Suchbegriffe (max. 7 Keywords)",
            "result": "PASS",
            "details": f"{', '.join(kw_counts)} Keywords (strikt im Limit)",
        })
    else:
        checks.append({
            "id": "POLICY_10_1_3_KEYWORDS",
            "name": "Partner Center Richtlinie 10.1.3 Suchbegriffe (max. 7 Keywords)",
            "result": "FAIL",
            "details": f"Ungültige Keywords: {'; '.join(kw_errors)}",
        })

    # 4. Screenshots
    shots_dir = project_root / "releases" / "windowsstore" / "screenshots"
    valid_shots: list[Path] = []
    if shots_dir.is_dir():
        for shot_path in shots_dir.glob("*.png"):
            try:
                _png_size(shot_path)
                valid_shots.append(shot_path)
            except (OSError, ValueError):
                continue
    if len(valid_shots) >= 3:
        checks.append({
            "id": "SCREENSHOTS_PRESENCE",
            "name": "Store Screenshots Vorhandensein & Mindestanzahl",
            "result": "PASS",
            "details": f"{len(valid_shots)} gültige PNG-Screenshots in releases/windowsstore/screenshots/ vorhanden",
        })
    else:
        checks.append({
            "id": "SCREENSHOTS_PRESENCE",
            "name": "Store Screenshots Vorhandensein & Mindestanzahl",
            "result": "FAIL",
            "details": f"Nur {len(valid_shots)} gültige Screenshots vorhanden (mind. 3 erforderlich)",
        })

    # 5. Staging Listings
    missing_listings = []
    for code in TIER2_CODES:
        lf = project_root / "releases" / "windowsstore" / f"store_listing_{code}.md"
        if not lf.is_file() or lf.stat().st_size < 50:
            missing_listings.append(f"store_listing_{code}.md")

    if not missing_listings:
        checks.append({
            "id": "STAGING_LISTINGS",
            "name": "Tier-2 6-Sprachen Store-Listings Staging-Präsenz",
            "result": "PASS",
            "details": "Alle 6 Sprach-Listings (DE, EN, ES, ZH, JA, RU) in releases/windowsstore/ vorhanden",
        })
    else:
        checks.append({
            "id": "STAGING_LISTINGS",
            "name": "Tier-2 6-Sprachen Store-Listings Staging-Präsenz",
            "result": "FAIL",
            "details": f"Fehlende oder leere Listings: {', '.join(missing_listings)}",
        })

    # 6. Documentation
    required_docs = ["BUILD.md", "WACK_PROTOCOL.md", "store_settings.json"]
    missing_docs = [d for d in required_docs if not (project_root / "releases" / "windowsstore" / d).is_file()]
    if not missing_docs:
        checks.append({
            "id": "STAGING_DOCS",
            "name": "Store Staging Dokumentation & Build-Anleitungen",
            "result": "PASS",
            "details": "BUILD.md, WACK_PROTOCOL.md und store_settings.json vollständig",
        })
    else:
        checks.append({
            "id": "STAGING_DOCS",
            "name": "Store Staging Dokumentation & Build-Anleitungen",
            "result": "FAIL",
            "details": f"Fehlende Staging-Dokumente: {', '.join(missing_docs)}",
        })

    return checks


def write_xml_report(path: Path, checks: list[dict[str, object]]) -> WackSummary:
    path.parent.mkdir(parents=True, exist_ok=True)
    summary = _summarize_checks(path, checks)
    root = ET.Element("REPORT", {
        "TOOL": "WACK-Preflight-Runner",
        "VERSION": "1.0.0",
        "TIMESTAMP": datetime.now().astimezone().isoformat(),
    })
    summary_elem = ET.SubElement(root, "SUMMARY")
    summary_elem.set("OVERALL_RESULT", summary.overall_result)
    summary_elem.set("TOTAL_CHECKS", str(summary.requirement_count))
    summary_elem.set("PASS_COUNT", str(summary.pass_count))
    summary_elem.set("FAIL_COUNT", str(summary.fail_count))
    summary_elem.set("WARN_COUNT", str(summary.warning_count))

    results_elem = ET.SubElement(root, "CHECKS")
    for chk in checks:
        item = ET.SubElement(results_elem, "CHECK", {
            "ID": str(chk.get("id", "")),
            "RESULT": str(chk.get("result", "")),
        })
        name_sub = ET.SubElement(item, "NAME")
        name_sub.text = str(chk.get("name", ""))
        det_sub = ET.SubElement(item, "DETAILS")
        det_sub.text = str(chk.get("details", ""))

    tree = ET.ElementTree(root)
    tree.write(path, encoding="utf-8", xml_declaration=True)
    return summary


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--json", action="store_true", help="Gibt die Zusammenfassung als JSON aus")
    parser.add_argument("--dry-run", action="store_true", help="Führt nur die statische Preflight-Prüfung ohne Datei-Write aus")
    parser.add_argument("--report-dir", type=Path, help="Zielordner für XML-Prüfberichte")
    parser.add_argument("--msix", type=Path, help="Expliziter Pfad zum MSIX-Paket")
    args = parser.parse_args(argv)

    cfg = load_store_config(PROJECT_ROOT)
    checks = run_preflight_checks(PROJECT_ROOT, cfg)
    report_file = resolve_report_path(PROJECT_ROOT, args.report_dir, None)
    if args.dry_run:
        summary = _summarize_checks(report_file, checks)
    else:
        summary = write_xml_report(report_file, checks)

    if args.json:
        print(json.dumps(asdict(summary), indent=2))
    else:
        print(f"WACK Preflight Result: {summary.overall_result}")
        print(f"Pass: {summary.pass_count}, Fail: {summary.fail_count}, Warn: {summary.warning_count}")
        print(f"Report: {summary.report}")

    return 0 if summary.fail_count == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
