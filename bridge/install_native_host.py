from __future__ import annotations

import argparse
import json
import os
import re
import stat
import sys
from pathlib import Path
from typing import Iterable

BRIDGE_DIR = Path(__file__).resolve().parent
REPO_ROOT = BRIDGE_DIR.parent
EXTENSION_DIR = (REPO_ROOT / "extension").resolve()
SERVER_SCRIPT = (BRIDGE_DIR / "server.py").resolve()
HOST_NAME = "com.novamcp.bridge"

EXT_ID_RE = re.compile(r"^[a-p]{32}$")

WINDOWS_REGISTRY_PATHS = {
    "chrome": rf"Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}",
    "edge": rf"Software\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}",
    "brave": rf"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HOST_NAME}",
    "chromium": rf"Software\Chromium\NativeMessagingHosts\{HOST_NAME}",
}


def _posix_host_dirs(home: Path) -> dict[str, Path]:
    if sys.platform == "darwin":
        base = home / "Library" / "Application Support"
        return {
            "chrome": base / "Google" / "Chrome" / "NativeMessagingHosts",
            "edge": base / "Microsoft Edge" / "NativeMessagingHosts",
            "brave": base / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
            "chromium": base / "Chromium" / "NativeMessagingHosts",
        }
    cfg = home / ".config"
    return {
        "chrome": cfg / "google-chrome" / "NativeMessagingHosts",
        "edge": cfg / "microsoft-edge" / "NativeMessagingHosts",
        "brave": cfg / "BraveSoftware" / "Brave-Browser" / "NativeMessagingHosts",
        "chromium": cfg / "chromium" / "NativeMessagingHosts",
    }


def detect_extension_ids() -> list[str]:
    """Try to discover loaded unpacked extension IDs matching this repo's extension/ folder."""
    candidates: list[Path] = []
    if sys.platform == "win32":
        local_app = Path(os.environ.get("LOCALAPPDATA", ""))
        for sub in (
            local_app / "Google" / "Chrome" / "User Data",
            local_app / "Microsoft" / "Edge" / "User Data",
            local_app / "BraveSoftware" / "Brave-Browser" / "User Data",
        ):
            if sub.is_dir():
                candidates.extend(sub.glob("*/Preferences"))
    elif sys.platform == "darwin":
        base = Path.home() / "Library" / "Application Support"
        for sub in (base / "Google" / "Chrome", base / "Microsoft Edge"):
            if sub.is_dir():
                candidates.extend(sub.glob("*/Preferences"))
    else:
        cfg = Path.home() / ".config"
        for sub in (cfg / "google-chrome", cfg / "chromium", cfg / "microsoft-edge"):
            if sub.is_dir():
                candidates.extend(sub.glob("*/Preferences"))

    found: list[str] = []
    for pref_file in candidates:
        try:
            data = json.loads(pref_file.read_text(encoding="utf-8"))
        except Exception:
            continue
        settings = ((data.get("extensions") or {}).get("settings") or {})
        if not isinstance(settings, dict):
            continue
        for ext_id, meta in settings.items():
            if not isinstance(meta, dict) or not EXT_ID_RE.match(ext_id):
                continue
            ext_path = meta.get("path")
            if not ext_path:
                continue
            try:
                if Path(ext_path).resolve() == EXTENSION_DIR and ext_id not in found:
                    found.append(ext_id)
            except Exception:
                continue
    return found


def build_manifest(launcher_path: Path, extension_ids: Iterable[str]) -> dict[str, object]:
    origins = [f"chrome-extension://{eid}/" for eid in extension_ids]
    return {
        "name": HOST_NAME,
        "description": "novaMCP Privacy-Preserving Local MCP Bridge",
        "path": str(launcher_path.resolve()),
        "type": "stdio",
        "allowed_origins": origins,
    }


def write_launcher(python_exe: Path, workspace: Path | None = None) -> Path:
    ws_flag = f' --workspace "{workspace.resolve()}"' if workspace else ""
    if sys.platform == "win32":
        launcher = BRIDGE_DIR / "novamcp_host.bat"
        content = f'@echo off\r\n"{python_exe.resolve()}" "{SERVER_SCRIPT}" --native{ws_flag} %*\r\n'
        launcher.write_text(content, encoding="utf-8")
        return launcher

    launcher = BRIDGE_DIR / "novamcp_host.sh"
    content = f'#!/usr/bin/env bash\nexec "{python_exe.resolve()}" "{SERVER_SCRIPT}" --native{ws_flag} "$@"\n'
    launcher.write_text(content, encoding="utf-8")
    mode = launcher.stat().st_mode
    launcher.chmod(mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    return launcher


def install_native_host(
    extension_ids: list[str],
    browsers: list[str],
    python_exe: Path | None = None,
    workspace: Path | None = None,
) -> list[str]:
    if not extension_ids:
        raise ValueError("At least one valid Chrome extension ID is required.")
    for eid in extension_ids:
        if not EXT_ID_RE.match(eid):
            raise ValueError(f"Invalid extension ID '{eid}' (expected 32 characters in a-p).")

    py = (python_exe or Path(sys.executable)).resolve()
    launcher = write_launcher(py, workspace=workspace)
    manifest = build_manifest(launcher, extension_ids)
    manifest_json = json.dumps(manifest, indent=2) + "\n"

    registered: list[str] = []
    if sys.platform == "win32":
        import winreg

        manifest_path = (BRIDGE_DIR / f"{HOST_NAME}.json").resolve()
        manifest_path.write_text(manifest_json, encoding="utf-8")
        for b in browsers:
            reg_path = WINDOWS_REGISTRY_PATHS[b]
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path))
            registered.append(f"HKCU\\{reg_path} -> {manifest_path}")
    else:
        dirs = _posix_host_dirs(Path.home())
        for b in browsers:
            target_dir = dirs[b]
            target_dir.mkdir(parents=True, exist_ok=True)
            manifest_path = target_dir / f"{HOST_NAME}.json"
            manifest_path.write_text(manifest_json, encoding="utf-8")
            registered.append(str(manifest_path))

    return registered


def uninstall_native_host(browsers: list[str]) -> list[str]:
    removed: list[str] = []
    if sys.platform == "win32":
        import winreg

        for b in browsers:
            reg_path = WINDOWS_REGISTRY_PATHS[b]
            try:
                winreg.DeleteKey(winreg.HKEY_CURRENT_USER, reg_path)
                removed.append(f"Deleted HKCU\\{reg_path}")
            except FileNotFoundError:
                pass
        for fname in (f"{HOST_NAME}.json", "novamcp_host.bat"):
            p = BRIDGE_DIR / fname
            if p.exists():
                p.unlink()
                removed.append(f"Deleted {p}")
    else:
        dirs = _posix_host_dirs(Path.home())
        for b in browsers:
            p = dirs[b] / f"{HOST_NAME}.json"
            if p.exists():
                p.unlink()
                removed.append(f"Deleted {p}")
        sh = BRIDGE_DIR / "novamcp_host.sh"
        if sh.exists():
            sh.unlink()
            removed.append(f"Deleted {sh}")
    return removed


def main() -> None:
    parser = argparse.ArgumentParser(description="Install or uninstall the novaMCP Chrome Native Messaging host.")
    parser.add_argument(
        "--extension-id",
        action="append",
        dest="extension_ids",
        default=[],
        help="Chrome/Edge extension ID (32-char ID shown in chrome://extensions or novaMCP Side Panel)",
    )
    parser.add_argument(
        "--browser",
        default="chrome",
        choices=["chrome", "edge", "brave", "chromium", "all"],
        help="Browser native messaging host registry target (default: chrome)",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Optional default workspace directory passed to server.py --native",
    )
    parser.add_argument(
        "--python",
        type=Path,
        default=None,
        help="Python executable to launch server.py (defaults to current interpreter)",
    )
    parser.add_argument(
        "--uninstall",
        action="store_true",
        help="Remove native messaging registration and launcher files",
    )
    args = parser.parse_args()

    browsers = ["chrome", "edge", "brave", "chromium"] if args.browser == "all" else [args.browser]

    if args.uninstall:
        removed = uninstall_native_host(browsers)
        if removed:
            for item in removed:
                print(item)
        else:
            print("Nothing to remove.")
        return

    ext_ids = [eid.strip() for eid in args.extension_ids if eid.strip()]
    if not ext_ids:
        ext_ids = detect_extension_ids()
        if ext_ids:
            print(f"Auto-detected novaMCP extension ID(s): {', '.join(ext_ids)}")
        else:
            print(
                "Could not auto-detect the novaMCP Chrome extension ID.\n"
                "1. Load the 'extension/' folder as an unpacked extension in chrome://extensions.\n"
                "2. Copy the Extension ID (also displayed inside the novaMCP Side Panel).\n"
                "3. Run:\n"
                f"   {sys.executable} {Path(__file__).name} --extension-id <YOUR_EXTENSION_ID>",
                file=sys.stderr,
            )
            sys.exit(1)

    registered = install_native_host(
        extension_ids=ext_ids,
        browsers=browsers,
        python_exe=args.python,
        workspace=args.workspace,
    )
    print(f"Registered native messaging host '{HOST_NAME}':")
    for item in registered:
        print(f"  - {item}")
    print("Chrome can now start bridge/server.py automatically via Native Messaging (no open TCP ports).")


if __name__ == "__main__":
    main()

