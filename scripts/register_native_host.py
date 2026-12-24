from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from core.native_host import build_native_host_manifest, validate_chrome_extension_id
from core.paths import PROJECT_ROOT


def register_native_host(extension_id: str, host_name: str = "com.local_os_agent.bridge") -> Path:
    safe_id = validate_chrome_extension_id(extension_id)
    out_dir = PROJECT_ROOT / "data" / "native_host"
    out_dir.mkdir(parents=True, exist_ok=True)

    # Create a tiny Windows .bat launcher pointing to the active Python executable
    launcher_path = out_dir / "run_native_host.bat"
    py_exe = str(Path(sys.executable).resolve())
    root_dir = str(PROJECT_ROOT.resolve())
    launcher_path.write_text(
        f'@echo off\r\ncd /d "{root_dir}"\r\n"{py_exe}" -m core.native_host\r\n',
        encoding="utf-8",
        newline="",
    )

    manifest = build_native_host_manifest(
        host_name=host_name,
        executable_path=launcher_path,
        extension_id=safe_id,
    )
    manifest_path = out_dir / f"{host_name}.json"
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

    if sys.platform == "win32":
        import winreg  # type: ignore

        for reg_root in (
            r"Software\Google\Chrome\NativeMessagingHosts",
            r"Software\Microsoft\Edge\NativeMessagingHosts",
            r"Software\BraveSoftware\Brave-Browser\NativeMessagingHosts",
        ):
            key_path = f"{reg_root}\\{host_name}"
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
                winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path.resolve()))
    return manifest_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Register Chrome/Edge Native Messaging host locked to ONE exact extension ID."
    )
    parser.add_argument("--extension-id", required=True, help="32-char Chrome extension ID from chrome://extensions")
    parser.add_argument("--host-name", default="com.local_os_agent.bridge")
    args = parser.parse_args()
    manifest_path = register_native_host(args.extension_id, args.host_name)
    print(f"Registered Native Messaging manifest at: {manifest_path}")


if __name__ == "__main__":
    main()
