"""
Safe PowerShell Runner for Windows / PC Security Checks.
"""

import json
import subprocess
from typing import Any, Tuple


class PSRunner:
    def run_script(self, script_body: str, timeout: int = 25) -> Tuple[bool, str]:
        """Runs a read-only PowerShell command with UTF-8 output."""
        wrapped = (
            "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; "
            "$ErrorActionPreference = 'SilentlyContinue'; "
            + script_body
        )
        try:
            cmd = [
                "powershell.exe",
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-Command",
                wrapped,
            ]
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="ignore",
                timeout=timeout,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
            stdout = (result.stdout or "").strip()
            stderr = (result.stderr or "").strip()
            if result.returncode == 0:
                return True, stdout
            return False, stderr or stdout or f"Exit code {result.returncode}"
        except subprocess.TimeoutExpired:
            return False, "PowerShell komutu zaman aşımına uğradı."
        except Exception as exc:
            return False, str(exc)

    def run_json(self, script_body: str, timeout: int = 25) -> Tuple[bool, Any]:
        """Runs a PowerShell snippet expected to output JSON."""
        ok, output = self.run_script(script_body, timeout=timeout)
        if not ok or not output:
            return False, output
        try:
            return True, json.loads(output)
        except Exception:
            return False, output
