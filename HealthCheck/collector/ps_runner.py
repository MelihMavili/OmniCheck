"""
PowerShell & System Tool Executor Module.
Executes PowerShell scripts and external binaries like diskspd.exe.
"""

import subprocess
import os
from typing import Dict, Any, Optional

class PSRunner:
    def __init__(self, diskspd_path: Optional[str] = None):
        self.diskspd_path = diskspd_path or os.path.join(os.getcwd(), "diskspd.exe")

    def run_powershell_script(self, script_body: str) -> str:
        """
        Runs a PowerShell command or script string and returns stdout.
        """
        try:
            cmd = ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script_body]
            result = subprocess.run(cmd, capture_output=True, text=True, encoding='utf-8', errors='ignore', check=True, creationflags=subprocess.CREATE_NO_WINDOW)
            return result.stdout.strip() if result.stdout else ""
        except subprocess.CalledProcessError as e:
            err_msg = e.stderr.strip() if e.stderr else str(e)
            # Suppressed print statement to avoid alarming user with expected fallback errors (like Get-VM)
            return f"Error: {err_msg}"
        except Exception as e:
            print(f"[PSRunner Error] {e}")
            return f"Error: {str(e)}"

    def run_diskspd_benchmark(self, drive_letter: str, duration_sec: int = 10, file_size_gb: int = 1) -> str:
        r"""
        Runs Microsoft DiskSpd benchmark tool on target drive letter.
        Example command matching template OS-7:
        diskspd -t2 -o32 -b4k -r4k -w0 -d120 -Sh -D -L -c1G <drive>\IO.dat
        """
        if not os.path.exists(self.diskspd_path):
            return f"diskspd.exe not found at path: {self.diskspd_path}"

        drv = drive_letter.rstrip(':').upper()
        if drv == 'C':
            temp_dir = os.environ.get('TEMP', os.getcwd())
            target_file = os.path.join(temp_dir, 'diskspd_hc_test.dat')
        else:
            target_file = f"{drv}:\\diskspd_hc_test.dat"
            
        cmd = [
            self.diskspd_path,
            "-t2",
            "-o32",
            "-b4k",
            "-r4k",
            "-w0",
            f"-d{duration_sec}",
            "-Sh",
            "-D",
            "-L",
            f"-c{file_size_gb}G",
            target_file
        ]

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=duration_sec + 180, creationflags=subprocess.CREATE_NO_WINDOW)
            # Clean up test file if created
            if os.path.exists(target_file):
                try:
                    os.remove(target_file)
                except Exception:
                    pass
            return result.stdout.strip()
        except subprocess.TimeoutExpired:
            return "diskspd execution timed out."
        except Exception as e:
            return f"diskspd execution error: {str(e)}"


