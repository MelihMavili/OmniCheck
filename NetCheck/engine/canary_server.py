"""
Passive Canary Port (Decoy / Honeypot Listener) Engine for OmniCheck NetCheck.
Listens on a configurable free TCP port (default 14330 or 2323) in a background daemon thread,
logs source IP, timestamp, and initial payload into both a thread-safe queue.Queue (for GUI after() polling)
and SQLite audit storage (baseline.db).
"""

import queue
import socket
import threading
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from config.settings import NetFinding
from engine.baseline_store import BaselineStore


def _safe_text(raw: bytes) -> str:
    if not raw:
        return "(Payload yok — yalnızca TCP el sıkışması / port taraması)"
    text = raw.decode("utf-8", errors="replace").replace("\r", "\\r").replace("\n", "\\n")
    cleaned = "".join(ch if 32 <= ord(ch) <= 126 else "." for ch in text)
    return cleaned[:240]


class CanaryPortServer:
    CATEGORY = "Canary Port (Tuzak Port) Alarmı"

    def __init__(self, store: BaselineStore):
        self.store = store
        self.event_queue: "queue.Queue[Dict[str, Any]]" = queue.Queue()
        self._stop_event = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._server_sock: Optional[socket.socket] = None
        self.active_port: Optional[int] = None
        self.bind_host: str = "0.0.0.0"

    @property
    def is_running(self) -> bool:
        return self._thread is not None and self._thread.is_alive() and not self._stop_event.is_set()

    def start(self, port: int = 14330, bind_host: str = "0.0.0.0") -> Tuple[bool, str]:
        if self.is_running:
            return False, f"Canary Port zaten TCP/{self.active_port} üzerinde dinliyor."
        if not (1024 <= int(port) <= 65535):
            return False, "Lütfen 1024–65535 aralığında boş bir port seçin (ör. 14330 veya 2323)."

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((bind_host, int(port)))
            sock.listen(16)
            sock.settimeout(0.5)
        except OSError as exc:
            try:
                sock.close()
            except Exception:
                pass
            return False, f"TCP/{port} dinlemeye açılamadı (port kullanımda olabilir): {exc}"

        self._server_sock = sock
        self.active_port = int(port)
        self.bind_host = bind_host
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._accept_loop, name="OmniCheck-CanaryPort", daemon=True)
        self._thread.start()
        return True, f"Canary Tuzak Portu TCP/{self.active_port} üzerinde pasif dinlemede!"

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except Exception:
                pass
            self._server_sock = None
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.5)
        self._thread = None
        self.active_port = None

    def _accept_loop(self) -> None:
        while not self._stop_event.is_set() and self._server_sock is not None:
            try:
                client_sock, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle_client,
                args=(client_sock, addr, self.active_port or 0),
                daemon=True,
            ).start()

    def _handle_client(self, client_sock: socket.socket, addr: Tuple[str, int], canary_port: int) -> None:
        src_ip, src_port = addr[0], int(addr[1])
        raw = b""
        try:
            client_sock.settimeout(0.8)
            raw = client_sock.recv(512)
        except Exception:
            pass
        finally:
            try:
                client_sock.close()
            except Exception:
                pass

        ev = {
            "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "canary_port": canary_port,
            "source_ip": src_ip,
            "source_port": src_port,
            "payload_text": _safe_text(raw),
            "payload_hex": raw[:64].hex() if raw else "-",
        }
        try:
            ev["id"] = self.store.record_canary_event(ev)
        except Exception:
            ev["id"] = 0
        self.event_queue.put(ev)

    def drain_events(self) -> List[Dict[str, Any]]:
        """Non-blocking drain for safe consumption from Tkinter main thread via after()."""
        drained: List[Dict[str, Any]] = []
        while True:
            try:
                drained.append(self.event_queue.get_nowait())
            except queue.Empty:
                break
        return drained

    @classmethod
    def event_to_finding(cls, ev: Dict[str, Any]) -> NetFinding:
        ev_id = ev.get("id", 0)
        port = int(ev.get("canary_port", 0))
        src_ip = str(ev.get("source_ip", "?"))
        src_port = int(ev.get("source_port", 0))
        ts = str(ev.get("timestamp", "-"))
        payload_txt = str(ev.get("payload_text", "-"))
        payload_hex = str(ev.get("payload_hex", "-"))

        return NetFinding(
            control_id=f"CANARY-{port}-{ev_id or src_port}",
            category=cls.CATEGORY,
            title=f"CANARY PORT ALARMI: {src_ip} → Tuzak Port TCP/{port} Teması!",
            severity="CRITICAL",
            finding_type="CANARY_ALERT",
            mitre_id="T1046",
            mitre_name="Network Service Discovery (Port Scan / Lateral Probe)",
            host=src_ip,
            port=port,
            summary=(
                f"Hiçbir meşru servisin çalışmadığı tuzak port TCP/{port} üzerine {src_ip}:{src_port} "
                f"adresinden {ts} zamanında bağlantı/tarama denemesi yakalandı!"
            ),
            evidence=(
                f"Zaman Damgası : {ts}\n"
                f"Kaynak IP     : {src_ip}:{src_port}\n"
                f"Tuzak Port    : TCP/{port}\n"
                f"İlk Payload   : {payload_txt}\n"
                f"Hex Önizleme  : {payload_hex}"
            ),
            remediation=(
                f"{src_ip} kaynağının ağda port taraması veya yanal hareket (lateral movement) yapıp yapmadığını "
                "inceleyin; şüpheli ise Windows Defender Firewall üzerinden kaynak IP'yi engelleyin."
            ),
            remediation_code=(
                f'New-NetFirewallRule -DisplayName "OmniCheck-Block-CanaryScanner-{src_ip}" '
                f"-Direction Inbound -RemoteAddress {src_ip} -Action Block"
            ),
        )
