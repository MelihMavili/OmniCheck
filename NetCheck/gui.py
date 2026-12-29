"""
OmniCheck NetCheck — Network Attack Surface, Configuration Drift & Canary Port GUI.
Follows the OmniCheck CustomTkinter theme (#5477A5 background, #FFFFFF cards, 4 KPI cards,
ONLY CRITICAL/HIGH 'ÖNEMLİ' findings on dashboard + full interactive HTML report).
"""

import os
import sys
import threading
from typing import Any, Dict, List, Optional
import customtkinter as ctk

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from config.settings import (
    DEFAULT_CANARY_PORT,
    DEFAULT_PORTS,
    NetFinding,
    ScopeGuard,
    ScopeViolationError,
    calculate_network_score,
    config,
    parse_ports,
)
from engine.baseline_store import BaselineStore
from engine.canary_server import CanaryPortServer
from engine.discovery import NetworkDiscovery, detect_local_subnet, get_host_metadata
from engine.port_scanner import PortScanner
from engine.tls_auditor import TLSAuditor
from reporter.html_builder import NetCheckHtmlBuilder

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class NetCheckApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("OmniCheck NetCheck — Ağ Saldırı Yüzeyi, Drift & Canary Denetleyicisi")
        self.geometry("1420x880")
        self.minsize(1000, 700)

        self.store = BaselineStore(config.baseline_db_path)
        self.canary_server = CanaryPortServer(self.store)

        self.host_info: Dict[str, Any] = get_host_metadata()
        self.last_target_spec: str = config.default_target
        self.last_hosts: List[Dict[str, Any]] = []
        self.last_scan_findings: List[NetFinding] = []
        self.live_canary_findings: List[NetFinding] = []
        self.last_drift_stats: Dict[str, int] = {"new_ports": 0, "rogue_hosts": 0, "arp_spoofs": 0, "closed_ports": 0}
        self.generated_report_path: Optional[str] = None
        self._scanning: bool = False
        self._closing: bool = False

        self.main_container = ctk.CTkFrame(self, fg_color="#5477A5", corner_radius=0)
        self.main_container.pack(fill="both", expand=True)

        self._build_ui()
        self._refresh_baseline_badge()

        # Load recent canary events count from SQLite audit log
        recent_canary = self.store.get_recent_canary_events(limit=25)
        self.kpi_canary_val.configure(text=str(len(recent_canary)))

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self.after(300, self._poll_canary_events)

    def _build_ui(self):
        # Header
        header = ctk.CTkFrame(self.main_container, corner_radius=10, fg_color="#1E293B")
        header.pack(fill="x", padx=16, pady=(12, 8))

        ctk.CTkLabel(
            header,
            text="🌐 OmniCheck NetCheck — Ağ Saldırı Yüzeyi, Drift & Canary Paneli",
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color="#FFFFFF",
        ).pack(side="left", padx=18, pady=12)

        self.scope_badge = ctk.CTkLabel(
            header,
            text=f"🛡️ ScopeGuard Aktif (RFC 1918 / Local)  •  Yerel IP: {self.host_info.get('local_ip', '127.0.0.1')}",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#93C5FD",
        )
        self.scope_badge.pack(side="right", padx=18)

        # Nav + Baseline row
        nav_row = ctk.CTkFrame(self.main_container, fg_color="transparent")
        nav_row.pack(fill="x", padx=16, pady=(0, 8))

        ctk.CTkButton(
            nav_row,
            text="⬅ Ana Menü",
            width=120,
            height=32,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#334155",
            hover_color="#1E293B",
            text_color="#FFFFFF",
            command=self._on_close,
        ).pack(side="left", padx=(0, 10))

        self.baseline_badge = ctk.CTkLabel(
            nav_row,
            text="📌 Baseline: Yükleniyor...",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#E2E8F0",
        )
        self.baseline_badge.pack(side="left", padx=6)

        self.approve_baseline_btn = ctk.CTkButton(
            nav_row,
            text="📌 Taramayı Baseline Olarak Onayla",
            width=245,
            height=32,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#0F766E",
            hover_color="#115E59",
            text_color="#FFFFFF",
            state="disabled",
            command=self._approve_baseline,
        )
        self.approve_baseline_btn.pack(side="right")

        # Controls Bar (2 clean rows)
        ctrl_bar = ctk.CTkFrame(self.main_container, corner_radius=10, fg_color="#3A567A")
        ctrl_bar.pack(fill="x", padx=16, pady=(0, 10))

        # Row 1: Target, Subnet button, Ports, Scan & HTML buttons
        row1 = ctk.CTkFrame(ctrl_bar, fg_color="transparent")
        row1.pack(fill="x", padx=14, pady=(10, 4))

        ctk.CTkLabel(
            row1, text="🎯 Hedef IP / CIDR:", font=ctk.CTkFont(size=12, weight="bold"), text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 6))

        self.target_entry = ctk.CTkEntry(
            row1,
            width=195,
            height=32,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
            placeholder_text="127.0.0.1 veya 192.168.1.0/24",
        )
        self.target_entry.insert(0, config.default_target)
        self.target_entry.pack(side="left", padx=(0, 6))

        ctk.CTkButton(
            row1,
            text="📡 Alt Ağı Algıla",
            width=118,
            height=32,
            font=ctk.CTkFont(size=11, weight="bold"),
            fg_color="#475569",
            hover_color="#334155",
            text_color="#FFFFFF",
            command=self._fill_local_subnet,
        ).pack(side="left", padx=(0, 12))

        ctk.CTkLabel(
            row1, text="🔌 Portlar:", font=ctk.CTkFont(size=12, weight="bold"), text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 6))

        self.ports_entry = ctk.CTkEntry(
            row1,
            height=32,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
        )
        self.ports_entry.insert(0, ",".join(str(p) for p in DEFAULT_PORTS))
        self.ports_entry.pack(side="left", fill="x", expand=True, padx=(0, 12))

        self.details_btn = ctk.CTkButton(
            row1,
            text="📊 Detayları Gör (HTML)",
            width=185,
            height=36,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#64748B",
            hover_color="#1D4ED8",
            text_color="#FFFFFF",
            state="disabled",
            command=self._open_html_report,
        )
        self.details_btn.pack(side="right", padx=(8, 0))

        self.run_btn = ctk.CTkButton(
            row1,
            text="🚀 Ağ Taramasını Başlat",
            width=190,
            height=36,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#FFFFFF",
            command=self._start_scan_thread,
        )
        self.run_btn.pack(side="right")

        # Row 2: Modules + Canary Port controls
        row2 = ctk.CTkFrame(ctrl_bar, fg_color="transparent")
        row2.pack(fill="x", padx=14, pady=(4, 10))

        self.chk_sweep = ctk.BooleanVar(value=False)
        self.chk_ports = ctk.BooleanVar(value=True)
        self.chk_tls = ctk.BooleanVar(value=True)
        self.chk_drift = ctk.BooleanVar(value=True)

        ctk.CTkCheckBox(
            row2, text="Alt Ağ Ping/ARP Keşfi", variable=self.chk_sweep, text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 12))
        ctk.CTkCheckBox(
            row2, text="Port & Banner Analizi", variable=self.chk_ports, text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 12))
        ctk.CTkCheckBox(
            row2, text="TLS / Sertifika Denetimi", variable=self.chk_tls, text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 12))
        ctk.CTkCheckBox(
            row2, text="Drift & ARP Anomali Motoru", variable=self.chk_drift, text_color="#FFFFFF"
        ).pack(side="left", padx=(0, 12))

        # Canary controls on the right
        canary_box = ctk.CTkFrame(row2, fg_color="#1E293B", corner_radius=8)
        canary_box.pack(side="right")

        ctk.CTkLabel(
            canary_box,
            text="🕯️ Canary Port:",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#F8FAFC",
        ).pack(side="left", padx=(10, 6), pady=5)

        self.canary_port_entry = ctk.CTkEntry(
            canary_box,
            width=76,
            height=28,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
        )
        self.canary_port_entry.insert(0, str(DEFAULT_CANARY_PORT))
        self.canary_port_entry.pack(side="left", padx=(0, 8), pady=5)

        self.canary_btn = ctk.CTkButton(
            canary_box,
            text="▶ Tuzak Portu Başlat",
            width=155,
            height=28,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#0F766E",
            hover_color="#115E59",
            text_color="#FFFFFF",
            command=self._toggle_canary,
        )
        self.canary_btn.pack(side="left", padx=(0, 6), pady=5)

        ctk.CTkButton(
            canary_box,
            text="🧹",
            width=32,
            height=28,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#475569",
            hover_color="#334155",
            text_color="#FFFFFF",
            command=self._clear_canary_log,
        ).pack(side="left", padx=(0, 8), pady=5)

        # 4 KPI Cards (OmniCheck standard)
        kpi_row = ctk.CTkFrame(self.main_container, fg_color="transparent")
        kpi_row.pack(fill="x", padx=16, pady=(0, 10))
        for i in range(4):
            kpi_row.grid_columnconfigure(i, weight=1)

        self.kpi_score_val = self._make_kpi(kpi_row, 0, "AĞ GÜVENLİK SKORU", "-- / 100", "#5477A5")
        self.kpi_imp_val = self._make_kpi(kpi_row, 1, "ÖNEMLİ (KRİTİK / YÜKSEK)", "0", "#DC2626")
        self.kpi_drift_val = self._make_kpi(kpi_row, 2, "DRIFT / ARP ANOMALİSİ", "0", "#EA580C")
        self.kpi_canary_val = self._make_kpi(kpi_row, 3, "CANARY PORT ALARMI", "0", "#0F766E")

        # Progress
        prog_row = ctk.CTkFrame(self.main_container, fg_color="transparent")
        prog_row.pack(fill="x", padx=16, pady=(0, 6))

        self.status_lbl = ctk.CTkLabel(
            prog_row,
            text="Yerel IP/CIDR hedefini girin ve 'Ağ Taramasını Başlat' butonuna tıklayın (Canary Port bağımsız başlatılabilir).",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#FFFFFF",
        )
        self.status_lbl.pack(side="left")

        self.progressbar = ctk.CTkProgressBar(self.main_container, height=10, progress_color="#10B981")
        self.progressbar.set(0)
        self.progressbar.pack(fill="x", padx=16, pady=(0, 10))

        # Critical Findings + Live Canary Feed (ONLY CRITICAL/HIGH shown)
        feed_wrapper = ctk.CTkFrame(self.main_container, corner_radius=12, fg_color="#F8FAFC")
        feed_wrapper.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        feed_header = ctk.CTkFrame(feed_wrapper, fg_color="#FFFFFF", corner_radius=10)
        feed_header.pack(fill="x", padx=12, pady=(10, 6))

        ctk.CTkLabel(
            feed_header,
            text="🚨 ÖNEMLİ (Kritik & Yüksek) Ağ Bulguları, Drift & Canlı Canary Alarmları",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#991B1B",
        ).pack(side="left", padx=12, pady=8)

        ctk.CTkLabel(
            feed_header,
            text="MITRE ATT&CK + Kopyalanabilir Windows Firewall Kuralları • Tam Envanter için 'Detayları Gör'",
            font=ctk.CTkFont(size=11),
            text_color="#64748B",
        ).pack(side="right", padx=12)

        self.critical_scroll = ctk.CTkScrollableFrame(feed_wrapper, fg_color="transparent")
        self.critical_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self._show_placeholder_message(
            "Tarama henüz başlatılmadı. ScopeGuard yalnızca 127.0.0.0/8 ve RFC 1918 özel ağlarını kabul eder.\n"
            "• İlk taramadan sonra '📌 Taramayı Baseline Olarak Onayla' ile referans kaydedin.\n"
            "• Canlı tuzak dinleme için '▶ Tuzak Portu Başlat' (ör. TCP/14330) butonunu kullanın."
        )

        # Compact live log
        self.log_box = ctk.CTkTextbox(
            self.main_container,
            height=96,
            corner_radius=8,
            fg_color="#0F172A",
            text_color="#CBD5E1",
            font=ctk.CTkFont(family="Consolas", size=11),
        )
        self.log_box.pack(fill="x", padx=16, pady=(0, 12))
        self.log_box.configure(state="disabled")

    def _make_kpi(self, parent, col: int, title: str, initial: str, accent: str) -> ctk.CTkLabel:
        card = ctk.CTkFrame(parent, corner_radius=10, fg_color="#FFFFFF")
        card.grid(row=0, column=col, sticky="ew", padx=6)

        bar = ctk.CTkFrame(card, height=4, fg_color=accent, corner_radius=4)
        bar.pack(fill="x", padx=10, pady=(8, 4))

        ctk.CTkLabel(
            card, text=title, font=ctk.CTkFont(size=11, weight="bold"), text_color="#64748B"
        ).pack(anchor="w", padx=14, pady=(2, 0))

        val_lbl = ctk.CTkLabel(
            card, text=initial, font=ctk.CTkFont(size=24, weight="bold"), text_color=accent
        )
        val_lbl.pack(anchor="w", padx=14, pady=(2, 10))
        return val_lbl

    def _safe_ui(self, fn):
        if self._closing:
            return
        try:
            if self.winfo_exists():
                self.after(0, lambda: fn() if (not self._closing and self.winfo_exists()) else None)
        except Exception:
            pass

    def _append_log(self, text: str):
        def _do():
            self.log_box.configure(state="normal")
            self.log_box.insert("end", text + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        self._safe_ui(_do)

    def _fill_local_subnet(self):
        subnet = detect_local_subnet()
        self.target_entry.delete(0, "end")
        self.target_entry.insert(0, subnet)
        self.chk_sweep.set("/" in subnet)
        self._append_log(f"[+] Yerel özel alt ağ algılandı: {subnet}")

    def _refresh_baseline_badge(self):
        summary = self.store.get_baseline_summary()
        if summary["exists"]:
            self.baseline_badge.configure(
                text=f"📌 Baseline Aktif: {summary['approved_at']} ({summary['host_count']} cihaz, {summary['port_count']} port)",
                text_color="#A7F3D0",
            )
        else:
            self.baseline_badge.configure(
                text="📌 Baseline: Henüz kaydedilmedi (İlk taramayı onaylayın)",
                text_color="#FEF08A",
            )

    def _approve_baseline(self):
        if not self.last_hosts:
            return
        summary = self.store.save_baseline(self.last_hosts, self.last_target_spec)
        self._refresh_baseline_badge()

        # Clear stale drift findings from current view immediately so KPIs reflect approved state
        self.last_scan_findings = [
            f
            for f in self.last_scan_findings
            if f.finding_type not in ("DRIFT_NEW_PORT", "DRIFT_ROGUE_HOST", "ARP_SPOOFING")
            and f.control_id != "DRIFT-INIT"
        ]
        self.last_drift_stats = {"new_ports": 0, "rogue_hosts": 0, "arp_spoofs": 0, "closed_ports": 0}
        combined = self.live_canary_findings + self.last_scan_findings
        self._update_kpis_and_feed(combined)

        self._append_log(
            f"[📌 Baseline] Onaylandı! {summary['host_count']} cihaz ve {summary['port_count']} açık port "
            f"SQLite (baseline.db) referansına kaydedildi."
        )
        self.status_lbl.configure(
            text="✅ Mevcut ağ durumu onaylı Baseline olarak kaydedildi (Drift sayacı sıfırlandı).",
            text_color="#A7F3D0",
        )

    # =========================================================================
    # CANARY PORT (PASSIVE DECOY LISTENER) + THREAD-SAFE QUEUE POLLING
    # =========================================================================
    def _toggle_canary(self):
        if self.canary_server.is_running:
            old_port = self.canary_server.active_port
            self.canary_server.stop()
            self.canary_btn.configure(text="▶ Tuzak Portu Başlat", fg_color="#0F766E", hover_color="#115E59")
            self.canary_port_entry.configure(state="normal")
            self._append_log(f"[🕯️ Canary] TCP/{old_port} tuzak dinleyici durduruldu.")
            self.status_lbl.configure(text=f"ℹ️ Canary Port (TCP/{old_port}) durduruldu.", text_color="#FFFFFF")
            return

        port_txt = self.canary_port_entry.get().strip()
        if not port_txt.isdigit():
            self.status_lbl.configure(text="⚠️ Geçerli bir Canary Port numarası girin (ör. 14330 veya 2323).", text_color="#FEF08A")
            return

        ok, msg = self.canary_server.start(int(port_txt))
        if ok:
            self.canary_btn.configure(text=f"⏹ Durdur (:{port_txt})", fg_color="#DC2626", hover_color="#B91C1C")
            self.canary_port_entry.configure(state="disabled")
            self._append_log(f"[🕯️ Canary] ✅ {msg}")
            self.status_lbl.configure(text=f"🕯️ {msg}", text_color="#A7F3D0")
        else:
            self._append_log(f"[🕯️ Canary] ❌ {msg}")
            self.status_lbl.configure(text=f"❌ {msg}", text_color="#FCA5A5")

    def _clear_canary_log(self):
        self.store.clear_canary_events()
        self.live_canary_findings.clear()
        self.kpi_canary_val.configure(text="0")
        if self.last_scan_findings:
            self._update_kpis_and_feed(list(self.last_scan_findings))
        else:
            self._show_placeholder_message("🧹 Canary alarm geçmişi temizlendi. Yeni tarama veya tuzak port bağlantısı bekleniyor.")
        self._append_log("[🧹 Canary] SQLite Canary alarm günlüğü temizlendi.")

    def _poll_canary_events(self):
        events = self.canary_server.drain_events()
        if events:
            for ev in events:
                self._append_log(
                    f"[🚨 CANARY ALARMI] {ev['timestamp']} | {ev['source_ip']}:{ev['source_port']} -> "
                    f"TCP/{ev['canary_port']} | Payload: {ev['payload_text']}"
                )

            all_events = self.store.get_recent_canary_events(limit=50)
            self.live_canary_findings = [CanaryPortServer.event_to_finding(ev) for ev in all_events]
            self.kpi_canary_val.configure(text=str(len(all_events)))
            combined = self.live_canary_findings + self.last_scan_findings
            self._update_kpis_and_feed(combined)
            self.status_lbl.configure(
                text=f"🚨 CANARY ALARMI! Tuzak porta {len(events)} yeni bağlantı/tarama denemesi yakalandı!",
                text_color="#FCA5A5",
            )

        if self.winfo_exists():
            self.after(300, self._poll_canary_events)

    # =========================================================================
    # CRITICAL FINDINGS RENDERING
    # =========================================================================
    def _clear_critical_feed(self):
        for w in self.critical_scroll.winfo_children():
            w.destroy()

    def _show_placeholder_message(self, msg: str, good: bool = False):
        self._clear_critical_feed()
        bg = "#ECFDF5" if good else "#FFFFFF"
        fg = "#065F46" if good else "#475569"
        box = ctk.CTkFrame(self.critical_scroll, corner_radius=10, fg_color=bg, border_width=1, border_color="#CBD5E1")
        box.pack(fill="x", padx=6, pady=12)
        ctk.CTkLabel(
            box,
            text=msg,
            font=ctk.CTkFont(size=13, weight="bold" if good else "normal"),
            text_color=fg,
            wraplength=1100,
            justify="left",
        ).pack(padx=18, pady=18, anchor="w")

    def _copy_to_clipboard(self, text: str, btn: ctk.CTkButton):
        self.clipboard_clear()
        self.clipboard_append(text)
        btn.configure(text="✓ Kopyalandı")
        self.after(1400, lambda: btn.configure(text="📋 Kopyala") if btn.winfo_exists() else None)

    def _render_critical_findings(self, findings: List[NetFinding]):
        self._clear_critical_feed()
        important = [f for f in findings if f.is_important]
        important.sort(
            key=lambda x: (
                0 if x.finding_type == "CANARY_ALERT" else (1 if x.severity == "CRITICAL" else 2),
                x.control_id,
            )
        )

        if not important:
            self._show_placeholder_message(
                "✅ Tebrikler! Kritik veya Yüksek (ÖNEMLİ) ağ güvenlik bulgusu tespit edilmedi.\n"
                "Keşfedilen cihazlar, açık port envanteri ve tüm kontroller için '📊 Detayları Gör (HTML)' butonuna tıklayın.",
                good=True,
            )
            return

        for f in important:
            badge_bg = "#DC2626" if f.severity == "CRITICAL" else "#EA580C"
            badge_txt = "ÖNEMLİ • KRİTİK" if f.severity == "CRITICAL" else "ÖNEMLİ • YÜKSEK"

            card = ctk.CTkFrame(
                self.critical_scroll,
                corner_radius=10,
                fg_color="#FFFFFF",
                border_width=1,
                border_color="#FECACA",
            )
            card.pack(fill="x", padx=6, pady=6)

            top = ctk.CTkFrame(card, fg_color="transparent")
            top.pack(fill="x", padx=14, pady=(12, 4))

            ctk.CTkLabel(
                top,
                text=f" {badge_txt} ",
                fg_color=badge_bg,
                text_color="#FFFFFF",
                corner_radius=6,
                font=ctk.CTkFont(size=11, weight="bold"),
            ).pack(side="left", padx=(0, 8))

            meta_parts = [f.control_id, f.category]
            if f.mitre_label:
                meta_parts.append(f"🎯 {f.mitre_label}")
            ctk.CTkLabel(
                top,
                text="  |  ".join(meta_parts),
                font=ctk.CTkFont(size=11, weight="bold"),
                text_color="#475569",
            ).pack(side="left")

            ctk.CTkLabel(
                card,
                text=f.title,
                font=ctk.CTkFont(size=15, weight="bold"),
                text_color="#0F172A",
                anchor="w",
                justify="left",
            ).pack(fill="x", padx=14, pady=(2, 4))

            ctk.CTkLabel(
                card,
                text=f.summary,
                font=ctk.CTkFont(size=13),
                text_color="#334155",
                wraplength=1120,
                anchor="w",
                justify="left",
            ).pack(fill="x", padx=14, pady=(0, 8))

            if f.remediation or f.remediation_code:
                rem_box = ctk.CTkFrame(card, corner_radius=8, fg_color="#EFF6FF", border_width=1, border_color="#BFDBFE")
                rem_box.pack(fill="x", padx=14, pady=(0, 12))

                rem_top = ctk.CTkFrame(rem_box, fg_color="transparent")
                rem_top.pack(fill="x", padx=12, pady=(8, 4))

                ctk.CTkLabel(
                    rem_top,
                    text=f"💡 İyileştirme: {f.remediation}",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#1E3A8A",
                    wraplength=960,
                    anchor="w",
                    justify="left",
                ).pack(side="left", fill="x", expand=True)

                if f.remediation_code:
                    copy_btn = ctk.CTkButton(
                        rem_top,
                        text="📋 Kopyala",
                        width=92,
                        height=24,
                        font=ctk.CTkFont(size=11, weight="bold"),
                        fg_color="#334155",
                        hover_color="#5477A5",
                        text_color="#FFFFFF",
                    )
                    copy_btn.configure(command=lambda c=f.remediation_code, b=copy_btn: self._copy_to_clipboard(c, b))
                    copy_btn.pack(side="right", padx=(8, 0))

                    ctk.CTkLabel(
                        rem_box,
                        text=f.remediation_code,
                        font=ctk.CTkFont(family="Consolas", size=12),
                        fg_color="#0F172A",
                        text_color="#38BDF8",
                        corner_radius=6,
                        anchor="w",
                        justify="left",
                        wraplength=1060,
                    ).pack(fill="x", padx=12, pady=(2, 10), ipadx=8, ipady=6)

    def _update_kpis_and_feed(self, findings: List[NetFinding]):
        score = calculate_network_score(findings)
        imp_cnt = sum(1 for f in findings if f.is_important)
        drift_cnt = sum(
            1 for f in findings if f.finding_type in ("DRIFT_NEW_PORT", "DRIFT_ROGUE_HOST", "ARP_SPOOFING")
        )
        score_color = "#059669" if score >= 80 else ("#D97706" if score >= 55 else "#DC2626")
        self.kpi_score_val.configure(text=f"{score} / 100", text_color=score_color)
        self.kpi_imp_val.configure(text=str(imp_cnt))
        self.kpi_drift_val.configure(text=str(drift_cnt))
        self._render_critical_findings(findings)

    # =========================================================================
    # NETWORK SCAN EXECUTION
    # =========================================================================
    def _start_scan_thread(self):
        if self._scanning:
            return

        raw_target = self.target_entry.get().strip() or "127.0.0.1"
        try:
            candidate_ips, specs = ScopeGuard.validate_and_expand(raw_target)
        except ScopeViolationError as exc:
            self.status_lbl.configure(text=f"🛑 {exc}", text_color="#FCA5A5")
            self._append_log(f"[🛑 ScopeGuard] {exc}")
            return

        ports = parse_ports(self.ports_entry.get().strip())
        target_spec = ", ".join(specs)
        self.last_target_spec = target_spec

        self._scanning = True
        self.run_btn.configure(state="disabled")
        self.details_btn.configure(state="disabled", fg_color="#64748B")
        self.approve_baseline_btn.configure(state="disabled")
        self.progressbar.set(0.08)
        self.status_lbl.configure(text=f"⏳ Ağ taraması yürütülüyor ({target_spec})...", text_color="#FFFFFF")

        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")
        self._show_placeholder_message("⏳ Yerel ağ envanteri, port/banner, TLS ve Drift/ARP kontrolleri çalıştırılıyor...")

        threading.Thread(
            target=self._run_scan_worker,
            args=(candidate_ips, target_spec, ports),
            daemon=True,
        ).start()

    def _run_scan_worker(self, candidate_ips: List[str], target_spec: str, ports: List[int]):
        findings: List[NetFinding] = []
        drift_stats = {"new_ports": 0, "rogue_hosts": 0, "arp_spoofs": 0, "closed_ports": 0}
        try:
            self._append_log(f"[+] ScopeGuard doğrulandı: {target_spec} ({len(candidate_ips)} aday IP)")
            self.host_info = get_host_metadata()

            # 1. Host & ARP Discovery
            discovery = NetworkDiscovery()
            hosts, disc_findings = discovery.discover(
                candidate_ips,
                do_subnet_sweep=bool(self.chk_sweep.get()),
                log_cb=self._append_log,
            )
            findings.extend(disc_findings)
            self._safe_ui(lambda: self.progressbar.set(0.32))

            # 2. Parallel Port & Banner Scan
            open_by_ip: Dict[str, List[Dict[str, Any]]] = {h["ip"]: [] for h in hosts}
            if self.chk_ports.get():
                scanner = PortScanner()
                open_by_ip, port_findings = scanner.scan_hosts(hosts, ports, log_cb=self._append_log)
                findings.extend(port_findings)
            self._safe_ui(lambda: self.progressbar.set(0.62))

            # 3. TLS / Certificate Audit
            if self.chk_tls.get():
                tls_auditor = TLSAuditor()
                findings.extend(tls_auditor.audit_open_ports(open_by_ip, log_cb=self._append_log))
            self._safe_ui(lambda: self.progressbar.set(0.78))

            # 4. Configuration Drift & ARP Anomaly Comparison
            if self.chk_drift.get():
                self._append_log("[+] SQLite Baseline ile Yapılandırma Sapması (Drift) & ARP karşılaştırması yapılıyor...")
                drift_findings, drift_stats = self.store.compare_drift(hosts)
                findings.extend(drift_findings)
            self._safe_ui(lambda: self.progressbar.set(0.90))

            # Include recorded Canary events from live session + SQLite
            canary_events = self.store.get_recent_canary_events(limit=50)
            canary_findings = [CanaryPortServer.event_to_finding(ev) for ev in canary_events]
            self.live_canary_findings = canary_findings
            combined_findings = canary_findings + findings

            score = calculate_network_score(combined_findings)
            total_open_ports = sum(len(h.get("open_ports", [])) for h in hosts)
            drift_cnt = drift_stats["new_ports"] + drift_stats["rogue_hosts"] + drift_stats["arp_spoofs"]
            self.store.record_scan_history(target_spec, score, len(hosts), total_open_ports, drift_cnt)

            # 5. Build offline HTML report
            self._append_log("[+] Çevrimdışı HTML ağ güvenliği raporu oluşturuluyor...")
            builder = NetCheckHtmlBuilder(config.ensure_output_dir())
            report_path = builder.build_and_save(
                findings=combined_findings,
                host_info=self.host_info,
                target_spec=target_spec,
                discovered_hosts=hosts,
                baseline_summary=self.store.get_baseline_summary(),
                drift_stats=drift_stats,
                canary_events=canary_events,
            )

            self.last_hosts = hosts
            self.last_scan_findings = findings
            self.last_drift_stats = drift_stats
            self.generated_report_path = report_path

            self._append_log(f"✅ Tarama tamamlandı! Skor: {score}/100 | Cihaz: {len(hosts)} | Açık Port: {total_open_ports}")
            self._append_log(f"📄 HTML Rapor: {report_path}")
            self._safe_ui(lambda: self._on_scan_complete(combined_findings, len(canary_events)))
        except Exception as exc:
            self._append_log(f"❌ KRİTİK HATA: {exc}")
            self._safe_ui(lambda err=str(exc): self._on_scan_error(err))

    def _on_scan_complete(self, combined_findings: List[NetFinding], canary_count: int):
        self._scanning = False
        self.kpi_canary_val.configure(text=str(canary_count))
        self._update_kpis_and_feed(combined_findings)
        self.progressbar.set(1.0)
        imp_cnt = sum(1 for f in combined_findings if f.is_important)
        self.status_lbl.configure(
            text=f"✅ Ağ taraması tamamlandı! ({len(combined_findings)} kontrol • {imp_cnt} ÖNEMLİ bulgu)",
            text_color="#A7F3D0",
        )
        self.run_btn.configure(state="normal")
        self.approve_baseline_btn.configure(state="normal")
        self.details_btn.configure(state="normal", fg_color="#2563EB", hover_color="#1D4ED8")

    def _on_scan_error(self, err_msg: str):
        self._scanning = False
        self.status_lbl.configure(text=f"❌ Hata: {err_msg}", text_color="#FCA5A5")
        self.run_btn.configure(state="normal")

    def _open_html_report(self):
        if self.generated_report_path and os.path.exists(self.generated_report_path):
            os.startfile(self.generated_report_path)
        else:
            self._append_log("❌ HTML rapor dosyası bulunamadı.")

    def _on_close(self):
        self._closing = True
        try:
            self.canary_server.stop()
        except Exception:
            pass
        self.destroy()


if __name__ == "__main__":
    app = NetCheckApp()
    app.mainloop()
