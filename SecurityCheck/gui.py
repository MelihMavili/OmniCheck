"""
MS SQL Server & Windows/PC Security Check GUI Application.
Shows ONLY critical/high ('ÖNEMLİ') findings with remediation steps on the main dashboard,
while generating a complete, interactive HTML report accessible via 'Detayları Gör'.
"""

import os
import sys
import threading
from typing import List, Dict, Any, Optional
import customtkinter as ctk

# Ensure local SecurityCheck folder is first on sys.path
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

from config.settings import config, SecurityFinding, calculate_security_score
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner
from collector.sql_auth_collector import SQLAuthCollector
from collector.sql_hardening_collector import SQLHardeningCollector
from collector.sql_audit_collector import SQLAuditCollector
from collector.os_security_collector import OSSecurityCollector
from collector.waf_collector import WAFSecurityCollector, parse_waf_targets
from reporter.html_builder import SecurityHtmlBuilder
from automation.jenkins_ui import JenkinsAutomationWindow

ctk.set_appearance_mode("Dark")
ctk.set_default_color_theme("blue")


class SecurityCheckApp(ctk.CTk):
    def __init__(self):
        super().__init__()

        self.title("MS SQL Server & Windows Security Check")
        self.geometry("1400x860")
        self.minsize(960, 680)

        self.sql_connected: bool = False
        self.sql_info: Dict[str, Any] = {}
        self.host_info: Dict[str, Any] = {}
        self.generated_report_path: Optional[str] = None
        self.last_findings: List[SecurityFinding] = []
        self.last_waf_metrics: List[Dict[str, Any]] = []

        self.main_container = ctk.CTkFrame(self, fg_color="#5477A5", corner_radius=0)
        self.main_container.pack(fill="both", expand=True)

        self.page1_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")
        self.page2_frame = ctk.CTkFrame(self.main_container, fg_color="transparent")

        self._build_page1()
        self._build_page2()

        self.page1_frame.pack(fill="both", expand=True)

    # =========================================================================
    # PAGE 1: BAĞLANTI & TARAMA MODU SEÇİMİ
    # =========================================================================
    def _build_page1(self):
        top_bar = ctk.CTkFrame(self.page1_frame, fg_color="transparent")
        top_bar.pack(fill="x", padx=20, pady=(15, 0))

        back_main_btn = ctk.CTkButton(
            top_bar,
            text="⬅ Ana Menü",
            width=130,
            height=34,
            font=ctk.CTkFont(weight="bold"),
            fg_color="#475569",
            hover_color="#334155",
            text_color="#FFFFFF",
            command=self.destroy,
        )
        back_main_btn.pack(side="left")

        center = ctk.CTkFrame(self.page1_frame, fg_color="transparent")
        center.pack(expand=True)

        card = ctk.CTkFrame(center, corner_radius=15, fg_color="#FFFFFF", width=460, border_width=0)
        card.pack(pady=(0, 14), ipady=24, ipadx=16)

        ctk.CTkLabel(
            card,
            text="🛡️ SQL Server & PC Security Check",
            font=ctk.CTkFont(size=20, weight="bold"),
            text_color="#1E293B",
        ).pack(pady=(8, 4))

        ctk.CTkLabel(
            card,
            text="SQL Server + Windows güvenliğini birlikte veya yalnızca PC'yi tarayın",
            font=ctk.CTkFont(size=12),
            text_color="#64748B",
        ).pack(pady=(0, 18))

        # Server
        ctk.CTkLabel(card, text="SQL Server Adı / IP:", font=ctk.CTkFont(weight="bold"), text_color="#333333").pack(anchor="w", padx=40)
        self.server_entry = ctk.CTkEntry(card, width=340, placeholder_text="localhost", fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.server_entry.insert(0, config.db.server or "localhost")
        self.server_entry.pack(pady=(0, 12), padx=40)

        # Database
        ctk.CTkLabel(card, text="Hedef Veritabanı:", font=ctk.CTkFont(weight="bold"), text_color="#333333").pack(anchor="w", padx=40)
        self.db_entry = ctk.CTkEntry(card, width=340, fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.db_entry.insert(0, config.db.database)
        self.db_entry.pack(pady=(0, 12), padx=40)

        # Auth Radio
        self.auth_var = ctk.StringVar(value="win")
        ctk.CTkRadioButton(
            card, text="Windows Authentication", text_color="#333333",
            variable=self.auth_var, value="win", command=self._toggle_auth_fields
        ).pack(anchor="w", padx=40, pady=(4, 4))
        ctk.CTkRadioButton(
            card, text="SQL Authentication", text_color="#333333",
            variable=self.auth_var, value="sql", command=self._toggle_auth_fields
        ).pack(anchor="w", padx=40, pady=(0, 6))

        self.cred_frame = ctk.CTkFrame(card, fg_color="transparent")
        ctk.CTkLabel(self.cred_frame, text="Kullanıcı Adı:", font=ctk.CTkFont(size=11), text_color="#333333").pack(anchor="w", padx=50)
        self.user_entry = ctk.CTkEntry(self.cred_frame, width=320, height=28, fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.user_entry.pack(pady=(0, 8), padx=50)
        ctk.CTkLabel(self.cred_frame, text="Şifre:", font=ctk.CTkFont(size=11), text_color="#333333").pack(anchor="w", padx=50)
        self.pass_entry = ctk.CTkEntry(self.cred_frame, width=320, height=28, show="*", fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        self.pass_entry.pack(pady=(0, 10), padx=50)

        # Port
        self.port_frame = ctk.CTkFrame(card, fg_color="transparent")
        ctk.CTkLabel(self.port_frame, text="Port (Opsiyonel):", font=ctk.CTkFont(size=12, weight="bold"), text_color="#333333").pack(anchor="w", padx=40)
        self.port_entry = ctk.CTkEntry(self.port_frame, width=340, height=30, fg_color="#F1F5F9", text_color="#333333", border_color="#CBD5E1")
        if config.db.port:
            self.port_entry.insert(0, str(config.db.port))
        self.port_entry.pack(pady=(0, 10), padx=40)
        self.port_frame.pack(fill="x")

        self.conn_status_lbl = ctk.CTkLabel(card, text="", font=ctk.CTkFont(size=12, weight="bold"), wraplength=360)
        self.conn_status_lbl.pack(pady=(6, 8))

        self.test_btn = ctk.CTkButton(
            card,
            text="🔌 SQL Bağlantısını Kur ve Test Et",
            fg_color="#5477A5",
            hover_color="#3E5C85",
            text_color="#FFFFFF",
            width=340,
            height=40,
            font=ctk.CTkFont(weight="bold"),
            command=self._start_connection_test,
        )
        self.test_btn.pack(pady=(0, 10))

        self.continue_sql_btn = ctk.CTkButton(
            card,
            text="SQL + PC Taramasına Devam Et ➔",
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#FFFFFF",
            width=340,
            height=40,
            font=ctk.CTkFont(weight="bold"),
            command=lambda: self._go_to_page2(with_sql=True),
        )
        # Shown after successful SQL connection

        # Divider + PC-only quick entry
        pc_only_btn = ctk.CTkButton(
            center,
            text="💻 SQL Olmadan Sadece PC / Windows Güvenliğini Tara ➔",
            fg_color="#1E293B",
            hover_color="#0F172A",
            text_color="#FFFFFF",
            width=460,
            height=42,
            corner_radius=10,
            font=ctk.CTkFont(size=13, weight="bold"),
            command=lambda: self._go_to_page2(with_sql=False),
        )
        pc_only_btn.pack(pady=(4, 0))

        self._toggle_auth_fields()

    def _toggle_auth_fields(self):
        if self.auth_var.get() == "sql":
            self.cred_frame.pack(fill="x", before=self.port_frame)
        else:
            self.cred_frame.pack_forget()

    def _start_connection_test(self):
        config.db.server = self.server_entry.get().strip() or "localhost"
        config.db.database = self.db_entry.get().strip() or "master"
        port_txt = self.port_entry.get().strip()
        config.db.port = int(port_txt) if port_txt.isdigit() else None
        config.db.use_windows_auth = self.auth_var.get() == "win"
        if not config.db.use_windows_auth:
            config.db.username = self.user_entry.get().strip()
            config.db.password = self.pass_entry.get()

        self.test_btn.configure(state="disabled")
        self.conn_status_lbl.configure(text="⏳ SQL Server bağlantısı test ediliyor...", text_color="#475569")
        self.continue_sql_btn.pack_forget()

        def worker():
            db = DBExecutor(config.db)
            ok, msg, info = db.test_connection()
            self.after(0, lambda: self._on_connection_test_done(ok, msg, info))

        threading.Thread(target=worker, daemon=True).start()

    def _on_connection_test_done(self, ok: bool, msg: str, info: Dict[str, Any]):
        self.test_btn.configure(state="normal")
        self.sql_connected = ok
        self.sql_info = info if ok else {}
        if ok:
            self.conn_status_lbl.configure(text=f"✅ {msg}", text_color="#059669")
            self.continue_sql_btn.pack(pady=(0, 8))
        else:
            self.conn_status_lbl.configure(text=f"❌ {msg}", text_color="#DC2626")

    # =========================================================================
    # PAGE 2: GÜVENLİK TARAMA PANELİ (YALNIZCA ÖNEMLİ/KRİTİK BULGULAR)
    # =========================================================================
    def _build_page2(self):
        # Header
        header = ctk.CTkFrame(self.page2_frame, corner_radius=10, fg_color="#1E293B")
        header.pack(fill="x", padx=16, pady=(12, 8))

        ctk.CTkLabel(
            header,
            text="🛡️ SQL Server & Windows Security Check — Kritik Bulgular Paneli",
            font=ctk.CTkFont(size=19, weight="bold"),
            text_color="#FFFFFF",
        ).pack(side="left", padx=18, pady=12)

        self.mode_badge = ctk.CTkLabel(
            header,
            text="Mod: Hazır",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#93C5FD",
        )
        self.mode_badge.pack(side="right", padx=18)

        # Nav row
        nav_row = ctk.CTkFrame(self.page2_frame, fg_color="transparent")
        nav_row.pack(fill="x", padx=16, pady=(0, 8))

        ctk.CTkButton(
            nav_row, text="⬅ Bağlantı Ekranına Dön", width=180, height=32,
            fg_color="#475569", hover_color="#334155", text_color="#FFFFFF",
            command=self._go_to_page1,
        ).pack(side="left", padx=(0, 8))

        ctk.CTkButton(
            nav_row, text="🏠 Ana Menü", width=110, height=32,
            fg_color="#334155", hover_color="#1E293B", text_color="#FFFFFF",
            command=self.destroy,
        ).pack(side="left")

        ctk.CTkButton(
            nav_row, text="🤖 Jenkins & E-Posta Otomasyonu", width=230, height=32,
            font=ctk.CTkFont(size=12, weight="bold"),
            fg_color="#0F766E", hover_color="#115E59", text_color="#FFFFFF",
            command=self._open_jenkins_settings,
        ).pack(side="right")

        # Controls bar
        ctrl_bar = ctk.CTkFrame(self.page2_frame, corner_radius=10, fg_color="#3A567A")
        ctrl_bar.pack(fill="x", padx=16, pady=(0, 10))

        ctrl_top = ctk.CTkFrame(ctrl_bar, fg_color="transparent")
        ctrl_top.pack(fill="x", padx=14, pady=(10, 4))

        mods_frame = ctk.CTkFrame(ctrl_top, fg_color="transparent")
        mods_frame.pack(side="left", fill="x", expand=True)

        self.chk_auth = ctk.BooleanVar(value=True)
        self.chk_hrd = ctk.BooleanVar(value=True)
        self.chk_aud = ctk.BooleanVar(value=True)
        self.chk_os = ctk.BooleanVar(value=True)
        self.chk_waf = ctk.BooleanVar(value=True)

        self.cb_auth = ctk.CTkCheckBox(mods_frame, text="SQL Kimlik & Yetki", variable=self.chk_auth, text_color="#FFFFFF")
        self.cb_hrd = ctk.CTkCheckBox(mods_frame, text="SQL Sıkılaştırma", variable=self.chk_hrd, text_color="#FFFFFF")
        self.cb_aud = ctk.CTkCheckBox(mods_frame, text="SQL Şifreleme & Denetim", variable=self.chk_aud, text_color="#FFFFFF")
        self.cb_os = ctk.CTkCheckBox(mods_frame, text="Windows / PC Güvenliği", variable=self.chk_os, text_color="#FFFFFF")
        self.cb_waf = ctk.CTkCheckBox(
            mods_frame,
            text="WAF Güvenlik & Bypass Denetimi",
            variable=self.chk_waf,
            text_color="#FFFFFF",
            command=self._toggle_waf_entry,
        )

        for cb in (self.cb_auth, self.cb_hrd, self.cb_aud, self.cb_os, self.cb_waf):
            cb.pack(side="left", padx=8)

        btns_frame = ctk.CTkFrame(ctrl_top, fg_color="transparent")
        btns_frame.pack(side="right")

        self.details_btn = ctk.CTkButton(
            btns_frame,
            text="📊 Detayları Gör (HTML Rapor)",
            width=210,
            height=38,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#64748B",
            hover_color="#1D4ED8",
            text_color="#FFFFFF",
            state="disabled",
            command=self._open_html_report,
        )
        self.details_btn.pack(side="right", padx=(10, 0))

        self.run_btn = ctk.CTkButton(
            btns_frame,
            text="🚀 Güvenlik Taramasını Başlat",
            width=210,
            height=38,
            font=ctk.CTkFont(size=13, weight="bold"),
            fg_color="#10B981",
            hover_color="#059669",
            text_color="#FFFFFF",
            command=self._start_scan_thread,
        )
        self.run_btn.pack(side="right")

        # WAF Targets Row (compact, editable)
        waf_row = ctk.CTkFrame(ctrl_bar, fg_color="transparent")
        waf_row.pack(fill="x", padx=14, pady=(2, 10))

        ctk.CTkLabel(
            waf_row,
            text="🧱 WAF Hedefleri (virgülle ayırın):",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#E2E8F0",
        ).pack(side="left", padx=(8, 8))

        self.waf_targets_entry = ctk.CTkEntry(
            waf_row,
            height=30,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
            placeholder_text="http://localhost:8091, http://localhost:8092, http://localhost:8093",
        )
        self.waf_targets_entry.insert(0, ", ".join(config.waf_targets))
        self.waf_targets_entry.pack(side="left", fill="x", expand=True, padx=(0, 8))

        # KPI Cards
        kpi_row = ctk.CTkFrame(self.page2_frame, fg_color="transparent")
        kpi_row.pack(fill="x", padx=16, pady=(0, 10))
        for i in range(4):
            kpi_row.grid_columnconfigure(i, weight=1)

        self.kpi_score_val = self._make_kpi(kpi_row, 0, "GÜVENLİK SKORU", "-- / 100", "#5477A5")
        self.kpi_imp_val = self._make_kpi(kpi_row, 1, "ÖNEMLİ (KRİTİK / YÜKSEK)", "0", "#DC2626")
        self.kpi_warn_val = self._make_kpi(kpi_row, 2, "UYARILAR (ORTA / DÜŞÜK)", "0", "#D97706")
        self.kpi_pass_val = self._make_kpi(kpi_row, 3, "GÜVENLİ KONTROLLER", "0", "#059669")

        # Progress
        prog_row = ctk.CTkFrame(self.page2_frame, fg_color="transparent")
        prog_row.pack(fill="x", padx=16, pady=(0, 8))

        self.status_lbl = ctk.CTkLabel(
            prog_row,
            text="Taramayı başlatmak için 'Güvenlik Taramasını Başlat' butonuna tıklayın.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#FFFFFF",
        )
        self.status_lbl.pack(side="left")

        self.progressbar = ctk.CTkProgressBar(self.page2_frame, height=10, progress_color="#10B981")
        self.progressbar.set(0)
        self.progressbar.pack(fill="x", padx=16, pady=(0, 10))

        # Critical Findings Container (ONLY Critical/High shown here)
        feed_wrapper = ctk.CTkFrame(self.page2_frame, corner_radius=12, fg_color="#F8FAFC")
        feed_wrapper.pack(fill="both", expand=True, padx=16, pady=(0, 10))

        feed_header = ctk.CTkFrame(feed_wrapper, fg_color="#FFFFFF", corner_radius=10)
        feed_header.pack(fill="x", padx=12, pady=(10, 6))

        ctk.CTkLabel(
            feed_header,
            text="🚨 ÖNEMLİ (Kritik & Yüksek) Güvenlik Bulguları ve Çözüm Önerileri",
            font=ctk.CTkFont(size=15, weight="bold"),
            text_color="#991B1B",
        ).pack(side="left", padx=12, pady=8)

        self.feed_hint_lbl = ctk.CTkLabel(
            feed_header,
            text="Ekranda yalnızca kritik/yüksek bulgular gösterilir • Tam liste için 'Detayları Gör'",
            font=ctk.CTkFont(size=11),
            text_color="#64748B",
        )
        self.feed_hint_lbl.pack(side="right", padx=12)

        self.critical_scroll = ctk.CTkScrollableFrame(feed_wrapper, fg_color="transparent")
        self.critical_scroll.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        self._show_placeholder_message(
            "Tarama henüz başlatılmadı. Tarama tamamlandığında yalnızca ÖNEMLİ (Kritik/Yüksek) "
            "güvenlik açıkları çözüm önerileriyle birlikte burada listelenecek; tüm kontroller "
            "detaylı HTML rapora aktarılacaktır."
        )

        # Compact live log
        self.log_box = ctk.CTkTextbox(
            self.page2_frame,
            height=90,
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

    def _toggle_waf_entry(self):
        state = "normal" if self.chk_waf.get() else "disabled"
        self.waf_targets_entry.configure(state=state)

    def _go_to_page1(self):
        self.page2_frame.pack_forget()
        self.page1_frame.pack(fill="both", expand=True)

    def _go_to_page2(self, with_sql: bool):
        self.sql_connected = with_sql and self.sql_connected
        if not self.sql_connected:
            self.sql_info = {}
            self.chk_auth.set(False)
            self.chk_hrd.set(False)
            self.chk_aud.set(False)
            self.chk_os.set(True)
            for cb in (self.cb_auth, self.cb_hrd, self.cb_aud):
                cb.configure(state="disabled")
            self.mode_badge.configure(text="Mod: Yalnızca PC / Windows + WAF Taraması")
        else:
            self.chk_auth.set(True)
            self.chk_hrd.set(True)
            self.chk_aud.set(True)
            self.chk_os.set(True)
            for cb in (self.cb_auth, self.cb_hrd, self.cb_aud):
                cb.configure(state="normal")
            srv = self.sql_info.get("server_name") or config.db.server
            self.mode_badge.configure(text=f"Mod: SQL ({srv}) + PC + WAF Güvenliği")

        self._toggle_waf_entry()
        self.page1_frame.pack_forget()
        self.page2_frame.pack(fill="both", expand=True)

    def _append_log(self, text: str):
        def _do():
            self.log_box.configure(state="normal")
            self.log_box.insert("end", text + "\n")
            self.log_box.see("end")
            self.log_box.configure(state="disabled")

        self.after(0, _do)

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
            box, text=msg, font=ctk.CTkFont(size=13, weight="bold" if good else "normal"),
            text_color=fg, wraplength=1000, justify="left"
        ).pack(padx=18, pady=18, anchor="w")

    def _render_critical_findings(self, findings: List[SecurityFinding]):
        self._clear_critical_feed()
        important = [f for f in findings if f.is_important]
        # CRITICAL first, then HIGH
        important.sort(key=lambda x: (0 if x.severity == "CRITICAL" else 1, x.control_id))

        if not important:
            self._show_placeholder_message(
                "✅ Tebrikler! Kritik veya Yüksek (ÖNEMLİ) güvenlik açığı tespit edilmedi.\n"
                "Tüm kontrollerin (Uyarı, Güvenli ve Bilgi) ayrıntıları için sağ üstteki '📊 Detayları Gör (HTML Rapor)' butonuna tıklayın.",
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

            # Top row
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

            ctk.CTkLabel(
                top,
                text=f"{f.control_id}  |  {f.category}" + (f"  |  {f.cis_ref}" if f.cis_ref else ""),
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
                wraplength=1100,
                anchor="w",
                justify="left",
            ).pack(fill="x", padx=14, pady=(0, 8))

            if f.remediation or f.remediation_code:
                rem_box = ctk.CTkFrame(card, corner_radius=8, fg_color="#EFF6FF", border_width=1, border_color="#BFDBFE")
                rem_box.pack(fill="x", padx=14, pady=(0, 12))

                ctk.CTkLabel(
                    rem_box,
                    text=f"💡 Çözüm Önerisi: {f.remediation}",
                    font=ctk.CTkFont(size=12, weight="bold"),
                    text_color="#1E3A8A",
                    wraplength=1060,
                    anchor="w",
                    justify="left",
                ).pack(fill="x", padx=12, pady=(8, 6 if f.remediation_code else 8))

                if f.remediation_code:
                    code_lbl = ctk.CTkLabel(
                        rem_box,
                        text=f.remediation_code,
                        font=ctk.CTkFont(family="Consolas", size=12),
                        fg_color="#0F172A",
                        text_color="#38BDF8",
                        corner_radius=6,
                        anchor="w",
                        justify="left",
                        wraplength=1040,
                    )
                    code_lbl.pack(fill="x", padx=12, pady=(0, 10), ipadx=8, ipady=6)

    # =========================================================================
    # SCAN EXECUTION
    # =========================================================================
    def _start_scan_thread(self):
        selected_any = any(
            [self.chk_auth.get(), self.chk_hrd.get(), self.chk_aud.get(), self.chk_os.get(), self.chk_waf.get()]
        )
        if not selected_any:
            self.status_lbl.configure(text="⚠️ Lütfen en az bir tarama modülü seçin.", text_color="#FEF08A")
            return

        raw_waf_targets = self.waf_targets_entry.get().strip()
        waf_targets = parse_waf_targets(raw_waf_targets) if self.chk_waf.get() else []
        if self.chk_waf.get() and not waf_targets:
            waf_targets = list(config.waf_targets)
        else:
            config.waf_targets = waf_targets or list(config.waf_targets)

        self.run_btn.configure(state="disabled")
        self.details_btn.configure(state="disabled", fg_color="#64748B")
        self.progressbar.set(0.05)
        self.status_lbl.configure(text="⏳ Güvenlik taraması yürütülüyor...", text_color="#FFFFFF")

        self.log_box.configure(state="normal")
        self.log_box.delete("1.0", "end")
        self.log_box.configure(state="disabled")
        self._show_placeholder_message("⏳ Kontroller çalıştırılıyor, lütfen bekleyin...")

        threading.Thread(target=self._run_scan_worker, args=(waf_targets,), daemon=True).start()

    def _run_scan_worker(self, waf_targets: List[str]):
        findings: List[SecurityFinding] = []
        waf_metrics: List[Dict[str, Any]] = []
        steps: List[str] = []
        if self.sql_connected and self.chk_auth.get():
            steps.append("auth")
        if self.sql_connected and self.chk_hrd.get():
            steps.append("hrd")
        if self.sql_connected and self.chk_aud.get():
            steps.append("aud")
        if self.chk_os.get():
            steps.append("os")
        if self.chk_waf.get():
            steps.append("waf")

        total_steps = max(1, len(steps) + 1)
        done = 0

        try:
            ps = PSRunner()
            os_col = OSSecurityCollector(ps)
            self._append_log("[+] Makine ve ortam bilgileri toplanıyor...")
            self.host_info = os_col.get_host_metadata()

            db = DBExecutor(config.db) if self.sql_connected else None

            if "auth" in steps and db:
                self._append_log("[+] Modül: SQL Kimlik & Yetki kontrolleri çalışıyor...")
                findings.extend(SQLAuthCollector(db).collect_all(log_cb=self._append_log))
                done += 1
                self.after(0, lambda p=done / total_steps: self.progressbar.set(p))

            if "hrd" in steps and db:
                self._append_log("[+] Modül: SQL Sıkılaştırma kontrolleri çalışıyor...")
                findings.extend(SQLHardeningCollector(db).collect_all(log_cb=self._append_log))
                done += 1
                self.after(0, lambda p=done / total_steps: self.progressbar.set(p))

            if "aud" in steps and db:
                self._append_log("[+] Modül: SQL Şifreleme & Denetim kontrolleri çalışıyor...")
                findings.extend(SQLAuditCollector(db).collect_all(log_cb=self._append_log))
                done += 1
                self.after(0, lambda p=done / total_steps: self.progressbar.set(p))

            if "os" in steps:
                self._append_log("[+] Modül: Windows / PC Güvenlik kontrolleri çalışıyor...")
                findings.extend(os_col.collect_all(log_cb=self._append_log))
                done += 1
                self.after(0, lambda p=done / total_steps: self.progressbar.set(p))

            if "waf" in steps:
                self._append_log("[+] Modül: WAF Güvenlik & Bypass Denetimi çalışıyor...")
                waf_col = WAFSecurityCollector(waf_targets, timeout=4.0)
                waf_findings, waf_metrics = waf_col.collect_all(log_cb=self._append_log)
                findings.extend(waf_findings)
                done += 1
                self.after(0, lambda p=done / total_steps: self.progressbar.set(p))

            self._append_log("[+] Detaylı HTML güvenlik raporu oluşturuluyor...")
            builder = SecurityHtmlBuilder(config.ensure_output_dir())
            report_path = builder.build_and_save(
                findings,
                self.host_info,
                self.sql_info,
                waf_metrics=waf_metrics or None,
            )
            self.generated_report_path = report_path
            self.last_findings = findings
            self.last_waf_metrics = waf_metrics

            self._append_log(f"✅ Tarama tamamlandı! Toplam {len(findings)} kontrol işlendi.")
            self._append_log(f"📄 HTML Rapor: {report_path}")
            self.after(0, lambda: self._on_scan_complete(findings, report_path))
        except Exception as exc:
            self._append_log(f"❌ KRİTİK HATA: {exc}")
            self.after(0, lambda: self._on_scan_error(str(exc)))

    def _on_scan_complete(self, findings: List[SecurityFinding], report_path: str):
        score = calculate_security_score(findings)
        imp_cnt = sum(1 for f in findings if f.is_important)
        warn_cnt = sum(1 for f in findings if f.severity in ("MEDIUM", "LOW"))
        pass_cnt = sum(1 for f in findings if f.severity == "PASS")

        score_color = "#059669" if score >= 80 else ("#D97706" if score >= 55 else "#DC2626")
        self.kpi_score_val.configure(text=f"{score} / 100", text_color=score_color)
        self.kpi_imp_val.configure(text=str(imp_cnt))
        self.kpi_warn_val.configure(text=str(warn_cnt))
        self.kpi_pass_val.configure(text=str(pass_cnt))

        self._render_critical_findings(findings)
        self.progressbar.set(1.0)
        self.status_lbl.configure(
            text=f"✅ Tarama tamamlandı! ({len(findings)} kontrol • {imp_cnt} ÖNEMLİ bulgu)",
            text_color="#A7F3D0",
        )
        self.run_btn.configure(state="normal")
        self.details_btn.configure(state="normal", fg_color="#2563EB", hover_color="#1D4ED8")

    def _on_scan_error(self, err_msg: str):
        self.status_lbl.configure(text=f"❌ Hata: {err_msg}", text_color="#FCA5A5")
        self.run_btn.configure(state="normal")

    def _open_jenkins_settings(self):
        JenkinsAutomationWindow(self, sql_connected=self.sql_connected)

    def _open_html_report(self):
        if self.generated_report_path and os.path.exists(self.generated_report_path):
            os.startfile(self.generated_report_path)
        else:
            self._append_log("❌ HTML rapor dosyası bulunamadı.")


if __name__ == "__main__":
    app = SecurityCheckApp()
    app.mainloop()
