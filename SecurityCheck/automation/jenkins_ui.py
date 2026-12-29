"""
Jenkins & Email Automation Configuration Modal for OmniCheck SecurityCheck.
Allows setting:
  - Jenkins URL, Username, API Token, Job Name
  - Schedule interval (every N days) + Hour:Minute (live Cron preview)
  - SMTP Email settings & recipient email(s) for HTML report delivery
  - One-click: Test Jenkins, Send Test Email, Save & Sync to Jenkins, Trigger Build Now
"""

import threading
import customtkinter as ctk
from config.settings import config as app_config
from automation.jenkins_client import (
    JenkinsClient,
    load_automation_config,
    save_automation_config,
    days_to_cron,
    generate_jenkins_job_xml,
    write_jenkinsfile,
)
from automation.mailer import SMTP_PRESETS, send_test_email


class JenkinsAutomationWindow(ctk.CTkToplevel):
    def __init__(self, master, sql_connected: bool = False):
        super().__init__(master)
        self.title("OmniCheck — Jenkins & E-Posta Otomasyonu")
        self.geometry("760x760")
        self.minsize(700, 660)
        self.grab_set()

        self.sql_connected = sql_connected
        self.cfg = load_automation_config()

        # Sync active SQL connection info into defaults if connected
        if sql_connected:
            self.cfg["scan_mode"] = "sql_and_pc"
            self.cfg["sql_server"] = app_config.db.server or "localhost"
            self.cfg["sql_database"] = app_config.db.database or "master"
            self.cfg["sql_port"] = str(app_config.db.port or "")
            self.cfg["sql_windows_auth"] = bool(app_config.db.use_windows_auth)
            self.cfg["sql_username"] = app_config.db.username or ""
            self.cfg["sql_password"] = app_config.db.password or ""

        self.root_bg = ctk.CTkFrame(self, fg_color="#5477A5", corner_radius=0)
        self.root_bg.pack(fill="both", expand=True)

        self._build_ui()
        self._update_cron_preview()

    def _build_ui(self):
        # Header
        header = ctk.CTkFrame(self.root_bg, corner_radius=10, fg_color="#1E293B")
        header.pack(fill="x", padx=16, pady=(14, 10))
        ctk.CTkLabel(
            header,
            text="🤖 Jenkins Zamanlama & Otomatik E-Posta Rapor Ayarları",
            font=ctk.CTkFont(size=17, weight="bold"),
            text_color="#FFFFFF",
        ).pack(side="left", padx=16, pady=12)

        scroll = ctk.CTkScrollableFrame(self.root_bg, fg_color="transparent")
        scroll.pack(fill="both", expand=True, padx=14, pady=(0, 8))

        # --- SECTION 1: JENKINS BAĞLANTISI ---
        sec1 = self._make_card(scroll, "1. Jenkins Sunucu Bağlantısı")

        row1 = ctk.CTkFrame(sec1, fg_color="transparent")
        row1.pack(fill="x", padx=16, pady=4)
        self.j_url = self._labeled_entry(row1, "Jenkins URL:", self.cfg["jenkins_url"], width=360, side="left")
        self.j_job = self._labeled_entry(row1, "Job Adı:", self.cfg["job_name"], width=250, side="left", padx=(14, 0))

        row2 = ctk.CTkFrame(sec1, fg_color="transparent")
        row2.pack(fill="x", padx=16, pady=4)
        self.j_user = self._labeled_entry(row2, "Jenkins Kullanıcı Adı:", self.cfg["jenkins_user"], width=240, side="left")
        self.j_token = self._labeled_entry(row2, "Jenkins API Token:", self.cfg["jenkins_token"], width=370, side="left", padx=(14, 0), show="*")

        j_btns = ctk.CTkFrame(sec1, fg_color="transparent")
        j_btns.pack(fill="x", padx=16, pady=(8, 12))
        ctk.CTkButton(
            j_btns, text="🔌 Jenkins Bağlantısını Test Et", width=210, height=34,
            fg_color="#5477A5", hover_color="#3E5C85", text_color="#FFFFFF",
            font=ctk.CTkFont(size=12, weight="bold"), command=self._test_jenkins,
        ).pack(side="left", padx=(0, 10))
        ctk.CTkButton(
            j_btns, text="📊 Son Build Durumu", width=160, height=34,
            fg_color="#475569", hover_color="#334155", text_color="#FFFFFF",
            font=ctk.CTkFont(size=12, weight="bold"), command=self._check_last_build,
        ).pack(side="left")

        # --- SECTION 2: ZAMANLAMA & KAPSAM ---
        sec2 = self._make_card(scroll, "2. Tarama Sıklığı (Kaç Günde Bir?) ve Kapsam")

        row3 = ctk.CTkFrame(sec2, fg_color="transparent")
        row3.pack(fill="x", padx=16, pady=4)

        # Interval days
        d_box = ctk.CTkFrame(row3, fg_color="transparent")
        d_box.pack(side="left", padx=(0, 16))
        ctk.CTkLabel(d_box, text="Kaç Günde Bir Çalışsın?", font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        self.days_var = ctk.StringVar(value=str(self.cfg.get("interval_days", 7)))
        self.days_combo = ctk.CTkComboBox(
            d_box,
            values=["1", "3", "7", "14", "30"],
            variable=self.days_var,
            width=120,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
            command=lambda _: self._update_cron_preview(),
        )
        self.days_combo.pack(anchor="w", pady=(2, 0))
        self.days_combo.bind("<KeyRelease>", lambda _: self._update_cron_preview())

        # Hour
        h_box = ctk.CTkFrame(row3, fg_color="transparent")
        h_box.pack(side="left", padx=(0, 12))
        ctk.CTkLabel(h_box, text="Saat (0-23):", font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        self.hour_entry = ctk.CTkEntry(h_box, width=70, fg_color="#F1F5F9", text_color="#1E293B", border_color="#CBD5E1")
        self.hour_entry.insert(0, str(self.cfg.get("run_hour", 9)))
        self.hour_entry.pack(anchor="w", pady=(2, 0))
        self.hour_entry.bind("<KeyRelease>", lambda _: self._update_cron_preview())

        # Minute
        m_box = ctk.CTkFrame(row3, fg_color="transparent")
        m_box.pack(side="left", padx=(0, 16))
        ctk.CTkLabel(m_box, text="Dakika (0-59):", font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        self.min_entry = ctk.CTkEntry(m_box, width=70, fg_color="#F1F5F9", text_color="#1E293B", border_color="#CBD5E1")
        self.min_entry.insert(0, str(self.cfg.get("run_minute", 0)))
        self.min_entry.pack(anchor="w", pady=(2, 0))
        self.min_entry.bind("<KeyRelease>", lambda _: self._update_cron_preview())

        # Scan mode
        mode_box = ctk.CTkFrame(row3, fg_color="transparent")
        mode_box.pack(side="left")
        ctk.CTkLabel(mode_box, text="Tarama Kapsamı:", font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        saved_mode = self.cfg.get("scan_mode", "sql_and_pc")
        initial_mode_label = (
            "Sadece WAF Güvenliği"
            if saved_mode == "waf_only"
            else ("Sadece PC / Windows" if saved_mode == "pc_only" else "SQL + PC Güvenliği")
        )
        self.mode_var = ctk.StringVar(value=initial_mode_label)
        ctk.CTkComboBox(
            mode_box,
            values=["SQL + PC Güvenliği", "Sadece PC / Windows", "Sadece WAF Güvenliği"],
            variable=self.mode_var,
            width=190,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
        ).pack(anchor="w", pady=(2, 0))

        self.cron_preview_lbl = ctk.CTkLabel(
            sec2,
            text="",
            font=ctk.CTkFont(family="Consolas", size=12, weight="bold"),
            fg_color="#EFF6FF",
            text_color="#1E3A8A",
            corner_radius=6,
        )
        self.cron_preview_lbl.pack(fill="x", padx=16, pady=(10, 6), ipadx=10, ipady=6)

        waf_cfg_row = ctk.CTkFrame(sec2, fg_color="transparent")
        waf_cfg_row.pack(fill="x", padx=16, pady=(4, 4))
        self.waf_enabled_var = ctk.BooleanVar(value=bool(self.cfg.get("waf_enabled", True)))
        ctk.CTkCheckBox(
            waf_cfg_row,
            text="Çoklu WAF Denetimini Dahil Et",
            variable=self.waf_enabled_var,
            text_color="#1E293B",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(side="left", padx=(0, 12))

        self.waf_targets_entry = ctk.CTkEntry(
            waf_cfg_row,
            width=370,
            height=30,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
            placeholder_text="http://localhost:8091,http://localhost:8092,http://localhost:8093",
        )
        self.waf_targets_entry.insert(0, str(self.cfg.get("waf_targets") or "http://localhost:8091,http://localhost:8092,http://localhost:8093"))
        self.waf_targets_entry.pack(side="left", fill="x", expand=True)

        gate_row = ctk.CTkFrame(sec2, fg_color="transparent")
        gate_row.pack(fill="x", padx=16, pady=(4, 4))
        self.fail_crit_var = ctk.BooleanVar(value=bool(self.cfg.get("fail_on_critical", False)))
        ctk.CTkCheckBox(
            gate_row,
            text="Kritik (CRITICAL) bulguda build başarısız olsun",
            variable=self.fail_crit_var,
            text_color="#1E293B",
            font=ctk.CTkFont(size=12),
        ).pack(side="left")

        waf_gate_row = ctk.CTkFrame(sec2, fg_color="transparent")
        waf_gate_row.pack(fill="x", padx=16, pady=(2, 12))
        self.fail_waf_byp_var = ctk.BooleanVar(value=bool(self.cfg.get("fail_on_waf_bypass", True)))
        ctk.CTkCheckBox(
            waf_gate_row,
            text="WAF Bypass yakalanırsa başarısız (Exit 1)",
            variable=self.fail_waf_byp_var,
            text_color="#1E293B",
            font=ctk.CTkFont(size=12),
        ).pack(side="left", padx=(0, 16))
        self.fail_waf_fp_var = ctk.BooleanVar(value=bool(self.cfg.get("fail_on_false_positive", True)))
        ctk.CTkCheckBox(
            waf_gate_row,
            text="WAF False Positive yakalanırsa başarısız (Exit 1)",
            variable=self.fail_waf_fp_var,
            text_color="#1E293B",
            font=ctk.CTkFont(size=12),
        ).pack(side="left")

        # --- SECTION 3: E-POSTA RAPOR GÖNDERİMİ ---
        sec3 = self._make_card(scroll, "3. E-Posta ile Otomatik Rapor Gönderimi (SMTP)")

        top_mail = ctk.CTkFrame(sec3, fg_color="transparent")
        top_mail.pack(fill="x", padx=16, pady=(4, 6))
        self.email_enabled_var = ctk.BooleanVar(value=bool(self.cfg.get("email_enabled", True)))
        ctk.CTkCheckBox(
            top_mail,
            text="Tarama bitince HTML raporu otomatik olarak e-posta ile gönder",
            variable=self.email_enabled_var,
            text_color="#1E293B",
            font=ctk.CTkFont(size=12, weight="bold"),
        ).pack(side="left")

        row_to = ctk.CTkFrame(sec3, fg_color="transparent")
        row_to.pack(fill="x", padx=16, pady=4)
        self.email_to = self._labeled_entry(
            row_to,
            "Raporun Gönderileceği E-Posta (birden fazla için virgül):",
            self.cfg.get("email_to", ""),
            width=624,
            side="left",
            placeholder="ornek@gmail.com, ekip@firma.com",
        )

        row_smtp1 = ctk.CTkFrame(sec3, fg_color="transparent")
        row_smtp1.pack(fill="x", padx=16, pady=4)

        preset_box = ctk.CTkFrame(row_smtp1, fg_color="transparent")
        preset_box.pack(side="left", padx=(0, 12))
        ctk.CTkLabel(preset_box, text="SMTP Sağlayıcı:", font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        self.preset_var = ctk.StringVar(value=self.cfg.get("smtp_preset", "Gmail (STARTTLS :587)"))
        ctk.CTkComboBox(
            preset_box,
            values=list(SMTP_PRESETS.keys()),
            variable=self.preset_var,
            width=220,
            fg_color="#F1F5F9",
            text_color="#1E293B",
            border_color="#CBD5E1",
            command=self._on_preset_change,
        ).pack(anchor="w", pady=(2, 0))

        self.smtp_host = self._labeled_entry(row_smtp1, "SMTP Sunucu:", self.cfg.get("smtp_host", "smtp.gmail.com"), width=270, side="left", padx=(0, 12))
        self.smtp_port = self._labeled_entry(row_smtp1, "Port:", str(self.cfg.get("smtp_port", 587)), width=110, side="left")

        row_smtp2 = ctk.CTkFrame(sec3, fg_color="transparent")
        row_smtp2.pack(fill="x", padx=16, pady=4)
        self.smtp_user = self._labeled_entry(row_smtp2, "Gönderen E-Posta (SMTP Kullanıcı):", self.cfg.get("smtp_user", ""), width=305, side="left", padx=(0, 14))
        self.smtp_pass = self._labeled_entry(row_smtp2, "SMTP Uygulama Şifresi (App Password):", self.cfg.get("smtp_password", ""), width=305, side="left", show="*")

        mail_btns = ctk.CTkFrame(sec3, fg_color="transparent")
        mail_btns.pack(fill="x", padx=16, pady=(8, 12))
        ctk.CTkButton(
            mail_btns, text="✉️ Test Maili Gönder", width=180, height=34,
            fg_color="#2563EB", hover_color="#1D4ED8", text_color="#FFFFFF",
            font=ctk.CTkFont(size=12, weight="bold"), command=self._send_test_mail,
        ).pack(side="left")
        ctk.CTkLabel(
            mail_btns,
            text="Not: Gmail için Google Hesabı > Güvenlik > Uygulama Şifreleri kullanın.",
            font=ctk.CTkFont(size=11),
            text_color="#64748B",
        ).pack(side="left", padx=12)

        # --- STATUS & BOTTOM ACTION BAR ---
        self.status_lbl = ctk.CTkLabel(
            self.root_bg,
            text="Ayarları doldurup 'Kaydet & Jenkins'e Aktar' butonuna basabilirsiniz.",
            font=ctk.CTkFont(size=12, weight="bold"),
            text_color="#FFFFFF",
            wraplength=710,
        )
        self.status_lbl.pack(fill="x", padx=18, pady=(2, 6))

        bottom = ctk.CTkFrame(self.root_bg, fg_color="transparent")
        bottom.pack(fill="x", padx=16, pady=(0, 14))

        ctk.CTkButton(
            bottom, text="💾 Sadece Kaydet & Jenkinsfile Yaz", width=230, height=40,
            fg_color="#334155", hover_color="#1E293B", text_color="#FFFFFF",
            font=ctk.CTkFont(size=12, weight="bold"), command=self._save_local_only,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            bottom, text="🚀 Kaydet & Jenkins'e Aktar", width=220, height=40,
            fg_color="#10B981", hover_color="#059669", text_color="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"), command=self._save_and_sync_jenkins,
        ).pack(side="left", padx=(0, 10))

        ctk.CTkButton(
            bottom, text="▶️ Jenkins'te Şimdi Çalıştır", width=200, height=40,
            fg_color="#F59E0B", hover_color="#D97706", text_color="#FFFFFF",
            font=ctk.CTkFont(size=13, weight="bold"), command=self._trigger_now,
        ).pack(side="right")

    def _make_card(self, parent, title: str) -> ctk.CTkFrame:
        card = ctk.CTkFrame(parent, corner_radius=12, fg_color="#FFFFFF")
        card.pack(fill="x", padx=4, pady=6)
        ctk.CTkLabel(
            card, text=title, font=ctk.CTkFont(size=14, weight="bold"), text_color="#1E293B"
        ).pack(anchor="w", padx=16, pady=(12, 6))
        return card

    def _labeled_entry(self, parent, label: str, initial: str, width: int = 260, side: str = "left", padx=(0, 0), show: str = "", placeholder: str = "") -> ctk.CTkEntry:
        box = ctk.CTkFrame(parent, fg_color="transparent")
        box.pack(side=side, padx=padx)
        ctk.CTkLabel(box, text=label, font=ctk.CTkFont(size=12, weight="bold"), text_color="#334155").pack(anchor="w")
        entry = ctk.CTkEntry(
            box, width=width, height=32, fg_color="#F1F5F9", text_color="#1E293B",
            border_color="#CBD5E1", show=show, placeholder_text=placeholder,
        )
        if initial:
            entry.insert(0, str(initial))
        entry.pack(anchor="w", pady=(2, 0))
        return entry

    def _on_preset_change(self, choice: str):
        host, port, _ = SMTP_PRESETS.get(choice, ("", 587, True))
        if host:
            self.smtp_host.delete(0, "end")
            self.smtp_host.insert(0, host)
            self.smtp_port.delete(0, "end")
            self.smtp_port.insert(0, str(port))

    def _collect_config(self) -> dict:
        try:
            days = max(1, min(31, int(self.days_var.get().strip() or "7")))
        except ValueError:
            days = 7
        try:
            hour = max(0, min(23, int(self.hour_entry.get().strip() or "9")))
        except ValueError:
            hour = 9
        try:
            minute = max(0, min(59, int(self.min_entry.get().strip() or "0")))
        except ValueError:
            minute = 0
        try:
            port = int(self.smtp_port.get().strip() or "587")
        except ValueError:
            port = 587

        preset = self.preset_var.get()
        use_tls = port != 465

        mode_txt = self.mode_var.get()
        if "WAF" in mode_txt:
            scan_mode_val = "waf_only"
        elif mode_txt.startswith("Sadece"):
            scan_mode_val = "pc_only"
        else:
            scan_mode_val = "sql_and_pc"

        cfg = dict(self.cfg)
        cfg.update(
            {
                "jenkins_url": self.j_url.get().strip(),
                "jenkins_user": self.j_user.get().strip(),
                "jenkins_token": self.j_token.get().strip(),
                "job_name": self.j_job.get().strip() or "OmniCheck-SecurityCheck",
                "interval_days": days,
                "run_hour": hour,
                "run_minute": minute,
                "scan_mode": scan_mode_val,
                "waf_enabled": bool(self.waf_enabled_var.get()),
                "waf_targets": self.waf_targets_entry.get().strip() or "http://localhost:8091,http://localhost:8092,http://localhost:8093",
                "fail_on_waf_bypass": bool(self.fail_waf_byp_var.get()),
                "fail_on_false_positive": bool(self.fail_waf_fp_var.get()),
                "fail_on_critical": bool(self.fail_crit_var.get()),
                "email_enabled": bool(self.email_enabled_var.get()),
                "smtp_preset": preset,
                "smtp_host": self.smtp_host.get().strip(),
                "smtp_port": port,
                "smtp_use_tls": use_tls,
                "smtp_user": self.smtp_user.get().strip(),
                "smtp_password": self.smtp_pass.get(),
                "email_to": self.email_to.get().strip(),
            }
        )
        return cfg

    def _update_cron_preview(self):
        try:
            days = int(self.days_var.get().strip() or "7")
        except ValueError:
            days = 7
        try:
            hour = int(self.hour_entry.get().strip() or "9")
        except ValueError:
            hour = 9
        try:
            minute = int(self.min_entry.get().strip() or "0")
        except ValueError:
            minute = 0
        cron, human = days_to_cron(days, hour, minute)
        self.cron_preview_lbl.configure(text=f"⏱️ Zamanlama: {human}   |   Jenkins Cron: {cron}")

    def _set_status(self, msg: str, color: str = "#FFFFFF"):
        self.after(0, lambda: self.status_lbl.configure(text=msg, text_color=color))

    def _test_jenkins(self):
        cfg = self._collect_config()
        self._set_status("⏳ Jenkins bağlantısı test ediliyor...", "#FEF08A")

        def worker():
            client = JenkinsClient(cfg["jenkins_url"], cfg["jenkins_user"], cfg["jenkins_token"])
            ok, msg = client.test_connection()
            self._set_status(("✅ " if ok else "❌ ") + msg, "#A7F3D0" if ok else "#FECACA")

        threading.Thread(target=worker, daemon=True).start()

    def _check_last_build(self):
        cfg = self._collect_config()
        self._set_status("⏳ Son build durumu sorgulanıyor...", "#FEF08A")

        def worker():
            client = JenkinsClient(cfg["jenkins_url"], cfg["jenkins_user"], cfg["jenkins_token"])
            ok, msg = client.get_last_build_status(cfg["job_name"])
            self._set_status(("📊 " if ok else "ℹ️ ") + msg, "#A7F3D0" if ok else "#FEF08A")

        threading.Thread(target=worker, daemon=True).start()

    def _send_test_mail(self):
        cfg = self._collect_config()
        self._set_status("⏳ Test e-postası gönderiliyor...", "#FEF08A")

        def worker():
            ok, msg = send_test_email(
                smtp_host=cfg["smtp_host"],
                smtp_port=cfg["smtp_port"],
                use_tls=cfg["smtp_use_tls"],
                smtp_user=cfg["smtp_user"],
                smtp_password=cfg["smtp_password"],
                to_emails=cfg["email_to"],
            )
            self._set_status(("✅ " if ok else "❌ ") + msg, "#A7F3D0" if ok else "#FECACA")

        threading.Thread(target=worker, daemon=True).start()

    def _save_local_only(self):
        cfg = self._collect_config()
        save_automation_config(cfg)
        jf = write_jenkinsfile(cfg)
        self._set_status(f"✅ Ayarlar kaydedildi ve Jenkinsfile güncellendi: {jf}", "#A7F3D0")

    def _save_and_sync_jenkins(self):
        cfg = self._collect_config()
        cfg_path = save_automation_config(cfg)
        write_jenkinsfile(cfg)
        xml_cfg = generate_jenkins_job_xml(cfg, cfg_path)
        self._set_status("⏳ Ayarlar kaydedildi, Jenkins görevi oluşturuluyor/güncelleniyor...", "#FEF08A")

        def worker():
            client = JenkinsClient(cfg["jenkins_url"], cfg["jenkins_user"], cfg["jenkins_token"])
            ok, msg = client.create_or_update_job(cfg["job_name"], xml_cfg)
            self._set_status(("✅ " if ok else "❌ ") + msg, "#A7F3D0" if ok else "#FECACA")

        threading.Thread(target=worker, daemon=True).start()

    def _trigger_now(self):
        cfg = self._collect_config()
        self._set_status("⏳ Jenkins'te tarama tetikleniyor...", "#FEF08A")

        def worker():
            client = JenkinsClient(cfg["jenkins_url"], cfg["jenkins_user"], cfg["jenkins_token"])
            ok, msg = client.trigger_build(cfg["job_name"])
            self._set_status(("✅ " if ok else "❌ ") + msg, "#A7F3D0" if ok else "#FECACA")

        threading.Thread(target=worker, daemon=True).start()
