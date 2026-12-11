"""
SMTP Email Sender for OmniCheck SecurityCheck Reports.
Sends a clean HTML executive summary with the full interactive HTML report attached.
Uses Python standard library (smtplib + email) - no external dependencies required.
"""

import os
import smtplib
from datetime import datetime
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from email import encoders
from typing import List, Tuple
from config.settings import SecurityFinding, calculate_security_score


SMTP_PRESETS = {
    "Gmail (STARTTLS :587)": ("smtp.gmail.com", 587, True),
    "Outlook / Office 365 (:587)": ("smtp.office365.com", 587, True),
    "Yandex (:465 SSL)": ("smtp.yandex.com", 465, False),
    "Özel SMTP": ("", 587, True),
}


def _parse_recipients(to_emails: str) -> List[str]:
    return [e.strip() for e in to_emails.replace(";", ",").split(",") if e.strip()]


def _send_mime(
    smtp_host: str,
    smtp_port: int,
    use_tls: bool,
    smtp_user: str,
    smtp_password: str,
    recipients: List[str],
    msg: MIMEMultipart,
) -> Tuple[bool, str]:
    if not smtp_host or not smtp_user or not smtp_password:
        return False, "SMTP sunucu, gönderen e-posta ve uygulama şifresi zorunludur."
    if not recipients:
        return False, "En az bir alıcı e-posta adresi girilmelidir."

    try:
        if use_tls:
            with smtplib.SMTP(smtp_host, int(smtp_port), timeout=20) as server:
                server.ehlo()
                server.starttls()
                server.ehlo()
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_user, recipients, msg.as_string())
        else:
            with smtplib.SMTP_SSL(smtp_host, int(smtp_port), timeout=20) as server:
                server.login(smtp_user, smtp_password)
                server.sendmail(smtp_user, recipients, msg.as_string())
        return True, f"E-posta başarıyla gönderildi ({', '.join(recipients)})."
    except Exception as exc:
        return False, f"E-posta gönderme hatası: {exc}"


def send_test_email(
    smtp_host: str,
    smtp_port: int,
    use_tls: bool,
    smtp_user: str,
    smtp_password: str,
    to_emails: str,
) -> Tuple[bool, str]:
    recipients = _parse_recipients(to_emails)
    msg = MIMEMultipart("alternative")
    msg["Subject"] = "OmniCheck SecurityCheck — Test E-Postası"
    msg["From"] = smtp_user
    msg["To"] = ", ".join(recipients)

    now = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
    body_html = f"""
    <html><body style="font-family:Segoe UI,Arial,sans-serif;color:#1E293B;background:#F8FAFC;padding:24px;">
      <div style="max-width:560px;margin:0 auto;background:#FFFFFF;border-radius:12px;padding:24px;border:1px solid #E2E8F0;">
        <h2 style="color:#5477A5;margin-top:0;">🛡️ OmniCheck — E-Posta Testi Başarılı</h2>
        <p>Bu mesaj, <strong>OmniCheck SecurityCheck</strong> zamanlanmış güvenlik raporu gönderim ayarlarınızın doğru çalıştığını onaylar.</p>
        <p style="font-size:12px;color:#64748B;">Tarih: {now}</p>
      </div>
    </body></html>
    """
    msg.attach(MIMEText(body_html, "html", "utf-8"))
    return _send_mime(smtp_host, smtp_port, use_tls, smtp_user, smtp_password, recipients, msg)


def send_security_report_email(
    smtp_host: str,
    smtp_port: int,
    use_tls: bool,
    smtp_user: str,
    smtp_password: str,
    to_emails: str,
    report_path: str,
    findings: List[SecurityFinding],
    host_name: str = "",
    sql_server: str = "",
) -> Tuple[bool, str]:
    recipients = _parse_recipients(to_emails)
    score = calculate_security_score(findings)
    important = [f for f in findings if f.is_important]
    warn_cnt = sum(1 for f in findings if f.severity in ("MEDIUM", "LOW"))
    pass_cnt = sum(1 for f in findings if f.severity == "PASS")
    now = datetime.now().strftime("%d.%m.%Y %H:%M")

    score_color = "#059669" if score >= 80 else ("#D97706" if score >= 55 else "#DC2626")
    target_label = sql_server or host_name or "Sunucu/PC"

    msg = MIMEMultipart("mixed")
    msg["Subject"] = f"[OmniCheck] Güvenlik Raporu ({target_label}) — Skor: {score}/100 | {len(important)} ÖNEMLİ Bulgu"
    msg["From"] = smtp_user
    msg["To"] = ", ".join(recipients)

    imp_rows = ""
    if important:
        for f in important[:10]:
            badge = "#DC2626" if f.severity == "CRITICAL" else "#EA580C"
            imp_rows += (
                f"<li style='margin-bottom:8px;'>"
                f"<span style='background:{badge};color:#fff;padding:2px 7px;border-radius:4px;font-size:11px;font-weight:bold;'>ÖNEMLİ</span> "
                f"<strong>{f.control_id} — {f.title}</strong><br>"
                f"<span style='color:#475569;font-size:13px;'>{f.summary}</span>"
                f"</li>"
            )
        imp_section = f"<h3 style='color:#991B1B;'>🚨 Önemli (Kritik / Yüksek) Bulgular</h3><ul style='padding-left:18px;'>{imp_rows}</ul>"
    else:
        imp_section = "<p style='color:#059669;font-weight:bold;'>✅ Kritik veya Yüksek (ÖNEMLİ) güvenlik bulgusu tespit edilmedi.</p>"

    body_html = f"""
    <html><body style="font-family:Segoe UI,Arial,sans-serif;color:#1E293B;background:#F1F5F9;padding:24px;">
      <div style="max-width:640px;margin:0 auto;background:#FFFFFF;border-radius:12px;padding:26px;border:1px solid #E2E8F0;">
        <h2 style="color:#1E293B;margin-top:0;">🛡️ OmniCheck Otomatik Güvenlik Taraması</h2>
        <p style="color:#64748B;font-size:13px;margin-top:-6px;">Tarama Tarihi: {now} • Makine: {host_name or '-'} • SQL: {sql_server or 'PC Modu'}</p>
        <table style="width:100%;border-collapse:collapse;margin:16px 0;text-align:center;">
          <tr>
            <td style="padding:12px;background:#F8FAFC;border:1px solid #E2E8F0;border-radius:8px;">
              <div style="font-size:11px;color:#64748B;font-weight:bold;">GÜVENLİK SKORU</div>
              <div style="font-size:24px;font-weight:800;color:{score_color};">{score}/100</div>
            </td>
            <td style="padding:12px;background:#FEF2F2;border:1px solid #FECACA;">
              <div style="font-size:11px;color:#991B1B;font-weight:bold;">ÖNEMLİ</div>
              <div style="font-size:24px;font-weight:800;color:#DC2626;">{len(important)}</div>
            </td>
            <td style="padding:12px;background:#FFFBEB;border:1px solid #FDE68A;">
              <div style="font-size:11px;color:#B45309;font-weight:bold;">UYARI</div>
              <div style="font-size:24px;font-weight:800;color:#D97706;">{warn_cnt}</div>
            </td>
            <td style="padding:12px;background:#ECFDF5;border:1px solid #A7F3D0;">
              <div style="font-size:11px;color:#065F46;font-weight:bold;">GÜVENLİ</div>
              <div style="font-size:24px;font-weight:800;color:#059669;">{pass_cnt}</div>
            </td>
          </tr>
        </table>
        {imp_section}
        <p style="font-size:13px;color:#334155;margin-top:18px;">
          Tüm {len(findings)} kontrolün ayrıntılarını, kanıtlarını ve çözüm komutlarını ekteki
          <strong>HTML rapor dosyasını</strong> tarayıcınızda açarak inceleyebilirsiniz.
        </p>
      </div>
    </body></html>
    """
    msg.attach(MIMEText(body_html, "html", "utf-8"))

    if report_path and os.path.isfile(report_path):
        with open(report_path, "rb") as fh:
            part = MIMEBase("text", "html")
            part.set_payload(fh.read())
            encoders.encode_base64(part)
            part.add_header(
                "Content-Disposition",
                f'attachment; filename="{os.path.basename(report_path)}"',
            )
            msg.attach(part)

    return _send_mime(smtp_host, smtp_port, use_tls, smtp_user, smtp_password, recipients, msg)
