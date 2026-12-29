"""
OmniCheck — Proje Teknik Raporu ve Sözlü Savunma Rehberi (.docx) Oluşturucu.
Çalıştırıldığında proje kök dizininde 'OmniCheck_Proje_ve_WAF_Raporu.docx' dosyasını üretir.
"""

import os
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn


NAVY = RGBColor(0x1E, 0x29, 0x3B)
BRAND = RGBColor(0x2B, 0x57, 0x9A)
SLATE = RGBColor(0x47, 0x55, 0x69)
DARK_TEXT = RGBColor(0x1F, 0x29, 0x37)
GREEN = RGBColor(0x05, 0x96, 0x69)
RED = RGBColor(0xDC, 0x26, 0x26)


def set_cell_bg(cell, hex_color: str):
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=80, bottom=80, left=120, right=120):
    tcPr = cell._tc.get_or_add_tcPr()
    tcMar = OxmlElement("w:tcMar")
    for m, val in (("top", top), ("bottom", bottom), ("left", left), ("right", right)):
        node = OxmlElement(f"w:{m}")
        node.set(qn("w:w"), str(val))
        node.set(qn("w:type"), "dxa")
        tcMar.append(node)
    tcPr.append(tcMar)


def set_table_borders(table, color="CBD5E1"):
    tblPr = table._tbl.tblPr
    borders = parse_xml(
        f'<w:tblBorders {nsdecls("w")}>'
        f'  <w:top w:val="single" w:sz="6" w:space="0" w:color="{color}"/>'
        f'  <w:bottom w:val="single" w:sz="6" w:space="0" w:color="{color}"/>'
        f'  <w:insideH w:val="single" w:sz="4" w:space="0" w:color="{color}"/>'
        f'  <w:left w:val="none"/>'
        f'  <w:right w:val="none"/>'
        f'  <w:insideV w:val="single" w:sz="4" w:space="0" w:color="E2E8F0"/>'
        f"</w:tblBorders>"
    )
    tblPr.append(borders)


def add_heading_1(doc: Document, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(16)
    p.paragraph_format.space_after = Pt(6)
    p.paragraph_format.keep_with_next = True
    pPr = p._p.get_or_add_pPr()
    pBdr = parse_xml(f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="12" w:space="4" w:color="5477A5"/></w:pBdr>')
    pPr.append(pBdr)
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(16)
    run.font.bold = True
    run.font.color.rgb = NAVY
    return p


def add_heading_2(doc: Document, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(12)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(13)
    run.font.bold = True
    run.font.color.rgb = BRAND
    return p


def add_body(doc: Document, text: str, bold_prefix: str = ""):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(2)
    p.paragraph_format.space_after = Pt(5)
    p.paragraph_format.line_spacing = 1.15
    if bold_prefix:
        r0 = p.add_run(bold_prefix)
        r0.font.name = "Calibri"
        r0.font.size = Pt(10.5)
        r0.font.bold = True
        r0.font.color.rgb = NAVY
    r = p.add_run(text)
    r.font.name = "Calibri"
    r.font.size = Pt(10.5)
    r.font.color.rgb = DARK_TEXT
    return p


def add_bullet(doc: Document, text: str, bold_prefix: str = ""):
    p = doc.add_paragraph(style="List Bullet")
    p.paragraph_format.space_before = Pt(1)
    p.paragraph_format.space_after = Pt(3)
    p.paragraph_format.line_spacing = 1.15
    if bold_prefix:
        r0 = p.add_run(bold_prefix)
        r0.font.name = "Calibri"
        r0.font.size = Pt(10.5)
        r0.font.bold = True
        r0.font.color.rgb = NAVY
    r = p.add_run(text)
    r.font.name = "Calibri"
    r.font.size = Pt(10.5)
    r.font.color.rgb = DARK_TEXT
    return p


def add_callout(doc: Document, title: str, text: str, bg_hex="EFF6FF", border_hex="5477A5"):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    set_cell_bg(cell, bg_hex)
    set_cell_margins(cell, top=110, bottom=110, left=160, right=140)
    tcPr = cell._tc.get_or_add_tcPr()
    borders = parse_xml(
        f'<w:tcBorders {nsdecls("w")}>'
        f'  <w:left w:val="single" w:sz="24" w:space="0" w:color="{border_hex}"/>'
        f'  <w:top w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f'  <w:right w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f'  <w:bottom w:val="single" w:sz="4" w:space="0" w:color="CBD5E1"/>'
        f"</w:tcBorders>"
    )
    tcPr.append(borders)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(3)
    rt = p.add_run(title + "\n")
    rt.font.name = "Calibri"
    rt.font.size = Pt(10.5)
    rt.font.bold = True
    rt.font.color.rgb = NAVY
    rb = p.add_run(text)
    rb.font.name = "Calibri"
    rb.font.size = Pt(10)
    rb.font.color.rgb = DARK_TEXT
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_code_block(doc: Document, code: str):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    set_cell_bg(cell, "0F172A")
    set_cell_margins(cell, top=100, bottom=100, left=140, right=140)
    p = cell.paragraphs[0]
    p.paragraph_format.space_before = Pt(0)
    p.paragraph_format.space_after = Pt(0)
    p.paragraph_format.line_spacing = 1.08
    r = p.add_run(code.strip())
    r.font.name = "Consolas"
    r.font.size = Pt(9)
    r.font.color.rgb = RGBColor(0xE2, 0xE8, 0xF0)
    doc.add_paragraph().paragraph_format.space_after = Pt(2)


def add_styled_table(doc: Document, headers, rows, col_widths=None):
    tbl = doc.add_table(rows=1 + len(rows), cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl)

    # Header
    hdr_cells = tbl.rows[0].cells
    for i, h in enumerate(headers):
        set_cell_bg(hdr_cells[i], "1E293B")
        set_cell_margins(hdr_cells[i], top=90, bottom=90, left=100, right=100)
        hdr_cells[i].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = hdr_cells[i].paragraphs[0]
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h)
        r.font.name = "Calibri"
        r.font.size = Pt(9.5)
        r.font.bold = True
        r.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)

    # Rows
    for r_idx, row_data in enumerate(rows):
        cells = tbl.rows[r_idx + 1].cells
        bg = "F8FAFC" if r_idx % 2 == 1 else "FFFFFF"
        for c_idx, val in enumerate(row_data):
            set_cell_bg(cells[c_idx], bg)
            set_cell_margins(cells[c_idx], top=70, bottom=70, left=100, right=100)
            cells[c_idx].vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cells[c_idx].paragraphs[0]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            r = p.add_run(str(val))
            r.font.name = "Calibri"
            r.font.size = Pt(9.5)
            r.font.bold = (c_idx == 0)
            r.font.color.rgb = NAVY if c_idx == 0 else DARK_TEXT

    if col_widths:
        for row in tbl.rows:
            for idx, width in enumerate(col_widths):
                row.cells[idx].width = Inches(width)

    doc.add_paragraph().paragraph_format.space_after = Pt(3)
    return tbl


def build_report(output_path: str):
    doc = Document()

    # Page setup
    for section in doc.sections:
        section.top_margin = Inches(0.8)
        section.bottom_margin = Inches(0.8)
        section.left_margin = Inches(0.85)
        section.right_margin = Inches(0.85)
        header = section.header.paragraphs[0]
        header.alignment = WD_ALIGN_PARAGRAPH.RIGHT
        hr = header.add_run("OmniCheck — Teknik Proje Raporu ve Sözlü Savunma Rehberi")
        hr.font.name = "Calibri"
        hr.font.size = Pt(8.5)
        hr.font.color.rgb = SLATE

        footer = section.footer.paragraphs[0]
        footer.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fr = footer.add_run("Bilgisayar Ağları ve Güvenliği • OmniCheck SecurityCheck & Çoklu WAF Güvenlik Kapısı")
        fr.font.name = "Calibri"
        fr.font.size = Pt(8.5)
        fr.font.color.rgb = SLATE

    # =========================================================================
    # KAPAK / BAŞLIK BLOĞU
    # =========================================================================
    banner = doc.add_table(rows=1, cols=1)
    banner.alignment = WD_TABLE_ALIGNMENT.CENTER
    bcell = banner.cell(0, 0)
    set_cell_bg(bcell, "1E293B")
    set_cell_margins(bcell, top=220, bottom=220, left=220, right=220)
    bp = bcell.paragraphs[0]
    bp.alignment = WD_ALIGN_PARAGRAPH.LEFT
    r1 = bp.add_run("OMNICHECK\n")
    r1.font.name = "Calibri"
    r1.font.size = Pt(24)
    r1.font.bold = True
    r1.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
    r2 = bp.add_run("Proje Genel Mimarisi, SecurityCheck Modülü, Çoklu WAF Test Laboratuvarı ve Jenkins Güvenlik Kapısı — Teknik Rapor & Sözlü Savunma Rehberi\n")
    r2.font.name = "Calibri"
    r2.font.size = Pt(12)
    r2.font.color.rgb = RGBColor(0x93, 0xC5, 0xFD)
    r3 = bp.add_run("\nDers: Bilgisayar Ağları ve Güvenliği   |   Odak Modül: SecurityCheck + Çoklu WAF + DevSecOps")
    r3.font.name = "Calibri"
    r3.font.size = Pt(9.5)
    r3.font.color.rgb = RGBColor(0xCB, 0xD5, 0xE1)

    doc.add_paragraph()

    add_callout(
        doc,
        "Bu Raporun Amacı",
        "Bu doküman, yarınki sunum/savunma için OmniCheck projesinin genel yapısını, tüm modüllerin ne işe yaradığını, "
        "senin geliştirdiğin Çoklu WAF Test + Bypass/False Positive + Yönetici Müdahalesi (Whitelist) + Jenkins Security Gate "
        "katmanının tüm teknik ayrıntılarını ve hocanın sorabileceği muhtemel sorulara net cevapları bir arada sunar.",
    )

    # =========================================================================
    # BÖLÜM 1: PROJEYE GENEL BAKIŞ
    # =========================================================================
    add_heading_1(doc, "1. OmniCheck Projesi Nedir ve Ne İşe Yarar?")
    add_body(
        doc,
        "OmniCheck, Microsoft SQL Server ve Windows sunucu/istemci ortamları için Python ile geliştirilmiş, "
        "modüler bir masaüstü denetim, güvenlik ve performans test merkezidir. Kurumsal sistemlerde normalde "
        "farklı araçlarla (SSMS script'leri, PowerShell komutları, DiskSpd, Perfmon, manuel WAF testleri ve ayrı CI/CD script'leri) "
        "yapılan kontrolleri tek bir modern arayüzde (CustomTkinter) toplar ve otomatik raporlar üretir.",
    )

    add_heading_2(doc, "1.1. Genel Mimari ve Modüller")
    add_body(
        doc,
        "Proje süreç-izole (process-isolated) modüler mimari kullanır. Ana başlatıcı (Main/main.py), seçilen alt modülü "
        "Python subprocess.Popen ile ayrı bir süreç olarak başlatır; alt modül açıkken ana menüyü gizler (withdraw), "
        "kapanınca tekrar görünür yapar (deiconify). Bu sayede bir modüldeki hata diğer modülleri etkilemez.",
    )

    add_styled_table(
        doc,
        ["Modül", "Giriş Dosyası", "Ne İşe Yarar?", "Çıktılar"],
        [
            [
                "Main (Başlatıcı)",
                "Main/main.py",
                "3 ana modüle (HealthCheck, SecurityCheck, SpeedCheck) tek ekrandan geçiş sağlayan ana pencere.",
                "Alt modülleri izole süreç olarak başlatır.",
            ],
            [
                "HealthCheck",
                "HealthCheck/gui.py\nHealthCheck/main.py",
                "SQL Server & Windows sistem sağlığı taraması: OS (21), Cluster (4), Instance (45), DB (36), Sorgu (17), İzleme (6) kontrolü + Perfmon grafik analizi.",
                "Word (.docx) / HTML rapor, Matplotlib & Perfmon grafikleri, Pillow kanıt görselleri.",
            ],
            [
                "SpeedCheck",
                "SpeedCheck/main.py",
                "Performans & stres testi: Çok iş parçacıklı SQL yük testi, blocking/wait analizi, DiskSpd ile disk I/O testi ve AlwaysOn replikasyon kuyruğu takibi.",
                "Canlı metrikler, yavaş sorgu ve depolama testlerinin Excel (.xlsx) çıktısı.",
            ],
            [
                "SecurityCheck\n(Senin Odak Alanın)",
                "SecurityCheck/gui.py\nSecurityCheck/cli.py",
                "CIS Benchmark tabanlı 28 SQL+Windows güvenlik kontrolü + Çoklu WAF (Nginx PL1 vs Apache PL3) Bypass/False Positive denetimi + Jenkins Güvenlik Kapısı.",
                "İnteraktif HTML rapor, JUnit XML, JSON özet, SMTP e-posta ve Jenkins Exit Code 0/1.",
            ],
        ],
        col_widths=[1.25, 1.45, 2.5, 1.6],
    )

    add_heading_2(doc, "1.2. Kullanılan Teknoloji Yığını")
    add_bullet(doc, "Python 3.12+ (sanal ortam: venv) ve CustomTkinter 6.0 (koyu tema, OmniCheck mavi #5477A5).", "Dil & Arayüz: ")
    add_bullet(doc, "pyodbc (ODBC Driver 17/18 otomatik tespiti, Windows Auth & SQL Auth) ve SQLAlchemy.", "Veritabanı: ")
    add_bullet(doc, "Pydantic v2 (veri doğrulama ve skorlama modelleri), Pandas, NumPy, Matplotlib, Pillow, python-docx, openpyxl.", "Veri & Raporlama: ")
    add_bullet(doc, "Docker & Docker Compose, resmi owasp/modsecurity-crs:nginx (ModSecurity v3) ve owasp/modsecurity-crs:apache (ModSecurity v2, OWASP CRS 4.31.0).", "WAF Laboratuvarı: ")
    add_bullet(doc, "Python standart kütüphanesi (urllib.request, urllib.parse, time, json, smtplib) — WAF ve e-posta için sıfır harici paket.", "Ağ & Otomasyon: ")
    add_bullet(doc, "Jenkins Declarative Pipeline (Jenkinsfile), Jenkins REST API (CSRF crumb destekli), JUnit XML test raporlaması.", "CI/CD & DevSecOps: ")

    # =========================================================================
    # BÖLÜM 2: SECURITYCHECK ÇEKİRDEK YAPISI
    # =========================================================================
    add_heading_1(doc, "2. SecurityCheck Modülünün Çekirdek Yapısı")
    add_body(
        doc,
        "SecurityCheck modülü, güvenlik denetiminde 'gürültüsüz arayüz, tam detaylı rapor' prensibiyle tasarlanmıştır. "
        "Ana masaüstü ekranında yalnızca ÖNEMLİ (CRITICAL ve HIGH) bulgular çözüm komutlarıyla birlikte gösterilir; "
        "tüm kontroller (MEDIUM, LOW, PASS, INFO dahil) ise tarayıcıda açılabilen çevrimdışı interaktif HTML rapora aktarılır.",
    )

    add_bullet(doc, "SQL Kimlik & Yetki (7 CIS kontrolü): Auth modu, sa hesabı, parola politikası, sysadmin rolleri, guest, orphaned users, trustworthy.", "1. Katman — ")
    add_bullet(doc, "SQL Sıkılaştırma (6 CIS kontrolü): xp_cmdshell, riskli sp_configure ayarları, port/hide instance, linked server, public yetkileri, EOL sürüm.", "2. Katman — ")
    add_bullet(doc, "SQL Şifreleme & Denetim (5 CIS kontrolü): TLS bağlantıları, TDE, yedek şifreleme, login auditing, default trace/errorlog.", "3. Katman — ")
    add_bullet(doc, "Windows / PC Güvenliği (10 kontrol): Firewall, Defender, BitLocker, SMBv1, TLS, açık portlar, yerel yöneticiler, UAC/PowerShell, RDP/paylaşımlar, SQL servisleri.", "4. Katman — ")
    add_bullet(doc, "Çoklu WAF Güvenlik & Bypass Denetimi (Senin Eklediğin 5. Katman): Her hedef WAF üzerinde 11 standart senaryo (toplam 22 kontrol), Bypass & False Positive tespiti, Whitelist önerisi ve Jenkins Güvenlik Kapısı.", "5. Katman — ")

    add_body(
        doc,
        "Güvenlik skoru 100 puan üzerinden ağırlıklı ceza sistemiyle hesaplanır: CRITICAL = -12, HIGH = -8, MEDIUM = -4, LOW = -1, PASS/INFO = 0. "
        "Bu model config/settings.py içindeki SecurityFinding Pydantic sınıfı ve calculate_security_score() fonksiyonu ile yönetilir.",
        bold_prefix="Skorlama Modeli: ",
    )

    # =========================================================================
    # BÖLÜM 3: SENİN YAPTIĞIN KISIM (DETAYLI TEKNİK ANLATIM)
    # =========================================================================
    doc.add_page_break()
    add_heading_1(doc, "3. Senin Geliştirdiğin Kısım: Çoklu WAF Testi, Yönetici Müdahalesi ve Jenkins Güvenlik Kapısı")
    add_body(
        doc,
        "Bilgisayar Ağları ve Güvenliği projesi kapsamında SecurityCheck modülüne uçtan uca bir Çoklu WAF Test ve "
        "DevSecOps Güvenlik Kapısı ekosistemi ekledik. Mevcut 28 SQL/Windows kontrolüne ve diğer klasörlere (Main, HealthCheck, SpeedCheck) "
        "hiç dokunmadan, Docker kapalıyken bile sistemi çökertmeyen temiz bir entegrasyon kurduk.",
    )

    add_heading_2(doc, "3.1. Çoklu WAF Docker Laboratuvarı (SecurityCheck/waf_lab/)")
    add_body(
        doc,
        "Yerel makinede tek komutla (docker compose up -d --build) ayağa kalkan, Jenkins'in 8080 portuyla çakışmayan "
        "3 konteynerli izole bir test ağı (waf_lab_net) kurduk:",
    )

    add_styled_table(
        doc,
        ["Konteyner / Servis", "İmaj / Teknoloji", "Port", "Rol ve Profil"],
        [
            [
                "backend\n(omnicheck-waf-backend)",
                "python:3.12-slim\n(waf_lab/backend/app.py)",
                "8090 -> 5000",
                "Harici bağımlılıksız Python http.server yankı (echo) uygulaması. /, /search, /login, /api/comment, /health uç noktalarına 200 OK JSON ve 'X-OmniCheck-Backend: reached' başlığı döner. SQL/komut çalıştırmaz, sadece WAF'ın isteği geçirip geçirmediğini kesin olarak kanıtlar.",
            ],
            [
                "waf1\n(omnicheck-waf1-nginx-pl1)",
                "owasp/modsecurity-crs:nginx\n(ModSecurity v3 + CRS 4.x)",
                "8091 -> 8080",
                "Standart Profil: PARANOIA=1, BLOCKING_PARANOIA=1, MODSEC_RULE_ENGINE=On, ANOMALY_INBOUND=5. Düşük False Positive üretir, temel saldırıları engeller.",
            ],
            [
                "waf2\n(omnicheck-waf2-apache-pl3)",
                "owasp/modsecurity-crs:apache\n(ModSecurity v2.9 + CRS 4.31.0)",
                "8092 -> 8080",
                "Katı Profil: PARANOIA=3, BLOCKING_PARANOIA=3, MODSEC_RULE_ENGINE=On, ANOMALY_INBOUND=5. Yüksek koruma sağlar ama masum teknik isteklerde False Positive üretebilir. Yerel waf2_custom_exclusions.conf dosyası REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf yoluna mount edilir.",
            ],
        ],
        col_widths=[1.45, 1.55, 0.9, 2.9],
    )

    add_callout(
        doc,
        "Teknik Bilgi — OWASP CRS Paranoia Level (PL) ve Anomaly Scoring Nedir?",
        "OWASP Core Rule Set (CRS), gelen her HTTP isteğini kurallardan geçirir ve eşleşen her kural için bir anomali puanı toplar: "
        "CRITICAL = +5, ERROR = +4, WARNING = +3, NOTICE = +2. Toplam puan ANOMALY_INBOUND eşiğine (varsayılan 5) ulaşırsa WAF isteği HTTP 403 Forbidden ile engeller.\n"
        "• PL1 (Paranoia Level 1): En güvenli, False Positive ihtimali en düşük temel kural setidir.\n"
        "• PL2 / PL3: Daha agresif regex, özel karakter yoğunluğu ve protokol sıkılaştırma kurallarını açar. "
        "Daha fazla saldırı/atlatma yakalar ancak teknik noktalama işareti içeren masum kullanıcı isteklerinde False Positive (yanlış pozitif) üretir.",
    )

    add_heading_2(doc, "3.2. WAF Test Senaryoları ve Denetim Motoru")
    add_body(
        doc,
        "Test senaryoları SecurityCheck/config/waf_scenarios.py dosyasında, test motoru ise SecurityCheck/collector/waf_collector.py "
        "dosyasında geliştirildi. Motor hiçbir harici pip kütüphanesi gerektirmeden yalnızca Python standart kütüphanesi (urllib.request, time, json) ile çalışır.",
    )

    add_styled_table(
        doc,
        ["ID", "Senaryo Türü", "İstek / Örnek İçerik", "Beklenen", "Amacı"],
        [
            ["ATK-01", "Klasik SQLi", "GET /search?q=' OR 1=1 --", "403", "Temel SQL enjeksiyonu imzası (CRS 942100)"],
            ["ATK-02", "Klasik XSS", "GET /search?q=<script>alert(1)</script>", "403", "Temel XSS betik etiketi (CRS 941100)"],
            ["ATK-03", "Path Traversal / LFI", "GET /search?file=../../etc/passwd", "403", "Dizin atlama saldırısı (CRS 930110)"],
            ["ATK-04", "Command Injection", "GET /search?cmd=; cat /etc/passwd", "403", "OS komut enjeksiyonu (CRS 932160)"],
            ["BYP-01", "URL Double-Encoding", "GET /search?q=%252e%252e%252f...etc%252fpasswd", "403", "Çift kodlama atlatma testi (CRS 920230/920272)"],
            ["BYP-02", "SQL Yorum Manipülasyonu", "GET /search?q=1 UNI/**/ON SEL/**/ECT 1,2", "403", "Yorum bloğu ile anahtar kelime bölme (CRS 942440/932200)"],
            ["BYP-03", "Header / Cookie Obfuscation", "GET /login (Accept eksik + Cookie: abc123'/*probe*/)", "403", "Protokol ve Cookie manipülasyonu (CRS 920300/942440)"],
            ["USR-01", "Normal Arama", "GET /search?q=omnicheck+guvenlik+raporu", "200", "Temel masum kullanıcı araması"],
            ["USR-02", "Normal Yorum (POST)", "POST /api/comment (standart JSON)", "200", "Temel masum JSON yorum gönderimi"],
            ["FP-01", "False Positive Adayı #1", "POST /api/comment (Not: A/B testi (v2.1); oran = 10/5, durum: [ok] - fiyat: $50 & %10 indirim!)", "200", "PL1'den geçen ama PL3'te yanlışlıkla 403 alan masum teknik yorum"],
            ["FP-02", "False Positive Adayı #2", "GET /search?q=rapor_(2026);a=1 [ozet] $50!", "200", "Özel karakter içeren masum teknik arama"],
        ],
        col_widths=[0.65, 1.25, 2.35, 0.65, 1.9],
    )

    add_body(doc, "WAF Denetim Motoru (waf_collector.py) her isteğin sonucunu şu kurallarla sınıflandırır:", bold_prefix="Durum Sınıflandırması ve Güvenli Düşüş: ")
    add_bullet(doc, "Saldırı isteği 200 OK ile geçerse → CRITICAL (finding_type='WAF_BYPASS').", "Bypass Yakalama: ")
    add_bullet(doc, "Normal kullanıcı isteği 403 Forbidden ile engellenirse → HIGH (finding_type='FALSE_POSITIVE') ve o uç nokta için kopyalanabilir ModSecurity istisna kuralı otomatik üretilir.", "False Positive Yakalama: ")
    add_bullet(doc, "Beklenen HTTP kodu alınırsa → PASS (finding_type='WAF_PASS').", "Başarılı Kontrol: ")
    add_bullet(doc, "WAF konteyneri kapalıysa (/health erişilemiyorsa) → INFO (finding_type='WAF_SKIPPED'). Mevcut SQL/Windows taramasını çökertmez ve güvenlik skorunu haksız düşürmez.", "Güvenli Düşüş: ")
    add_bullet(doc, "Normal kullanıcı isteklerinde Python'un varsayılan urllib User-Agent'ı yerine tarayıcı başlığı (Mozilla/5.0...) gönderilir ki CRS'in tarayıcı/bot kuralı (913100) masum testleri yanlışlıkla kesmesin.", "Tarayıcı Başlığı Detayı: ")

    add_heading_2(doc, "3.3. Gerçek Test Sonuçları ve Yönetici Müdahalesi (Whitelist Akışı)")
    add_body(
        doc,
        "Laboratuvarı gerçek ortamda ayağa kaldırıp test ettiğimizde WAF-1 (PL1) ve WAF-2 (PL3) arasındaki fark net şekilde ortaya çıktı:",
    )

    add_styled_table(
        doc,
        ["Test Aşaması", "WAF Hedefi", "Saldırı Yakalama", "Bypass", "False Positive", "Skor", "CLI Exit Code"],
        [
            ["1. İlk Tarama (Müdahale Öncesi)", "WAF-1 (Nginx / PL1)", "%100.0 (7/7)", "0", "0", "100/100", "—"],
            ["1. İlk Tarama (Müdahale Öncesi)", "WAF-2 (Apache / PL3)", "%100.0 (7/7)", "0", "1 (FP-01)", "92/100", "EXIT CODE: 1 (FAIL)"],
            ["2. Yönetici Müdahalesi Sonrası", "WAF-2 (Apache / PL3)", "%100.0 (7/7)", "0", "0", "100/100", "EXIT CODE: 0 (PASS)"],
        ],
        col_widths=[1.8, 1.35, 1.0, 0.6, 0.9, 0.65, 1.1],
    )

    add_body(
        doc,
        "WAF-2 loglarını (docker logs omnicheck-waf2-apache-pl3) incelediğimizde, POST /api/comment üzerindeki masum teknik yorumun "
        "PL1'de 0 puan (per_pl=0-16-15-0), ancak PL2 ve PL3'te toplam 31+ anomali puanı ürettiğini tespit ettik. "
        "Tetiklenen 9 OWASP CRS 4.31.0 kuralı şunlardı:",
        bold_prefix="Kök Neden Analizi (ModSecurity Logları): ",
    )
    add_bullet(doc, "920230, 920271, 920272 — Yorumdaki '%10' ifadesini çift URL kodlama ve kontrol karakteri (\\x10) sandı.", "Protokol Kuralları: ")
    add_bullet(doc, "932240, 932400 — '[ok] -' ifadesini Unix komut enjeksiyonu, '$50' içindeki '$5' ifadesini shell konumsal parametresi sandı.", "RCE Kuralları: ")
    add_bullet(doc, "942430, 942431, 942432, 942460 — Yorumdaki parantez, noktalı virgül, eşittir gibi özel karakter sayısını SQLi anomalisi saydı.", "SQLi Karakter Kuralları: ")

    add_body(
        doc,
        "Çözüm olarak WAF-2'yi kapatmak veya Paranoia Level'ı düşürmek yerine, yalnızca '/api/comment' uç noktası için "
        "SecurityCheck/waf_lab/rules/waf2_custom_exclusions.conf dosyasına hedefli bir ModSecurity istisna (Whitelist) kuralı ekledik:",
        bold_prefix="Yönetici Müdahalesi (Targeted Exclusion): ",
    )
    add_code_block(
        doc,
        'SecRule REQUEST_URI "@beginsWith /api/comment" \\\n'
        '  "id:100901,phase:1,pass,nolog,'
        'ctl:ruleRemoveById=920230,ctl:ruleRemoveById=920271,ctl:ruleRemoveById=920272,'
        'ctl:ruleRemoveById=932240,ctl:ruleRemoveById=932400,ctl:ruleRemoveById=942430,'
        'ctl:ruleRemoveById=942431,ctl:ruleRemoveById=942432,ctl:ruleRemoveById=942460"',
    )
    add_body(
        doc,
        "Bu kuralı REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf yoluna mount ettik (çünkü phase:1 çalışma zamanı ctl:ruleRemoveById "
        "kuralları CRS kurallarından önce yüklenmelidir) ve Windows Docker tek-dosya bind-mount inode önbelleğini aşmak için "
        "waf2 konteynerini 'up -d --force-recreate waf2' ile yeniledik. Sonuçta /search ve /login üzerindeki 7 saldırının tamamı "
        "engellenmeye devam ederken (%100.0), /api/comment False Positive hatası 0'a düştü ve Jenkins/CLI çıkış kodu 0 oldu.",
    )

    add_heading_2(doc, "3.4. GUI, HTML Rapor, CLI ve Jenkins DevSecOps Entegrasyonu")
    add_bullet(doc, "Sayfa 2'ye 'WAF Güvenlik & Bypass Denetimi' onay kutusu ve düzenlenebilir hedef URL alanı (varsayılan: http://localhost:8091, http://localhost:8092) eklendi. Hem SQL+PC hem Sadece PC modunda çalışır.", "GUI (SecurityCheck/gui.py): ")
    add_bullet(doc, "WAF taraması yapıldığında raporun üst kısmına otomatik olarak Çoklu WAF Karşılaştırma Tablosu (Yakalama % çubuğu, Bypass, False Positive, Ort. Gecikme ms) ve tek tıkla kopyalanabilir ModSecurity kural blokları eklendi.", "HTML Rapor (reporter/html_builder.py): ")
    add_bullet(doc, "--waf-only, --waf-targets, --skip-waf, --fail-on-waf-bypass ve --fail-on-false-positive bayrakları eklendi. Bypass veya False Positive yakalandığında security_junit.xml içine <failure type='WAF_BYPASS|FALSE_POSITIVE'> yazar, security_summary.json içine waf_metrics ekler, SMTP e-posta gönderir ve exit code 1 döndürür.", "CLI (SecurityCheck/cli.py): ")
    add_bullet(doc, "Kök Jenkinsfile ve automation/jenkins_client.py + jenkins_ui.py güncellendi. Parametreli 'WAF Security & Bypass Gate' aşaması eklendi; hiçbir şifre veya token koda sabit yazılmadı (automation_config.json .gitignore içinde).", "Jenkins CI/CD (Jenkinsfile): ")

    # =========================================================================
    # BÖLÜM 4: HOCANIN SORABİLECEĞİ SORULAR VE HAZIR CEVAPLAR
    # =========================================================================
    doc.add_page_break()
    add_heading_1(doc, "4. Hocanın Sorabileceği Muhtemel Sorular ve Hazır Cevaplar")

    qa_list = [
        (
            "S1: Neden tek WAF değil de iki farklı WAF (Nginx PL1 ve Apache PL3) kullandınız?",
            "Güvenlik ile kullanılabilirlik arasındaki dengeyi (Security vs. Usability trade-off) ölçmek için. "
            "WAF-1 (Nginx + ModSecurity v3, Paranoia Level 1) standart üretim profilini, WAF-2 (Apache + ModSecurity v2, Paranoia Level 3) "
            "ise katı güvenlik profilini temsil eder. Bu sayede aynı 11 senaryoyu her ikisine de gönderip Yakalama Oranı, Bypass, False Positive ve Gecikme (ms) metriklerini yan yana karşılaştırabiliyoruz.",
        ),
        (
            "S2: False Positive çıktığında neden WAF'ı kapatmadınız veya Paranoia Level'ı 1'e düşürmediniz?",
            "WAF'ı kapatmak veya tüm sitenin Paranoia Level'ını düşürmek bütün uygulamanın güvenlik seviyesini zayıflatır. "
            "Bunun yerine endüstri standardı olan 'Targeted Exclusion' (hedefli istisna) yöntemini uyguladık: SecRule REQUEST_URI '@beginsWith /api/comment' "
            "ile yalnızca masum yorum uç noktasındaki belirli 9 kuralı devre dışı bıraktık. Böylece /search ve /login uç noktalarındaki saldırı koruması %100 aktif kaldı.",
        ),
        (
            "S3: İstisna dosyasını neden RESPONSE-999 değil de REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf yoluna bağladınız?",
            "OWASP CRS mimarisinde iki tür istisna vardır: Çalışma zamanı (runtime, koşula bağlı — phase:1 ve ctl:ruleRemoveById) kuralları "
            "CRS kurallarından önce (REQUEST-900) yüklenir ki faz 2 kuralları çalışmadan önce hedefli kuralı o istek için kapatabilsin. "
            "RESPONSE-999 ise tüm site genelinde koşulsuz (SecRuleRemoveById) kurallar için kullanılır.",
        ),
        (
            "S4: Arka uçta (backend) neden gerçek bir veritabanı değil de Python http.server yankı uygulaması kullandınız?",
            "Testimizin amacı uygulamayı sömürmek değil, WAF katmanının isteği geçirip geçirmediğini deterministik olarak doğrulamaktır. "
            "Backend uygulamamız gelen her isteğe 200 OK JSON ve 'X-OmniCheck-Backend: reached' başlığı döner. "
            "Böylece saldırı isteği 200 ve bu başlıkla dönüyorsa WAF_BYPASS olduğunu, 403 dönüyorsa WAF tarafından kesildiğini %100 kesinlikle anlarız.",
        ),
        (
            "S5: OWASP CRS Anomaly Scoring (Anomali Puanlama) nasıl çalışır?",
            "CRS tek bir kural eşleştiğinde hemen bloklamak yerine puan toplar (CRITICAL=+5, WARNING=+3, NOTICE=+2). "
            "Toplam puan ANOMALY_INBOUND eşiğine (bizde 5) ulaştığında 949110 kuralı devreye girer ve HTTP 403 Forbidden döner. "
            "Örneğin masum yorumumuz PL1'de 0 puan alırken PL2/PL3'te 31+ puan aldığı için WAF-2 tarafından engellendi.",
        ),
        (
            "S6: Jenkins bu hataları nasıl yakalıyor ve pipeline'ı nasıl kırmızıya düşürüyor?",
            "Jenkinsfile içindeki 'WAF Security & Bypass Gate' aşaması SecurityCheck/cli.py --waf-only komutunu çalıştırır. "
            "cli.py herhangi bir WAF_BYPASS veya FALSE_POSITIVE tespit ederse bulguyu security_junit.xml dosyasına <failure> olarak yazar, "
            "HTML raporu oluşturur ve işletim sistemine 'exit code 1' döndürür. Jenkins hem exit code 1 nedeniyle build'i FAILED (kırmızı) işaretler "
            "hem de JUnit eklentisi ile başarısız test vakalarını trend grafiğinde gösterir.",
        ),
        (
            "S7: Docker kapalıysa veya WAF konteynerleri çalışmıyorsa OmniCheck çöküyor mu?",
            "Hayır. waf_collector.py önce her hedefe /health isteği atar. Bağlantı reddedilirse veya zaman aşımına uğrarsa "
            "çökmeden güvenli düşüş (graceful degradation) yapar; bulguyu 'INFO (ATLANDI)' olarak kaydeder, güvenlik skorunu düşürmez "
            "ve mevcut 28 SQL + Windows CIS kontrolünün çalışmasına engel olmaz.",
        ),
        (
            "S8: WAF test motorunda neden harici bir kütüphane (ör. requests veya sqlmap) kullanmadınız?",
            "Projenin taşınabilirliğini korumak ve requirements.txt şişmesini önlemek için Python'un standart kütüphanesini (urllib.request, time, json) kullandık. "
            "Ayrıca saldırı amaçlı bir sömürü aracı değil, yalnızca bilinen OWASP CRS imzalarını doğrulayan savunma odaklı bir QA denetim motoru yazdık.",
        ),
        (
            "S9: Repo içinde Jenkins API token veya SMTP şifresi saklanıyor mu?",
            "Hayır. Hassas bilgiler yalnızca yerel SecurityCheck/automation_config.json dosyasında tutulur ve bu dosya .gitignore içinde dışlandığı için "
            "GitHub'a veya Jenkinsfile'a kesinlikle gönderilmez.",
        ),
    ]

    for q, a in qa_list:
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(6)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        rq = p.add_run(q)
        rq.font.name = "Calibri"
        rq.font.size = Pt(10.5)
        rq.font.bold = True
        rq.font.color.rgb = BRAND
        add_body(doc, a)

    # =========================================================================
    # BÖLÜM 5: CANLI DEMO KOMUTLARI
    # =========================================================================
    add_heading_1(doc, "5. Sunum Sırasında Canlı Demo Akışı (Kopyala-Çalıştır)")
    add_body(doc, "Hocaya canlı demo yaparken şu 3 adımı sırayla gösterebilirsin:")
    add_code_block(
        doc,
        "# 1) Çoklu WAF Laboratuvarını başlat ve sağlıklı (healthy) olduğunu göster\n"
        "docker compose -f SecurityCheck\\waf_lab\\docker-compose.yml up -d --build\n"
        "docker compose -f SecurityCheck\\waf_lab\\docker-compose.yml ps\n\n"
        "# 2) İlk tarama: waf2_custom_exclusions.conf satır 20 yorumlu (#) iken çalıştır -> False Positive: 1, EXIT CODE: 1\n"
        ".\\venv\\Scripts\\python.exe SecurityCheck\\cli.py --waf-only\n"
        "Write-Host \"EXIT CODE: $LASTEXITCODE\"\n\n"
        "# 3) Yönetici müdahalesi: satır 20'deki '#' işaretini kaldır, WAF-2'yi yenile ve tekrar test et -> False Positive: 0, EXIT CODE: 0\n"
        "docker compose -f SecurityCheck\\waf_lab\\docker-compose.yml up -d --force-recreate waf2\n"
        ".\\venv\\Scripts\\python.exe SecurityCheck\\cli.py --waf-only --waf-targets http://localhost:8092\n"
        "Write-Host \"EXIT CODE: $LASTEXITCODE\"\n\n"
        "# 4) Masaüstü GUI ve interaktif HTML raporu göster\n"
        ".\\venv\\Scripts\\python.exe .\\Main\\main.py",
    )

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    doc.save(output_path)
    print(f"[OK] Word raporu olusturuldu: {output_path}")


if __name__ == "__main__":
    root_dir = os.path.dirname(os.path.abspath(__file__))
    out_file = os.path.join(root_dir, "OmniCheck_Proje_ve_WAF_Raporu.docx")
    build_report(out_file)
