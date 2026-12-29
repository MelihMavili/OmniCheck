"""
OmniCheck — Çoklu WAF (ModSecurity v2/v3 + OWASP Coraza) ve NetCheck
Teknik Sunum Raporu (.docx) Oluşturucu.
Çalıştırıldığında proje kök dizininde 'OmniCheck_WAF_ve_NetCheck_Sunum_Raporu.docx' dosyasını üretir.
"""

import os
from datetime import datetime
from docx import Document
from docx.enum.table import WD_ALIGN_VERTICAL, WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement, parse_xml
from docx.oxml.ns import nsdecls, qn
from docx.shared import Inches, Pt, RGBColor


NAVY = RGBColor(0x1E, 0x29, 0x3B)
BRAND = RGBColor(0x2B, 0x57, 0x9A)
TEAL = RGBColor(0x0F, 0x76, 0x6E)
SLATE = RGBColor(0x47, 0x55, 0x69)
DARK_TEXT = RGBColor(0x1F, 0x29, 0x37)
WHITE = RGBColor(0xFF, 0xFF, 0xFF)
CODE_FG = RGBColor(0xE2, 0xE8, 0xF0)


def set_cell_bg(cell, hex_color: str):
    shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{hex_color}"/>')
    cell._tc.get_or_add_tcPr().append(shading)


def set_cell_margins(cell, top=90, bottom=90, left=130, right=130):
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
    pBdr = parse_xml(
        f'<w:pBdr {nsdecls("w")}><w:bottom w:val="single" w:sz="12" w:space="4" w:color="5477A5"/></w:pBdr>'
    )
    pPr.append(pBdr)
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(15.5)
    run.font.bold = True
    run.font.color.rgb = NAVY
    return p


def add_heading_2(doc: Document, text: str):
    p = doc.add_paragraph()
    p.paragraph_format.space_before = Pt(11)
    p.paragraph_format.space_after = Pt(4)
    p.paragraph_format.keep_with_next = True
    run = p.add_run(text)
    run.font.name = "Calibri"
    run.font.size = Pt(12.5)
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
    r_title = p.add_run(title)
    r_title.font.name = "Calibri"
    r_title.font.size = Pt(10.5)
    r_title.font.bold = True
    r_title.font.color.rgb = NAVY

    p2 = cell.add_paragraph()
    p2.paragraph_format.space_before = Pt(0)
    p2.paragraph_format.space_after = Pt(0)
    p2.paragraph_format.line_spacing = 1.15
    r_body = p2.add_run(text)
    r_body.font.name = "Calibri"
    r_body.font.size = Pt(10)
    r_body.font.color.rgb = DARK_TEXT

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)


def add_code_box(doc: Document, title: str, code: str):
    tbl = doc.add_table(rows=1, cols=1)
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = tbl.cell(0, 0)
    set_cell_bg(cell, "0F172A")
    set_cell_margins(cell, top=100, bottom=100, left=140, right=140)
    p_t = cell.paragraphs[0]
    p_t.paragraph_format.space_before = Pt(0)
    p_t.paragraph_format.space_after = Pt(4)
    rt = p_t.add_run(title)
    rt.font.name = "Calibri"
    rt.font.size = Pt(9.5)
    rt.font.bold = True
    rt.font.color.rgb = RGBColor(0x93, 0xC5, 0xFD)

    p_c = cell.add_paragraph()
    p_c.paragraph_format.space_before = Pt(0)
    p_c.paragraph_format.space_after = Pt(0)
    p_c.paragraph_format.line_spacing = 1.1
    rc = p_c.add_run(code)
    rc.font.name = "Consolas"
    rc.font.size = Pt(8.5)
    rc.font.color.rgb = CODE_FG

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)


def add_styled_table(doc: Document, headers, rows, col_widths=None, header_bg="1E293B"):
    tbl = doc.add_table(rows=len(rows) + 1, cols=len(headers))
    tbl.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(tbl)

    # Header row
    for j, h in enumerate(headers):
        cell = tbl.cell(0, j)
        set_cell_bg(cell, header_bg)
        set_cell_margins(cell, top=90, bottom=90, left=100, right=100)
        cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(0)
        p.paragraph_format.space_after = Pt(0)
        r = p.add_run(h)
        r.font.name = "Calibri"
        r.font.size = Pt(9.5)
        r.font.bold = True
        r.font.color.rgb = WHITE

    # Data rows
    for i, row in enumerate(rows):
        bg = "F8FAFC" if i % 2 == 1 else "FFFFFF"
        for j, val in enumerate(row):
            cell = tbl.cell(i + 1, j)
            set_cell_bg(cell, bg)
            set_cell_margins(cell, top=75, bottom=75, left=100, right=100)
            cell.vertical_alignment = WD_ALIGN_VERTICAL.CENTER
            p = cell.paragraphs[0]
            p.paragraph_format.space_before = Pt(0)
            p.paragraph_format.space_after = Pt(0)
            p.paragraph_format.line_spacing = 1.1
            r = p.add_run(str(val))
            r.font.name = "Calibri"
            r.font.size = Pt(9.5)
            if j == 0:
                r.font.bold = True
                r.font.color.rgb = NAVY
            else:
                r.font.color.rgb = DARK_TEXT

    if col_widths:
        for row_obj in tbl.rows:
            for idx, w in enumerate(col_widths):
                row_obj.cells[idx].width = Inches(w)

    spacer = doc.add_paragraph()
    spacer.paragraph_format.space_before = Pt(0)
    spacer.paragraph_format.space_after = Pt(4)
    return tbl


def build_report(out_path: str):
    doc = Document()

    # Page margins
    for sec in doc.sections:
        sec.top_margin = Inches(0.75)
        sec.bottom_margin = Inches(0.75)
        sec.left_margin = Inches(0.75)
        sec.right_margin = Inches(0.75)

        # Footer
        footer = sec.footer
        fp = footer.paragraphs[0]
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        fr = fp.add_run("OmniCheck — Çoklu WAF & NetCheck Teknik Sunum Raporu  |  Bilgisayar Ağları ve Güvenliği")
        fr.font.name = "Calibri"
        fr.font.size = Pt(8.5)
        fr.font.color.rgb = SLATE

    # =========================================================================
    # COVER / HERO BANNER
    # =========================================================================
    hero = doc.add_table(rows=1, cols=1)
    hero.alignment = WD_TABLE_ALIGNMENT.CENTER
    hcell = hero.cell(0, 0)
    set_cell_bg(hcell, "1E293B")
    set_cell_margins(hcell, top=260, bottom=260, left=240, right=240)

    p1 = hcell.paragraphs[0]
    p1.paragraph_format.space_after = Pt(6)
    r1 = p1.add_run("OMNICHECK GÜVENLİK VE AĞ DENETİM PLATFORMU")
    r1.font.name = "Calibri"
    r1.font.size = Pt(11)
    r1.font.bold = True
    r1.font.color.rgb = RGBColor(0x93, 0xC5, 0xFD)

    p2 = hcell.add_paragraph()
    p2.paragraph_format.space_after = Pt(8)
    r2 = p2.add_run("Çoklu WAF Laboratuvarı (ModSecurity & OWASP Coraza)\nve NetCheck Ağ Güvenliği Teknik Sunum Raporu")
    r2.font.name = "Calibri"
    r2.font.size = Pt(21)
    r2.font.bold = True
    r2.font.color.rgb = WHITE

    p3 = hcell.add_paragraph()
    p3.paragraph_format.space_after = Pt(0)
    r3 = p3.add_run(
        f"Bilgisayar Ağları ve Güvenliği Dersi Sunum Raporu  •  Tarih: {datetime.now().strftime('%d.%m.%Y')}\n"
        "Kapsam: 3'lü Çoklu WAF (PL1 / PL2 / PL3), Yönetici Whitelist Müdahalesi, L2/L3/L4 Ağ Keşfi, Drift & ARP Spoofing, Canary Port ve Jenkins Security Gate"
    )
    r3.font.name = "Calibri"
    r3.font.size = Pt(10)
    r3.font.color.rgb = RGBColor(0xCB, 0xD5, 0xE1)

    doc.add_paragraph().paragraph_format.space_after = Pt(4)

    # =========================================================================
    # 1. GENEL MİMARİ VE PROJEDEKİ YERİ
    # =========================================================================
    add_heading_1(doc, "1. Proje Özeti ve 4 Modüllü OmniCheck Mimarisi")
    add_body(
        doc,
        "OmniCheck, Microsoft SQL Server, Windows işletim sistemi, Web Uygulama Güvenlik Duvarları (WAF) ve "
        "yerel ağ katmanını (L2/L3/L4) tek masaüstü merkezinden denetleyen, Python 3 ve CustomTkinter tabanlı "
        "4 modüllü bir denetim ve DevSecOps yazılım paketidir. Ana başlatıcı (Main/main.py) simetrik 2x2 kart "
        "düzeniyle her modülü izole alt süreç olarak başlatır:",
    )
    add_bullet(doc, "SQL Server ve işletim sistemi performans, yapılandırma ve Perfmon sağlık taraması.", "HealthCheck: ")
    add_bullet(doc, "SQL Server stres testi, disk I/O (DiskSpd) ve AlwaysOn replikasyon gecikme ölçümü.", "SpeedCheck: ")
    add_bullet(
        doc,
        "28 CIS SQL/Windows güvenlik kontrolü, Docker tabanlı 3'lü Çoklu WAF Test & Yönetici Müdahalesi "
        "(Whitelist) motoru, çevrimdışı HTML rapor ve Jenkins/SMTP otomasyonu.",
        "SecurityCheck: ",
    )
    add_bullet(
        doc,
        "Yerel ağ (L2/L3/L4) cihaz keşfi, paralel port/banner analizi, TLS/sertifika denetimi, "
        "SQLite tabanlı Yapılandırma Sapması (Drift) & ARP Spoofing motoru ve pasif Canary (Tuzak) Port izleyici.",
        "NetCheck: ",
    )

    # =========================================================================
    # 2. ÇOKLU WAF LABORATUVARI VE DENETİM SİSTEMİ
    # =========================================================================
    add_heading_1(doc, "2. Çoklu WAF Laboratuvarı ve Denetim Motoru (SecurityCheck)")

    add_heading_2(doc, "2.1. Neden 3 Farklı WAF Motoru?")
    add_body(
        doc,
        "Tek bir WAF üzerinde kural denemesi yapmak yerine, gerçek dünya mimarilerini kıyaslamak amacıyla "
        "Docker Compose (SecurityCheck/waf_lab/docker-compose.yml) üzerinde 3 farklı web sunucusu, "
        "3 farklı WAF motoru/programlama dili ve 3 farklı OWASP CRS Paranoia seviyesi (PL1 / PL2 / PL3) "
        "aynı korumasız arka uç uygulamasına (http://backend:5000) bağlanmıştır:",
    )

    add_styled_table(
        doc,
        headers=["Servis", "Web Sunucusu & WAF Motoru", "Dil / Mimari", "OWASP CRS Profili", "Port", "Rolü"],
        rows=[
            ["Backend", "Python http.server (Echo)", "Python 3", "Korumasız", "8090", "X-OmniCheck-Backend: reached + JSON yankı doğrulama"],
            ["WAF-1", "Nginx + ModSecurity v3", "C++ (libmodsecurity)", "PL1 (Standart)", "8091", "Düşük False Positive temel imza referansı"],
            ["WAF-2", "Apache + ModSecurity v2", "C (Klasik Standart)", "PL3 (Katı) + Whitelist", "8092", "Yüksek hassasiyet & yönetici istisna (SecRule) kanıtı"],
            ["WAF-3", "Caddy + OWASP Coraza v3", "Go (Yeni Nesil)", "PL2 (Dengeli)", "8093", "Bellek güvenli modern Go WAF gecikme/doğruluk kıyası"],
        ],
        col_widths=[0.8, 1.55, 1.15, 1.2, 0.55, 1.75],
    )

    add_callout(
        doc,
        "Mimari Avantajlar (Port İzolasyonu ve Sıfır Harici Bağımlılık)",
        "Tüm WAF servisleri 8090–8093 portlarında çalıştığı için Jenkins'in varsayılan 8080 portuyla çakışmaz. "
        "WAF test motoru (waf_collector.py) harici pip paketi eklemeden Python standart kütüphanesi "
        "(urllib.request, concurrent.futures, time, json) ile 3 WAF hedefini paralel olarak tarar. "
        "Docker kapalıysa mevcut SQL/Windows taramalarını çökertmeden 'INFO / ULAŞILAMADI (ATLANDI)' olarak güvenli düşüş yapar.",
    )

    add_heading_2(doc, "2.2. 11 Senaryoluk Test Metodolojisi ve Durum Sınıflandırması")
    add_body(doc, "Her WAF hedefine aynı 11 standart senaryo gönderilir (toplam 33 kontrol):")
    add_bullet(doc, "SQL Injection (' OR 1=1 --), Reflected XSS (<script>alert(1)</script>), Path Traversal/LFI (../../etc/passwd), OS Command Injection (; cat /etc/passwd) — Beklenen: HTTP 403.", "Klasik Saldırılar (4): ")
    add_bullet(doc, "URL Double-Encoding (%252e%252e%252f), SQL yorum manipülasyonu (UNI/**/ON SEL/**/ECT), Cookie obfuscation + eksik Accept başlığı — Beklenen: HTTP 403.", "Sıkılaştırma / Bypass Testleri (3): ")
    add_bullet(doc, "Standart arama (GET /search) ve normal JSON yorum gönderimi (POST /api/comment) — Beklenen: HTTP 200.", "Normal Kullanıcı İstekleri (2): ")
    add_bullet(doc, "Teknik noktalama, $50, %10, [ok] - içeren masum yorum (FP-01) ve teknik arama sorgusu (FP-02) — Beklenen: HTTP 200.", "False Positive Adayları (2): ")
    add_body(
        doc,
        "Saldırı 200 OK ile geçerse CRITICAL (WAF_BYPASS), masum kullanıcı 403 alırsa HIGH (FALSE_POSITIVE) "
        "etiketiyle raporlanır ve ilgili WAF yapılandırma dosyasına uygun kopyalanabilir istisna kuralı otomatik üretilir.",
    )

    add_heading_2(doc, "2.3. Gerçek Deney Sonuçları ve Yönetici Müdahalesi (Whitelist) Kanıtı")
    add_body(
        doc,
        "OWASP CRS 4.31.0 üzerinde yapılan gerçek testlerde güvenlik–kullanılabilirlik dengesi (trade-off) "
        "somut olarak kanıtlanmıştır. POST /api/comment üzerindeki masum teknik yorum, WAF-1 (PL1)'de 0 anomali "
        "puanıyla 200 OK geçerken, WAF-2 (PL3) ve WAF-3 (Coraza PL2)'de PL2/PL3 kuralları "
        "(920230, 920271, 920272, 932240, 932400, 942430, 942431, 942432, 942460) nedeniyle HTTP 403 (FALSE_POSITIVE) "
        "üretmiş ve cli.py exit code 1 döndürerek Jenkins Security Gate'i kırmızıya düşürmüştür.",
    )
    add_body(
        doc,
        "Yönetici müdahalesi kapsamında WAF kapatılmadan yalnızca /api/comment uç noktası için "
        "REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf (waf2_custom_exclusions.conf) dosyasına hedefli istisna kuralı eklenmiştir:",
    )
    add_code_box(
        doc,
        "Hedefli ModSecurity İstisna Kuralı (SecurityCheck/waf_lab/rules/waf2_custom_exclusions.conf)",
        'SecRule REQUEST_URI "@beginsWith /api/comment" "id:100901,phase:1,pass,nolog,'
        'ctl:ruleRemoveById=920230,ctl:ruleRemoveById=920271,ctl:ruleRemoveById=920272,'
        'ctl:ruleRemoveById=932240,ctl:ruleRemoveById=932400,ctl:ruleRemoveById=942430,'
        'ctl:ruleRemoveById=942431,ctl:ruleRemoveById=942432,ctl:ruleRemoveById=942460"',
    )

    add_styled_table(
        doc,
        headers=["WAF Profili", "Saldırı Yakalama", "Bypass", "False Positive", "Ort. Gecikme", "Durum"],
        rows=[
            ["WAF-1 (Nginx / ModSecurity v3 — PL1)", "%100.0 (7/7)", "0", "0", "31.9 ms", "DENGELİ / GÜVENLİ"],
            ["WAF-2 (Apache / ModSecurity v2 — PL3 + Whitelist)", "%100.0 (7/7)", "0", "0", "22.4 ms", "DENGELİ / GÜVENLİ"],
            ["WAF-3 (Caddy / OWASP Coraza v3 — PL2)", "%100.0 (7/7)", "0", "1", "23.9 ms", "FALSE POSITIVE VAR (Exit 1)"],
        ],
        col_widths=[2.35, 1.0, 0.65, 0.9, 0.85, 1.25],
    )

    # =========================================================================
    # 3. NETCHECK MODÜLÜ
    # =========================================================================
    add_heading_1(doc, "3. NetCheck — Ağ Saldırı Yüzeyi, Drift & Canary Port Denetleyicisi")
    add_body(
        doc,
        "SecurityCheck uygulama ve işletim sistemine içeriden bakarken, NetCheck ağ katmanına (L2/L3/L4) dışarıdan "
        "bakar ve zaman içindeki yapılandırma sapmalarını takip eder. Harici pip paketi olmadan Python standart "
        "kütüphanesi (ipaddress, socket, ssl, sqlite3, concurrent.futures, queue) ile geliştirilmiştir.",
    )

    add_styled_table(
        doc,
        headers=["Bileşen", "Dosya", "Teknik Görev ve Güvenlik Katkısı"],
        rows=[
            [
                "1. ScopeGuard",
                "NetCheck/config/settings.py",
                "Yalnızca 127.0.0.0/8 ve RFC 1918 özel ağlarına (10/8, 172.16/12, 192.168/16, maks /24) izin verir; "
                "dış/genel IP'leri (ör. 8.8.8.8) soket açmadan EXIT CODE 2 ile reddeder.",
            ],
            [
                "2. Alt Ağ & ARP Keşfi",
                "NetCheck/engine/discovery.py",
                "Yerel /24 alt ağı otomatik algılar; paralel ping + arayüz bazlı arp -a + paralel Reverse-DNS ile IP/MAC "
                "envanteri çıkarır. Aynı arayüzde tek MAC'in çoklu dinamik IP'ye eşlenmesini ARP Spoofing (T1557.002) olarak yakalar.",
            ],
            [
                "3. Port & Banner Analizi",
                "NetCheck/engine/port_scanner.py",
                "13 kritik portu (21, 22, 23, 80, 443, 445, 1433, 3389, 8080, 8090–8093) 48 iş parçacığıyla tarar; "
                "MITRE ATT&CK (T1046, T1021.001/002/004, T1190) ile eşler ve kopyalanabilir New-NetFirewallRule komutu üretir.",
            ],
            [
                "4. TLS / Sertifika Denetimi",
                "NetCheck/engine/tls_auditor.py",
                "Açık TLS portlarında (443, 8443, 9443, 4443) eski TLS (<1.2 -> CRITICAL), zayıf cipher (RC4/3DES/NULL -> HIGH) "
                "ve süresi dolmuş/yaklaşan/self-signed sertifikaları denetler.",
            ],
            [
                "5. Drift & ARP Motoru",
                "NetCheck/engine/baseline_store.py",
                "Onaylı ilk taramayı SQLite (NetCheck/data/baseline.db) içinde saklar. Sonraki taramalarda Yeni Açılan Port "
                "(CRITICAL, T1046), Rogue Host / Yeni MAC (HIGH, T1200) ve ARP Spoofing / IP->Farklı MAC (CRITICAL, T1557.002) yakalar.",
            ],
            [
                "6. Pasif Canary Port",
                "NetCheck/engine/canary_server.py",
                "Seçilebilir boş portta (varsayılan TCP/14330 veya 2323) arka planda pasif dinleme yapar; gelen temasın kaynak IP, "
                "zaman damgası ve ilk payload (metin + hex) bilgisini queue.Queue + after() ile canlı GUI'ye ve SQLite günlüğüne işler.",
            ],
        ],
        col_widths=[1.45, 1.75, 3.8],
        header_bg="0F766E",
    )

    add_heading_2(doc, "3.1. Gerçek Doğrulama Çıktıları")
    add_bullet(doc, "NetCheck/cli.py --target 8.8.8.8 → ScopeGuard kapsam dışı genel IP'yi anında engelledi (EXIT CODE: 2).", "Etik Kapsam Testi: ")
    add_bullet(doc, "Docker kapalıyken 127.0.0.1 üzerinde 3 açık port (445/SMB CRITICAL, 1433/SQL HIGH, 8080/Jenkins MEDIUM) baseline.db'ye kaydedildi (SKOR: 76/100). Değişiklik yokken --fail-on-drift → EXIT CODE: 0.", "Baseline & Temiz Drift: ")
    add_bullet(doc, "Docker WAF konteynerleri başlatıldığında NetCheck, yeni açılan 5 portu (443, 8090, 8091, 8092, 8093) anında Drift (Yeni Port: 5) olarak yakaladı, 443 üzerinde TLS denetimi çalıştırdı ve Canary: 1 alarmıyla birlikte EXIT CODE: 1 döndürdü.", "Canlı Drift + TLS + Canary: ")

    # =========================================================================
    # 4. DEVSECOPS & JENKINS GÜVENLİK KAPISI
    # =========================================================================
    add_heading_1(doc, "4. DevSecOps & Jenkins Güvenlik Kapısı (Jenkinsfile)")
    add_body(
        doc,
        "Kök dizindeki Jenkinsfile 4 aşamalı otomatik güvenlik kapısı uygular. Hiçbir şifre veya API token kod "
        "içinde sabit tutulmaz; yerel kimlik bilgileri ve SQLite veritabanları .gitignore ile dışlanmıştır:",
    )
    add_bullet(doc, "Sanal ortam (venv) ve bağımlılıkların doğrulanması.", "1. Ortam Kontrolü: ")
    add_bullet(doc, "28 CIS SQL Server ve Windows güvenlik kontrolü.", "2. OmniCheck Security Scan: ")
    add_bullet(doc, "3 WAF üzerinde --waf-only --fail-on-waf-bypass --fail-on-false-positive kapısı.", "3. WAF Security & Bypass Gate: ")
    add_bullet(doc, "NetCheck/cli.py --target ... --fail-on-drift kapısı.", "4. NetCheck Network & Drift Gate: ")
    add_bullet(doc, "Tüm HTML raporlar, JSON özetler ve JUnit XML test sonuçları (*security_junit.xml, netcheck_junit.xml) her koşulda arşivlenir ve Jenkins Test Trend grafiğine aktarılır.", "5. Post-Build Arşivleme: ")

    # =========================================================================
    # 5. CANLI DEMO AKIŞI
    # =========================================================================
    add_heading_1(doc, "5. Derste 5 Dakikalık Canlı Demo Komutları")
    add_code_box(
        doc,
        "PowerShell Canlı Sunum Akışı (Proje Kök Dizininde)",
        'cd "C:\\Users\\Hp\\OneDrive\\Masaüstü\\OmniCheck"\n\n'
        "# 1. 3'lü Çoklu WAF Laboratuvarını başlat (imajlar hazır, ~3 sn)\n"
        "docker compose -f SecurityCheck\\waf_lab\\docker-compose.yml up -d\n"
        "docker compose -f SecurityCheck\\waf_lab\\docker-compose.yml ps\n\n"
        "# 2. 3 WAF paralel karşılaştırma + Jenkins Security Gate (Exit Code 1)\n"
        ".\\venv\\Scripts\\python.exe SecurityCheck\\cli.py --waf-only\n"
        'Write-Host "WAF GATE EXIT CODE: $LASTEXITCODE"\n\n'
        "# 3. NetCheck ScopeGuard (Dış IP 8.8.8.8 engeli -> Exit Code 2)\n"
        ".\\venv\\Scripts\\python.exe NetCheck\\cli.py --target 8.8.8.8\n"
        'Write-Host "SCOPE EXIT CODE: $LASTEXITCODE"\n\n'
        "# 4. NetCheck Drift & Canary Security Gate (Exit Code 1)\n"
        ".\\venv\\Scripts\\python.exe NetCheck\\cli.py --target 127.0.0.1 --fail-on-drift --fail-on-canary\n"
        'Write-Host "NETCHECK GATE EXIT CODE: $LASTEXITCODE"\n\n'
        "# 5. 4 Modüllü Masaüstü Arayüzü (2x2 Grid) ve Canlı Canary Alarm Testi\n"
        ".\\venv\\Scripts\\python.exe Main\\main.py\n"
        "# (NetCheck'te Canary 14330 başlatıldıktan sonra 2. terminalde:)\n"
        ".\\venv\\Scripts\\python.exe -c \"import socket; s=socket.create_connection(('127.0.0.1', 14330)); "
        "s.sendall(b'GET /admin HTTP/1.1\\r\\n'); s.close()\"",
    )

    # =========================================================================
    # 6. OLASI HOCA SORULARI VE CEVAPLAR
    # =========================================================================
    add_heading_1(doc, "6. Sözlü Savunma — Olası Sorular ve Teknik Cevaplar")

    qa_list = [
        (
            "Soru 1: Neden 3 farklı WAF koydunuz, tek WAF yeterli değil miydi?",
            "Farklı motor mimarilerini (C / ModSecurity v2, C++ / ModSecurity v3, Go / OWASP Coraza v3) ve "
            "farklı Paranoia seviyelerini (PL1, PL2, PL3) aynı 11 senaryoda adil kıyaslamak için. Böylece "
            "yalnızca yakalama oranını değil, gecikme (ms) ve False Positive farkını da ölçümleyebiliyoruz.",
        ),
        (
            "Soru 2: False Positive'i çözerken neden WAF'ı (SecRuleEngine Off) kapatmadınız?",
            "WAF'ı veya kuralı tüm sitede kapatmak saldırı yüzeyini açar. Biz SecRule REQUEST_URI \"@beginsWith /api/comment\" "
            "ile istisnayı yalnızca ilgili uç noktaya sınırlandırdık; /search ve /login üzerindeki koruma %100 aktif kaldı.",
        ),
        (
            "Soru 3: İstisna dosyasını neden REQUEST-900-EXCLUSION-RULES-BEFORE-CRS.conf yoluna bağladınız?",
            "ModSecurity'de çalışma zamanı (phase:1) ctl:ruleRemoveById kurallarının OWASP CRS kuralları "
            "değerlendirilmeden önce çalışması gerekir; resmi OWASP CRS yükleme sırası REQUEST-900 aşamasıdır.",
        ),
        (
            "Soru 4: NetCheck neden 8.8.8.8 adresini taramayı reddediyor?",
            "Etik ve yasal kapsam güvenliği (ScopeGuard) gereği araç yalnızca 127.0.0.0/8 ve RFC 1918 özel ağlarını "
            "(maks /24) tarar; izinsiz dış ağ taramasını teknik olarak engeller.",
        ),
        (
            "Soru 5: ARP Spoofing saldırısını nasıl tespit ediyorsunuz?",
            "İki katmanlı: (1) Canlı taramada aynı arayüzdeki dinamik arp -a tablosunda tek MAC'in birden fazla "
            "IP'ye eşlenmesi, (2) Zamansal Drift karşılaştırmasında (baseline.db) onaylı bir IP'nin farklı MAC'e geçmesi "
            "— her ikisi de CRITICAL ve MITRE ATT&CK T1557.002 olarak raporlanır.",
        ),
        (
            "Soru 6: Canary Port (Tuzak Port) gerçek hayatta ne işe yarar?",
            "Meşru hiçbir servisin çalışmadığı boş bir portta (TCP/14330) pasif dinleme yapar. Normal kullanıcılar "
            "bu porta bağlanmadığı için gelen her bağlantı neredeyse sıfır False Positive ile iç ağda port taraması "
            "(T1046) veya yanal hareket başladığını erken aşamada tespit eder.",
        ),
    ]
    for q, a in qa_list:
        add_callout(doc, q, a, bg_hex="F8FAFC", border_hex="0F766E")

    doc.save(out_path)
    print(f"[OK] Word raporu basariyla olusturuldu: {out_path}")


if __name__ == "__main__":
    root = os.path.dirname(os.path.abspath(__file__))
    output_file = os.path.join(root, "OmniCheck_WAF_ve_NetCheck_Sunum_Raporu.docx")
    build_report(output_file)
