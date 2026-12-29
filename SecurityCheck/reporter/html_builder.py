"""
Interactive, self-contained HTML Security Report Builder.
Lists ALL controls, highlights CRITICAL/HIGH items with 'ÖNEMLİ' badges and remediation steps,
and provides client-side filtering, search, and one-click code copy.
"""

import html
import os
from datetime import datetime
from typing import List, Dict, Any, Optional
from config.settings import SecurityFinding, calculate_security_score


SEVERITY_META = {
    "CRITICAL": {"label": "ÖNEMLİ • KRİTİK", "group": "important", "cls": "sev-critical", "order": 0},
    "HIGH": {"label": "ÖNEMLİ • YÜKSEK", "group": "important", "cls": "sev-high", "order": 1},
    "MEDIUM": {"label": "ORTA UYARI", "group": "warning", "cls": "sev-medium", "order": 2},
    "LOW": {"label": "DÜŞÜK UYARI", "group": "warning", "cls": "sev-low", "order": 3},
    "PASS": {"label": "GÜVENLİ", "group": "pass", "cls": "sev-pass", "order": 4},
    "INFO": {"label": "BİLGİ", "group": "info", "cls": "sev-info", "order": 5},
}


class SecurityHtmlBuilder:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def build_and_save(
        self,
        findings: List[SecurityFinding],
        host_info: Dict[str, Any],
        sql_info: Dict[str, Any],
        waf_metrics: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        score = calculate_security_score(findings)
        now_str = datetime.now().strftime("%d.%m.%Y %H:%M:%S")
        ts_file = datetime.now().strftime("%Y%m%d_%H%M%S")

        sorted_findings = sorted(
            findings,
            key=lambda f: (SEVERITY_META.get(f.severity, {"order": 9})["order"], f.control_id),
        )
        important_findings = [f for f in sorted_findings if f.is_important]
        warning_count = sum(1 for f in findings if f.severity in ("MEDIUM", "LOW"))
        pass_count = sum(1 for f in findings if f.severity == "PASS")
        info_count = sum(1 for f in findings if f.severity == "INFO")

        score_color = "#10B981" if score >= 80 else ("#F59E0B" if score >= 55 else "#DC2626")
        score_text = "GÜÇLÜ" if score >= 80 else ("ORTA RİSK" if score >= 55 else "YÜKSEK RİSK")

        categories = sorted({f.category for f in sorted_findings})
        category_options = "\n".join(
            f'<option value="{html.escape(c)}">{html.escape(c)}</option>' for c in categories
        )

        # Priority section (ÖNEMLİ)
        if important_findings:
            priority_cards_html = "\n".join(self._render_card(f, priority=True) for f in important_findings)
        else:
            priority_cards_html = """
            <div class="empty-good">
                <div class="empty-icon">✅</div>
                <div>
                    <strong>Tebrikler! Kritik veya Yüksek (ÖNEMLİ) güvenlik bulgusu tespit edilmedi.</strong>
                    <p>Aşağıdaki tam listeden tüm kontrollerin ayrıntılarını ve varsa orta/düşük uyarıları inceleyebilirsiniz.</p>
                </div>
            </div>
            """

        all_cards_html = "\n".join(self._render_card(f, priority=False) for f in sorted_findings)
        waf_section_html = self._render_waf_comparison(waf_metrics) if waf_metrics else ""

        # SVG gauge circumference = 2 * pi * 52 ~= 326.7
        circ = 326.73
        dash_offset = circ * (1 - score / 100.0)

        sql_server_name = html.escape(str(sql_info.get("server_name") or "Bağlanılmadı (Yalnızca PC/Windows Taraması)"))
        sql_version = html.escape(str(sql_info.get("product_version") or "-"))
        sql_edition = html.escape(str(sql_info.get("edition") or "-"))
        host_name = html.escape(str(host_info.get("host") or "-"))
        os_name = html.escape(str(host_info.get("os") or "-"))
        run_user = html.escape(str(host_info.get("user") or "-"))
        is_admin = html.escape(str(host_info.get("is_admin") or "-"))

        doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>SQL Server & Windows Security Check Raporu</title>
<style>
    :root {{
        --brand: #5477A5;
        --brand-dark: #1E293B;
        --bg: #F1F5F9;
        --card: #FFFFFF;
        --border: #E2E8F0;
        --text: #1E293B;
        --muted: #64748B;
        --crit: #DC2626;
        --crit-bg: #FEF2F2;
        --high: #EA580C;
        --high-bg: #FFF7ED;
        --med: #D97706;
        --med-bg: #FFFBEB;
        --low: #2563EB;
        --low-bg: #EFF6FF;
        --pass: #059669;
        --pass-bg: #ECFDF5;
        --info: #475569;
        --info-bg: #F8FAFC;
    }}
    * {{ box-sizing: border-box; }}
    body {{
        font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
        background: var(--bg);
        color: var(--text);
        margin: 0;
        padding: 28px 18px 60px;
        line-height: 1.55;
    }}
    .container {{
        max-width: 1120px;
        margin: 0 auto;
    }}
    .hero {{
        background: linear-gradient(135deg, #1E293B 0%, #3A567A 55%, #5477A5 100%);
        color: #FFFFFF;
        border-radius: 16px;
        padding: 32px 36px;
        display: flex;
        justify-content: space-between;
        align-items: center;
        gap: 24px;
        flex-wrap: wrap;
        box-shadow: 0 12px 30px rgba(30, 41, 59, 0.16);
    }}
    .hero h1 {{ margin: 0 0 6px; font-size: 28px; letter-spacing: 0.3px; }}
    .hero .sub {{ margin: 0; color: #CBD5E1; font-size: 14px; }}
    .hero .meta-pills {{ margin-top: 16px; display: flex; flex-wrap: wrap; gap: 8px; }}
    .meta-pill {{
        background: rgba(255,255,255,0.12);
        border: 1px solid rgba(255,255,255,0.2);
        padding: 5px 12px;
        border-radius: 999px;
        font-size: 12px;
        color: #F8FAFC;
    }}
    .gauge-wrap {{
        display: flex;
        flex-direction: column;
        align-items: center;
        background: rgba(15, 23, 42, 0.35);
        padding: 16px 22px;
        border-radius: 14px;
        border: 1px solid rgba(255,255,255,0.15);
    }}
    .gauge-label {{ font-size: 12px; font-weight: 700; letter-spacing: 1px; margin-top: 4px; color: {score_color}; }}

    .kpi-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
        gap: 16px;
        margin: 22px 0;
    }}
    .kpi {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 20px;
        box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
    }}
    .kpi .k-label {{ font-size: 12px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.6px; }}
    .kpi .k-val {{ font-size: 30px; font-weight: 800; margin-top: 6px; }}
    .kpi.k-imp {{ border-left: 5px solid var(--crit); }}
    .kpi.k-imp .k-val {{ color: var(--crit); }}
    .kpi.k-warn {{ border-left: 5px solid var(--med); }}
    .kpi.k-warn .k-val {{ color: var(--med); }}
    .kpi.k-pass {{ border-left: 5px solid var(--pass); }}
    .kpi.k-pass .k-val {{ color: var(--pass); }}
    .kpi.k-total {{ border-left: 5px solid var(--brand); }}
    .kpi.k-total .k-val {{ color: var(--brand-dark); }}

    .env-card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 22px;
        margin-bottom: 26px;
    }}
    .env-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
        gap: 12px 24px;
        font-size: 13px;
    }}
    .env-item strong {{ color: var(--muted); display: block; font-size: 11px; text-transform: uppercase; }}

    .waf-card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 22px;
        margin-bottom: 24px;
        box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
    }}
    .waf-table-wrap {{ overflow-x: auto; }}
    .waf-table {{
        width: 100%;
        border-collapse: collapse;
        font-size: 13.5px;
    }}
    .waf-table th {{
        text-align: left;
        padding: 10px 12px;
        background: #F8FAFC;
        color: var(--muted);
        font-size: 11.5px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        border-bottom: 2px solid var(--border);
    }}
    .waf-table td {{
        padding: 12px;
        border-bottom: 1px solid var(--border);
        vertical-align: middle;
    }}
    .waf-table tr:last-child td {{ border-bottom: none; }}
    .waf-url {{ font-family: Consolas, monospace; font-size: 11.5px; color: var(--muted); display: block; margin-top: 2px; }}
    .waf-bar-bg {{
        width: 110px;
        height: 8px;
        background: #E2E8F0;
        border-radius: 999px;
        overflow: hidden;
        display: inline-block;
        vertical-align: middle;
        margin-right: 8px;
    }}
    .waf-bar-fill {{ height: 100%; border-radius: 999px; }}
    .waf-note {{
        margin-top: 12px;
        font-size: 12.5px;
        color: var(--muted);
        background: #F8FAFC;
        border-left: 4px solid var(--brand);
        padding: 9px 12px;
        border-radius: 6px;
    }}

    .section-head {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        margin: 30px 0 14px;
        padding-bottom: 8px;
        border-bottom: 2px solid #CBD5E1;
    }}
    .section-head h2 {{ margin: 0; font-size: 20px; color: var(--brand-dark); }}
    .priority-badge {{
        background: var(--crit);
        color: #FFFFFF;
        font-size: 12px;
        font-weight: 700;
        padding: 4px 12px;
        border-radius: 999px;
    }}

    .toolbar {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 14px 16px;
        margin-bottom: 18px;
        display: flex;
        flex-wrap: wrap;
        gap: 10px;
        align-items: center;
        justify-content: space-between;
    }}
    .filter-chips {{ display: flex; flex-wrap: wrap; gap: 8px; }}
    .chip {{
        border: 1px solid var(--border);
        background: #F8FAFC;
        color: var(--text);
        padding: 7px 14px;
        border-radius: 999px;
        font-size: 13px;
        font-weight: 600;
        cursor: pointer;
        transition: all 0.15s ease;
    }}
    .chip:hover {{ border-color: var(--brand); }}
    .chip.active {{ background: var(--brand); color: #FFFFFF; border-color: var(--brand); }}
    .chip.chip-imp.active {{ background: var(--crit); border-color: var(--crit); }}
    .search-group {{ display: flex; gap: 8px; flex-wrap: wrap; }}
    .search-group input, .search-group select {{
        padding: 8px 12px;
        border: 1px solid #CBD5E1;
        border-radius: 8px;
        font-size: 13px;
        background: #FFFFFF;
        color: var(--text);
    }}

    .finding-card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 22px;
        margin-bottom: 14px;
        box-shadow: 0 2px 6px rgba(15, 23, 42, 0.03);
    }}
    .finding-card.is-important {{
        border-left: 5px solid var(--crit);
        background: #FFFDFD;
    }}
    .finding-card.sev-medium-card {{ border-left: 5px solid var(--med); }}
    .finding-card.sev-low-card {{ border-left: 5px solid var(--low); }}
    .finding-card.sev-pass-card {{ border-left: 5px solid var(--pass); }}
    .finding-card.sev-info-card {{ border-left: 5px solid var(--info); }}

    .f-top {{
        display: flex;
        justify-content: space-between;
        align-items: flex-start;
        gap: 12px;
        flex-wrap: wrap;
        margin-bottom: 10px;
    }}
    .f-title-wrap {{ display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }}
    .f-id {{
        font-family: Consolas, monospace;
        font-size: 12px;
        font-weight: 700;
        background: #E2E8F0;
        color: #1E293B;
        padding: 3px 8px;
        border-radius: 6px;
    }}
    .f-cat {{
        font-size: 12px;
        background: #EEF2FF;
        color: #3730A3;
        padding: 3px 9px;
        border-radius: 6px;
        font-weight: 600;
    }}
    .f-cis {{
        font-size: 11px;
        background: #F1F5F9;
        color: #475569;
        padding: 3px 8px;
        border-radius: 6px;
    }}
    .f-title {{ font-size: 16px; font-weight: 700; color: #0F172A; margin: 4px 0 0; width: 100%; }}
    .badge {{
        font-size: 12px;
        font-weight: 700;
        padding: 4px 12px;
        border-radius: 999px;
        white-space: nowrap;
    }}
    .sev-critical {{ background: var(--crit); color: #FFFFFF; }}
    .sev-high {{ background: var(--high); color: #FFFFFF; }}
    .sev-medium {{ background: var(--med-bg); color: #B45309; border: 1px solid #FDE68A; }}
    .sev-low {{ background: var(--low-bg); color: #1D4ED8; border: 1px solid #BFDBFE; }}
    .sev-pass {{ background: var(--pass-bg); color: #047857; border: 1px solid #A7F3D0; }}
    .sev-info {{ background: var(--info-bg); color: #475569; border: 1px solid #CBD5E1; }}

    .f-summary {{ margin: 6px 0 12px; font-size: 14px; color: #334155; }}
    .evidence-box {{
        background: #F8FAFC;
        border: 1px solid #E2E8F0;
        border-radius: 8px;
        padding: 10px 14px;
        font-family: Consolas, Monaco, monospace;
        font-size: 12.5px;
        white-space: pre-wrap;
        color: #1E293B;
        margin-bottom: 12px;
        overflow-x: auto;
    }}
    .remediation-box {{
        background: #EFF6FF;
        border: 1px solid #BFDBFE;
        border-radius: 8px;
        padding: 12px 14px;
        font-size: 13.5px;
        color: #1E3A8A;
    }}
    .remediation-box strong {{ display: block; margin-bottom: 4px; }}
    .code-wrap {{
        position: relative;
        margin-top: 8px;
    }}
    .code-block {{
        background: #0F172A;
        color: #38BDF8;
        padding: 12px 76px 12px 14px;
        border-radius: 8px;
        font-family: Consolas, Monaco, monospace;
        font-size: 12.5px;
        white-space: pre-wrap;
        overflow-x: auto;
        margin: 0;
    }}
    .copy-btn {{
        position: absolute;
        top: 8px;
        right: 8px;
        background: #334155;
        color: #F8FAFC;
        border: none;
        border-radius: 6px;
        padding: 4px 10px;
        font-size: 11.5px;
        cursor: pointer;
    }}
    .copy-btn:hover {{ background: #5477A5; }}
    .empty-good {{
        background: #ECFDF5;
        border: 1px solid #A7F3D0;
        color: #065F46;
        border-radius: 12px;
        padding: 20px 24px;
        display: flex;
        gap: 14px;
        align-items: center;
    }}
    .empty-icon {{ font-size: 28px; }}
    .footer {{
        text-align: center;
        margin-top: 40px;
        font-size: 12px;
        color: var(--muted);
    }}
    @media print {{
        .toolbar, .copy-btn {{ display: none !important; }}
        body {{ background: #FFFFFF; padding: 0; }}
        .finding-card {{ break-inside: avoid; }}
    }}
</style>
</head>
<body>
<div class="container">
    <div class="hero">
        <div>
            <h1>🛡️ SQL Server &amp; Windows Security Check Raporu</h1>
            <p class="sub">Kapsamlı Güvenlik Denetimi, Risk Sınıflandırması ve Çözüm Önerileri</p>
            <div class="meta-pills">
                <span class="meta-pill">📅 {now_str}</span>
                <span class="meta-pill">💻 Bilgisayar: {host_name}</span>
                <span class="meta-pill">🗄️ SQL: {sql_server_name}</span>
            </div>
        </div>
        <div class="gauge-wrap">
            <svg width="124" height="124" viewBox="0 0 124 124">
                <circle cx="62" cy="62" r="52" fill="none" stroke="rgba(255,255,255,0.16)" stroke-width="11"/>
                <circle cx="62" cy="62" r="52" fill="none" stroke="{score_color}" stroke-width="11"
                        stroke-linecap="round" stroke-dasharray="{circ:.2f}" stroke-dashoffset="{dash_offset:.2f}"
                        transform="rotate(-90 62 62)"/>
                <text x="62" y="68" text-anchor="middle" fill="#FFFFFF" font-size="28" font-weight="800">{score}</text>
            </svg>
            <div class="gauge-label">{score_text} ({score}/100)</div>
        </div>
    </div>

    <div class="kpi-grid">
        <div class="kpi k-imp">
            <div class="k-label">Önemli (Kritik / Yüksek)</div>
            <div class="k-val">{len(important_findings)}</div>
        </div>
        <div class="kpi k-warn">
            <div class="k-label">Uyarılar (Orta / Düşük)</div>
            <div class="k-val">{warning_count}</div>
        </div>
        <div class="kpi k-pass">
            <div class="k-label">Güvenli Kontroller</div>
            <div class="k-val">{pass_count}</div>
        </div>
        <div class="kpi k-total">
            <div class="k-label">Toplam Kontrol (Bilgi: {info_count})</div>
            <div class="k-val">{len(findings)}</div>
        </div>
    </div>

    <div class="env-card">
        <div class="env-grid">
            <div class="env-item"><strong>Makine Adı</strong>{host_name}</div>
            <div class="env-item"><strong>İşletim Sistemi</strong>{os_name}</div>
            <div class="env-item"><strong>Çalıştıran Kullanıcı / Admin</strong>{run_user} (Yönetici: {is_admin})</div>
            <div class="env-item"><strong>SQL Server</strong>{sql_server_name}</div>
            <div class="env-item"><strong>SQL Sürümü</strong>{sql_version}</div>
            <div class="env-item"><strong>SQL Edition</strong>{sql_edition}</div>
        </div>
    </div>

    {waf_section_html}

    <div class="section-head">
        <h2>🚨 Öncelikli Aksiyon Planı — ÖNEMLİ Bulgular</h2>
        <span class="priority-badge">{len(important_findings)} ÖNEMLİ BULGU</span>
    </div>
    {priority_cards_html}

    <div class="section-head">
        <h2>📋 Tüm Güvenlik Kontrolleri ({len(findings)} Kontrol)</h2>
    </div>

    <div class="toolbar">
        <div class="filter-chips">
            <button class="chip active" data-filter="all" onclick="setFilter('all', this)">Tümü ({len(findings)})</button>
            <button class="chip chip-imp" data-filter="important" onclick="setFilter('important', this)">ÖNEMLİ ({len(important_findings)})</button>
            <button class="chip" data-filter="warning" onclick="setFilter('warning', this)">Uyarı ({warning_count})</button>
            <button class="chip" data-filter="pass" onclick="setFilter('pass', this)">Güvenli ({pass_count})</button>
            <button class="chip" data-filter="info" onclick="setFilter('info', this)">Bilgi ({info_count})</button>
        </div>
        <div class="search-group">
            <select id="catFilter" onchange="applyFilters()">
                <option value="all">Tüm Kategoriler</option>
                {category_options}
            </select>
            <input id="searchBox" type="text" placeholder="Kontrol veya bulgu ara..." oninput="applyFilters()">
        </div>
    </div>

    <div id="allFindingsList">
        {all_cards_html}
    </div>

    <div class="footer">
        SQL Server &amp; Windows Security Check Otomasyonu • Oluşturulma: {now_str}
    </div>
</div>

<script>
let currentGroup = 'all';
function setFilter(group, btn) {{
    currentGroup = group;
    document.querySelectorAll('.chip').forEach(c => c.classList.remove('active'));
    btn.classList.add('active');
    applyFilters();
}}
function applyFilters() {{
    const cat = document.getElementById('catFilter').value;
    const q = document.getElementById('searchBox').value.toLowerCase().trim();
    document.querySelectorAll('#allFindingsList .finding-card').forEach(card => {{
        const grp = card.getAttribute('data-group');
        const c = card.getAttribute('data-cat');
        const txt = card.innerText.toLowerCase();
        const okGroup = (currentGroup === 'all') || (grp === currentGroup);
        const okCat = (cat === 'all') || (c === cat);
        const okSearch = !q || txt.includes(q);
        card.style.display = (okGroup && okCat && okSearch) ? '' : 'none';
    }});
}}
function copyCode(btn) {{
    const code = btn.parentElement.querySelector('pre').innerText;
    navigator.clipboard.writeText(code).then(() => {{
        const orig = btn.innerText;
        btn.innerText = '✓ Kopyalandı';
        setTimeout(() => btn.innerText = orig, 1500);
    }});
}}
</script>
</body>
</html>
"""

        latest_path = os.path.join(self.output_dir, "SQL_Security_Check_Raporu.html")
        archived_path = os.path.join(self.output_dir, f"SQL_Security_Check_Raporu_{ts_file}.html")
        for path in (latest_path, archived_path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(doc)
        return latest_path

    def _render_waf_comparison(self, waf_metrics: List[Dict[str, Any]]) -> str:
        rows_html = []
        for m in waf_metrics:
            name = html.escape(str(m.get("name", "WAF")))
            url = html.escape(str(m.get("url", "")))
            reachable = bool(m.get("reachable", False))
            status_label = html.escape(str(m.get("status_label", "-")))

            if not reachable:
                badge_cls = "sev-info"
                det_html = '<span style="color:#64748B;">— (Atlandı)</span>'
                byp_html = '<span style="color:#64748B;">—</span>'
                fp_html = '<span style="color:#64748B;">—</span>'
                lat_html = '<span style="color:#64748B;">—</span>'
            else:
                det_rate = float(m.get("detection_rate", 0.0))
                atk_blk = int(m.get("attack_blocked", 0))
                atk_tot = int(m.get("attack_total", 0))
                byp = int(m.get("bypass_count", 0))
                fp = int(m.get("false_positive_count", 0))
                norm_tot = int(m.get("normal_total", 0))
                avg_lat = float(m.get("avg_latency_ms", 0.0))

                if byp > 0:
                    badge_cls = "sev-critical"
                elif fp > 0:
                    badge_cls = "sev-high"
                else:
                    badge_cls = "sev-pass"

                bar_color = "#059669" if det_rate >= 100.0 else ("#D97706" if det_rate >= 60.0 else "#DC2626")
                det_html = (
                    f'<span class="waf-bar-bg"><span class="waf-bar-fill" '
                    f'style="width:{min(100.0, max(0.0, det_rate)):.1f}%;background:{bar_color};"></span></span>'
                    f'<strong>%{det_rate:.1f}</strong> <span style="color:#64748B;font-size:12px;">({atk_blk}/{atk_tot})</span>'
                )
                byp_color = "#DC2626" if byp > 0 else "#059669"
                fp_color = "#EA580C" if fp > 0 else "#059669"
                byp_html = f'<strong style="color:{byp_color};">{byp}</strong>'
                fp_html = f'<strong style="color:{fp_color};">{fp}</strong> <span style="color:#64748B;font-size:12px;">/ {norm_tot}</span>'
                lat_html = f'<strong>{avg_lat:.1f} ms</strong>'

            rows_html.append(
                f"""
                <tr>
                    <td><strong>{name}</strong><span class="waf-url">{url}</span></td>
                    <td><span class="badge {badge_cls}">{status_label}</span></td>
                    <td>{det_html}</td>
                    <td>{byp_html}</td>
                    <td>{fp_html}</td>
                    <td>{lat_html}</td>
                </tr>
                """
            )

        return f"""
        <div class="section-head">
            <h2>🧱 Çoklu WAF Karşılaştırma Tablosu (Bypass &amp; False Positive Analizi)</h2>
            <span class="meta-pill" style="background:#EEF2FF;color:#3730A3;border-color:#C7D2FE;">{len(waf_metrics)} WAF Hedefi</span>
        </div>
        <div class="waf-card">
            <div class="waf-table-wrap">
                <table class="waf-table">
                    <thead>
                        <tr>
                            <th>WAF Profili &amp; Hedef</th>
                            <th>Durum</th>
                            <th>Saldırı Yakalama Oranı</th>
                            <th>Bypass Sayısı</th>
                            <th>False Positive</th>
                            <th>Ort. Gecikme</th>
                        </tr>
                    </thead>
                    <tbody>
                        {"".join(rows_html)}
                    </tbody>
                </table>
            </div>
            <div class="waf-note">
                <strong>Yönetici Notu:</strong> Standart profil (PL1 — ModSecurity v3/Nginx) düşük False Positive üretirken,
                dengeli (PL2 — OWASP Coraza/Caddy) ve katı (PL3 — ModSecurity v2/Apache) profiller daha yüksek kural duyarlılığı
                sunar ancak masum teknik isteklerde <strong>FALSE_POSITIVE</strong> üretebilir. Bu bulgular aşağıdaki
                kopyalanabilir ModSecurity / Coraza <code>SecRule</code> kurallarıyla yalnızca ilgili uç nokta için hedefli
                olarak istisna (Whitelist) altına alınmalıdır.
            </div>
        </div>
        """

    def _render_card(self, f: SecurityFinding, priority: bool = False) -> str:
        meta = SEVERITY_META.get(f.severity, SEVERITY_META["INFO"])
        card_cls = "is-important" if f.is_important else f"sev-{f.severity.lower()}-card"
        cis_html = f'<span class="f-cis">{html.escape(f.cis_ref)}</span>' if f.cis_ref else ""
        evidence_html = (
            f'<div class="evidence-box">{html.escape(f.evidence)}</div>'
            if f.evidence
            else ""
        )

        remediation_html = ""
        if f.remediation or f.remediation_code:
            code_html = ""
            if f.remediation_code:
                code_html = (
                    '<div class="code-wrap">'
                    '<button class="copy-btn" onclick="copyCode(this)">📋 Kopyala</button>'
                    f'<pre class="code-block">{html.escape(f.remediation_code)}</pre>'
                    "</div>"
                )
            remediation_html = (
                '<div class="remediation-box">'
                "<strong>💡 Çözüm Önerisi</strong>"
                f"<div>{html.escape(f.remediation)}</div>"
                f"{code_html}"
                "</div>"
            )

        data_attrs = (
            ""
            if priority
            else f' data-group="{meta["group"]}" data-cat="{html.escape(f.category)}"'
        )
        return f"""
        <div class="finding-card {card_cls}"{data_attrs}>
            <div class="f-top">
                <div class="f-title-wrap">
                    <span class="f-id">{html.escape(f.control_id)}</span>
                    <span class="f-cat">{html.escape(f.category)}</span>
                    {cis_html}
                    <div class="f-title">{html.escape(f.title)}</div>
                </div>
                <span class="badge {meta['cls']}">{meta['label']}</span>
            </div>
            <div class="f-summary">{html.escape(f.summary)}</div>
            {evidence_html}
            {remediation_html}
        </div>
        """
