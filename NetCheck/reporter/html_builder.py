"""
Interactive, self-contained HTML Network Security Report Builder for OmniCheck NetCheck.
Follows the OmniCheck SecurityCheck visual design system:
- Hero header with SVG 0-100 score gauge
- 4 KPI cards (ÖNEMLİ, Drift/Anomali, Güvenli, Toplam Kontrol)
- Discovered Host & Open Port Inventory Matrix
- Canary Port (Honeypot) Audit Event Table
- Priority ('ÖNEMLİ') findings with MITRE ATT&CK badges & copyable Windows Firewall commands
- Client-side filtering, category selector, search, and one-click copy
"""

import html
import os
from datetime import datetime
from typing import Any, Dict, List, Optional

from config.settings import NetFinding, calculate_network_score


SEVERITY_META = {
    "CRITICAL": {"label": "ÖNEMLİ • KRİTİK", "group": "important", "cls": "sev-critical", "order": 0},
    "HIGH": {"label": "ÖNEMLİ • YÜKSEK", "group": "important", "cls": "sev-high", "order": 1},
    "MEDIUM": {"label": "ORTA UYARI", "group": "warning", "cls": "sev-medium", "order": 2},
    "LOW": {"label": "DÜŞÜK UYARI", "group": "warning", "cls": "sev-low", "order": 3},
    "PASS": {"label": "GÜVENLİ", "group": "pass", "cls": "sev-pass", "order": 4},
    "INFO": {"label": "BİLGİ", "group": "info", "cls": "sev-info", "order": 5},
}


class NetCheckHtmlBuilder:
    def __init__(self, output_dir: str):
        self.output_dir = output_dir
        os.makedirs(self.output_dir, exist_ok=True)

    def build_and_save(
        self,
        findings: List[NetFinding],
        host_info: Dict[str, Any],
        target_spec: str,
        discovered_hosts: List[Dict[str, Any]],
        baseline_summary: Dict[str, Any],
        drift_stats: Optional[Dict[str, int]] = None,
        canary_events: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        score = calculate_network_score(findings)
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

        d_stats = drift_stats or {}
        drift_total = (
            int(d_stats.get("new_ports", 0))
            + int(d_stats.get("rogue_hosts", 0))
            + int(d_stats.get("arp_spoofs", 0))
        )
        canary_list = canary_events or []

        score_color = "#10B981" if score >= 80 else ("#F59E0B" if score >= 55 else "#DC2626")
        score_text = "GÜÇLÜ" if score >= 80 else ("ORTA RİSK" if score >= 55 else "YÜKSEK RİSK")

        categories = sorted({f.category for f in sorted_findings})
        category_options = "\n".join(
            f'<option value="{html.escape(c)}">{html.escape(c)}</option>' for c in categories
        )

        if important_findings:
            priority_cards_html = "\n".join(self._render_card(f, priority=True) for f in important_findings)
        else:
            priority_cards_html = """
            <div class="empty-good">
                <div class="empty-icon">✅</div>
                <div>
                    <strong>Tebrikler! Kritik veya Yüksek (ÖNEMLİ) ağ güvenlik bulgusu tespit edilmedi.</strong>
                    <p>Aşağıdaki envanter ve tam kontrol listesinden tüm ağ ayrıntılarını inceleyebilirsiniz.</p>
                </div>
            </div>
            """

        all_cards_html = "\n".join(self._render_card(f, priority=False) for f in sorted_findings)
        inventory_html = self._render_inventory_table(discovered_hosts)
        canary_html = self._render_canary_section(canary_list)

        circ = 326.73
        dash_offset = circ * (1 - score / 100.0)

        host_name = html.escape(str(host_info.get("host") or "-"))
        os_name = html.escape(str(host_info.get("os") or "-"))
        local_ip = html.escape(str(host_info.get("local_ip") or "-"))
        run_user = html.escape(str(host_info.get("user") or "-"))
        safe_target = html.escape(str(target_spec or "-"))
        base_txt = (
            f"Aktif ({html.escape(str(baseline_summary.get('approved_at', '-')))} • "
            f"{baseline_summary.get('host_count', 0)} cihaz / {baseline_summary.get('port_count', 0)} port)"
            if baseline_summary.get("exists")
            else "Henüz onaylanmadı (Baseline yok)"
        )

        doc = f"""<!DOCTYPE html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>OmniCheck NetCheck — Ağ Güvenliği, Drift &amp; Canary Raporu</title>
<style>
    :root {{
        --brand: #5477A5;
        --brand-dark: #1E293B;
        --teal: #0F766E;
        --bg: #F1F5F9;
        --card: #FFFFFF;
        --border: #E2E8F0;
        --text: #1E293B;
        --muted: #64748B;
        --crit: #DC2626;
        --high: #EA580C;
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
    .container {{ max-width: 1140px; margin: 0 auto; }}
    .hero {{
        background: linear-gradient(135deg, #1E293B 0%, #2B4C7E 55%, #0F766E 100%);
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
    .hero h1 {{ margin: 0 0 6px; font-size: 27px; letter-spacing: 0.3px; }}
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
    .kpi.k-drift {{ border-left: 5px solid var(--high); }}
    .kpi.k-drift .k-val {{ color: var(--high); }}
    .kpi.k-canary {{ border-left: 5px solid var(--teal); }}
    .kpi.k-canary .k-val {{ color: var(--teal); }}
    .kpi.k-total {{ border-left: 5px solid var(--brand); }}
    .kpi.k-total .k-val {{ color: var(--brand-dark); }}

    .env-card, .data-card {{
        background: var(--card);
        border: 1px solid var(--border);
        border-radius: 12px;
        padding: 18px 22px;
        margin-bottom: 24px;
        box-shadow: 0 2px 8px rgba(15, 23, 42, 0.04);
    }}
    .env-grid {{
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(230px, 1fr));
        gap: 12px 24px;
        font-size: 13px;
    }}
    .env-item strong {{ color: var(--muted); display: block; font-size: 11px; text-transform: uppercase; }}

    .table-wrap {{ overflow-x: auto; }}
    .net-table {{ width: 100%; border-collapse: collapse; font-size: 13.5px; }}
    .net-table th {{
        text-align: left;
        padding: 10px 12px;
        background: #F8FAFC;
        color: var(--muted);
        font-size: 11.5px;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        border-bottom: 2px solid var(--border);
    }}
    .net-table td {{
        padding: 11px 12px;
        border-bottom: 1px solid var(--border);
        vertical-align: top;
    }}
    .net-table tr:last-child td {{ border-bottom: none; }}
    .port-pill {{
        display: inline-block;
        font-family: Consolas, monospace;
        font-size: 11.5px;
        font-weight: 700;
        background: #EEF2FF;
        color: #1E3A8A;
        padding: 2px 7px;
        border-radius: 6px;
        margin: 2px 4px 2px 0;
    }}
    .port-pill.risky {{ background: #FEF2F2; color: #991B1B; border: 1px solid #FECACA; }}

    .section-head {{
        display: flex;
        justify-content: space-between;
        align-items: center;
        flex-wrap: wrap;
        gap: 12px;
        margin: 28px 0 14px;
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
    }}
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
    .finding-card.is-important {{ border-left: 5px solid var(--crit); background: #FFFDFD; }}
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
    .f-mitre {{
        font-size: 11.5px;
        background: #FEF3C7;
        color: #92400E;
        border: 1px solid #FDE68A;
        padding: 2px 8px;
        border-radius: 6px;
        font-weight: 700;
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
    .code-wrap {{ position: relative; margin-top: 8px; }}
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
    .footer {{ text-align: center; margin-top: 40px; font-size: 12px; color: var(--muted); }}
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
            <h1>🌐 OmniCheck NetCheck — Ağ Saldırı Yüzeyi, Drift &amp; Canary Raporu</h1>
            <p class="sub">L2/L3/L4 Yerel Ağ Denetimi, ARP Anomali Tespiti, MITRE ATT&amp;CK Eşlemesi ve Firewall İyileştirme</p>
            <div class="meta-pills">
                <span class="meta-pill">📅 {now_str}</span>
                <span class="meta-pill">💻 Makine: {host_name} ({local_ip})</span>
                <span class="meta-pill">🎯 Kapsam (RFC 1918): {safe_target}</span>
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
        <div class="kpi k-drift">
            <div class="k-label">Drift / ARP Anomalisi</div>
            <div class="k-val">{drift_total}</div>
        </div>
        <div class="kpi k-canary">
            <div class="k-label">Canary Port Alarmı</div>
            <div class="k-val">{len(canary_list)}</div>
        </div>
        <div class="kpi k-total">
            <div class="k-label">Toplam Kontrol (Cihaz: {len(discovered_hosts)})</div>
            <div class="k-val">{len(findings)}</div>
        </div>
    </div>

    <div class="env-card">
        <div class="env-grid">
            <div class="env-item"><strong>Denetleyen Makine</strong>{host_name} ({local_ip})</div>
            <div class="env-item"><strong>İşletim Sistemi</strong>{os_name}</div>
            <div class="env-item"><strong>Kullanıcı</strong>{run_user}</div>
            <div class="env-item"><strong>Taranan Hedef (ScopeGuard)</strong>{safe_target}</div>
            <div class="env-item"><strong>SQLite Baseline Durumu</strong>{base_txt}</div>
            <div class="env-item"><strong>Drift Özeti</strong>Yeni Port: {d_stats.get('new_ports', 0)} • Rogue Host: {d_stats.get('rogue_hosts', 0)} • ARP Spoof: {d_stats.get('arp_spoofs', 0)}</div>
        </div>
    </div>

    {inventory_html}
    {canary_html}

    <div class="section-head">
        <h2>🚨 Öncelikli Aksiyon Planı — ÖNEMLİ Ağ Bulguları</h2>
        <span class="priority-badge">{len(important_findings)} ÖNEMLİ BULGU</span>
    </div>
    {priority_cards_html}

    <div class="section-head">
        <h2>📋 Tüm Ağ Güvenliği Kontrolleri ({len(findings)} Kontrol)</h2>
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
            <input id="searchBox" type="text" placeholder="Port, IP, MITRE veya bulgu ara..." oninput="applyFilters()">
        </div>
    </div>

    <div id="allFindingsList">
        {all_cards_html}
    </div>

    <div class="footer">
        OmniCheck NetCheck — Ağ Saldırı Yüzeyi, Drift &amp; Canary Denetleyicisi • Oluşturulma: {now_str}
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
        latest_path = os.path.join(self.output_dir, "NetCheck_Guvenlik_Raporu.html")
        archived_path = os.path.join(self.output_dir, f"NetCheck_Guvenlik_Raporu_{ts_file}.html")
        for path in (latest_path, archived_path):
            with open(path, "w", encoding="utf-8") as fh:
                fh.write(doc)
        return latest_path

    def _render_inventory_table(self, hosts: List[Dict[str, Any]]) -> str:
        if not hosts:
            return ""
        risky_ports = {21, 23, 445, 1433, 3389, 8090}
        rows = []
        for h in hosts:
            ip = html.escape(str(h.get("ip", "-")))
            mac = html.escape(str(h.get("mac", "-")))
            hostname = html.escape(str(h.get("hostname", "-")))
            open_ports = h.get("open_ports", [])
            if open_ports:
                pills = "".join(
                    f'<span class="port-pill {"risky" if int(p["port"]) in risky_ports else ""}">'
                    f'{int(p["port"])}/{html.escape(str(p.get("service", "")))}</span>'
                    for p in open_ports
                )
            else:
                pills = '<span style="color:#059669;font-weight:600;">Açık kritik port yok</span>'
            rows.append(
                f"<tr><td><strong>{ip}</strong></td><td><code>{mac}</code></td><td>{hostname}</td><td>{pills}</td></tr>"
            )
        return f"""
        <div class="section-head">
            <h2>🗺️ Yerel Ağ Envanteri ve Açık Port Matrisi</h2>
            <span class="meta-pill" style="background:#EEF2FF;color:#3730A3;border-color:#C7D2FE;">{len(hosts)} Cihaz</span>
        </div>
        <div class="data-card">
            <div class="table-wrap">
                <table class="net-table">
                    <thead>
                        <tr><th>IP Adresi</th><th>MAC Adresi</th><th>Hostname</th><th>Açık Portlar / Servisler</th></tr>
                    </thead>
                    <tbody>{"".join(rows)}</tbody>
                </table>
            </div>
        </div>
        """

    def _render_canary_section(self, events: List[Dict[str, Any]]) -> str:
        if not events:
            return ""
        rows = []
        for ev in events[:25]:
            ts = html.escape(str(ev.get("timestamp", "-")))
            port = html.escape(str(ev.get("canary_port", "-")))
            src = f"{html.escape(str(ev.get('source_ip', '-')))}:{html.escape(str(ev.get('source_port', '-')))}"
            payload = html.escape(str(ev.get("payload_text", "-")))
            rows.append(
                f"<tr><td>{ts}</td><td><span class='badge sev-critical'>TCP/{port}</span></td>"
                f"<td><strong>{src}</strong></td><td><code>{payload}</code></td></tr>"
            )
        return f"""
        <div class="section-head">
            <h2>🕯️ Canary Port (Tuzak Port) Alarm Günlüğü</h2>
            <span class="priority-badge">{len(events)} TEMAS KAYDI</span>
        </div>
        <div class="data-card">
            <div class="table-wrap">
                <table class="net-table">
                    <thead>
                        <tr><th>Zaman Damgası</th><th>Tuzak Port</th><th>Kaynak IP : Port</th><th>İlk Payload Önizlemesi</th></tr>
                    </thead>
                    <tbody>{"".join(rows)}</tbody>
                </table>
            </div>
        </div>
        """

    def _render_card(self, f: NetFinding, priority: bool = False) -> str:
        meta = SEVERITY_META.get(f.severity, SEVERITY_META["INFO"])
        card_cls = "is-important" if f.is_important else f"sev-{f.severity.lower()}-card"
        mitre_html = f'<span class="f-mitre">🎯 {html.escape(f.mitre_label)}</span>' if f.mitre_label else ""
        evidence_html = f'<div class="evidence-box">{html.escape(f.evidence)}</div>' if f.evidence else ""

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
                "<strong>💡 İyileştirme / Firewall Önerisi</strong>"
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
                    {mitre_html}
                    <div class="f-title">{html.escape(f.title)}</div>
                </div>
                <span class="badge {meta['cls']}">{meta['label']}</span>
            </div>
            <div class="f-summary">{html.escape(f.summary)}</div>
            {evidence_html}
            {remediation_html}
        </div>
        """
