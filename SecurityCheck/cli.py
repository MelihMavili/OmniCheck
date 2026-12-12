"""
Headless CLI runner for OmniCheck SecurityCheck (Jenkins / CI-CD Automation).
Generates:
  - output/SQL_Security_Check_Raporu.html (Interactive Full Report)
  - output/security_summary.json          (Machine-readable Summary)
  - output/security_junit.xml             (JUnit XML for Jenkins Test Trend)
Optionally emails the HTML report via SMTP and enforces a DevSecOps Security Gate exit code.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from typing import List, Dict, Any, Optional
from xml.sax.saxutils import escape as xml_escape

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from config.settings import config, SecurityFinding, calculate_security_score
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner
from collector.sql_auth_collector import SQLAuthCollector
from collector.sql_hardening_collector import SQLHardeningCollector
from collector.sql_audit_collector import SQLAuditCollector
from collector.os_security_collector import OSSecurityCollector
from collector.waf_collector import WAFSecurityCollector, parse_waf_targets
from reporter.html_builder import SecurityHtmlBuilder
from automation.jenkins_client import load_automation_config, DEFAULT_CONFIG_PATH
from automation.mailer import send_security_report_email


def write_junit_xml(findings: List[SecurityFinding], out_path: str) -> None:
    failures = sum(1 for f in findings if f.is_important)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuite name="OmniCheck.SecurityCheck" tests="{len(findings)}" failures="{failures}" errors="0" timestamp="{datetime.now().isoformat()}">',
    ]
    for f in findings:
        cname = xml_escape(f.category)
        tname = xml_escape(f"{f.control_id} - {f.title}")
        if f.is_important:
            fail_type = f.finding_type or f.severity
            msg = xml_escape(f"[{fail_type} / {f.severity}] {f.summary}")
            detail = xml_escape(
                f"Özet: {f.summary}\n\nKanıt:\n{f.evidence}\n\nÇözüm:\n{f.remediation}\n{f.remediation_code}"
            )
            lines.append(f'  <testcase classname="{cname}" name="{tname}">')
            lines.append(f'    <failure message="{msg}" type="{xml_escape(fail_type)}">{detail}</failure>')
            lines.append("  </testcase>")
        else:
            lines.append(f'  <testcase classname="{cname}" name="{tname}"/>')
    lines.append("</testsuite>")
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def write_json_summary(
    findings: List[SecurityFinding],
    host_info: Dict[str, Any],
    sql_info: Dict[str, Any],
    report_html: str,
    out_path: str,
    waf_metrics: Optional[List[Dict[str, Any]]] = None,
) -> None:
    score = calculate_security_score(findings)
    waf_bypass_count = sum(1 for f in findings if f.finding_type == "WAF_BYPASS")
    waf_fp_count = sum(1 for f in findings if f.finding_type == "FALSE_POSITIVE")
    payload = {
        "generated_at": datetime.now().isoformat(),
        "score": score,
        "total_checks": len(findings),
        "important_count": sum(1 for f in findings if f.is_important),
        "warning_count": sum(1 for f in findings if f.severity in ("MEDIUM", "LOW")),
        "pass_count": sum(1 for f in findings if f.severity == "PASS"),
        "info_count": sum(1 for f in findings if f.severity == "INFO"),
        "waf_bypass_count": waf_bypass_count,
        "waf_false_positive_count": waf_fp_count,
        "waf_metrics": waf_metrics or [],
        "host_info": host_info,
        "sql_info": sql_info,
        "html_report": report_html,
        "findings": [f.model_dump() for f in findings],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)


def _print_waf_summary_table(waf_metrics: List[Dict[str, Any]]) -> None:
    if not waf_metrics:
        return
    print("-" * 78)
    print(f"{'WAF Profili':<28} {'Yakalama':>9} {'Bypass':>8} {'FalsePos':>10} {'Gecikme':>10}  {'Durum'}")
    print("-" * 78)
    for m in waf_metrics:
        name = str(m.get("name", "WAF"))[:27]
        if not m.get("reachable"):
            print(f"{name:<28} {'-':>9} {'-':>8} {'-':>10} {'-':>10}  {m.get('status_label', 'ATLANDI')}")
        else:
            det = f"%{m.get('detection_rate', 0.0):.1f}"
            byp = str(m.get("bypass_count", 0))
            fp = str(m.get("false_positive_count", 0))
            lat = f"{m.get('avg_latency_ms', 0.0):.1f}ms"
            print(f"{name:<28} {det:>9} {byp:>8} {fp:>10} {lat:>10}  {m.get('status_label', '-')}")
    print("-" * 78)


def main() -> int:
    parser = argparse.ArgumentParser(description="OmniCheck SecurityCheck Headless CLI (Jenkins)")
    parser.add_argument("--config-file", default=DEFAULT_CONFIG_PATH, help="automation_config.json path")
    parser.add_argument("--pc-only", action="store_true", help="Only run Windows/PC security checks")
    parser.add_argument("--waf-only", action="store_true", help="Only run Multi-WAF security & bypass checks")
    parser.add_argument("--skip-waf", action="store_true", help="Skip WAF checks even if enabled in config file")
    parser.add_argument(
        "--waf-targets",
        default=None,
        help="Comma-separated WAF target URLs (e.g. http://localhost:8091,http://localhost:8092)",
    )
    parser.add_argument("--server", default=None, help="SQL Server hostname/IP")
    parser.add_argument("--database", default=None, help="SQL Database (default: master)")
    parser.add_argument("--port", default=None, help="SQL TCP Port")
    parser.add_argument("--windows-auth", action="store_true", help="Use Windows Authentication")
    parser.add_argument("--username", default=None, help="SQL Auth username")
    parser.add_argument("--password", default=None, help="SQL Auth password")
    parser.add_argument("--send-email", action="store_true", help="Send HTML report via SMTP")
    parser.add_argument("--email-to", default=None, help="Override recipient email(s)")
    parser.add_argument("--min-score", type=int, default=0, help="Fail build if score < min-score")
    parser.add_argument("--fail-on-critical", action="store_true", help="Fail build if any CRITICAL finding exists")
    parser.add_argument(
        "--fail-on-waf-bypass",
        action="store_true",
        help="Fail build (exit code 1) if any WAF_BYPASS is detected",
    )
    parser.add_argument(
        "--fail-on-false-positive",
        action="store_true",
        help="Fail build (exit code 1) if any WAF FALSE_POSITIVE is detected",
    )
    args = parser.parse_args()

    auto_cfg = load_automation_config(args.config_file) if os.path.isfile(args.config_file) else {}
    waf_only = args.waf_only or (auto_cfg.get("scan_mode") == "waf_only" and not args.server and not args.pc_only)
    pc_only = args.pc_only or (auto_cfg.get("scan_mode") == "pc_only" and not args.server)

    # Resolve WAF targets
    if args.skip_waf and not args.waf_only:
        waf_targets = []
    else:
        raw_waf = args.waf_targets
        if raw_waf is None and (waf_only or auto_cfg.get("waf_enabled")):
            raw_waf = auto_cfg.get("waf_targets") or ",".join(config.waf_targets)
        waf_targets = parse_waf_targets(raw_waf or "")
        if waf_only and not waf_targets:
            waf_targets = list(config.waf_targets)

    findings: List[SecurityFinding] = []
    waf_metrics: List[Dict[str, Any]] = []
    sql_info: Dict[str, Any] = {}

    ps = PSRunner()
    os_col = OSSecurityCollector(ps)
    host_info = os_col.get_host_metadata()
    print(f"[OmniCheck] Hedef Makine: {host_info.get('host')} ({host_info.get('os')})")

    if not waf_only:
        if not pc_only:
            config.db.server = args.server or auto_cfg.get("sql_server") or "localhost"
            config.db.database = args.database or auto_cfg.get("sql_database") or "master"
            port_val = args.port or auto_cfg.get("sql_port") or "1433"
            config.db.port = int(port_val) if str(port_val).isdigit() else None
            config.db.use_windows_auth = args.windows_auth or bool(auto_cfg.get("sql_windows_auth", True))
            if not config.db.use_windows_auth:
                config.db.username = args.username or auto_cfg.get("sql_username") or ""
                config.db.password = args.password or auto_cfg.get("sql_password") or ""

            db = DBExecutor(config.db)
            ok, msg, sql_info = db.test_connection()
            if ok:
                print(f"[OmniCheck] SQL Baglantisi Basarili: {msg}")
                findings.extend(SQLAuthCollector(db).collect_all(log_cb=print))
                findings.extend(SQLHardeningCollector(db).collect_all(log_cb=print))
                findings.extend(SQLAuditCollector(db).collect_all(log_cb=print))
            else:
                print(f"[OmniCheck] UYARI: SQL baglantisi kurulamadi ({msg}). Sadece Windows/PC kontrolleri calistirilacak.")
                sql_info = {}

        print("[OmniCheck] Windows / PC guvenlik kontrolleri calistiriliyor...")
        findings.extend(os_col.collect_all(log_cb=print))

    if waf_targets:
        print(f"[OmniCheck] Coklu WAF Guvenlik & Bypass Denetimi baslatiliyor ({', '.join(waf_targets)})...")
        waf_col = WAFSecurityCollector(waf_targets)
        waf_findings, waf_metrics = waf_col.collect_all(log_cb=print)
        findings.extend(waf_findings)

    out_dir = config.ensure_output_dir()
    html_path = SecurityHtmlBuilder(out_dir).build_and_save(
        findings, host_info, sql_info, waf_metrics=waf_metrics or None
    )
    junit_path = os.path.join(out_dir, "security_junit.xml")
    json_path = os.path.join(out_dir, "security_summary.json")
    write_junit_xml(findings, junit_path)
    write_json_summary(findings, host_info, sql_info, html_path, json_path, waf_metrics=waf_metrics)

    score = calculate_security_score(findings)
    crit_cnt = sum(1 for f in findings if f.severity == "CRITICAL")
    imp_cnt = sum(1 for f in findings if f.is_important)
    waf_bypass_cnt = sum(1 for f in findings if f.finding_type == "WAF_BYPASS")
    waf_fp_cnt = sum(1 for f in findings if f.finding_type == "FALSE_POSITIVE")

    print("=" * 78)
    print(
        f"[OmniCheck] TARAMA TAMAMLANDI | SKOR: {score}/100 | TOPLAM: {len(findings)} | "
        f"ONEMLI: {imp_cnt} (Kritik: {crit_cnt} | WAF Bypass: {waf_bypass_cnt} | False Positive: {waf_fp_cnt})"
    )
    _print_waf_summary_table(waf_metrics)
    print(f"[OmniCheck] HTML Rapor : {html_path}")
    print(f"[OmniCheck] JUnit XML  : {junit_path}")
    print(f"[OmniCheck] JSON Ozet  : {json_path}")
    print("=" * 78)

    if args.send_email:
        to_addr = args.email_to or auto_cfg.get("email_to") or ""
        ok_mail, mail_msg = send_security_report_email(
            smtp_host=auto_cfg.get("smtp_host", ""),
            smtp_port=int(auto_cfg.get("smtp_port", 587)),
            use_tls=bool(auto_cfg.get("smtp_use_tls", True)),
            smtp_user=auto_cfg.get("smtp_user", ""),
            smtp_password=auto_cfg.get("smtp_password", ""),
            to_emails=to_addr,
            report_path=html_path,
            findings=findings,
            host_name=host_info.get("host", ""),
            sql_server=sql_info.get("server_name", "") or ("WAF Lab" if waf_only else ""),
        )
        print(f"[OmniCheck] E-Posta Durumu: {mail_msg}")

    # DevSecOps Security Gate
    # In --waf-only mode, if neither explicit WAF gate flag is supplied, enforce both Bypass and False Positive gates by default.
    explicit_waf_gate = args.fail_on_waf_bypass or args.fail_on_false_positive
    gate_waf_bypass = args.fail_on_waf_bypass or (waf_only and not explicit_waf_gate)
    gate_waf_fp = args.fail_on_false_positive or (waf_only and not explicit_waf_gate)

    gate_reasons: List[str] = []
    if gate_waf_bypass and waf_bypass_cnt > 0:
        gate_reasons.append(f"{waf_bypass_cnt} adet WAF_BYPASS (KRITIK)")
    if gate_waf_fp and waf_fp_cnt > 0:
        gate_reasons.append(f"{waf_fp_cnt} adet WAF FALSE_POSITIVE (YUKSEK)")
    if args.fail_on_critical and crit_cnt > 0:
        gate_reasons.append(f"{crit_cnt} adet KRITIK bulgu")
    if args.min_score > 0 and score < args.min_score:
        gate_reasons.append(f"Guvenlik skoru ({score}) esik degerin ({args.min_score}) altinda")

    if gate_reasons:
        print("[OmniCheck] SECURITY GATE BASARISIZ: " + " | ".join(gate_reasons) + " -> exit code 1.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
