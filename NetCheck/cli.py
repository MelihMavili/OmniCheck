"""
Headless CLI runner for OmniCheck NetCheck (Jenkins / CI-CD Network & Drift Security Gate).
Generates:
  - output/NetCheck_Guvenlik_Raporu.html (Interactive Offline HTML Report)
  - output/netcheck_summary.json         (Machine-readable JSON Summary)
  - output/netcheck_junit.xml            (JUnit XML for Jenkins Test Trend)
Enforces ScopeGuard (127.0.0.0/8 + RFC 1918 only) and optional Security Gate exit codes.
"""

import argparse
import json
import os
import sys
from datetime import datetime
from typing import Any, Dict, List
from xml.sax.saxutils import escape as xml_escape

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

try:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
except Exception:
    pass

from config.settings import (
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


def write_junit_xml(findings: List[NetFinding], out_path: str) -> None:
    failures = sum(1 for f in findings if f.is_important)
    lines = [
        '<?xml version="1.0" encoding="UTF-8"?>',
        f'<testsuite name="OmniCheck.NetCheck" tests="{len(findings)}" failures="{failures}" errors="0" timestamp="{datetime.now().isoformat()}">',
    ]
    for f in findings:
        cname = xml_escape(f.category)
        tname = xml_escape(f"{f.control_id} - {f.title}")
        if f.is_important:
            fail_type = f.finding_type or f.severity
            msg = xml_escape(f"[{fail_type} / {f.severity}] {f.summary}")
            mitre_line = f"\nMITRE: {f.mitre_label}" if f.mitre_label else ""
            detail = xml_escape(
                f"Özet: {f.summary}{mitre_line}\n\nKanıt:\n{f.evidence}\n\nÇözüm:\n{f.remediation}\n{f.remediation_code}"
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
    findings: List[NetFinding],
    host_info: Dict[str, Any],
    target_spec: str,
    hosts: List[Dict[str, Any]],
    drift_stats: Dict[str, int],
    canary_events: List[Dict[str, Any]],
    report_html: str,
    out_path: str,
) -> None:
    score = calculate_network_score(findings)
    payload = {
        "generated_at": datetime.now().isoformat(),
        "score": score,
        "target_spec": target_spec,
        "total_checks": len(findings),
        "important_count": sum(1 for f in findings if f.is_important),
        "critical_count": sum(1 for f in findings if f.severity == "CRITICAL"),
        "high_count": sum(1 for f in findings if f.severity == "HIGH"),
        "drift_stats": drift_stats,
        "canary_event_count": len(canary_events),
        "discovered_hosts": hosts,
        "host_info": host_info,
        "html_report": report_html,
        "findings": [f.model_dump() for f in findings],
    }
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(payload, fh, indent=2, ensure_ascii=False)


def main() -> int:
    parser = argparse.ArgumentParser(description="OmniCheck NetCheck Headless CLI (Jenkins / Drift Gate)")
    parser.add_argument(
        "--target",
        default=None,
        help="Private IP or CIDR target (RFC 1918 / 127.0.0.0/8 only; default: 127.0.0.1)",
    )
    parser.add_argument(
        "--discover-subnet",
        action="store_true",
        help="Auto-detect local RFC 1918 /24 subnet and run ping/ARP discovery",
    )
    parser.add_argument(
        "--ports",
        default=",".join(str(p) for p in DEFAULT_PORTS),
        help="Comma-separated ports/ranges (e.g. 21,22,23,80,443,445,1433,3389,8080,8090-8093)",
    )
    parser.add_argument("--skip-tls", action="store_true", help="Skip TLS / certificate inspection")
    parser.add_argument(
        "--save-baseline",
        action="store_true",
        help="Approve and save this scan as the SQLite baseline (NetCheck/data/baseline.db)",
    )
    parser.add_argument(
        "--clear-canary",
        action="store_true",
        help="Clear recorded Canary Port events from SQLite before running",
    )
    parser.add_argument("--min-score", type=int, default=0, help="Fail build if network score < min-score")
    parser.add_argument("--fail-on-critical", action="store_true", help="Fail build if any CRITICAL finding exists")
    parser.add_argument(
        "--fail-on-drift",
        action="store_true",
        help="Fail build (exit code 1) if any new port, rogue host, or ARP spoofing drift is detected",
    )
    parser.add_argument(
        "--fail-on-canary",
        action="store_true",
        help="Fail build (exit code 1) if any Canary Port intrusion/probe event is recorded",
    )
    args = parser.parse_args()

    raw_target = args.target or (detect_local_subnet() if args.discover_subnet else config.default_target)
    try:
        candidate_ips, specs = ScopeGuard.validate_and_expand(raw_target)
    except ScopeViolationError as exc:
        print(f"[NetCheck] KAPSAM HATASI: {exc}")
        return 2

    target_spec = ", ".join(specs)
    ports = parse_ports(args.ports)
    host_info = get_host_metadata()
    store = BaselineStore(config.baseline_db_path)
    if args.clear_canary:
        store.clear_canary_events()
        print("[NetCheck] Kayitli Canary alarm gunlugu temizlendi.")

    print(f"[NetCheck] Denetleyen Makine : {host_info.get('host')} ({host_info.get('local_ip')})")
    print(f"[NetCheck] ScopeGuard Hedef  : {target_spec} ({len(candidate_ips)} aday IP)")
    print(f"[NetCheck] Port Profili      : {', '.join(str(p) for p in ports)}")

    findings: List[NetFinding] = []

    discovery = NetworkDiscovery()
    hosts, disc_findings = discovery.discover(
        candidate_ips,
        do_subnet_sweep=args.discover_subnet or len(candidate_ips) > 8,
        log_cb=print,
    )
    findings.extend(disc_findings)

    scanner = PortScanner()
    open_by_ip, port_findings = scanner.scan_hosts(hosts, ports, log_cb=print)
    findings.extend(port_findings)

    if not args.skip_tls:
        findings.extend(TLSAuditor().audit_open_ports(open_by_ip, log_cb=print))

    drift_stats = {"new_ports": 0, "rogue_hosts": 0, "arp_spoofs": 0, "closed_ports": 0}
    if args.save_baseline:
        base_summary = store.save_baseline(hosts, target_spec)
        print(
            f"[NetCheck] Baseline kaydedildi: {base_summary['host_count']} cihaz, "
            f"{base_summary['port_count']} açık port ({base_summary['approved_at']})"
        )
    else:
        drift_findings, drift_stats = store.compare_drift(hosts)
        findings.extend(drift_findings)

    canary_events = store.get_recent_canary_events(limit=50)
    canary_findings = [CanaryPortServer.event_to_finding(ev) for ev in canary_events]
    combined = canary_findings + findings

    score = calculate_network_score(combined)
    total_open_ports = sum(len(h.get("open_ports", [])) for h in hosts)
    drift_cnt = drift_stats["new_ports"] + drift_stats["rogue_hosts"] + drift_stats["arp_spoofs"]
    store.record_scan_history(target_spec, score, len(hosts), total_open_ports, drift_cnt)

    out_dir = config.ensure_output_dir()
    html_path = NetCheckHtmlBuilder(out_dir).build_and_save(
        findings=combined,
        host_info=host_info,
        target_spec=target_spec,
        discovered_hosts=hosts,
        baseline_summary=store.get_baseline_summary(),
        drift_stats=drift_stats,
        canary_events=canary_events,
    )
    junit_path = os.path.join(out_dir, "netcheck_junit.xml")
    json_path = os.path.join(out_dir, "netcheck_summary.json")
    write_junit_xml(combined, junit_path)
    write_json_summary(combined, host_info, target_spec, hosts, drift_stats, canary_events, html_path, json_path)

    crit_cnt = sum(1 for f in combined if f.severity == "CRITICAL")
    imp_cnt = sum(1 for f in combined if f.is_important)

    print("=" * 78)
    print(
        f"[NetCheck] TARAMA TAMAMLANDI | SKOR: {score}/100 | CIHAZ: {len(hosts)} | ACIK PORT: {total_open_ports} | "
        f"ONEMLI: {imp_cnt} (Kritik: {crit_cnt} | Drift: {drift_cnt} | Canary: {len(canary_events)})"
    )
    print(f"[NetCheck] HTML Rapor : {html_path}")
    print(f"[NetCheck] JUnit XML  : {junit_path}")
    print(f"[NetCheck] JSON Ozet  : {json_path}")
    print("=" * 78)

    gate_reasons: List[str] = []
    if args.fail_on_drift and drift_cnt > 0:
        gate_reasons.append(
            f"{drift_cnt} adet Drift/ARP anomalisi (Yeni Port: {drift_stats['new_ports']}, "
            f"Rogue Host: {drift_stats['rogue_hosts']}, ARP Spoof: {drift_stats['arp_spoofs']})"
        )
    if args.fail_on_canary and len(canary_events) > 0:
        gate_reasons.append(f"{len(canary_events)} adet CANARY PORT alarmi")
    if args.fail_on_critical and crit_cnt > 0:
        gate_reasons.append(f"{crit_cnt} adet KRITIK ag bulgusu")
    if args.min_score > 0 and score < args.min_score:
        gate_reasons.append(f"Ag guvenlik skoru ({score}) esik degerin ({args.min_score}) altinda")

    if gate_reasons:
        print("[NetCheck] SECURITY GATE BASARISIZ: " + " | ".join(gate_reasons) + " -> exit code 1.")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
