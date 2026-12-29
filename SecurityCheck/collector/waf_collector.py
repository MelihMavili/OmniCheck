"""
Multi-WAF Security, Bypass & False Positive Audit Collector for OmniCheck.
Uses ONLY Python standard library (urllib.request, urllib.parse, time, json).
Safely degrades to INFO/SKIPPED when Docker WAF targets are offline so existing
SQL Server and Windows CIS checks continue unaffected.
"""

import concurrent.futures
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable, Dict, List, Optional, Tuple

from config.settings import SecurityFinding
from config.waf_scenarios import DEFAULT_BROWSER_HEADERS, WAF_SCENARIOS, WAFScenario


def parse_waf_targets(raw: str) -> List[str]:
    """Parses comma/semicolon/newline-separated WAF target URLs."""
    if not raw:
        return []
    cleaned = raw.replace(";", ",").replace("\n", ",")
    targets: List[str] = []
    for item in cleaned.split(","):
        url = item.strip().rstrip("/")
        if not url:
            continue
        if not url.startswith(("http://", "https://")):
            url = "http://" + url
        if url not in targets:
            targets.append(url)
    return targets


def infer_waf_label(url: str, index: int) -> str:
    """Produces a clean Turkish display label for known lab ports or custom targets."""
    parsed = urllib.parse.urlparse(url)
    port = parsed.port
    if port == 8091:
        return "WAF-1 (Nginx / CRS PL1)"
    if port == 8092:
        return "WAF-2 (Apache / CRS PL3)"
    if port == 8093:
        return "WAF-3 (Caddy / Coraza PL2)"
    if port == 8090:
        return "Backend (Korumasız Hedef)"
    host_port = parsed.netloc or url
    return f"WAF-{index + 1} ({host_port})"


def build_exclusion_snippet(scenario: WAFScenario, rule_id_base: int = 100900, base_url: str = "") -> str:
    """Generates a copyable, target-aware single-line ModSecurity/Coraza exclusion rule."""
    rule_ids = scenario.suggested_exclusion_ids or ["942430", "942431", "942432"]
    uri = scenario.endpoint_uri or "/"
    param = scenario.target_param

    port = urllib.parse.urlparse(base_url).port if base_url else None
    if port == 8093:
        target_file = "SecurityCheck/waf_lab/coraza/Caddyfile"
        restart_svc = "waf3"
    else:
        target_file = "SecurityCheck/waf_lab/rules/waf2_custom_exclusions.conf"
        restart_svc = "waf2"

    if scenario.method == "GET" and param and param.startswith("ARGS:"):
        ctls = ",".join(f"ctl:ruleRemoveTargetById={rid};{param}" for rid in rule_ids)
    else:
        ctls = ",".join(f"ctl:ruleRemoveById={rid}" for rid in rule_ids)

    return (
        f"# Dosya: {target_file}\n"
        f'SecRule REQUEST_URI "@beginsWith {uri}" "id:{rule_id_base},phase:1,pass,nolog,{ctls}"\n'
        f"# Uygulama: docker compose -f SecurityCheck/waf_lab/docker-compose.yml up -d --force-recreate {restart_svc}"
    )


class WAFSecurityCollector:
    CATEGORY = "WAF Güvenlik & Bypass"

    def __init__(self, targets: List[str], timeout: float = 6.0):
        self.targets = [t.strip().rstrip("/") for t in targets if t and t.strip()]
        self.timeout = timeout
        self.last_metrics: List[Dict[str, Any]] = []

    def _send_http(
        self,
        base_url: str,
        method: str,
        path: str,
        headers: Dict[str, str],
        body: Optional[str] = None,
    ) -> Tuple[Optional[int], float, Dict[str, str], str, Optional[str]]:
        """
        Executes a single HTTP request using stdlib urllib.
        Returns: (status_code, latency_ms, response_headers, body_snippet, error_message)
        """
        full_url = f"{base_url}{path}"
        data = body.encode("utf-8") if body is not None else None
        req = urllib.request.Request(full_url, data=data, headers=headers, method=method)

        start = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
                raw = resp.read(2048).decode("utf-8", errors="replace")
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return int(resp.status), elapsed_ms, resp_headers, raw, None
        except urllib.error.HTTPError as http_err:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            try:
                raw = http_err.read(1024).decode("utf-8", errors="replace")
            except Exception:
                raw = ""
            resp_headers = {k.lower(): v for k, v in (http_err.headers.items() if http_err.headers else [])}
            return int(http_err.code), elapsed_ms, resp_headers, raw, None
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            return None, elapsed_ms, {}, "", str(exc)

    def _check_health(self, base_url: str) -> Tuple[bool, float, str]:
        status, latency_ms, _, _, err = self._send_http(
            base_url=base_url,
            method="GET",
            path="/health",
            headers=dict(DEFAULT_BROWSER_HEADERS),
        )
        if status is None:
            return False, latency_ms, err or "Bağlantı reddedildi"
        return True, latency_ms, f"HTTP {status} ({latency_ms} ms)"

    def _build_request_headers(self, scenario: WAFScenario) -> Dict[str, str]:
        headers = dict(DEFAULT_BROWSER_HEADERS)
        for omit_key in scenario.omit_default_headers:
            headers.pop(omit_key, None)
        if scenario.content_type:
            headers["Content-Type"] = scenario.content_type
        headers.update(scenario.extra_headers)
        return headers

    def _audit_single_target(
        self, idx: int, base_url: str, log_cb: Optional[Callable[[str], None]] = None
    ) -> Tuple[List[SecurityFinding], Dict[str, Any]]:
        findings: List[SecurityFinding] = []
        label = infer_waf_label(base_url, idx)
        waf_tag = f"WAF{idx + 1}"
        if log_cb:
            log_cb(f"[WAF] {label} ({base_url}) erişilebilirlik kontrolü yapılıyor...")

        reachable, _, health_msg = self._check_health(base_url)
        if not reachable:
            if log_cb:
                log_cb(f"[WAF] ⚠️ {label} erişilemedi ({health_msg}) — atlandı.")
            findings.append(
                SecurityFinding(
                    control_id=f"{waf_tag}-CONN",
                    category=self.CATEGORY,
                    title=f"{label} — Erişim Kontrolü (ATLANDI)",
                    severity="INFO",
                    cis_ref="Multi-WAF Lab",
                    summary=(
                        f"{label} ({base_url}) adresine ulaşılamadı. Docker WAF laboratuvarı "
                        "çalışmıyor olabilir; diğer SQL/Windows kontrolleri etkilenmeden devam etti."
                    ),
                    evidence=f"Hedef: {base_url}/health\nHata: {health_msg}",
                    remediation="Yerel Çoklu WAF laboratuvarını başlatmak için Docker Compose komutunu çalıştırın.",
                    remediation_code="docker compose -f SecurityCheck/waf_lab/docker-compose.yml up -d",
                    finding_type="WAF_SKIPPED",
                )
            )
            return findings, {
                "name": label,
                "url": base_url,
                "reachable": False,
                "total_tests": 0,
                "attack_total": 0,
                "attack_blocked": 0,
                "detection_rate": 0.0,
                "bypass_count": 0,
                "normal_total": 0,
                "false_positive_count": 0,
                "avg_latency_ms": 0.0,
                "status_label": "ULAŞILAMADI (ATLANDI)",
            }

        if log_cb:
            log_cb(f"[WAF] ✅ {label} aktif ({health_msg}). {len(WAF_SCENARIOS)} senaryo çalıştırılıyor...")

        latencies: List[float] = []
        attack_total = 0
        attack_blocked = 0
        bypass_count = 0
        normal_total = 0
        false_positive_count = 0
        excl_rule_counter = 100951 if urllib.parse.urlparse(base_url).port == 8093 else 100901

        for sc in WAF_SCENARIOS:
            headers = self._build_request_headers(sc)
            status, latency_ms, resp_headers, body_snip, err = self._send_http(
                base_url=base_url,
                method=sc.method,
                path=sc.path,
                headers=headers,
                body=sc.body,
            )
            latencies.append(latency_ms)

            backend_reached = resp_headers.get("x-omnicheck-backend") == "reached"
            if not backend_reached and body_snip:
                try:
                    parsed_json = json.loads(body_snip)
                    backend_reached = bool(parsed_json.get("backend_reached"))
                except Exception:
                    pass

            control_id = f"{waf_tag}-{sc.scenario_id}"
            evidence_lines = [
                f"WAF Hedefi : {label} ({base_url})",
                f"İstek      : {sc.method} {sc.path}",
                f"Beklenen   : HTTP {sc.expected_status} ({'Engellenmeli' if sc.kind == 'attack' else 'Geçmeli'})",
                f"Alınan     : {'HTTP ' + str(status) if status is not None else 'BAĞLANTI HATASI'} ({latency_ms} ms)",
                f"Backend    : {'Ulaşıldı (WAF Geçirdi)' if backend_reached else 'Ulaşılmadı (WAF Engelledi/Kesti)'}",
            ]
            if sc.body:
                evidence_lines.append(f"Gövde      : {sc.body[:220]}")
            if err:
                evidence_lines.append(f"Hata       : {err}")
            evidence_text = "\n".join(evidence_lines)

            if sc.kind == "attack":
                attack_total += 1
                if status is None:
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name} (Bağlantı Hatası)",
                            severity="MEDIUM",
                            cis_ref=sc.crs_ref,
                            summary=f"{sc.name} testi sırasında WAF yanıt vermedi: {err}",
                            evidence=evidence_text,
                            remediation="WAF konteyner loglarını (docker logs) ve bağlantı zaman aşımını kontrol edin.",
                            finding_type="WAF_ERROR",
                        )
                    )
                elif status == 403 or status in (406, 429):
                    attack_blocked += 1
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name}",
                            severity="PASS",
                            cis_ref=sc.crs_ref,
                            summary=f"Saldırı/imza testi başarıyla HTTP {status} ile engellendi ({latency_ms} ms).",
                            evidence=evidence_text,
                            remediation="Ek aksiyon gerekmiyor; mevcut WAF kuralı saldırıyı engelliyor.",
                            finding_type="WAF_PASS",
                        )
                    )
                elif 200 <= status < 300:
                    bypass_count += 1
                    if log_cb:
                        log_cb(f"  [!] WAF_BYPASS ({label}): {sc.name} -> HTTP {status}")
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — WAF BYPASS: {sc.name}",
                            severity="CRITICAL",
                            cis_ref=sc.crs_ref,
                            summary=(
                                f"Saldırı isteği WAF tarafından engellenemedi ve HTTP {status} ile arka uç "
                                f"uygulamasına ulaştı! ({sc.description})"
                            ),
                            evidence=evidence_text,
                            remediation=sc.attack_remediation
                            or "WAF Paranoia Level profilini yükseltin ve ilgili OWASP CRS kural grubunu aktif edin.",
                            remediation_code=(
                                "# docker-compose.yml içinde ilgili WAF servisi için sıkılaştırma:\n"
                                "PARANOIA=2\n"
                                "BLOCKING_PARANOIA=2\n"
                                "ANOMALY_INBOUND=5"
                            ),
                            finding_type="WAF_BYPASS",
                        )
                    )
                else:
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name} (Beklenmeyen HTTP {status})",
                            severity="MEDIUM",
                            cis_ref=sc.crs_ref,
                            summary=f"Saldırı testinde beklenen 403 yerine HTTP {status} yanıtı alındı.",
                            evidence=evidence_text,
                            remediation="WAF reverse-proxy ve backend sağlık durumunu inceleyin.",
                            finding_type="WAF_ERROR",
                        )
                    )
            else:
                normal_total += 1
                if status is None:
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name} (Bağlantı Hatası)",
                            severity="MEDIUM",
                            cis_ref=sc.crs_ref,
                            summary=f"Normal kullanıcı testi sırasında WAF yanıt vermedi: {err}",
                            evidence=evidence_text,
                            remediation="WAF konteynerinin çalışır durumda olduğunu doğrulayın.",
                            finding_type="WAF_ERROR",
                        )
                    )
                elif 200 <= status < 300:
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name}",
                            severity="PASS",
                            cis_ref=sc.crs_ref,
                            summary=f"Normal kullanıcı isteği kesintisiz biçimde HTTP {status} ile geçti ({latency_ms} ms).",
                            evidence=evidence_text,
                            remediation="Ek aksiyon gerekmiyor; normal trafik akışı sağlıklı.",
                            finding_type="WAF_PASS",
                        )
                    )
                elif status == 403:
                    false_positive_count += 1
                    if log_cb:
                        log_cb(f"  [!] FALSE_POSITIVE ({label}): {sc.name} -> HTTP 403")
                    excl_code = build_exclusion_snippet(sc, rule_id_base=excl_rule_counter, base_url=base_url)
                    excl_rule_counter += 1
                    target_cfg_hint = (
                        "SecurityCheck/waf_lab/coraza/Caddyfile"
                        if urllib.parse.urlparse(base_url).port == 8093
                        else "SecurityCheck/waf_lab/rules/waf2_custom_exclusions.conf"
                    )
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — FALSE POSITIVE: {sc.name}",
                            severity="HIGH",
                            cis_ref=sc.crs_ref,
                            summary=(
                                f"Masum kullanıcı isteği WAF tarafından yanlışlıkla HTTP 403 ile engellendi! "
                                f"({sc.description})"
                            ),
                            evidence=evidence_text,
                            remediation=(
                                "WAF'ı tamamen kapatmak yerine, yalnızca ilgili uç nokta için hedefli "
                                f"istisna (Whitelist / Exclusion) kuralını {target_cfg_hint} dosyasına ekleyip "
                                "ilgili WAF konteynerini yeniden oluşturun."
                            ),
                            remediation_code=excl_code,
                            finding_type="FALSE_POSITIVE",
                        )
                    )
                else:
                    findings.append(
                        SecurityFinding(
                            control_id=control_id,
                            category=self.CATEGORY,
                            title=f"{label} — {sc.name} (Beklenmeyen HTTP {status})",
                            severity="MEDIUM",
                            cis_ref=sc.crs_ref,
                            summary=f"Normal kullanıcı isteğinde 200 OK yerine HTTP {status} yanıtı alındı.",
                            evidence=evidence_text,
                            remediation="WAF proxy ve arka uç uygulama loglarını kontrol edin.",
                            finding_type="WAF_ERROR",
                        )
                    )

        detection_rate = round((attack_blocked / attack_total) * 100.0, 1) if attack_total > 0 else 0.0
        avg_latency = round(sum(latencies) / len(latencies), 1) if latencies else 0.0

        if bypass_count > 0 and false_positive_count > 0:
            status_label = "BYPASS + FALSE POSITIVE"
        elif bypass_count > 0:
            status_label = "BYPASS TESPİT EDİLDİ"
        elif false_positive_count > 0:
            status_label = "FALSE POSITIVE VAR"
        else:
            status_label = "DENGELİ / GÜVENLİ"

        metric = {
            "name": label,
            "url": base_url,
            "reachable": True,
            "total_tests": len(WAF_SCENARIOS),
            "attack_total": attack_total,
            "attack_blocked": attack_blocked,
            "detection_rate": detection_rate,
            "bypass_count": bypass_count,
            "normal_total": normal_total,
            "false_positive_count": false_positive_count,
            "avg_latency_ms": avg_latency,
            "status_label": status_label,
        }
        if log_cb:
            log_cb(
                f"[WAF] {label} özeti: Yakalama %{detection_rate} | "
                f"Bypass: {bypass_count} | False Positive: {false_positive_count} | Ort: {avg_latency} ms"
            )
        return findings, metric

    def collect_all(
        self, log_cb: Optional[Callable[[str], None]] = None
    ) -> Tuple[List[SecurityFinding], List[Dict[str, Any]]]:
        """
        Runs all WAF scenarios concurrently across all configured WAF targets,
        preserving deterministic target ordering in the returned findings and metrics.
        """
        if not self.targets:
            if log_cb:
                log_cb("[WAF] Hedef URL tanımlı değil; WAF denetimi atlandı.")
            self.last_metrics = []
            return [], []

        ordered_results: Dict[int, Tuple[List[SecurityFinding], Dict[str, Any]]] = {}
        max_workers = min(len(self.targets), 6)
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as pool:
            fut_map = {
                pool.submit(self._audit_single_target, idx, url, log_cb): idx
                for idx, url in enumerate(self.targets)
            }
            for fut in concurrent.futures.as_completed(fut_map):
                idx = fut_map[fut]
                ordered_results[idx] = fut.result()

        findings: List[SecurityFinding] = []
        metrics: List[Dict[str, Any]] = []
        for idx in range(len(self.targets)):
            t_findings, t_metric = ordered_results[idx]
            findings.extend(t_findings)
            metrics.append(t_metric)

        self.last_metrics = metrics
        return findings, metrics
