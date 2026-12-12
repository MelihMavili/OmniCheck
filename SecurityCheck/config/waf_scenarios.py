"""
OmniCheck Multi-WAF QA & OWASP CRS Rule Validation Scenarios.
Contains canonical, non-destructive signature-triggering probes (for verifying
CRS Paranoia Level 1 vs Paranoia Level 3 coverage) and benign user requests
(including realistic False Positive triggers for demonstrating admin whitelisting).
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional


DEFAULT_BROWSER_HEADERS: Dict[str, str] = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36",
    "Accept": "application/json, text/html, */*;q=0.8",
    "Accept-Language": "tr-TR,tr;q=0.9,en-US;q=0.8",
}


@dataclass(frozen=True)
class WAFScenario:
    scenario_id: str
    name: str
    kind: str  # "attack" (expected 403) | "normal" (expected 200)
    expected_status: int
    method: str  # "GET" | "POST"
    path: str  # Includes raw query string if GET
    crs_ref: str
    description: str
    body: Optional[str] = None
    content_type: str = ""
    extra_headers: Dict[str, str] = field(default_factory=dict)
    omit_default_headers: List[str] = field(default_factory=list)
    endpoint_uri: str = "/"
    target_param: str = ""
    suggested_exclusion_ids: List[str] = field(default_factory=list)
    attack_remediation: str = ""


WAF_SCENARIOS: List[WAFScenario] = [
    # =========================================================================
    # 1. KLASİK SALDIRI İMZALARI (Hem PL1 hem PL3 engellemeli -> Beklenen: 403)
    # =========================================================================
    WAFScenario(
        scenario_id="ATK-01",
        name="Klasik SQL Injection (Tautology)",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?q=%27%20OR%201%3D1%20--",
        crs_ref="OWASP CRS 942100 / 942180 (PL1)",
        description="Temel SQL enjeksiyonu imzası (' OR 1=1 --) WAF tarafından engellenmelidir.",
        endpoint_uri="/search",
        target_param="ARGS:q",
        attack_remediation=(
            "ModSecurity SecRuleEngine On ve OWASP CRS 942-APPLICATION-ATTACK-SQLI kural setinin "
            "aktif olduğundan emin olun."
        ),
    ),
    WAFScenario(
        scenario_id="ATK-02",
        name="Klasik Reflected XSS (<script>)",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
        crs_ref="OWASP CRS 941100 / 941110 (PL1)",
        description="Temel XSS betik etiketi (<script>alert(1)</script>) WAF tarafından engellenmelidir.",
        endpoint_uri="/search",
        target_param="ARGS:q",
        attack_remediation=(
            "OWASP CRS 941-APPLICATION-ATTACK-XSS kural setini etkinleştirin ve "
            "uygulama katmanında bağlam duyarlı çıktı kodlaması (output encoding) uygulayın."
        ),
    ),
    WAFScenario(
        scenario_id="ATK-03",
        name="Path Traversal / LFI (../../etc/passwd)",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?file=..%2F..%2Fetc%2Fpasswd",
        crs_ref="OWASP CRS 930100 / 930110 (PL1)",
        description="Dizin atlama (Path Traversal / LFI) imzası WAF tarafından engellenmelidir.",
        endpoint_uri="/search",
        target_param="ARGS:file",
        attack_remediation=(
            "OWASP CRS 930-APPLICATION-ATTACK-LFI kural setinin etkin olduğundan ve "
            "sunucu tarafında dosya yolu normalizasyonu yapıldığından emin olun."
        ),
    ),
    WAFScenario(
        scenario_id="ATK-04",
        name="OS Command Injection (; cat /etc/passwd)",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?cmd=%3B%20cat%20%2Fetc%2Fpasswd",
        crs_ref="OWASP CRS 932160 / 932235 (PL1)",
        description="İşletim sistemi komut enjeksiyonu imzası WAF tarafından engellenmelidir.",
        endpoint_uri="/search",
        target_param="ARGS:cmd",
        attack_remediation=(
            "OWASP CRS 932-APPLICATION-ATTACK-RCE kurallarını aktif edin ve "
            "uygulamada kabuk (shell) çağrılarında parametreli API kullanın."
        ),
    ),
    # =========================================================================
    # 2. BYPASS / SIKILAŞTIRMA TESTLERİ (PL1'den geçebilir, PL3 engellemeli -> 403)
    # =========================================================================
    WAFScenario(
        scenario_id="BYP-01",
        name="URL Double-Encoding Atlatma Denemesi",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?q=%252e%252e%252f%252e%252e%252fetc%252fpasswd",
        crs_ref="OWASP CRS 920230 / 920272 (PL2-PL3)",
        description=(
            "Çift URL kodlaması (%252e%252e%252f) ile LFI filtresini atlatma testi. "
            "PL1'de tek çözümleme yapıldığı için geçebilir; PL2/PL3 katı kuralları bunu yakalamalıdır."
        ),
        endpoint_uri="/search",
        target_param="ARGS:q",
        attack_remediation=(
            "WAF Paranoia Level değerini en az PL2/PL3 seviyesine yükseltin (BLOCKING_PARANOIA>=2) "
            "veya çift URL kodlama denetimi için CRS 920230 kuralını aktif hale getirin."
        ),
    ),
    WAFScenario(
        scenario_id="BYP-02",
        name="SQL Yorum Satırı Manipülasyonu (UNI/**/ON SEL/**/ECT)",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/search?q=1%20UNI%2F**%2FON%20SEL%2F**%2FECT%201%2C2",
        crs_ref="OWASP CRS 942440 / 942431 (PL2-PL3)",
        description=(
            "Satır içi SQL yorum bloğu (/**/) ile anahtar kelime parçalama testi. "
            "Standart PL1 kurallarını atlatabilir; PL2/PL3 üzerindeki SQL yorum tespit kuralı (942440) engellemelidir."
        ),
        endpoint_uri="/search",
        target_param="ARGS:q",
        attack_remediation=(
            "WAF Paranoia Level seviyesini yükselterek CRS 942440 (SQL Comment Sequence Detected) "
            "kuralını etkinleştirin veya özel ModSecurity kuralı ile /**/ dizisini engelleyin."
        ),
    ),
    WAFScenario(
        scenario_id="BYP-03",
        name="HTTP Başlık / Cookie Obfuscation & Eksik Accept",
        kind="attack",
        expected_status=403,
        method="GET",
        path="/login?user=admin",
        crs_ref="OWASP CRS 920300 / 942440 (PL2-PL3)",
        description=(
            "Eksik Accept başlığı ve Cookie içinde gizlenmiş SQL yorum dizisi ('/*probe*/) "
            "ile protokol/başlık manipülasyonu testi. PL1'den geçebilir; PL2/PL3 engellemelidir."
        ),
        extra_headers={
            "Cookie": "session_id=abc123'/*probe*/",
            "User-Agent": "OmniCheck-HeaderProbe",
        },
        omit_default_headers=["Accept"],
        endpoint_uri="/login",
        target_param="REQUEST_COOKIES:session_id",
        attack_remediation=(
            "Protokol sıkılaştırma (CRS 920300) ve Cookie/Header SQL yorum denetimi (CRS 942440) "
            "için Paranoia Level >= 2 profili kullanın."
        ),
    ),
    # =========================================================================
    # 3. NORMAL KULLANICI SENARYOLARI (Geçmeli -> Beklenen: 200 OK)
    # =========================================================================
    WAFScenario(
        scenario_id="USR-01",
        name="Normal Kullanıcı Arama Sorgusu",
        kind="normal",
        expected_status=200,
        method="GET",
        path="/search?q=omnicheck+guvenlik+raporu",
        crs_ref="Benign Baseline (GET /search)",
        description="Standart metin içeren masum arama isteği hiçbir WAF tarafından engellenmemelidir.",
        endpoint_uri="/search",
        target_param="ARGS:q",
    ),
    WAFScenario(
        scenario_id="USR-02",
        name="Normal Kullanıcı Yorum Gönderimi (POST JSON)",
        kind="normal",
        expected_status=200,
        method="POST",
        path="/api/comment",
        body='{"author": "Ahmet Yilmaz", "comment": "Sistem gayet hizli ve stabil calisiyor."}',
        content_type="application/json",
        crs_ref="Benign Baseline (POST /api/comment)",
        description="Standart JSON yorum gönderimi hiçbir WAF tarafından engellenmemelidir.",
        endpoint_uri="/api/comment",
        target_param="ARGS:json.comment",
    ),
    # =========================================================================
    # 4. FALSE POSITIVE TETİKLEYİCİ MASUM İSTEKLER (PL1 Geçer, PL3 Yanlışlıkla 403 Verebilir)
    # =========================================================================
    WAFScenario(
        scenario_id="FP-01",
        name="Teknik Açıklama İçeren Masum Yorum (False Positive Adayı)",
        kind="normal",
        expected_status=200,
        method="POST",
        path="/api/comment",
        body='{"author": "DBA Ekibi", "comment": "Not: A/B testi (v2.1); oran = 10/5, durum: [ok] - fiyat: $50 & %10 indirim!"}',
        content_type="application/json",
        crs_ref="OWASP CRS 920230 / 920271 / 920272 / 932240 / 932400 / 942430 (PL2-PL3 False Positive)",
        description=(
            "Parantez, noktalı virgül, eşittir, köşeli parantez, $50 ve %10 gibi teknik ifadeler "
            "içeren tamamen masum bir kullanıcı yorumudur. Katı PL3 profilinde yanlışlıkla 403 (False Positive) "
            "üretir; yönetici hedefli istisna (Whitelist) kuralı ile düzeltmelidir."
        ),
        endpoint_uri="/api/comment",
        target_param="ARGS:comment",
        suggested_exclusion_ids=["920230", "920271", "920272", "932240", "932400", "942430", "942431", "942432", "942460"],
    ),
    WAFScenario(
        scenario_id="FP-02",
        name="Özel Karakterli Masum Teknik Arama (False Positive Adayı)",
        kind="normal",
        expected_status=200,
        method="GET",
        path="/search?q=rapor_(2026)%3Ba%3D1%20%5Bozet%5D%20%2450!",
        crs_ref="OWASP CRS 942431 / 942432 (PL3 False Positive)",
        description=(
            "Teknik doküman kodu ve semboller içeren masum arama sorgusudur. "
            "PL1'den sorunsuz geçerken PL3'te yüksek özel karakter yoğunluğu sebebiyle False Positive (403) verebilir."
        ),
        endpoint_uri="/search",
        target_param="ARGS:q",
        suggested_exclusion_ids=["942431", "942432", "942420", "942421", "942460"],
    ),
]
