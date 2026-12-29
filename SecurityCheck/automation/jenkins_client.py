"""
Jenkins REST API Client & Automation Configuration Manager for OmniCheck SecurityCheck.
Supports:
- Saving/loading schedule, Jenkins, and SMTP settings in local automation_config.json (gitignored)
- Converting "every N days at HH:MM" into valid Jenkins Cron expressions
- Testing Jenkins connectivity (Basic Auth + API Token)
- Automatically creating/updating a scheduled Jenkins Freestyle job via REST API (with CSRF crumb)
- Triggering a build immediately & checking last build status
- Generating/updating root Jenkinsfile
"""

import base64
import json
import os
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, Optional, Tuple
from xml.sax.saxutils import escape as xml_escape


SECURITY_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MAIN_ROOT = os.path.dirname(SECURITY_DIR)
DEFAULT_CONFIG_PATH = os.path.join(SECURITY_DIR, "automation_config.json")


def default_automation_config() -> Dict[str, Any]:
    return {
        "jenkins_url": "http://localhost:8080",
        "jenkins_user": "admin",
        "jenkins_token": "",
        "job_name": "OmniCheck-SecurityCheck",
        "interval_days": 7,
        "run_hour": 9,
        "run_minute": 0,
        "scan_mode": "sql_and_pc",  # "sql_and_pc" | "pc_only" | "waf_only"
        "sql_server": "localhost",
        "sql_database": "master",
        "sql_port": "1433",
        "sql_windows_auth": True,
        "sql_username": "",
        "sql_password": "",
        "waf_enabled": True,
        "waf_targets": "http://localhost:8091,http://localhost:8092,http://localhost:8093",
        "fail_on_waf_bypass": True,
        "fail_on_false_positive": True,
        "min_score": 0,
        "fail_on_critical": False,
        "email_enabled": True,
        "smtp_preset": "Gmail (STARTTLS :587)",
        "smtp_host": "smtp.gmail.com",
        "smtp_port": 587,
        "smtp_use_tls": True,
        "smtp_user": "",
        "smtp_password": "",
        "email_to": "",
    }


def load_automation_config(path: str = DEFAULT_CONFIG_PATH) -> Dict[str, Any]:
    cfg = default_automation_config()
    if os.path.isfile(path):
        try:
            with open(path, "r", encoding="utf-8") as fh:
                saved = json.load(fh)
            if isinstance(saved, dict):
                cfg.update(saved)
        except Exception:
            pass
    return cfg


def save_automation_config(cfg: Dict[str, Any], path: str = DEFAULT_CONFIG_PATH) -> str:
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(cfg, fh, indent=2, ensure_ascii=False)
    return path


def days_to_cron(interval_days: int, hour: int = 9, minute: int = 0) -> Tuple[str, str]:
    """Converts interval in days + HH:MM into a Jenkins Cron expression and human label."""
    days = max(1, min(31, int(interval_days)))
    h = max(0, min(23, int(hour)))
    m = max(0, min(59, int(minute)))
    hhmm = f"{h:02d}:{m:02d}"

    if days == 1:
        return f"{m} {h} * * *", f"Her gün saat {hhmm}"
    if days == 7:
        return f"{m} {h} * * 1", f"Haftada bir (Pazartesi) saat {hhmm}"
    if days == 30 or days == 31:
        return f"{m} {h} 1 * *", f"Ayda bir (ayın 1'i) saat {hhmm}"
    return f"{m} {h} */{days} * *", f"Her {days} günde bir saat {hhmm}"


def build_cli_command(cfg: Dict[str, Any], config_path: str = DEFAULT_CONFIG_PATH) -> str:
    """Builds the Windows command Jenkins will execute to run SecurityCheck headlessly."""
    venv_py = os.path.join(MAIN_ROOT, "venv", "Scripts", "python.exe")
    python_exe = venv_py if os.path.isfile(venv_py) else "python"
    cli_py = os.path.join(SECURITY_DIR, "cli.py")

    parts = [f'"{python_exe}"', f'"{cli_py}"', "--config-file", f'"{config_path}"']
    scan_mode = cfg.get("scan_mode", "sql_and_pc")
    waf_targets = str(cfg.get("waf_targets") or "http://localhost:8091,http://localhost:8092,http://localhost:8093").strip()
    if scan_mode == "waf_only":
        parts.append("--waf-only")
    elif scan_mode == "pc_only":
        parts.append("--pc-only")

    if scan_mode == "waf_only" or cfg.get("waf_enabled"):
        if waf_targets:
            parts.extend(["--waf-targets", f'"{waf_targets}"'])
        if cfg.get("fail_on_waf_bypass"):
            parts.append("--fail-on-waf-bypass")
        if cfg.get("fail_on_false_positive"):
            parts.append("--fail-on-false-positive")

    if cfg.get("email_enabled"):
        parts.append("--send-email")
    if cfg.get("fail_on_critical"):
        parts.append("--fail-on-critical")
    min_score = int(cfg.get("min_score") or 0)
    if min_score > 0:
        parts.extend(["--min-score", str(min_score)])
    return " ".join(parts)


def generate_jenkins_job_xml(cfg: Dict[str, Any], config_path: str = DEFAULT_CONFIG_PATH) -> str:
    """Generates a valid Jenkins Freestyle Project config.xml with TimerTrigger & report archival."""
    cron_expr, human_desc = days_to_cron(
        cfg.get("interval_days", 7),
        cfg.get("run_hour", 9),
        cfg.get("run_minute", 0),
    )
    cli_cmd = build_cli_command(cfg, config_path)
    out_dir = os.path.join(SECURITY_DIR, "output")

    # Copy reports into Jenkins workspace so Jenkins can archive HTML & JUnit XML cleanly
    batch_script = (
        "@echo off\r\n"
        f"echo [OmniCheck] Zamanlanmis Guvenlik Taramasi Basliyor ({human_desc})...\r\n"
        f"{cli_cmd}\r\n"
        "set SCAN_EXIT=%ERRORLEVEL%\r\n"
        "if not exist reports mkdir reports\r\n"
        f'if exist "{out_dir}\\SQL_Security_Check_Raporu.html" copy /Y "{out_dir}\\SQL_Security_Check_Raporu.html" reports\\\r\n'
        f'if exist "{out_dir}\\security_junit.xml" copy /Y "{out_dir}\\security_junit.xml" reports\\\r\n'
        f'if exist "{out_dir}\\security_summary.json" copy /Y "{out_dir}\\security_summary.json" reports\\\r\n'
        "exit /b %SCAN_EXIT%\r\n"
    )

    desc = (
        f"OmniCheck otomatik guvenlik taramasi ({human_desc}). "
        f"E-posta bildirimi: {'Acik -> ' + str(cfg.get('email_to') or '-') if cfg.get('email_enabled') else 'Kapali'}."
    )

    return f"""<?xml version='1.1' encoding='UTF-8'?>
<project>
  <actions/>
  <description>{xml_escape(desc)}</description>
  <keepDependencies>false</keepDependencies>
  <properties/>
  <scm class="hudson.scm.NullSCM"/>
  <canRoam>true</canRoam>
  <disabled>false</disabled>
  <blockBuildWhenDownstreamBuilding>false</blockBuildWhenDownstreamBuilding>
  <blockBuildWhenUpstreamBuilding>false</blockBuildWhenUpstreamBuilding>
  <triggers>
    <hudson.triggers.TimerTrigger>
      <spec>{xml_escape(cron_expr)}</spec>
    </hudson.triggers.TimerTrigger>
  </triggers>
  <concurrentBuild>false</concurrentBuild>
  <builders>
    <hudson.tasks.BatchFile>
      <command>{xml_escape(batch_script)}</command>
      <configuredLocalRules/>
    </hudson.tasks.BatchFile>
  </builders>
  <publishers>
    <hudson.tasks.ArtifactArchiver>
      <artifacts>reports/*</artifacts>
      <allowEmptyArchive>true</allowEmptyArchive>
      <onlyIfSuccessful>false</onlyIfSuccessful>
      <fingerprint>false</fingerprint>
      <defaultExcludes>true</defaultExcludes>
      <caseSensitive>true</caseSensitive>
      <followSymlinks>false</followSymlinks>
    </hudson.tasks.ArtifactArchiver>
    <hudson.tasks.junit.JUnitResultArchiver>
      <testResults>reports/security_junit.xml</testResults>
      <keepLongStdio>false</keepLongStdio>
      <healthScaleFactor>1.0</healthScaleFactor>
      <allowEmptyResults>true</allowEmptyResults>
    </hudson.tasks.junit.JUnitResultArchiver>
  </publishers>
  <buildWrappers/>
</project>
"""


def write_jenkinsfile(cfg: Dict[str, Any]) -> str:
    """Writes/updates a Declarative Jenkinsfile in the OmniCheck repo root."""
    cron_expr, human_desc = days_to_cron(
        cfg.get("interval_days", 7),
        cfg.get("run_hour", 9),
        cfg.get("run_minute", 0),
    )
    email_flag = "--send-email" if cfg.get("email_enabled") else ""
    fail_flag = "--fail-on-critical" if cfg.get("fail_on_critical") else ""
    min_score = int(cfg.get("min_score") or 0)
    score_flag = f"--min-score {min_score}" if min_score > 0 else ""
    waf_targets_default = str(cfg.get("waf_targets") or "http://localhost:8091,http://localhost:8092,http://localhost:8093").replace("'", "")
    waf_enabled_default = "true" if cfg.get("waf_enabled", True) or cfg.get("scan_mode") == "waf_only" else "false"
    fail_bypass_default = "true" if cfg.get("fail_on_waf_bypass", True) else "false"
    fail_fp_default = "true" if cfg.get("fail_on_false_positive", True) else "false"

    scan_flags = " ".join(x for x in (email_flag, fail_flag, score_flag) if x)

    jenkinsfile_content = f"""// OmniCheck SecurityCheck - Declarative Jenkins Pipeline
// Zamanlama: {human_desc} ({cron_expr})
pipeline {{
    agent any

    triggers {{
        cron('{cron_expr}')
    }}

    parameters {{
        booleanParam(name: 'RUN_WAF_GATE', defaultValue: {waf_enabled_default}, description: 'Coklu WAF Bypass & False Positive Guvenlik Kapisini calistir')
        booleanParam(name: 'WAF_ONLY', defaultValue: false, description: 'Yalnizca WAF testini calistir (SQL/PC taramasini atla)')
        string(name: 'WAF_TARGETS', defaultValue: '{waf_targets_default}', description: 'Virgulle ayrilmis WAF hedef URL listesi')
        booleanParam(name: 'FAIL_ON_WAF_BYPASS', defaultValue: {fail_bypass_default}, description: 'WAF Bypass yakalandiginda build basarisiz olsun (exit code 1)')
        booleanParam(name: 'FAIL_ON_FALSE_POSITIVE', defaultValue: {fail_fp_default}, description: 'WAF False Positive yakalandiginda build basarisiz olsun (exit code 1)')
        booleanParam(name: 'RUN_NETCHECK_GATE', defaultValue: true, description: 'NetCheck Ag Saldiri Yuzeyi & Drift Guvenlik Kapisini calistir')
        string(name: 'NETCHECK_TARGET', defaultValue: '127.0.0.1', description: 'NetCheck RFC 1918 / Local hedef IP veya CIDR')
        booleanParam(name: 'FAIL_ON_NETCHECK_DRIFT', defaultValue: true, description: 'NetCheck yeni port/Rogue Host/ARP Spoofing drift bulursa build basarisiz olsun')
    }}

    options {{
        timestamps()
        buildDiscarder(logRotator(numToKeepStr: '15'))
    }}

    stages {{
        stage('Ortam Kontrolu') {{
            steps {{
                bat '''
                    if not exist venv (
                        python -m venv venv
                        venv\\\\Scripts\\\\pip.exe install -r requirements.txt
                    )
                '''
            }}
        }}

        stage('OmniCheck Security Scan') {{
            when {{
                expression {{ return !params.WAF_ONLY }}
            }}
            steps {{
                script {{
                    def skipWaf = params.RUN_WAF_GATE ? " --skip-waf" : ""
                    bat "venv\\\\Scripts\\\\python.exe SecurityCheck\\\\cli.py --config-file SecurityCheck\\\\automation_config.json {scan_flags}${{skipWaf}}"
                    if (params.RUN_WAF_GATE) {{
                        bat 'if exist SecurityCheck\\\\output\\\\security_junit.xml copy /Y SecurityCheck\\\\output\\\\security_junit.xml SecurityCheck\\\\output\\\\host_security_junit.xml'
                    }}
                }}
            }}
        }}

        stage('WAF Security & Bypass Gate') {{
            when {{
                expression {{ return params.RUN_WAF_GATE || params.WAF_ONLY }}
            }}
            steps {{
                script {{
                    def wafArgs = "--waf-only --waf-targets \\"${{params.WAF_TARGETS}}\\""
                    if (params.FAIL_ON_WAF_BYPASS) {{
                        wafArgs += " --fail-on-waf-bypass"
                    }}
                    if (params.FAIL_ON_FALSE_POSITIVE) {{
                        wafArgs += " --fail-on-false-positive"
                    }}
                    if ("{email_flag}") {{
                        wafArgs += " {email_flag}"
                    }}
                    bat "venv\\\\Scripts\\\\python.exe SecurityCheck\\\\cli.py --config-file SecurityCheck\\\\automation_config.json ${{wafArgs}}"
                }}
            }}
        }}

        stage('NetCheck Network & Drift Gate') {{
            when {{
                expression {{ return params.RUN_NETCHECK_GATE }}
            }}
            steps {{
                script {{
                    def netArgs = "--target \\"${{params.NETCHECK_TARGET}}\\""
                    if (params.FAIL_ON_NETCHECK_DRIFT) {{
                        netArgs += " --fail-on-drift"
                    }}
                    bat "venv\\\\Scripts\\\\python.exe NetCheck\\\\cli.py ${{netArgs}}"
                }}
            }}
        }}
    }}

    post {{
        always {{
            archiveArtifacts artifacts: 'SecurityCheck/output/SQL_Security_Check_Raporu.html, SecurityCheck/output/security_summary.json, SecurityCheck/output/*security_junit.xml, NetCheck/output/NetCheck_Guvenlik_Raporu.html, NetCheck/output/netcheck_summary.json, NetCheck/output/netcheck_junit.xml', allowEmptyArchive: true
            junit allowEmptyResults: true, testResults: 'SecurityCheck/output/*security_junit.xml, NetCheck/output/netcheck_junit.xml'
        }}
    }}
}}
"""
    jf_path = os.path.join(MAIN_ROOT, "Jenkinsfile")
    with open(jf_path, "w", encoding="utf-8") as fh:
        fh.write(jenkinsfile_content)
    return jf_path


class JenkinsClient:
    def __init__(self, base_url: str, username: str = "", api_token: str = ""):
        self.base_url = base_url.strip().rstrip("/")
        self.username = username.strip()
        self.api_token = api_token.strip()

    def _auth_headers(self) -> Dict[str, str]:
        headers: Dict[str, str] = {}
        if self.username and self.api_token:
            raw = f"{self.username}:{self.api_token}".encode("utf-8")
            headers["Authorization"] = "Basic " + base64.b64encode(raw).decode("ascii")
        return headers

    def _get_crumb(self) -> Dict[str, str]:
        url = f"{self.base_url}/crumbIssuer/api/json"
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                field = data.get("crumbRequestField")
                crumb = data.get("crumb")
                if field and crumb:
                    return {field: crumb}
        except Exception:
            pass
        return {}

    def test_connection(self) -> Tuple[bool, str]:
        if not self.base_url:
            return False, "Jenkins URL boş olamaz."
        url = f"{self.base_url}/api/json?tree=mode,nodeDescription"
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=12) as resp:
                ver = resp.headers.get("X-Jenkins", "Bilinmiyor")
                return True, f"Jenkins bağlantısı başarılı! (Sürüm: {ver})"
        except urllib.error.HTTPError as e:
            if e.code in (401, 403):
                return False, f"Yetkilendirme hatası (HTTP {e.code}): Kullanıcı adı veya API Token hatalı."
            return False, f"Jenkins HTTP Hatası: {e.code} {e.reason}"
        except Exception as exc:
            return False, f"Jenkins'e ulaşılamadı: {exc}"

    def _job_exists(self, job_name: str) -> bool:
        encoded = urllib.parse.quote(job_name, safe="")
        url = f"{self.base_url}/job/{encoded}/api/json?tree=name"
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10):
                return True
        except Exception:
            return False

    def create_or_update_job(self, job_name: str, xml_config: str) -> Tuple[bool, str]:
        if not self.base_url or not job_name.strip():
            return False, "Jenkins URL ve Job adı zorunludur."
        headers = self._auth_headers()
        headers.update(self._get_crumb())
        headers["Content-Type"] = "application/xml; charset=utf-8"

        encoded_name = urllib.parse.quote(job_name.strip(), safe="")
        exists = self._job_exists(job_name.strip())
        if exists:
            url = f"{self.base_url}/job/{encoded_name}/config.xml"
            action_tr = "güncellendi"
        else:
            url = f"{self.base_url}/createItem?name={encoded_name}"
            action_tr = "oluşturuldu"

        req = urllib.request.Request(
            url, data=xml_config.encode("utf-8"), headers=headers, method="POST"
        )
        try:
            with urllib.request.urlopen(req, timeout=15):
                return True, f"Jenkins görevi '{job_name}' başarıyla {action_tr}!"
        except urllib.error.HTTPError as e:
            return False, f"Jenkins Job hatası (HTTP {e.code}): {e.reason}"
        except Exception as exc:
            return False, f"Jenkins Job aktarım hatası: {exc}"

    def trigger_build(self, job_name: str) -> Tuple[bool, str]:
        encoded_name = urllib.parse.quote(job_name.strip(), safe="")
        url = f"{self.base_url}/job/{encoded_name}/build"
        headers = self._auth_headers()
        headers.update(self._get_crumb())
        req = urllib.request.Request(url, data=b"", headers=headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=12):
                return True, f"'{job_name}' taraması Jenkins'te tetiklendi!"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False, f"'{job_name}' görevi Jenkins'te henüz yok — önce '🚀 Kaydet & Jenkins'e Aktar' butonuna basın."
            return False, f"Build tetikleme hatası (HTTP {e.code}): {e.reason}"
        except Exception as exc:
            return False, f"Build tetiklenemedi: {exc}"

    def get_last_build_status(self, job_name: str) -> Tuple[bool, str]:
        encoded_name = urllib.parse.quote(job_name.strip(), safe="")
        url = f"{self.base_url}/job/{encoded_name}/lastBuild/api/json?tree=number,result,building,url"
        req = urllib.request.Request(url, headers=self._auth_headers(), method="GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                num = data.get("number", "?")
                status = "ÇALIŞIYOR..." if data.get("building") else (data.get("result") or "Bilinmiyor")
                return True, f"Son Build #{num} — Durum: {status}"
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return False, "Bu görev henüz hiç çalıştırılmamış."
            return False, f"Durum okunamadı (HTTP {e.code})"
        except Exception as exc:
            return False, f"Durum alınamadı: {exc}"
