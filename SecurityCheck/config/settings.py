"""
Configuration and data models for MS SQL Server & Windows Security Check.
"""

import os
from typing import Optional, List
import pyodbc
from pydantic import BaseModel, Field


def detect_sql_driver() -> str:
    """Detects the best installed SQL Server ODBC driver on this machine."""
    preferred = [
        "ODBC Driver 18 for SQL Server",
        "ODBC Driver 17 for SQL Server",
        "ODBC Driver 13 for SQL Server",
        "SQL Server Native Client 11.0",
        "SQL Server",
    ]
    try:
        installed = set(pyodbc.drivers())
        for drv in preferred:
            if drv in installed:
                return drv
    except Exception:
        pass
    return "ODBC Driver 17 for SQL Server"


class SecurityDBConfig(BaseModel):
    server: str = Field(default="localhost")
    database: str = Field(default="master")
    port: Optional[int] = Field(default=1433)
    use_windows_auth: bool = Field(default=True)
    username: Optional[str] = Field(default=None)
    password: Optional[str] = Field(default=None)
    driver: str = Field(default_factory=detect_sql_driver)
    connection_timeout: int = Field(default=15)

    def get_connection_string(self) -> str:
        server_address = self.server.strip()
        if self.port and "," not in server_address and "\\" not in server_address:
            server_address = f"{server_address},{self.port}"
        conn_str = f"DRIVER={{{self.driver}}};SERVER={server_address};DATABASE={self.database};"
        if self.use_windows_auth:
            conn_str += "Trusted_Connection=yes;"
        else:
            conn_str += f"UID={self.username};PWD={self.password};"
        if "Driver 18" in self.driver:
            conn_str += "TrustServerCertificate=yes;"
        return conn_str


class SecurityFinding(BaseModel):
    control_id: str
    category: str
    title: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, PASS, INFO
    cis_ref: str = ""
    summary: str
    evidence: str = ""
    remediation: str = ""
    remediation_code: str = ""
    finding_type: str = ""  # Optional tag: WAF_BYPASS, FALSE_POSITIVE, WAF_PASS, WAF_SKIPPED

    @property
    def is_important(self) -> bool:
        """Kritik ve Yüksek riskli bulgular arayüzde ve raporda ÖNEMLİ olarak etiketlenir."""
        return self.severity in ("CRITICAL", "HIGH")


class SecurityAppConfig(BaseModel):
    db: SecurityDBConfig = Field(default_factory=SecurityDBConfig)
    waf_targets: List[str] = Field(
        default_factory=lambda: [
            "http://localhost:8091",
            "http://localhost:8092",
            "http://localhost:8093",
        ]
    )
    output_dir: str = Field(
        default_factory=lambda: os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "output"
        )
    )

    def ensure_output_dir(self) -> str:
        os.makedirs(self.output_dir, exist_ok=True)
        return self.output_dir


def calculate_security_score(findings: List[SecurityFinding]) -> int:
    """Computes a 0-100 security score weighted by finding severities."""
    penalties = {
        "CRITICAL": 12,
        "HIGH": 8,
        "MEDIUM": 4,
        "LOW": 1,
        "PASS": 0,
        "INFO": 0,
    }
    total_penalty = sum(penalties.get(f.severity, 0) for f in findings)
    return max(0, min(100, 100 - total_penalty))


config = SecurityAppConfig()
