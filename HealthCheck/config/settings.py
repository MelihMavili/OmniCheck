"""
Configuration module for MS SQL Server Health Check Application.
Supports both Windows Authentication and SQL Authentication.
"""

import os
from typing import Optional
from pydantic import BaseModel, Field

class DatabaseConfig(BaseModel):
    server: str = Field(default="localhost", description="SQL Server address (IP, Hostname or Instance)")
    database: str = Field(default="master", description="Target database to connect initially")
    port: Optional[int] = Field(default=1433, description="SQL Server TCP Port")
    use_windows_auth: bool = Field(default=True, description="True for Windows Auth, False for SQL Auth")
    username: Optional[str] = Field(default=None, description="SQL Username (if use_windows_auth is False)")
    password: Optional[str] = Field(default=None, description="SQL Password (if use_windows_auth is False)")
    driver: str = Field(default="ODBC Driver 17 for SQL Server", description="pyodbc driver name")
    connection_timeout: int = Field(default=15, description="Connection timeout in seconds")
    query_timeout: int = Field(default=60, description="Query execution timeout in seconds")

    def get_connection_string(self) -> str:
        """Constructs pyodbc connection string based on authentication method."""
        server_address = self.server
        if self.port and "," not in server_address:
            server_address = f"{self.server},{self.port}"
        conn_str = f"DRIVER={{{self.driver}}};SERVER={server_address};DATABASE={self.database};"
        if self.use_windows_auth:
            conn_str += "Trusted_Connection=yes;"
        else:
            conn_str += f"UID={self.username};PWD={self.password};"
        return conn_str

class ReportMetadata(BaseModel):
    company_name: str = Field(default="MÜŞTERİ FİRMA", description="Target client company name")
    report_title: str = Field(default="MICROSOFT SQL SERVER SAĞLIK TARAMASI RAPORU", description="Main Report Title")
    subtitle: str = Field(default="Destek • Yönetim • Analiz • İyileştirme", description="Subtitle")
    report_date: str = Field(default="05.08.2026", description="Report Generation Date")
    consultants: list[str] = Field(
        default=["DBA Uzmanı"], 
        description="Names of consultants performing the health check"
    )

import sys

def get_diskspd_path():
    if getattr(sys, 'frozen', False):
        base_path = getattr(sys, '_MEIPASS', os.path.dirname(sys.executable))
        # PyInstaller 6+ onedir uses _internal, but sys._MEIPASS should point to it.
        # Just in case, let's also check _internal explicitly if it's not found.
        p1 = os.path.join(base_path, "diskspd.exe")
        p2 = os.path.join(os.path.dirname(sys.executable), "_internal", "diskspd.exe")
        if os.path.exists(p1): return p1
        if os.path.exists(p2): return p2
        return p1
    return os.path.join(os.getcwd(), "diskspd.exe")

class AppConfig(BaseModel):
    db: DatabaseConfig = Field(default_factory=DatabaseConfig)
    report: ReportMetadata = Field(default_factory=ReportMetadata)
    diskspd_path: str = Field(default_factory=get_diskspd_path, description="Path to diskspd.exe executable")
    output_dir: str = Field(default=os.path.join(os.getcwd(), "output"), description="Output directory for generated Word reports")

    @property
    def output_report_file(self) -> str:
        return os.path.join(self.output_dir, "SQL_Server_Health_Check_Raporu.docx")

config = AppConfig()
