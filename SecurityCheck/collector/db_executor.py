"""
Read-only Database Executor for Security Check.
"""

from typing import List, Dict, Any, Optional, Tuple
import pyodbc
from config.settings import SecurityDBConfig


class DBExecutor:
    def __init__(self, db_config: SecurityDBConfig):
        self.config = db_config

    def get_connection(self) -> pyodbc.Connection:
        conn_str = self.config.get_connection_string()
        conn = pyodbc.connect(conn_str, timeout=self.config.connection_timeout)
        conn.setdecoding(pyodbc.SQL_CHAR, encoding="utf-8")
        conn.setdecoding(pyodbc.SQL_WCHAR, encoding="utf-8")
        conn.add_output_converter(
            -16,
            lambda val: val.decode("utf-16le", errors="ignore")
            if isinstance(val, bytes)
            else (val if val is not None else ""),
        )
        return conn

    def test_connection(self) -> Tuple[bool, str, Dict[str, Any]]:
        """Tests SQL connection and returns (ok, message, server_info)."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT
                    CAST(SERVERPROPERTY('ServerName') AS NVARCHAR(256)) AS server_name,
                    CAST(SERVERPROPERTY('ProductVersion') AS NVARCHAR(128)) AS product_version,
                    CAST(SERVERPROPERTY('Edition') AS NVARCHAR(256)) AS edition,
                    CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS INT) AS win_only,
                    @@VERSION AS full_version;
                """
            )
            row = cursor.fetchone()
            conn.close()
            info = {}
            if row:
                info = {
                    "server_name": str(row[0] or ""),
                    "product_version": str(row[1] or ""),
                    "edition": str(row[2] or ""),
                    "win_only": bool(row[3]),
                    "full_version": str(row[4] or "").splitlines()[0],
                }
                return (
                    True,
                    f"Bağlantı Başarılı! Sunucu: {info['server_name']} ({info['product_version']})",
                    info,
                )
            return True, "Bağlantı Başarılı!", info
        except Exception as exc:
            return False, f"Bağlantı Hatası: {exc}", {}

    def execute_query(self, query: str, params: Optional[tuple] = None) -> List[Dict[str, Any]]:
        conn = None
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            if params:
                cursor.execute(query, params)
            else:
                cursor.execute(query)

            if not cursor.description:
                return []

            columns = [col[0] for col in cursor.description]
            return [dict(zip(columns, row)) for row in cursor.fetchall()]
        finally:
            if conn:
                conn.close()
