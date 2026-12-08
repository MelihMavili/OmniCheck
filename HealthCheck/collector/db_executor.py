"""
Database Executor Module.
Executes T-SQL queries safely using pyodbc and returns structured results (list of dicts or DataFrames).
"""

import pyodbc
from typing import List, Dict, Any, Optional
import pandas as pd
from config.settings import DatabaseConfig

class DBExecutor:
    def __init__(self, db_config: DatabaseConfig):
        self.config = db_config

    def get_connection(self) -> pyodbc.Connection:
        """Establishes and returns a pyodbc connection with proper encoding set."""
        conn_str = self.config.get_connection_string()
        conn = pyodbc.connect(conn_str, timeout=self.config.connection_timeout)
        conn.setdecoding(pyodbc.SQL_CHAR, encoding='utf-8')
        conn.setdecoding(pyodbc.SQL_WCHAR, encoding='utf-8')
        conn.add_output_converter(-16, lambda val: val.decode('utf-16le', errors='ignore') if isinstance(val, bytes) else (val if val is not None else ""))
        return conn

    def test_connection(self) -> tuple[bool, str]:
        """Tests the pyodbc connection and returns (success_bool, message_str)."""
        try:
            conn = self.get_connection()
            cursor = conn.cursor()
            cursor.execute("SELECT @@VERSION AS ver, SERVERPROPERTY('ServerName') AS server_name;")
            row = cursor.fetchone()
            conn.close()
            if row:
                return True, f"Bağlantı Başarılı! Sunucu: {row[1]}, Sürüm: {row[0][:40]}..."
            return True, "Bağlantı Başarılı!"
        except Exception as e:
            return False, f"Bağlantı Hatası: {str(e)}"

    def execute_query(self, query: str, params: Optional[tuple] = None) -> List[Dict[str, Any]]:
        """
        Executes a SQL query and returns results as a list of dictionaries.
        """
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

            columns = [column[0] for column in cursor.description]
            results = []
            for row in cursor.fetchall():
                results.append(dict(zip(columns, row)))
            return results
        except Exception as e:
            print(f"[DBExecutor Error] Query execution failed: {e}")
            raise e
        finally:
            if conn:
                conn.close()

    def execute_to_dataframe(self, query: str, params: Optional[tuple] = None) -> pd.DataFrame:
        """
        Executes a SQL query and returns results as a pandas DataFrame.
        """
        conn = None
        try:
            conn = self.get_connection()
            df = pd.read_sql_query(query, conn, params=params)
            return df
        except Exception as e:
            print(f"[DBExecutor Error] Query execution to DataFrame failed: {e}")
            return pd.DataFrame()
        finally:
            if conn:
                conn.close()
