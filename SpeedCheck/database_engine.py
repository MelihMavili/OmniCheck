from sqlalchemy import create_engine, inspect, text
import urllib.parse

class DatabaseExplorer:
    def __init__(self, server, port="", username="", password="", use_windows_auth=True, driver="{ODBC Driver 17 for SQL Server}"):
        """
        Veritabanı bağlantısı için gerekli tüm konfigürasyonları hafızaya alır.
        Pop-up arayüzünden gelen Windows Auth veya SQL Auth tercihlerini barındırır.
        """
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.use_windows_auth = use_windows_auth
        self.driver = driver
        
        self.engine = None
        self.inspector = None
        self.current_database = None

    def connect(self, database="master"):
        """Belirtilen veritabanına seçilen yetkilendirme yöntemiyle bağlanır."""
        try:
            self.current_database = database
            
            full_server = f"{self.server},{self.port}" if self.port else self.server
            
            conn_str = (
                f"DRIVER={self.driver};"
                f"SERVER={full_server};"
                f"DATABASE={self.current_database};"
                "TrustServerCertificate=yes;"
            )
            
            if self.use_windows_auth:
                conn_str += "Trusted_Connection=yes;"
            else:
                conn_str += f"UID={self.username};PWD={self.password};"

            params = urllib.parse.quote_plus(conn_str)
            
            self.engine = create_engine(f"mssql+pyodbc:///?odbc_connect={params}", fast_executemany=True)
            
            with self.engine.connect() as conn:
                print(f"✅ [{full_server}] sunucusundaki [{self.current_database}] veritabanına bağlanıldı.")
            
            self.inspector = inspect(self.engine)
            return True
            
        except Exception as e:
            print(f"❌ Bağlantı hatası: {e}")
            return False

    def get_available_databases(self):
        """Sunucudaki sistem dışı veritabanlarını listeler."""
        if not self.engine:
            return []
        try:
            with self.engine.connect() as conn:
                query = text("SELECT name FROM sys.databases WHERE database_id > 4 AND state = 0 ORDER BY name")
                result = conn.execute(query)
                return [row[0] for row in result]
        except Exception as e:
            print(f"❌ Veritabanları listelenirken hata: {e}")
            return []

    def check_for_blocking(self):
        """
        Sunucudaki aktif istekleri tarar. Başka bir oturum tarafından 
        kilitlenmiş (blocking) sorguları, sürelerini ve metinlerini döndürür.
        """
        if not self.engine:
            return []
        try:
            with self.engine.connect() as conn:
                query = text("""
                    SELECT 
                        r.session_id,
                        r.blocking_session_id,
                        r.wait_type,
                        r.wait_time,
                        SUBSTRING(st.text, (r.statement_start_offset/2)+1,   
                            ((CASE r.statement_end_offset   
                              WHEN -1 THEN DATALENGTH(st.text)  
                             ELSE r.statement_end_offset END - r.statement_start_offset)/2) + 1) AS query_text
                    FROM sys.dm_exec_requests r
                    CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) st
                    WHERE r.blocking_session_id > 0
                """)
                result = conn.execute(query).fetchall()
                
                blocking_list = []
                for row in result:
                    blocking_list.append({
                        "session_id": row[0],
                        "blocking_session_id": row[1],
                        "wait_type": row[2],
                        "wait_time": row[3],
                        "query": str(row[4]).strip() if row[4] else "Bilinmeyen Sorgu"
                    })
                return blocking_list
        except Exception:
            return []
            
    def __init__(self, server, port="", username="", password="", use_windows_auth=True, driver="{ODBC Driver 17 for SQL Server}"):
        self.server = server
        self.port = port
        self.username = username
        self.password = password
        self.use_windows_auth = use_windows_auth
        self.driver = driver
        
        self.engine = None
        self.inspector = None
        self.current_database = None
        self.active_blocking_conn = None

    def get_active_sessions(self):
        """
        Sunucudaki aktif, uyumayan ve uzun süren oturumları (SPID, Süre, Durum, Sorgu) listeler.
        """
        if not self.engine:
            return []
        
        query = """
            SELECT 
                r.session_id AS spid,
                r.start_time,
                r.total_elapsed_time AS elapsed_ms,
                r.status,
                SUBSTRING(st.text, (r.statement_start_offset/2)+1,   
                    ((CASE r.statement_end_offset   
                      WHEN -1 THEN DATALENGTH(st.text)  
                      ELSE r.statement_end_offset END - r.statement_start_offset)/2) + 1) AS current_query
            FROM sys.dm_exec_requests r
            CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) st
            WHERE r.session_id > 50 AND r.session_id <> @@SPID
        """
        try:
            with self.engine.connect() as conn:
                result = conn.execute(text(query))
                sessions = []
                for row in result:
                    sessions.append({
                        "spid": row.spid,
                        "elapsed_sec": round((row.elapsed_ms or 0) / 1000.0, 2),
                        "status": row.status,
                        "query": (row.current_query or "").strip().replace('\n', ' ')
                    })
                return sessions
        except Exception as e:
            print(f"Aktif oturumlar çekilemedi: {e}")
            return []
        
    

    def kill_session(self, session_id):
           """
           Belirtilen SPID (session_id) oturumunu SQL Server üzerinde sonlandırır (KILL).
           """
           if not self.engine:
               return False
           try:
               from sqlalchemy import text
               with self.engine.connect().execution_options(isolation_level="AUTOCOMMIT") as conn:
                   conn.execute(text(f"KILL {session_id}"))
                   return True
           except Exception as e:
               print(f"Kill hatası: {e}")
               return False
        
    def simulate_blocking(self, table_name):
        """Belirtilen tabloyu kilitler ve durdurulana kadar veya süre bitene kadar tutar."""
        if not self.engine:
            return
        try:
            self.active_blocking_conn = self.engine.raw_connection()
            cursor = self.active_blocking_conn.cursor()
            
            cursor.execute("BEGIN TRANSACTION;")
            cursor.execute(f"SELECT TOP 1 * FROM {table_name} WITH (UPDLOCK, HOLDLOCK);")
            
            import time
            for _ in range(60): 
                if not self.active_blocking_conn:
                    break
                time.sleep(1)
                
            cursor.execute("ROLLBACK TRANSACTION;")
            cursor.close()
            self.active_blocking_conn.close()
            self.active_blocking_conn = None
        except Exception as e:
            print(f"❌ Blokaj simülasyonu sonlandırıldı veya hata: {e}")
            self.stop_blocking()

    def stop_blocking(self):
        """Aktif blokaj bağlantısını kapatarak kilitleri anında çözer."""
        try:
            if self.active_blocking_conn:
                self.active_blocking_conn.close()
                self.active_blocking_conn = None
        except Exception:
            pass
        
    def simulate_blocking(self, table_name="Ogrenciler"):
        """
        Test amacıyla belirtilen tabloya özel kilit (UPDLOCK) atar 
        ve 30 saniye boyunca serbest bırakmaz (Blocking simülasyonu).
        """
        if not self.engine:
            return
        try:
            conn = self.engine.raw_connection()
            cursor = conn.cursor()
            
            cursor.execute(f"BEGIN TRANSACTION;")
            cursor.execute(f"SELECT TOP 1 * FROM {table_name} WITH (UPDLOCK, HOLDLOCK);")
            
            import time
            time.sleep(30)
            
            cursor.execute("ROLLBACK TRANSACTION;")
            cursor.close()
            conn.close()
        except Exception as e:
            print(f"❌ Blocking simülasyon hatası: {e}")
            
    def get_all_tables_and_columns(self):
        """Seçilen veritabanındaki tabloları, kolonları ve PK yapılarını okur."""
        if not self.inspector or self.current_database == "master":
            return None

        schema_data = {}
        tables = self.inspector.get_table_names()

        for table in tables:
            schema_data[table] = []
            
            try:
                pk_constraint = self.inspector.get_pk_constraint(table)
                pk_columns = pk_constraint.get('constrained_columns', [])
            except Exception:
                pk_columns = []

            columns = self.inspector.get_columns(table)
            
            for col in columns:
                column_info = {
                    "name": col["name"],
                    "type": str(col["type"]),
                    "nullable": col["nullable"],
                    "primary_key": col["name"] in pk_columns
                }
                schema_data[table].append(column_info)
                
        return schema_data
    
    def get_waiting_queries(self):
        """
        Sistemde anlık olarak bekleyen (kuyruğa takılan) veya bloklanan sorguları getirir.
        """
        if not self.engine:
            return {"error": "Veritabanı bağlantısı yok."}
            
        query = """
        SELECT 
            r.session_id,
            r.wait_type,
            r.wait_time,
            r.blocking_session_id,
            SUBSTRING(t.text, (r.statement_start_offset/2)+1, 
            ((CASE r.statement_end_offset
                WHEN -1 THEN DATALENGTH(t.text)
                ELSE r.statement_end_offset
            END - r.statement_start_offset)/2) + 1) AS query_text
        FROM sys.dm_exec_requests r
        CROSS APPLY sys.dm_exec_sql_text(r.sql_handle) t
        WHERE r.session_id > 50 
          AND r.session_id <> @@SPID
          AND r.wait_type IS NOT NULL
        """
        try:
            from sqlalchemy import text
            with self.engine.connect() as conn:
                result = conn.execute(text(query)).fetchall()
                
                waits = []
                for row in result:
                    waits.append({
                        "session_id": row[0],
                        "wait_type": row[1],
                        "wait_time_ms": row[2],
                        "blocking_spid": row[3],
                        "query_text": row[4]
                    })
                return {"success": waits}
        except Exception as e:
            return {"error": str(e)}