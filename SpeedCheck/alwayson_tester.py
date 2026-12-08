from sqlalchemy import text

class AlwaysOnEngine:
    def __init__(self, primary_explorer):
        """
        AlwaysOn motoru, primary veritabanı bağlantısını alarak
        AG (Availability Groups) metriklerini sürekli olarak sorgular.
        """
        self.db = primary_explorer

    def get_ag_metrics(self):
        """
        sys.dm_hadr_database_replica_states üzerinden DR node'una ait
        Log Send Queue (Gönderilmeyi bekleyen veri) ve 
        Redo Queue (DR'da işlenmeyi bekleyen veri) boyutlarını KB olarak döndürür.
        """
        if not self.db or not self.db.engine:
            return {"error": "Veritabanı bağlantısı bulunamadı."}
        
        query = """
        SELECT 
            ag.name AS AG_Name,
            ar.replica_server_name AS Replica_Name,
            DB_NAME(drs.database_id) AS Database_Name,
            drs.synchronization_state_desc AS Sync_State,
            ISNULL(drs.log_send_queue_size, 0) AS Log_Send_Queue_KB,
            ISNULL(drs.redo_queue_size, 0) AS Redo_Queue_KB
        FROM sys.dm_hadr_database_replica_states drs
        INNER JOIN sys.availability_groups ag ON drs.group_id = ag.group_id
        INNER JOIN sys.availability_replicas ar ON drs.replica_id = ar.replica_id
        WHERE drs.is_local = 0
        """
        
        try:
            with self.db.engine.connect() as conn:
                result = conn.execute(text(query)).fetchall()
                
                if not result:
                    return {"error": "Bu sunucuda aktif bir AlwaysOn Availability Group bulunamadı veya is_local=0 node'u yok."}
                
                metrics = []
                for row in result:
                    metrics.append({
                        "ag_name": row[0],
                        "replica_name": row[1],
                        "db_name": row[2],
                        "sync_state": row[3],
                        "log_send_kb": row[4],
                        "redo_queue_kb": row[5]
                    })
                return {"success": metrics}
                
        except Exception as e:
            return {"error": str(e)}