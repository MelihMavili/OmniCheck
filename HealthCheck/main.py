"""
Main Execution Script for MS SQL Server Health Check Automation.
Executes all OS, Cluster, Instance, DB, Query, and Monitoring checks,
generating dark-mode SSMS / Terminal screenshot proof images for each check output.
"""

import os
import sys

# UAC Admin ile calistirildiginda CWD System32'ye kayar, bunu engellemek icin EXE dizinine donuyoruz.
if getattr(sys, 'frozen', False):
    os.chdir(os.path.dirname(sys.executable))

from config.settings import config
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner
from collector.os_collector import OSCollector
from collector.cl_collector import CLCollector
from collector.ins_collector import INSCollector
from collector.db_collector import DBCollector
from collector.qry_collector import QRYCollector
from collector.mon_collector import MONCollector
from reporter.docx_builder import DocxBuilder
from reporter.table_formatter import add_control_table
from reporter.chart_generator import ChartGenerator
from reporter.output_image_generator import OutputImageGenerator

def run_health_check():
    print("=" * 60)
    print("MS SQL SERVER HEALTH CHECK OTOMASYON UYGULAMASI")
    print("=" * 60)
    print(f"Target Server: {config.db.server}")
    print(f"Auth Method  : {'Windows Authentication' if config.db.use_windows_auth else 'SQL Authentication'}")
    print(f"diskspd Path : {config.diskspd_path}")
    print("-" * 60)

    # Generate env_data dynamically
    env_data = {}
    try:
        db_exec = DBExecutor(config.db)
        ps_runner = PSRunner(diskspd_path=config.diskspd_path)
    except Exception as e:
        print(f"[Main] Core initialization error for env data: {e}")
        db_exec = None
        ps_runner = None

    if db_exec:
        try:
            srv = db_exec.execute_query("SELECT @@SERVERNAME AS s")
            env_data["server_name"] = srv[0]['s'] if srv else "Unknown"
        except Exception:
            env_data["server_name"] = "Unknown"
            
        try:
            ins = db_exec.execute_query("SELECT @@SERVICENAME AS s")
            env_data["instance_name"] = ins[0]['s'] if ins else "MSSQLSERVER"
        except Exception:
            env_data["instance_name"] = "MSSQLSERVER"
            
        try:
            ver = db_exec.execute_query("SELECT SERVERPROPERTY('ProductVersion') AS v, SERVERPROPERTY('ProductLevel') AS pl, SERVERPROPERTY('ProductUpdateLevel') AS pu, SERVERPROPERTY('Edition') AS e")
            if ver:
                v = ver[0].get('v')
                pl = ver[0].get('pl')
                pu = ver[0].get('pu')
                e = ver[0].get('e')
                env_data["database_version"] = str(v) if v else "Unknown"
                env_data["product_level"] = f"{pl} {pu}" if pu else str(pl)
                env_data["database_edition"] = str(e) if e else "Unknown"
            else:
                env_data["database_version"] = "Unknown"
                env_data["product_level"] = "Unknown"
                env_data["database_edition"] = "Unknown"
        except Exception:
            env_data["database_version"] = "Unknown"
            env_data["product_level"] = "Unknown"
            env_data["database_edition"] = "Unknown"
            
    if ps_runner:
        try:
            mfg = ps_runner.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Manufacturer").strip()
            env_data["manufacturer"] = mfg if mfg else "Unknown"
        except Exception:
            env_data["manufacturer"] = "Unknown"
            
        try:
            mod = ps_runner.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Model").strip()
            env_data["model"] = mod if mod else "Unknown"
        except Exception:
            env_data["model"] = "Unknown"
            
        try:
            os_ver = ps_runner.run_powershell_script("(Get-CimInstance Win32_OperatingSystem).Caption").strip()
            env_data["operating_system"] = os_ver if os_ver else "Unknown"
        except Exception:
            env_data["operating_system"] = "Unknown"

    env_data["node"] = "1"
    env_data["hard_role"] = "STAND ALONE"
    env_data["availability_mode"] = "N/A"
    env_data["failover_mode"] = "N/A"

    print("[1/5] Word Rapor Motoru Başlatılıyor...")
    docx_builder = DocxBuilder(output_filepath=config.output_report_file)
    docx_builder.add_cover_page()
    docx_builder.add_executive_summary()
    docx_builder.add_server_info_tables(env_data=env_data)

    db_exec = DBExecutor(config.db)
    ps_runner = PSRunner(diskspd_path=config.diskspd_path)
    img_gen = OutputImageGenerator(output_dir=os.path.join(config.output_dir, "proof_images"))

    # Helper function to add table with generated screenshot image from live query results
    def process_check(check):
        q_out = check.get("query_output", "")
        raw_d = check.get("raw_data", None)
        img_path = img_gen.generate_proof_image(check["control_code"], q_out, check.get("script_code"), raw_data=raw_d) if (q_out or raw_d) else None
        add_control_table(
            doc=docx_builder.doc,
            control_code=check["control_code"],
            title=check["title"],
            impact=check["impact"],
            finding_detail=check["finding_detail"],
            findings=check["findings"],
            recommendations=check["recommendations"],
            script_code=check.get("script_code"),
            query_output=check.get("query_output"),
            proof_image_path=img_path
        )

    # Step 2: Collect OS & Hardware Checks (OS)
    print("[2/5] 1. İşletim Sistemi ve Donanım Kontrolleri (OS) Yürütülüyor...")
    docx_builder.add_section_header("1. İşletim Sistemi ve Donanım Kontrolleri (OS)", level=2)
    os_col = OSCollector(db_exec, ps_runner)
    for check in os_col.collect_all_os_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    # Step 3: Collect Cluster & HA/DR Checks (CL) & Instance Checks (INS)
    print("[3/5] 2. Cluster (CL) ve 3. Instance (INS) Seviyesi Kontroller Yürütülüyor...")
    docx_builder.add_section_header("2. Cluster / Yüksek Erişilebilirlik / Felaket Kurtarma Seviyesi Kontrolleri (CL)", level=2)
    cl_col = CLCollector(db_exec)
    for check in cl_col.collect_all_cl_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    docx_builder.add_section_header("3. Instance Seviyesi Kontrolleri (INS)", level=2)
    ins_col = INSCollector(db_exec)
    for check in ins_col.collect_all_ins_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    # Step 4: Collect Database (DB), Query (QRY) & Monitoring (MON)
    print("[4/5] 4. Veritabanı (DB), 5. Sorgu (QRY) ve 6. İzleme (MON) Kontrolleri Yürütülüyor...")
    docx_builder.add_section_header("4. Veritabanı Seviyesi Kontrolleri (DB)", level=2)
    db_col = DBCollector(db_exec)
    for check in db_col.collect_all_db_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    docx_builder.add_section_header("5. Sorgu ve Uygulama Seviyesi Kontrolleri (QRY)", level=2)
    qry_col = QRYCollector(db_exec)
    for check in qry_col.collect_all_qry_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    docx_builder.add_section_header("6. İzleme ve Kapasite Planlama Seviyesi Kontrolleri (MON)", level=2)
    mon_col = MONCollector(db_exec)
    for check in mon_col.collect_all_mon_checks():
        print(f"  - Kontrol: {check['control_code']}. {check['title']}")
        process_check(check)

    # Step 5: Render Charts & Append Raporlar Section
    print("[5/5] Grafikler ve Rapor Ekleri Oluşturuluyor...")
    chart_gen = ChartGenerator(output_dir=os.path.join(config.output_dir, "charts"))

    # Fetch Real Database Sizes from connected server
    real_db_sizes = []
    try:
        real_db_sizes = db_exec.execute_query("""
            SELECT DB_NAME(database_id) AS name, CAST(SUM(size*8.0/1024) AS DECIMAL(18,2)) AS size_mb 
            FROM sys.master_files GROUP BY database_id ORDER BY size_mb DESC
        """)
    except Exception as e:
        print(f"[Main] Error querying DB sizes for chart: {e}")

    # Fetch Real DB Buffer Memory Usage from connected server
    real_db_memory = []
    try:
        real_db_memory = db_exec.execute_query("""
            SELECT ISNULL(DB_NAME(database_id), 'System/Other') AS name, 
                   CAST(COUNT(*) * 8.0 / 1024 AS DECIMAL(18,2)) AS pct
            FROM sys.dm_os_buffer_descriptors
            WHERE database_id > 0
            GROUP BY database_id
            ORDER BY pct DESC
        """)
    except Exception as e:
        print(f"[Main] Error querying DB Memory for chart: {e}")

    # Fetch Real Disk Space from connected machine
    real_disk_info = []
    try:
        import json
        raw_disks = ps_runner.run_powershell_script("Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID, VolumeName, Size, FreeSpace | ConvertTo-Json")
        if raw_disks and (raw_disks.strip().startswith("[") or raw_disks.strip().startswith("{")):
            disk_list = json.loads(raw_disks)
            if isinstance(disk_list, dict):
                disk_list = [disk_list]
            for d in disk_list:
                dev = d.get("DeviceID", "C:")
                vol = d.get("VolumeName", "")
                tot = d.get("Size", 0) / (1024**3)
                free = d.get("FreeSpace", 0) / (1024**3)
                used = max(0, tot - free)
                label = f"{dev} ({vol})" if vol else f"{dev}"
                real_disk_info.append({"label": label, "used_gb": round(used, 1), "free_gb": round(free, 1)})
    except Exception as e:
        print(f"[Main] Error querying Real Disks: {e}")

    chart_paths = {
        "db_sizes": chart_gen.generate_db_sizes_chart(real_db_sizes),
        "disk_usage": chart_gen.generate_disk_usage_chart(real_disk_info),
        "cpu_usage": chart_gen.generate_cpu_usage_chart(real_db_memory)
    }
    docx_builder.add_reports_section(chart_paths)

    saved_path = docx_builder.save()
    print("=" * 60)
    print(f"Tüm Süreç Tamamlandı! Rapor Oluşturuldu: {saved_path}")
    print("=" * 60)
    return saved_path

if __name__ == "__main__":
    from gui import HealthCheckApp
    app = HealthCheckApp()
    app.mainloop()
