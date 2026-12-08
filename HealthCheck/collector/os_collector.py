"""
OS & Hardware Level Collector Module (OS-0 to OS-20).
Executes SQL queries and PowerShell scripts to gather system information,
evaluates the results dynamically and returns findings.
"""

from typing import Dict, Any, List
from collector.db_executor import DBExecutor
from collector.ps_runner import PSRunner
import re

class OSCollector:
    def __init__(self, db_executor: DBExecutor, ps_runner: PSRunner):
        self.db = db_executor
        self.ps = ps_runner

    def collect_os_0_server_model(self) -> Dict[str, Any]:
        """OS-0: Sunucu Modeli ve Desteği (Physical vs Virtual Detection)"""
        mfg = self.ps.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Manufacturer").strip()
        model = self.ps.run_powershell_script("(Get-CimInstance Win32_ComputerSystem).Model").strip()
        
        is_virtual = any(k in f"{mfg} {model}".lower() for k in ["vmware", "virtualbox", "hyper-v", "qemu", "kvm", "xen"])

        if is_virtual:
            findings = f"Çalıştırılan WMI komutları sonucunda sunucunun sanal ortamda (Virtual Machine) çalıştığı tespit edilmiştir. Üretici: {mfg}, Model: {model}."
            recommendations = "Sanal makine platformunun (Hypervisor) güncel sürümlerle çalışması sağlanmalı ve sanallaştırma eklentileri (örn. VMware Tools) güncel tutulmalıdır."
        else:
            findings = f"Çalıştırılan WMI komutları sonucunda sunucunun fiziksel donanım (Physical Machine) olduğu tespit edilmiştir. Üretici: {mfg}, Model: {model}."
            recommendations = "Fiziksel donanım üzerindeki işlemci, bellek ve disk sağlık durumları donanım üreticisinin yönetim aracı ile periyodik kontrol edilmeli, BIOS ve Firmware sürücüleri güncel tutulmalıdır."

        full_system_info = f"Manufacturer                  Model\n------------                  -----\n{mfg}    {model}"

        return {
            "control_code": "OS-0",
            "title": "Sunucu Modeli ve Desteği",
            "impact": "Performans , Kararlılık ve Güvenlik",
            "finding_detail": "Sunucunun fiziksel/sanal olduğu, modeli ve üzerinde koştuğu platformun üretici destek durumu kontrol edilmelidir.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": "Get-CimInstance Win32_ComputerSystem | Select-Object Manufacturer, Model",
            "query_output": full_system_info
        }

    def collect_os_1_power_plan(self) -> Dict[str, Any]:
        """OS-1: Güç Ayarları (Power Plan)"""
        ps_res = self.ps.run_powershell_script("powercfg /getactivescheme").strip()

        is_high_perf = ("high performance" in ps_res.lower() or "yüksek performans" in ps_res.lower() or "8c5e7fda" in ps_res.lower())

        if is_high_perf:
            findings = "Çalıştırılan güç planı (powercfg) kontrolü sonucunda işletim sisteminin 'High Performance' (Yüksek Performans) profiliyle çalıştığı tespit edilmiştir. Bu, SQL Server için en uygun ayardır."
            recommendations = "Windows 'High Performance' güç planı korunmaya devam edilmelidir. Ek olarak Aygıt Yöneticisi üzerinden Ağ Bağdaştırıcılarındaki 'Güç tasarrufu için bu aygıt kapatılsın' seçeneği de kapatılmalıdır."
        else:
            findings = f"Çalıştırılan güç planı (powercfg) kontrolü sonucunda işletim sisteminin 'High Performance' OLMAYAN bir profille çalıştığı görülmüştür. Aktif profil: {ps_res}"
            recommendations = "İşletim sistemi seviyesindeki güç tasarrufu modları CPU frekansını düşürerek SQL Server performansını doğrudan olumsuz etkiler. Acilen Komut Satırından (CMD) `powercfg /setactive 8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c` komutu çalıştırılarak 'High Performance' moduna geçilmelidir."

        return {
            "control_code": "OS-1",
            "title": "Güç Ayarları (Power Plan)",
            "impact": "Performans",
            "finding_detail": "Windows güç planı 'High Performance' olmalıdır ('Balanced' değil). Aksi halde işlemci tam kapasite çalışmaz.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": "powercfg /getactivescheme",
            "query_output": ps_res
        }

    def collect_os_2_bios_power(self) -> Dict[str, Any]:
        """OS-2: BIOS Güç Profili"""
        ps_script = "Get-CimInstance Win32_Processor | Select-Object Name, MaxClockSpeed, CurrentClockSpeed"
        res = self.ps.run_powershell_script(ps_script + " | Format-Table -AutoSize | Out-String").strip()

        findings = "Çalıştırılan WMI komutları sonucunda işlemcilerin güncel ve maksimum çalışma frekansları analiz edilmiştir."
        recommendations = "Sunucu donanımı yönetim konsolu (iDRAC, iLO veya BIOS) üzerinden SysProfile ayarları 'Performance / Max Performance' profiline geçirilmeli, C-State ve P-State işlemci frekans kısma mekanizmaları kapatılmalıdır."

        try:
            max_clk = int(self.ps.run_powershell_script("(Get-CimInstance Win32_Processor).MaxClockSpeed").strip())
            cur_clk = int(self.ps.run_powershell_script("(Get-CimInstance Win32_Processor).CurrentClockSpeed").strip())
            if cur_clk < max_clk:
                findings = f"İşlemci analizi sonucunda maksimum frekans kapasitesi ({max_clk} MHz) olmasına rağmen işlemcinin ({cur_clk} MHz) hızında çalışarak kısıtlandığı (throttle edildiği) tespit edilmiştir."
                recommendations = "İşlemcinin tam hızında çalışmaması ciddi performans kaybıdır. Acilen BIOS üzerinden enerji tasarrufu modları (C-State/P-State) devre dışı bırakılmalı ve profil 'Maximum Performance' olarak seçilmelidir."
            else:
                findings = f"İşlemci analizi sonucunda işlemcinin tam hızında ({cur_clk} MHz) herhangi bir kısıtlama (throttle) olmadan çalıştığı tespit edilmiştir. BIOS frekans yönetimi doğru yapılandırılmış görünmektedir."
                recommendations = "Mevcut başarılı işlemci frekans (Maximum Performance) durumu korunmaya devam edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "OS-2",
            "title": "BIOS Güç Profili",
            "impact": "Performans",
            "finding_detail": "Sunucular fabrika çıkışında genellikle enerji tasarruflu (eco) profil ile gelir ve bu CPU'yu yavaşlatır. En iyi performans için BIOS profili 'Max Performance' seçilmelidir.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": ps_script,
            "query_output": res
        }

    def collect_os_3_hypervisor(self) -> Dict[str, Any]:
        """OS-3: Hypervisor (VMware / Hyper-V) Ayarları"""
        res = self.ps.run_powershell_script("Get-VM | Select-Object Name, State | Out-String").strip()
        
        if not res or "is not recognized" in res or "ObjectNotFound" in res:
            res = "Hyper-V komut seti bulunamadı veya sunucu fiziksel."
            findings = "Çalıştırılan sanallaştırma komutları sonucunda bu makinede yerel bir Hypervisor (Hyper-V VM) komut seti bulunamadığı anlaşılmıştır."
            recommendations = "Makine fiziksel ise veya farklı bir Hypervisor (VMware) üzerinde çalışıyorsa Hypervisor seviyesinde 'CPU Hot Add' özelliğinin kapalı olduğu ve belleğin %100 rezerve (Memory Reservation) edildiği teyit edilmelidir."
        else:
            findings = "Çalıştırılan komutlar sonucunda sunucunun bir Hyper-V rolüne sahip olduğu ve üzerindeki sanal makineler listelendiği görülmüştür."
            recommendations = "Sanal makinelerde CPU Hot Add kapalı tutulmalı, SQL sunucuları için Hyper-V Dynamic Memory ÖZELLİĞİ KAPATILMALI ve RAM sabit atanmalıdır."

        return {
            "control_code": "OS-3",
            "title": "Hypervisor (VMware / Hyper-V) Ayarları",
            "impact": "Performans",
            "finding_detail": "Sanal ortamlarda: (1) 'CPU Hot Add' kapatılmalıdır. (2) RAM %100 rezerve edilmeli, Dynamic Memory kullanılmamalıdır.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": "Get-VM | Select-Object Name, State",
            "query_output": res
        }

    def collect_os_4_numa_topology(self) -> Dict[str, Any]:
        """OS-4: Socket / NUMA Yapılandırması"""
        sql_query = "SELECT cpu_count, hyperthread_ratio, socket_count = (cpu_count / hyperthread_ratio) FROM sys.dm_os_sys_info;"
        out_str = ""
        findings = "NUMA ve Soket topolojisi sorgulanmış, mevcut mimari incelenmiştir."
        recommendations = "Çekirdek ve NUMA düğüm dağılımı SQL Server lisans modeli ile hizalanmalı; NUMA node dengesi korunarak socket başına vCore sayısı mantıklı sınırda tutulmalıdır."
        
        try:
            res = self.db.execute_query(sql_query)
            if res:
                c = res[0].get('cpu_count')
                h = res[0].get('hyperthread_ratio')
                s = res[0].get('socket_count')
                out_str = f"cpu_count: {c} | hyperthread_ratio: {h} | socket_count: {s}"
                if s and s > 1:
                    findings = f"Sorgu sonucunda {c} mantıksal işlemci çekirdeğinin {s} farklı CPU soketine bölündüğü ve Çoklu-NUMA mimarisine sahip olduğu tespit edilmiştir."
                    recommendations = "Çoklu NUMA mimarilerinde SQL Server hafıza ve çekirdek erişimleri çapraz (cross-node) trafiğe yol açabileceği için sanal makinelerde vNUMA ayarları fiziksel donanımla 1:1 oranında dikkatlice yapılandırılmalıdır."
                else:
                    findings = f"Sorgu sonucunda {c} mantıksal işlemcinin tek bir soket (Socket Count: 1) üzerinde yer aldığı görülmüştür. Sunucu tek NUMA düğüm mimarisiyle çalışmaktadır."
                    recommendations = "Tek NUMA düğümlü (Single Socket) bu mimaride donanım/sanal makine ayarlarında NUMA kaynaklı özel bir çapraz erişim (cross-node latency) riski bulunmamaktadır."
        except Exception:
            pass

        return {
            "control_code": "OS-4",
            "title": "Socket / NUMA Yapılandırması",
            "impact": "Performans",
            "finding_detail": "Socket sayısı, altta yatan fiziksel işlemcinin çekirdek yapısıyla uyumlu olmalıdır. Yanlış socket/çekirdek dağılımı NUMA yapısını bozar ve performansı düşürür.",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": sql_query.strip(),
            "query_output": out_str
        }

    def collect_os_5_local_policies(self) -> Dict[str, Any]:
        """OS-5: Local Policies (LPIM, PVMT)"""
        sql_query = "SELECT locked_GB = locked_page_allocations_kb/(1024*1024) FROM sys.dm_os_memory_nodes WHERE virtual_address_space_reserved_kb <> 0;"
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                locked_gb = sum([r.get('locked_GB', 0) for r in res])
                out_str = f"locked_GB (Total): {locked_gb}"
                if locked_gb > 0:
                    findings = f"Sorgu sonucunda işletim sisteminde SQL Engine servisine ayrılmış kilitli bellek boyutu {locked_gb} GB olarak görülmüştür. Bu, 'Lock Pages in Memory' (LPIM) yetkisinin BAŞARIYLA verildiğini göstermektedir."
                    recommendations = "LPIM yetkisinin mevcut durumu korunmalıdır. Bu durum işletim sisteminin SQL belleğini diske swap etmesini engeller. Ayrıca 'Perform Volume Maintenance Tasks' yetkisinin de verilmiş olduğundan emin olunmalıdır."
                else:
                    findings = "Sorgu sonucunda 'locked_GB' değerinin 0 olduğu görülmüştür. Bu durum SQL Engine servisi kullanıcısına 'Lock Pages in Memory' (LPIM) yetkisinin VERİLMEDİĞİNİ veya servisin yeniden başlatılmadığını gösterir."
                    recommendations = "İşletim sisteminin SQL RAM'ini pagefile (disk) üzerine yazıp korkunç performans düşüşlerine yol açmaması için Local Security Policy (secpol.msc) > User Rights Assignment altından SQL Engine (mssqlserver) hesabına 'Lock Pages in Memory' yetkisi tanımlanıp servis restart edilmelidir."
        except Exception:
            pass

        return {
            "control_code": "OS-5",
            "title": "Local Policies (LPIM, PVMT)",
            "impact": "Performans",
            "finding_detail": "Local Security Policy (secpol.msc) üzerinden SQL servis kullanıcısına 'Lock Pages in Memory' ve 'Perform Volume Maintenance Tasks' (instant file initialization) yetkileri verilmelidir.",
            "findings": findings if findings else "Sorgu çalıştırıldı, LPIM durumları incelendi.",
            "recommendations": recommendations if recommendations else "Local Security Policy (secpol.msc) üzerinden yetkiler verilmelidir.",
            "script_code": sql_query.strip(),
            "query_output": out_str
        }

    def collect_os_6_disk_layout(self) -> Dict[str, Any]:
        """OS-6: Disk Düzeni: Ayrı Data, Log, TempDB ve Backup Diskleri"""
        sql_query = "SELECT db.name AS DatabaseName, mf.name AS FileName, mf.physical_name AS FilePath, mf.type_desc AS FileType FROM sys.master_files mf JOIN sys.databases db ON mf.database_id = db.database_id ORDER BY db.name, mf.type;"
        out_str = ""
        findings = ""
        recommendations = ""
        try:
            res = self.db.execute_query(sql_query)
            if res:
                out_str = "\n".join([f"DB: {r.get('DatabaseName')} | File: {r.get('FileName')} | Path: {r.get('FilePath')}" for r in res[:5]])
                drives = set()
                c_drive_used_for_user_db = False
                for r in res:
                    path = str(r.get("FilePath", "")).upper()
                    if len(path) >= 2 and path[1] == ':':
                        drv = path[0]
                        drives.add(drv)
                        if drv == 'C' and r.get('DatabaseName') not in ['master', 'model', 'msdb', 'tempdb']:
                            c_drive_used_for_user_db = True

                findings = f"Çalıştırılan sorgu sonucunda SQL Server veritabanı dosyalarının ({', '.join(sorted(drives))}:) sürücülerine dağıldığı görülmüştür."
                if len(drives) == 1:
                    findings += " DİKKAT: Tüm Data, Log, TempDB ve işletim sistemi aynı fiziksel veya mantıksal sürücü üzerinde çalışmaktadır! Bu büyük bir IO darboğazı yaratır."
                    recommendations = "Sistem izolasyonu ve disk gecikmelerini önlemek adına; Data (.mdf) dosyaları ayrı bir LUN'a, Log (.ldf) dosyaları ayrı hızlı bir LUN'a ve yüksek I/O çeken TempDB dosyaları tamamen müstakil hızlı bir NVMe/SSD sürücüsüne taşınmalıdır."
                elif c_drive_used_for_user_db:
                    findings += " DİKKAT: Kullanıcı veritabanı (User DB) data veya log dosyalarının işletim sistemi (C:) sürücüsüne yazıldığı tespit edilmiştir."
                    recommendations = "Kullanıcı veritabanları işletim sistemi diskine yük bindirmemelidir. Bu dosyalar derhal C: sürücüsünden farklı harici veri disklerine taşınmalıdır."
                else:
                    findings += " Disk izolasyonu ve dağılımı mevcut haliyle ayrıştırılmış görünmektedir."
                    recommendations = "Disk izolasyon mimarisi (Data, Log, TempDB disklerinin ayrılması) mevcut yapısıyla korunmalıdır."
        except Exception:
            pass

        return {
            "control_code": "OS-6",
            "title": "Disk Düzeni: Ayrı Data, Log, TempDB ve Backup Diskleri",
            "impact": "Performans ve Güvenlik",
            "finding_detail": "User database'ler için data ve log dosyaları ayrı disklerde olmalıdır. TempDB data ve log dosyaları da ayrı bir diske konumlandırılmalıdır.",
            "findings": findings if findings else "Kontrollerde veritabanı dosyalarının disk düzeni incelenmiştir.",
            "recommendations": recommendations if recommendations else "Disk yapılandırmasında best-practice izolasyon mimarisine uyulmalıdır.",
            "script_code": sql_query.strip(),
            "query_output": out_str
        }

    def collect_os_7_disk_response_time(self) -> Dict[str, Any]:
        """OS-7: Disk Response Time (DiskSpd)"""
        sql_query = "SELECT DISTINCT LEFT(physical_name, 1) AS Drive FROM sys.master_files;"
        out_str = ""
        findings = ""
        recommendations = ""
        res_data = []
        try:
            drives_res = self.db.execute_query(sql_query)
            drives = [r.get('Drive') for r in drives_res if r.get('Drive')]
            if not drives:
                drives = ['C']
            
            out_lines = []
            for drive in drives:
                read_out = self.ps.run_diskspd_benchmark(drive, duration_sec=5, file_size_gb=1)
                
                # Regex for: total:      20971520 |         5120 |       3.98 |    1019.86 |    31.332 |
                #            (bytes)              (I/Os)         (MiB/s)      (IOPS)       (AvgLat)
                import re
                match = re.search(r"total:\s+\d+\s+\|\s+\d+\s+\|\s+([0-9.]+)\s+\|\s+([0-9.]+)\s+\|\s+([0-9.]+)", read_out)
                
                if match:
                    read_mib = float(match.group(1))
                    read_iops = float(match.group(2))
                    read_lat = float(match.group(3))
                else:
                    read_mib, read_iops, read_lat = (0.0, 0.0, 0.0)
                    
                res_data.append({
                    "Drive": drive,
                    "Read_MiB_s": read_mib,
                    "Read_IOPS": read_iops,
                    "Read_Latency_ms": read_lat
                })
                
                if read_lat > 0:
                    out_lines.append(f"Drive {drive}: {read_mib} MiB/s | {read_iops} IOPS | {read_lat} ms Latency")
                else:
                    if "timed out" in read_out.lower() or "error" in read_out.lower() or "not found" in read_out.lower():
                        out_lines.append(f"Drive {drive}: {read_out}")
                    else:
                        out_lines.append(f"Drive {drive}: DiskSpd testi tamamlanamadı (Yeterli yetki veya boş alan olmayabilir). Detay: {read_out[:50]}...")
                
            out_str = "\n".join(out_lines)
            
            slow_reads = [r for r in res_data if r.get('Read_Latency_ms', 0) > 15]
            if slow_reads:
                findings = f"DiskSpd ile yapılan sentetik yük testlerinde (I/O) gecikmesi yüksek sürücüler tespit edilmiştir! (Kabul edilebilir sınır: <15ms). \n"
                findings += "Yüksek Okuma (Read) Gecikmesi: " + ", ".join([f"{x.get('Drive')}: ({x.get('Read_Latency_ms')} ms)" for x in slow_reads]) + "."
                recommendations = "Disk gecikmeleri Storage (Depolama) ünitesi veya Sanallaştırma (Datastore) seviyesindeki IOPS darboğazlarına işaret etmektedir. Gecikme yaşayan sürücüler SSD/NVMe katmanlarına taşınmalı veya storage altyapısı kontrol edilmelidir."
            else:
                findings = "DiskSpd aracı kullanılarak yapılan sentetik I/O (Read) testlerinde tüm sürücülerin gecikmelerinin (Latency) kabul edilebilir sınırların altında olduğu, Throughput (MiB/s) ve IOPS değerlerinin sağlıklı seviyelerde olduğu tespit edilmiştir."
                recommendations = "Mevcut disk altyapısı (Storage/SSD) IOPS kapasitesini çok iyi sağlamaktadır. Bu durum korunmalıdır."
                
        except Exception as e:
            out_str = f"DiskSpd Hatası: {e}"
            findings = "DiskSpd aracı ile performans ölçümü yapılırken yetki veya alan sorunu yaşandı."
            recommendations = "DiskSpd aracının Administrator yetkileriyle çalıştırıldığından emin olunmalıdır."

        return {
            "control_code": "OS-7",
            "title": "Disk Response Time (DiskSpd Throughput / IOPS)",
            "impact": "Performans",
            "finding_detail": "Data diskleri için <10ms, log diskleri için <5ms gecikme hedeflenmelidir. Yüksek latency, donanımsal I/O darboğazını ifade eder.",
            "findings": findings if findings else "DiskSpd verileri analiz edilmiştir.",
            "recommendations": recommendations if recommendations else "Disk performansları izlenmelidir.",
            "script_code": "diskspd.exe -t2 -o32 -b4k -r4k -w0 -d5 -Sh -D -L -c1G <Drive>:\\diskspd_hc_test.dat",
            "query_output": out_str,
            "raw_data": res_data
        }

    def collect_os_19_ntfs_allocation(self) -> Dict[str, Any]:
        """OS-19: NTFS Allocation Unit (64 KB) ve Sektör Hizalaması"""
        ps_script = "Get-CimInstance Win32_Volume | Select-Object Name, BlockSize"
        res = self.ps.run_powershell_script(ps_script + " | Format-Table -AutoSize | Out-String").strip()

        findings = "Sunucudaki mantıksal sürücülerin NTFS Blok boyutları (Allocation Unit Size) incelenmiştir."
        recommendations = "Veri ve Log diskleri ilk uygun bakım penceresinde 64 KB (65536 bytes) Allocation Unit Size seçilerek biçimlendirilmeli ve veriler taşınmalıdır."

        try:
            lines = res.split('\n')
            bad_drives = []
            for line in lines:
                parts = line.split()
                if len(parts) >= 2 and ':\\' in parts[0]:
                    drive = parts[0]
                    bs = parts[-1]
                    if bs.isdigit() and int(bs) != 65536:
                        bad_drives.append(f"{drive} ({int(bs)//1024} KB)")
            
            if bad_drives:
                findings = f"PowerShell çıktısında, SQL Server I/O verimliliği için ŞART OLAN 64 KB yerine YANLIŞ formatlanmış sürücüler tespit edilmiştir: {', '.join(bad_drives)}."
                recommendations = "Yanlış blok boyutu, her veritabanı diske okuma/yazma yaptığında işletim sisteminin 16 kat daha fazla işlem yapmasına (IOPS israfına) sebep olur. SQL Data, Log ve TempDB barındıran bu sürücülerin içindeki veriler geçici bir yere alınmalı, sürücü '64 Kilobytes' (65536 Bytes) seçilerek YENİDEN FORMATLANMALIDIR."
            elif "65536" in res:
                findings = "PowerShell çıktısında, sürücülerin SQL Server'ın okuma/yazma blok mantığına tam uyan 64 KB (65536 Bytes) Allocation Unit Size ile formatlandığı görülmüştür."
                recommendations = "Sürücülerin 64 KB formata sahip olması mükemmel I/O performansı sağlar. Yeni eklenecek disklerde de bu yapılandırma harfiyen uygulanmalıdır."
        except Exception:
            pass

        return {
            "control_code": "OS-19",
            "title": "NTFS Allocation Unit (64 KB) ve Sektör Hizalaması",
            "impact": "Performans",
            "finding_detail": "SQL Server data/log/tempdb disklerinin NTFS cluster (allocation unit) boyutu 64 KB olmalıdır (varsayılan 4 KB, SQL extent'i 64 KB'dır).",
            "findings": findings,
            "recommendations": recommendations,
            "script_code": ps_script,
            "query_output": res
        }


    def collect_os_8_windows_updates(self) -> Dict[str, Any]:
        ps_cmd = "Get-Hotfix | Sort-Object InstalledOn -Descending | Select-Object -First 10 | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-8",
            "title": "Windows Güncellemeleri ve Yeniden Başlatma Politikaları",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "Windows'un en güncel patch'leri aldığından emin olunmalı, ancak otomatik güncelleme devre dışı bırakılmalıdır.",
            "findings": "Sunucudaki son Windows güncellemeleri listelenmiştir. Kontrol ediniz.",
            "recommendations": "Windows güncellemeleri kontrollü bir bakım penceresinde güncel seviyeye getirilmeli; otomatik yeniden başlatma engellenmelidir.",
            "script_code": ps_cmd,
            "query_output": res.strip().replace('\r', '').replace('\n', '<br>')
        }

    def collect_os_9_antivirus(self) -> Dict[str, Any]:
        sql_cmd = "SELECT name, description, company FROM sys.dm_os_loaded_modules WHERE company NOT LIKE '%Microsoft%';"
        res = ""
        try:
            r = self.db.execute_query(sql_cmd)
            if r:
                res = "\n".join([str(x) for x in r])
        except:
            pass
        return {
            "control_code": "OS-9",
            "title": "Antivirüs Ayarları ve Exclusion'lar",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "Üçüncü parti agresif antivirüs yerine doğru exclusion'lar eklenmiş Windows Defender önerilmektedir.",
            "findings": "Yüklü yabancı DLL'ler ve Antivirüs durumları kontrol edildi.",
            "recommendations": "SQL Server servisleri, veritabanı dosyaları (mdf/ndf/ldf), backup dosyaları antivirüs taramasından exclude edilmelidir.",
            "script_code": sql_cmd,
            "query_output": res
        }

    def collect_os_10_network_rss(self) -> Dict[str, Any]:
        ps_cmd = "Get-NetAdapterRss -ErrorAction SilentlyContinue | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-10",
            "title": "Ağ Ayarları (RSS ve NIC Buffer'ları)",
            "impact": "Performans",
            "finding_detail": "Receive Side Scaling (RSS) enable olmalıdır. RSS Processor sayısı toplam çekirdeğe göre ayarlanmalıdır.",
            "findings": "Ağ bağdaştırıcılarındaki RSS ayarları kontrol edilmiştir.",
            "recommendations": "RSS etkinleştirilmeli, çekirdek sayısına uygun RSS Processor/Queue değerleri güncellenmelidir.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_11_telemetry(self) -> Dict[str, Any]:
        ps_cmd = "Get-Service -Name '*TELEMETRY*' -ErrorAction SilentlyContinue | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-11",
            "title": "Telemetry (CEIP) Servisleri",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "Windows ve SQL Server CEIP/Telemetry servisleri devre dışı bırakılmalıdır.",
            "findings": "Telemetry servislerinin durumu kontrol edilmiştir.",
            "recommendations": "Gereksiz yere sistem kaynaklarını tüketen Telemetry servisleri devre dışı bırakılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_12_scheduled_tasks(self) -> Dict[str, Any]:
        ps_cmd = r"Get-ScheduledTask -TaskPath '\Microsoft\Windows\Application Experience\' -ErrorAction SilentlyContinue | Where-Object State -NE 'Disabled' | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-12",
            "title": "Gereksiz Scheduled Task'lar ve Servisler",
            "impact": "Performans",
            "finding_detail": "Application Experience, Autochk, Chkdsk, CEIP gibi SQL sunucusunda gereksiz olan zamanlanmış görevler devre dışı bırakılmalıdır.",
            "findings": "Zamanlanmış görevler kontrol edilmiştir.",
            "recommendations": "SQL sunucusunda gereksiz olan zamanlanmış görevler ve kullanılmayan servisler devre dışı bırakılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_13_rdp_policies(self) -> Dict[str, Any]:
        ps_cmd = r"Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name 'PortNumber' -ErrorAction SilentlyContinue | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-13",
            "title": "RDP Oturum Politikaları",
            "impact": "Güvenlik ve Performans",
            "finding_detail": "RDP yapabilen login sayısı ciddi şekilde azaltılmalıdır. Boşta kalan RDP oturumları RAM tüketir.",
            "findings": "RDP portu ve oturum limitleri kontrol edilmiştir.",
            "recommendations": "RDP oturum süreleri kısıtlanmalı, boşta kalan session'lar otomatik olarak logoff edilmelidir.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_14_shared_section(self) -> Dict[str, Any]:
        ps_cmd = r"reg query 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\SubSystems' /v Windows 2> $null"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        
        # Extract just the SharedSection part for readability
        import re
        match = re.search(r'SharedSection=([\d,]+)', res)
        formatted_res = f"SharedSection = {match.group(1)}" if match else res.strip()
        
        return {
            "control_code": "OS-14",
            "title": "Windows SharedSection / Max Processes",
            "impact": "Kararlılık",
            "finding_detail": "Windows SharedSection registry değerinin üçüncü parametresi çok düşükse rastgele process hataları yaşanabilir.",
            "findings": "SharedSection değeri sorgulanmıştır.",
            "recommendations": "Windows altındaki SharedSection değerinin üçüncü parametresi en az 2048 olacak şekilde artırılmalıdır.",
            "script_code": ps_cmd,
            "query_output": formatted_res
        }

    def collect_os_15_pagefile(self) -> Dict[str, Any]:
        ps_cmd = "Get-CimInstance Win32_PageFileSetting | Select-Object Name, InitialSize, MaximumSize | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-15",
            "title": "Sayfa Dosyası (Pagefile) ve Boş RAM",
            "impact": "Performans",
            "finding_detail": "Pagefile sabit boyutlu olmalı ve yalnızca C: diskinde tutulmalıdır.",
            "findings": "Pagefile boyutları kontrol edilmiştir.",
            "recommendations": "Pagefile otomatik büyüme yerine sabit boyutlu olmalı ve SQL dışı RAM tüketen uygulamalar kaldırılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_16_firewall(self) -> Dict[str, Any]:
        ps_cmd = "netsh advfirewall show allprofiles state"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-16",
            "title": "Windows Firewall",
            "impact": "Güvenlik",
            "finding_detail": "Windows Firewall tüm profillerde etkin olmalı, yalnızca gerekli SQL portlarına izin verilmelidir.",
            "findings": "Firewall profillerinin durumu sorgulanmıştır.",
            "recommendations": "Yalnızca gerekli SQL portlarına (1433 vb.) izin verilmeli; kullanılmayan servislere ait firewall kuralları kaldırılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_17_local_admin(self) -> Dict[str, Any]:
        ps_cmd = "Get-LocalUser | Where-Object {$_.SID -like 'S-1-5-*-500'} | Select-Object Name, Enabled | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-17",
            "title": "Local Administrator Hesabı ve OS Güvenlik Sıkılaştırması",
            "impact": "Güvenlik",
            "finding_detail": "Local 'Administrator' hesabının ismi değiştirilmeli (veya disable edilmelidir).",
            "findings": "Varsayılan Administrator hesabının aktifliği kontrol edilmiştir.",
            "recommendations": "Local Administrator hesabı devre dışı bırakılmalı veya yeniden adlandırılmalıdır.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_18_event_log(self) -> Dict[str, Any]:
        ps_cmd = "Get-EventLog -LogName System -EntryType Error -Newest 10 -ErrorAction SilentlyContinue | Out-String"
        res = self.ps.run_powershell_script(ps_cmd) if self.ps else ""
        return {
            "control_code": "OS-18",
            "title": "Windows Event Log / Sistem Logları Analizi",
            "impact": "Kararlılık",
            "finding_detail": "Windows Event Viewer'daki Error kayıtları dışa aktarılıp incelenmelidir.",
            "findings": "Son 10 Sistem hatası listelenmiştir.",
            "recommendations": "Event Viewer'daki kritik donanım ve OS seviyesi hatalar incelenip çözülmelidir.",
            "script_code": ps_cmd,
            "query_output": res.strip()
        }

    def collect_os_20_vm_snapshot(self) -> Dict[str, Any]:
        ps_cmd = "# VMware/Hyper-V snapshot kontrolü (PowerShell/CLI gerekir)\nWrite-Output 'Manuel kontrol gerektirir.'"
        return {
            "control_code": "OS-20",
            "title": "VM Snapshot ve Canlı Taşıma (vMotion / Live Migration) Politikaları",
            "impact": "Kararlılık ve HA",
            "finding_detail": "SQL Server VM'lerinde manuel/otomatik hypervisor snapshot'ı alınması yasaklanmalıdır.",
            "findings": "Sanal makine üzerinde aktif snapshot olup olmadığı manuel olarak kontrol edilmelidir.",
            "recommendations": "Hypervisor seviyesinde SQL sunucusu için snapshot alımı devre dışı bırakılmalı, sadece storage/VSS seviyesinde yedekleme yapılmalıdır.",
            "script_code": ps_cmd,
            "query_output": "Manuel kontrol gerektirir."
        }

    def collect_all_os_checks(self) -> List[Dict[str, Any]]:
        """Collects all OS level checks."""
        return [
            self.collect_os_0_server_model(),
            self.collect_os_1_power_plan(),
            self.collect_os_2_bios_power(),
            self.collect_os_3_hypervisor(),
            self.collect_os_4_numa_topology(),
            self.collect_os_5_local_policies(),
            self.collect_os_6_disk_layout(),
            self.collect_os_7_disk_response_time(),
            self.collect_os_8_windows_updates(),
            self.collect_os_9_antivirus(),
            self.collect_os_10_network_rss(),
            self.collect_os_11_telemetry(),
            self.collect_os_12_scheduled_tasks(),
            self.collect_os_13_rdp_policies(),
            self.collect_os_14_shared_section(),
            self.collect_os_15_pagefile(),
            self.collect_os_16_firewall(),
            self.collect_os_17_local_admin(),
            self.collect_os_18_event_log(),
            self.collect_os_19_ntfs_allocation(),
            self.collect_os_20_vm_snapshot()
        ]
