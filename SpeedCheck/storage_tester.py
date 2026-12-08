import os
import subprocess

class StorageTestEngine:
    def __init__(self, db_explorer):
        self.db = db_explorer
        self.base_drive = "C:"
        self.test_file_path = "C:\\ProMaster_StorageTest\\ProMaster_StorageTest.dat"
        self.exe_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "diskspd.exe")

    def set_drive(self, drive_letter):
        """Arayüzden seçilen diske göre test klasörünü ve dosya yolunu dinamik ayarlar."""
        clean_drive = drive_letter.replace("\\", "").strip() # Örn: "D:"
        self.base_drive = clean_drive
        
        folder_path = os.path.join(f"{clean_drive}\\", "ProMaster_StorageTest")
        if not os.path.exists(folder_path):
            try:
                os.makedirs(folder_path, exist_ok=True)
            except Exception as e:
                print(f"Klasör oluşturma hatası: {e}")
                
        self.test_file_path = os.path.join(folder_path, "ProMaster_StorageTest.dat")

    def drop_storage_table(self):
        """Test bittikten veya sil tuşuna basıldığında test dosyasını temizler."""
        try:
            if os.path.exists(self.test_file_path):
                os.remove(self.test_file_path)
            return True
        except Exception as e:
            print(f"Dosya silme hatası: {e}")
            return False

    def run_diskspd_test(self, thread_count=2, block_size="64K", duration_sec=5, write_percent=50):
        if not os.path.exists(self.exe_path):
            raise FileNotFoundError("diskspd.exe proje dizininde bulunamadı!")

        cmd = [
            self.exe_path,
            "-c100M",                  
            f"-t{thread_count}",       
            f"-w{write_percent}",      
            f"-b{block_size}",          
            f"-d{duration_sec}",       
            "-h",                      
            "-L",                      
            self.test_file_path         
        ]

        try:
            process = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            stdout, stderr = process.communicate()

            if process.returncode != 0:
                raise Exception(stderr.strip() or "DiskSpd çalıştırma hatası.")

            return self._parse_diskspd_output(stdout)
        except Exception as e:
            print(f"Motor Hatası: {e}")
            return None

    def _parse_diskspd_output(self, output_text):
        results = {"total_mb_sec": 0.0, "raw_output": output_text}
        for line in output_text.splitlines():
            if "MB/s" in line and not "MiB" in line:
                parts = line.split()
                for i, part in enumerate(parts):
                    if part == "MB/s" and i > 0:
                        try:
                            val = float(parts[i-1])
                            if val > results["total_mb_sec"]:
                                results["total_mb_sec"] = val
                        except ValueError:
                            pass
        return results