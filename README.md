# OmniCheck

**OmniCheck**, Microsoft SQL Server ve Windows ortamları için geliştirilmiş tam kapsamlı masaüstü denetim ve test merkezidir.

## Modüller

- **🩺 HealthCheck** (`HealthCheck/gui.py`): SQL Server işletim sistemi, cluster, instance, veritabanı, sorgu ve performans monitörü (Perfmon) sağlık taramaları ve Word/HTML raporlama.
- **🛡️ SecurityCheck** (`SecurityCheck/gui.py`): CIS Benchmark odaklı SQL Server (Kimlik & Yetki, Sıkılaştırma, Şifreleme & Denetim) ve Windows/PC güvenlik kontrolleri, ekranda öncelikli (`ÖNEMLİ`) kritik bulgular ve tam detaylı interaktif HTML rapor.
- **⚡ SpeedCheck** (`SpeedCheck/main.py`): SQL Server stres testi, disk I/O (Storage) ve AlwaysOn performans testleri.

## Kurulum ve Çalıştırma

```powershell
python -m venv venv
.\venv\Scripts\pip.exe install -r requirements.txt
.\venv\Scripts\python.exe .\Main\main.py
```
