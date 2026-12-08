@echo off
echo =======================================================
echo SQL Health Check : EXE Derleme Araci
echo =======================================================
echo.
echo [BILGI] Acik olan HealthCheck uygulamalari kapatiliyor (varsa)...
taskkill /F /IM "SQL-HealthCheck.exe" 2>nul
echo.
echo [BILGI] Eski derleme dosyalari temizleniyor...
if exist build rmdir /s /q build
if exist dist rmdir /s /q dist
if exist "SQL-HealthCheck.spec" del /q "SQL-HealthCheck.spec"
echo.
echo [BILGI] Python uzerinden PyInstaller tetikleniyor, lutfen bekleyin...
echo.

:: PyInstaller calistiriliyor. (Kendi sanal ortaminizdaki python kullaniliyor)
.\venv\Scripts\python.exe -m PyInstaller --noconsole --onedir --noconfirm --uac-admin --name "SQL-HealthCheck" --add-data "diskspd.exe;." --hidden-import customtkinter --hidden-import pyodbc --hidden-import docx --hidden-import matplotlib --hidden-import pandas --hidden-import pydantic --hidden-import PIL main.py

echo.
echo =======================================================
echo ISLEM TAMAMLANDI!
echo =======================================================
echo Eger islem basarili olduysa "dist" klasoru olusmustur.
echo dist\SQL-HealthCheck klasoru icerisindeki SQL-HealthCheck.exe'yi calistirabilirsiniz.
echo Hata verdiyse yukaridaki kirmizi/beyaz metinleri inceleyebilirsiniz.
echo.
pause
