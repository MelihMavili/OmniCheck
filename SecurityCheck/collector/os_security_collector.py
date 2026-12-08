"""
Windows / PC & Server Security Collector.
Performs read-only OS, Network, Cryptography, Endpoint, and Service Account security checks.
Works both alongside SQL Server scans and in standalone PC-only mode.
"""

import os
import platform
from datetime import datetime
from typing import List, Callable, Optional, Dict, Any
from collector.ps_runner import PSRunner
from config.settings import SecurityFinding


class OSSecurityCollector:
    CATEGORY = "Windows / PC Güvenliği"

    def __init__(self, ps: Optional[PSRunner] = None):
        self.ps = ps or PSRunner()

    def get_host_metadata(self) -> Dict[str, str]:
        ok, data = self.ps.run_json(
            "$os = Get-CimInstance Win32_OperatingSystem; "
            "$cs = Get-CimInstance Win32_ComputerSystem; "
            "@{Host=$env:COMPUTERNAME; User=$env:USERNAME; OS=$os.Caption; "
            "Version=$os.Version; Domain=$cs.Domain; "
            "IsAdmin=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)} | ConvertTo-Json -Compress"
        )
        if ok and isinstance(data, dict):
            return {
                "host": str(data.get("Host") or platform.node()),
                "user": str(data.get("User") or os.environ.get("USERNAME", "")),
                "os": str(data.get("OS") or platform.platform()),
                "version": str(data.get("Version") or platform.version()),
                "domain": str(data.get("Domain") or ""),
                "is_admin": "Evet" if data.get("IsAdmin") else "Hayır (Standart Kullanıcı)",
            }
        return {
            "host": platform.node(),
            "user": os.environ.get("USERNAME", ""),
            "os": platform.platform(),
            "version": platform.version(),
            "domain": "",
            "is_admin": "Bilinmiyor",
        }

    def collect_all(self, log_cb: Optional[Callable[[str], None]] = None) -> List[SecurityFinding]:
        checks = [
            self._check_windows_firewall,
            self._check_defender_status,
            self._check_bitlocker,
            self._check_smbv1,
            self._check_tls_protocols,
            self._check_open_risky_ports,
            self._check_local_accounts_and_admins,
            self._check_uac_and_powershell_policy,
            self._check_rdp_and_shares,
            self._check_sql_services_and_updates,
        ]
        findings: List[SecurityFinding] = []
        for fn in checks:
            try:
                f = fn()
                findings.append(f)
                if log_cb:
                    log_cb(f"[{f.severity}] {f.control_id} - {f.title}")
            except Exception as exc:
                findings.append(
                    SecurityFinding(
                        control_id="SEC-OS-ERR",
                        category=self.CATEGORY,
                        title=f"OS Kontrol Hatası ({fn.__name__})",
                        severity="INFO",
                        summary=f"Kontrol çalıştırılamadı: {exc}",
                    )
                )
        return findings

    def _check_windows_firewall(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$p = Get-NetFirewallProfile -ErrorAction SilentlyContinue | Select-Object Name, Enabled; "
            "if (-not $p) { "
            "  $map = @{Domain='DomainProfile'; Private='StandardProfile'; Public='PublicProfile'}; "
            "  $p = foreach($k in $map.Keys){ "
            "    $v = (Get-ItemProperty \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\$($map[$k])\" -Name EnableFirewall -ErrorAction SilentlyContinue).EnableFirewall; "
            "    @{Name=$k; Enabled=($v -eq 1)} "
            "  } "
            "} "
            "$p | ConvertTo-Json -Compress"
        )
        if not ok:
            return SecurityFinding(
                control_id="SEC-OS-01",
                category=self.CATEGORY,
                title="Windows Firewall Durumu Okunamadı",
                severity="INFO",
                cis_ref="CIS Win 9.1 - 9.3",
                summary=f"Firewall profilleri sorgulanamadı: {data}",
            )
        profiles = data if isinstance(data, list) else [data]
        disabled = [p["Name"] for p in profiles if not bool(p.get("Enabled"))]
        evidence = "\n".join(
            f"- {p.get('Name')}: {'AÇIK' if p.get('Enabled') else 'KAPALI'}" for p in profiles
        )
        if disabled:
            return SecurityFinding(
                control_id="SEC-OS-01",
                category=self.CATEGORY,
                title=f"Windows Firewall Profili Kapalı ({', '.join(disabled)})",
                severity="CRITICAL",
                cis_ref="CIS Win 9.1 - 9.3",
                summary=f"Windows Güvenlik Duvarı şu profillerde kapalı: {', '.join(disabled)}. Sunucu/PC ağ saldırılarına karşı savunmasız kalır.",
                evidence=evidence,
                remediation="Tüm Windows Firewall profillerini (Domain, Private, Public) etkinleştirin ve yalnızca gerekli portlara kural tanımlayın.",
                remediation_code="Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True",
            )
        return SecurityFinding(
            control_id="SEC-OS-01",
            category=self.CATEGORY,
            title="Windows Firewall Tüm Profillerde Aktif",
            severity="PASS",
            cis_ref="CIS Win 9.1 - 9.3",
            summary="Domain, Private ve Public güvenlik duvarı profillerinin tamamı etkin.",
            evidence=evidence,
        )

    def _check_defender_status(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$s = Get-MpComputerStatus; "
            "if ($s) { @{AMEnabled=$s.AntivirusEnabled; RTP=$s.RealTimeProtectionEnabled; "
            "SigAge=$s.AntivirusSignatureAge; Tamper=$s.IsTamperProtected} | ConvertTo-Json -Compress }"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-02",
                category=self.CATEGORY,
                title="Antivirüs / Defender Durumu Doğrulanamadı",
                severity="INFO",
                cis_ref="CIS Win 18.10",
                summary="Windows Defender bilgisi okunamadı (üçüncü parti bir EDR/AV ürünü kurulu olabilir).",
                remediation="Kurulu antivirüs/EDR ürününün aktif ve güncel olduğunu manuel olarak doğrulayın.",
            )

        rtp = bool(data.get("RTP"))
        am = bool(data.get("AMEnabled"))
        sig_age = int(data.get("SigAge") or 0)
        evidence = (
            f"AntivirusEnabled: {am} | RealTimeProtection: {rtp} | "
            f"SignatureAge (gün): {sig_age} | TamperProtection: {data.get('Tamper')}"
        )

        if not am or not rtp:
            return SecurityFinding(
                control_id="SEC-OS-02",
                category=self.CATEGORY,
                title="Gerçek Zamanlı Antivirüs Koruması Kapalı!",
                severity="CRITICAL",
                cis_ref="CIS Win 18.10",
                summary="Windows Defender Antivirüs veya Gerçek Zamanlı Koruma (Real-Time Protection) kapalı durumda.",
                evidence=evidence,
                remediation="Windows Defender Gerçek Zamanlı Korumayı açın veya kurumsal bir EDR/AV çözümünün aktif olduğundan emin olun.",
                remediation_code="Set-MpPreference -DisableRealtimeMonitoring $false\nUpdate-MpSignature",
            )
        if sig_age > 7:
            return SecurityFinding(
                control_id="SEC-OS-02",
                category=self.CATEGORY,
                title=f"Antivirüs İmza Veritabanı Eski ({sig_age} gün)",
                severity="MEDIUM",
                cis_ref="CIS Win 18.10",
                summary=f"Windows Defender imza tanımları {sig_age} gündür güncellenmemiş.",
                evidence=evidence,
                remediation="Defender güvenlik tanımlarını güncelleyin.",
                remediation_code="Update-MpSignature",
            )
        return SecurityFinding(
            control_id="SEC-OS-02",
            category=self.CATEGORY,
            title="Windows Defender Aktif ve Güncel",
            severity="PASS",
            cis_ref="CIS Win 18.10",
            summary=f"Gerçek zamanlı koruma açık ve imza yaşı güncel ({sig_age} gün).",
            evidence=evidence,
        )

    def _check_bitlocker(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "Get-BitLockerVolume | Select-Object MountPoint, ProtectionStatus, VolumeStatus | ConvertTo-Json -Compress"
        )
        if not ok or not data:
            return SecurityFinding(
                control_id="SEC-OS-03",
                category=self.CATEGORY,
                title="BitLocker Durumu (Yönetici Yetkisi Gerekli veya Kurulu Değil)",
                severity="INFO",
                cis_ref="CIS Win 18.10.9",
                summary="BitLocker durumu okunamadı. Yönetici (Administrator) yetkisiyle çalıştırıldığında disk şifreleme durumu doğrulanabilir.",
                remediation="Özellikle taşınabilir bilgisayarlar ve fiziksel sunucularda C: sürücüsü için BitLocker disk şifrelemesini etkinleştirin.",
            )
        vols = data if isinstance(data, list) else [data]
        unprotected = [
            v["MountPoint"]
            for v in vols
            if str(v.get("ProtectionStatus")) not in ("1", "On", "True")
        ]
        evidence = "\n".join(
            f"- {v.get('MountPoint')} | Protection={v.get('ProtectionStatus')} | Status={v.get('VolumeStatus')}"
            for v in vols
        )
        if unprotected:
            return SecurityFinding(
                control_id="SEC-OS-03",
                category=self.CATEGORY,
                title=f"BitLocker Disk Şifrelemesi Kapalı ({', '.join(unprotected)})",
                severity="HIGH",
                cis_ref="CIS Win 18.10.9",
                summary=f"Şifrelenmemiş disk bölümleri tespit edildi: {', '.join(unprotected)}. Fiziksel hırsızlık durumunda disk verileri okunabilir.",
                evidence=evidence,
                remediation="Sistem ve veri disklerinde BitLocker şifrelemesini etkinleştirin ve kurtarma anahtarını güvenli bir kasada saklayın.",
                remediation_code="Enable-BitLocker -MountPoint 'C:' -EncryptionMethod XtsAes256 -RecoveryPasswordProtector",
            )
        return SecurityFinding(
            control_id="SEC-OS-03",
            category=self.CATEGORY,
            title="Tüm Disklerde BitLocker Şifrelemesi Aktif",
            severity="PASS",
            cis_ref="CIS Win 18.10.9",
            summary="Tüm tespit edilen disk bölümlerinde BitLocker koruması açık.",
            evidence=evidence,
        )

    def _check_smbv1(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$cfg = Get-SmbServerConfiguration; "
            "$reg = (Get-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\LanmanServer\\Parameters' -Name SMB1 -ErrorAction SilentlyContinue).SMB1; "
            "@{EnableSMB1=if($cfg){$cfg.EnableSMB1Protocol}else{$null}; RegSMB1=$reg} | ConvertTo-Json -Compress"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-04",
                category=self.CATEGORY,
                title="SMBv1 Durumu Okunamadı",
                severity="INFO",
                cis_ref="CIS Win 18.4",
                summary="SMBv1 yapılandırması sorgulanamadı.",
            )
        smb1_on = (data.get("EnableSMB1") is True) or (data.get("RegSMB1") == 1)
        evidence = f"EnableSMB1Protocol={data.get('EnableSMB1')} | Registry SMB1={data.get('RegSMB1')}"
        if smb1_on:
            return SecurityFinding(
                control_id="SEC-OS-04",
                category=self.CATEGORY,
                title="SMBv1 Protokolü Aktif! (EternalBlue / Ransomware Riski)",
                severity="CRITICAL",
                cis_ref="CIS Win 18.4",
                summary="Eski ve güvensiz SMBv1 dosya paylaşım protokolü aktif. WannaCry/EternalBlue benzeri fidye yazılımı saldırılarına açık kapı bırakır.",
                evidence=evidence,
                remediation="SMBv1 protokolünü hemen devre dışı bırakın ve yalnızca SMBv2/SMBv3 kullanın.",
                remediation_code="Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force\nDisable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart",
            )
        return SecurityFinding(
            control_id="SEC-OS-04",
            category=self.CATEGORY,
            title="SMBv1 Protokolü Devre Dışı",
            severity="PASS",
            cis_ref="CIS Win 18.4",
            summary="Güvensiz SMBv1 protokolü kapalı durumda.",
            evidence=evidence,
        )

    def _check_tls_protocols(self) -> SecurityFinding:
        script = (
            "$base = 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols'; "
            "$protos = @('SSL 2.0','SSL 3.0','TLS 1.0','TLS 1.1','TLS 1.2'); "
            "$out = foreach($p in $protos){ "
            "  $srv = Get-ItemProperty -Path \"$base\\$p\\Server\" -ErrorAction SilentlyContinue; "
            "  @{Protocol=$p; Enabled=$srv.Enabled; DisabledByDefault=$srv.DisabledByDefault} "
            "}; $out | ConvertTo-Json -Compress"
        )
        ok, data = self.ps.run_json(script)
        if not ok or not data:
            return SecurityFinding(
                control_id="SEC-OS-05",
                category=self.CATEGORY,
                title="TLS / SSL Protokol Yapılandırması",
                severity="INFO",
                cis_ref="CIS Win 18.x",
                summary="SCHANNEL kayıt defteri bilgisi okunamadı.",
            )
        rows = data if isinstance(data, list) else [data]
        legacy_enabled = [
            r["Protocol"]
            for r in rows
            if r["Protocol"] in ("SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1")
            and r.get("Enabled") == 1
        ]
        tls12_disabled = any(
            r["Protocol"] == "TLS 1.2" and r.get("Enabled") == 0 for r in rows
        )
        evidence = "\n".join(
            f"- {r['Protocol']}: Enabled={r.get('Enabled')}, DisabledByDefault={r.get('DisabledByDefault')}"
            for r in rows
        )
        if legacy_enabled or tls12_disabled:
            return SecurityFinding(
                control_id="SEC-OS-05",
                category=self.CATEGORY,
                title="Zayıf TLS/SSL Protokolleri Açık veya TLS 1.2 Kapalı",
                severity="HIGH",
                cis_ref="CIS Win 18.x",
                summary=f"Güvensiz protokoller açık: {', '.join(legacy_enabled) or 'Yok'} | TLS 1.2 kapalı mı: {'Evet' if tls12_disabled else 'Hayır'}.",
                evidence=evidence,
                remediation="SSL 2.0, SSL 3.0, TLS 1.0 ve TLS 1.1 protokollerini SCHANNEL altında kapatıp TLS 1.2 / 1.3 zorunlu kılın.",
                remediation_code="New-Item 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -Force | Out-Null\nNew-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server' -Name 'Enabled' -Value 0 -PropertyType DWord -Force",
            )
        return SecurityFinding(
            control_id="SEC-OS-05",
            category=self.CATEGORY,
            title="SCHANNEL TLS/SSL Protokolleri Güvenli",
            severity="PASS",
            cis_ref="CIS Win 18.x",
            summary="Açık şekilde etkinleştirilmiş zayıf SSL/TLS protokolü tespit edilmedi.",
            evidence=evidence,
        )

    def _check_open_risky_ports(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$ports = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | "
            "Where-Object { $_.LocalAddress -in @('0.0.0.0', '::') } | "
            "Select-Object -ExpandProperty LocalPort -Unique; "
            "if (-not $ports) { "
            "  $ports = netstat -ano -p TCP | Select-String 'LISTENING' | ForEach-Object { "
            "    if ($_ -match '\\s+(0\\.0\\.0\\.0|\\[::\\]):(\\d+)\\s+') { [int]$Matches[2] } "
            "  } | Sort-Object -Unique "
            "} "
            "@($ports | Sort-Object -Unique) | ConvertTo-Json -Compress"
        )
        if not ok:
            return SecurityFinding(
                control_id="SEC-OS-06",
                category=self.CATEGORY,
                title="Açık Ağ Portları Okunamadı",
                severity="INFO",
                summary="Dinlenen TCP portları sorgulanamadı.",
            )
        ports = data if isinstance(data, list) else ([data] if isinstance(data, int) else [])
        risky_map = {
            21: "FTP (Şifresiz)",
            23: "Telnet (Şifresiz)",
            445: "SMB (Dosya Paylaşımı)",
            1433: "SQL Server (Varsayılan Port)",
            3389: "RDP (Uzak Masaüstü)",
            5985: "WinRM HTTP (Şifresiz)",
        }
        found_risky = [f"{p} ({risky_map[p]})" for p in ports if p in risky_map]
        critical_hit = any(p in (21, 23) for p in ports)
        evidence = (
            f"Tüm Arayüzlerde (0.0.0.0 / ::) Dinlenen Portlar: {', '.join(str(p) for p in ports[:30])}\n"
            f"Kritik/Dikkat Gerektiren Portlar: {', '.join(found_risky) or 'Yok'}"
        )
        if critical_hit:
            return SecurityFinding(
                control_id="SEC-OS-06",
                category=self.CATEGORY,
                title="Şifresiz Kritik Portlar Açık (FTP / Telnet)",
                severity="CRITICAL",
                cis_ref="CIS Win Network",
                summary="Şifresiz kimlik doğrulama kullanan FTP (21) veya Telnet (23) portu dış ağlara açık dinliyor.",
                evidence=evidence,
                remediation="Telnet ve düz FTP servislerini kapatın; yerine SSH/SFTP kullanın.",
            )
        if found_risky:
            return SecurityFinding(
                control_id="SEC-OS-06",
                category=self.CATEGORY,
                title=f"Dikkat Gerektiren Portlar Dinleniyor ({len(found_risky)} port)",
                severity="MEDIUM",
                cis_ref="CIS Win Network",
                summary="Dış arayüzlerde hassas servis portları açık: " + ", ".join(found_risky),
                evidence=evidence,
                remediation="Bu portlara Windows Firewall üzerinden yalnızca yetkili yönetim IP aralıklarından (subnet) erişim izni verin.",
            )
        return SecurityFinding(
            control_id="SEC-OS-06",
            category=self.CATEGORY,
            title="Yüksek Riskli Açık Port Tespit Edilmedi",
            severity="PASS",
            cis_ref="CIS Win Network",
            summary="Tüm arayüzlerde dinleyen kritik riskli port (21, 23, 445, 1433, 3389, 5985) bulunmadı.",
            evidence=evidence,
        )

    def _check_local_accounts_and_admins(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$guest = Get-LocalUser -Name 'Guest' -ErrorAction SilentlyContinue; "
            "$admins = Get-LocalGroupMember -Group 'Administrators' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Name; "
            "@{GuestEnabled=if($guest){$guest.Enabled}else{$false}; Admins=@($admins)} | ConvertTo-Json -Compress"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-07",
                category=self.CATEGORY,
                title="Yerel Hesap ve Yönetici Grubu Kontrolü",
                severity="INFO",
                cis_ref="CIS Win 2.3.1",
                summary="Yerel kullanıcı/grup bilgileri okunamadı.",
            )
        guest_on = bool(data.get("GuestEnabled"))
        admins = data.get("Admins") or []
        if isinstance(admins, str):
            admins = [admins]
        evidence = f"Guest Hesabı Aktif: {'Evet' if guest_on else 'Hayır'}\nAdministrators Üyeleri ({len(admins)}):\n" + "\n".join(
            f"- {a}" for a in admins
        )
        if guest_on:
            return SecurityFinding(
                control_id="SEC-OS-07",
                category=self.CATEGORY,
                title="Yerel 'Guest' Hesabı Aktif!",
                severity="CRITICAL",
                cis_ref="CIS Win 2.3.1.2",
                summary="Windows yerel Guest hesabı aktif durumda. Yetkisiz misafir erişimine zemin hazırlar.",
                evidence=evidence,
                remediation="Yerel Guest hesabını hemen devre dışı bırakın.",
                remediation_code="Disable-LocalUser -Name 'Guest'",
            )
        if len(admins) > 4:
            return SecurityFinding(
                control_id="SEC-OS-07",
                category=self.CATEGORY,
                title=f"Local Administrators Grubunda Fazla Üye ({len(admins)} hesap)",
                severity="MEDIUM",
                cis_ref="CIS Win 2.2",
                summary=f"Yerel Administrators grubunda {len(admins)} üye bulunuyor. Gereksiz yönetici yetkileri güvenlik riski oluşturur.",
                evidence=evidence,
                remediation="Günlük kullanılan standart kullanıcıları Administrators grubundan çıkarın.",
            )
        return SecurityFinding(
            control_id="SEC-OS-07",
            category=self.CATEGORY,
            title="Yerel Hesaplar ve Administrators Grubu Uyumlu",
            severity="PASS",
            cis_ref="CIS Win 2.3.1",
            summary=f"Guest hesabı kapalı ve yerel yönetici sayısı ({len(admins)}) makul.",
            evidence=evidence,
        )

    def _check_uac_and_powershell_policy(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$uac = (Get-ItemProperty 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name EnableLUA -ErrorAction SilentlyContinue).EnableLUA; "
            "$ep = (Get-ExecutionPolicy -Scope LocalMachine).ToString(); "
            "if ($ep -eq 'Undefined') { $ep = (Get-ExecutionPolicy -Scope CurrentUser).ToString() }; "
            "@{EnableLUA=$uac; ExecutionPolicy=$ep} | ConvertTo-Json -Compress"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-08",
                category=self.CATEGORY,
                title="UAC ve PowerShell Politikası Okunamadı",
                severity="INFO",
                summary="Sistem politikası bilgileri alınamadı.",
            )
        uac_on = data.get("EnableLUA") == 1
        ep = str(data.get("ExecutionPolicy") or "")
        evidence = f"UAC (EnableLUA): {data.get('EnableLUA')} | PowerShell ExecutionPolicy: {ep}"

        if not uac_on:
            return SecurityFinding(
                control_id="SEC-OS-08",
                category=self.CATEGORY,
                title="UAC (Kullanıcı Hesabı Denetimi) Kapalı!",
                severity="HIGH",
                cis_ref="CIS Win 2.3.17",
                summary="User Account Control (UAC) devre dışı. Zararlı yazılımlar kullanıcı onayı olmadan yönetici haklarıyla çalışabilir.",
                evidence=evidence,
                remediation="UAC (EnableLUA = 1) ayarını aktif hale getirin.",
                remediation_code="Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System' -Name 'EnableLUA' -Value 1",
            )
        if ep.lower() in ("unrestricted", "bypass"):
            return SecurityFinding(
                control_id="SEC-OS-08",
                category=self.CATEGORY,
                title=f"PowerShell ExecutionPolicy Gevşek ({ep})",
                severity="MEDIUM",
                cis_ref="CIS Win 18.10",
                summary=f"PowerShell betik çalıştırma politikası '{ep}' olarak ayarlı. İmzasız uzak betiklerin çalışmasına izin verebilir.",
                evidence=evidence,
                remediation="ExecutionPolicy ayarını RemoteSigned veya AllSigned yapın.",
                remediation_code="Set-ExecutionPolicy RemoteSigned -Scope LocalMachine -Force",
            )
        return SecurityFinding(
            control_id="SEC-OS-08",
            category=self.CATEGORY,
            title="UAC Aktif ve PowerShell Politikası Güvenli",
            severity="PASS",
            cis_ref="CIS Win 2.3.17",
            summary=f"UAC etkin ve PowerShell ExecutionPolicy ({ep}) uygun seviyede.",
            evidence=evidence,
        )

    def _check_rdp_and_shares(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$rdpDeny = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server' -Name fDenyTSConnections -ErrorAction SilentlyContinue).fDenyTSConnections; "
            "$nla = (Get-ItemProperty 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name UserAuthentication -ErrorAction SilentlyContinue).UserAuthentication; "
            "$shares = Get-SmbShare | Where-Object { $_.Name -notmatch '^[A-Z]\\$$|^ADMIN\\$$|^IPC\\$$' } | Select-Object -ExpandProperty Name; "
            "@{RDPDisabled=($rdpDeny -eq 1); NLAEnabled=($nla -eq 1); CustomShares=@($shares)} | ConvertTo-Json -Compress"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-09",
                category=self.CATEGORY,
                title="RDP ve Ağ Paylaşımları Kontrolü",
                severity="INFO",
                summary="RDP veya SMB paylaşım bilgisi okunamadı.",
            )
        rdp_enabled = not bool(data.get("RDPDisabled"))
        nla_on = bool(data.get("NLAEnabled"))
        shares = data.get("CustomShares") or []
        if isinstance(shares, str):
            shares = [shares]
        evidence = (
            f"RDP Açık: {'Evet' if rdp_enabled else 'Hayır'} | NLA Aktif: {'Evet' if nla_on else 'Hayır'}\n"
            f"Özel SMB Paylaşımları ({len(shares)}): {', '.join(shares) or 'Yok'}"
        )
        if rdp_enabled and not nla_on:
            return SecurityFinding(
                control_id="SEC-OS-09",
                category=self.CATEGORY,
                title="RDP Açık Ancak NLA (Ağ Düzeyi Kimlik Doğrulama) Kapalı!",
                severity="HIGH",
                cis_ref="CIS Win 18.10.57",
                summary="Uzak Masaüstü (RDP) etkin fakat Network Level Authentication (NLA) kapalı. Bu durum kimlik doğrulama öncesi RDP zafiyetlerine (BlueKeep vb.) risk oluşturur.",
                evidence=evidence,
                remediation="RDP için NLA'yı zorunlu kılın ve gerekmiyorsa RDP'yi kapatın.",
                remediation_code="Set-ItemProperty -Path 'HKLM:\\SYSTEM\\CurrentControlSet\\Control\\Terminal Server\\WinStations\\RDP-Tcp' -Name 'UserAuthentication' -Value 1",
            )
        if shares:
            return SecurityFinding(
                control_id="SEC-OS-09",
                category=self.CATEGORY,
                title=f"Açık Özel SMB Paylaşımları Mevcut ({len(shares)} paylaşım)",
                severity="LOW",
                cis_ref="CIS Win 2.3.11",
                summary=f"Sistemde varsayılan dışı {len(shares)} ağ paylaşımı bulunuyor: {', '.join(shares)}.",
                evidence=evidence,
                remediation="Paylaşımlarda 'Everyone' yazma izni olmadığını doğrulayın, kullanılmayan paylaşımları kapatın.",
            )
        return SecurityFinding(
            control_id="SEC-OS-09",
            category=self.CATEGORY,
            title="RDP Güvenliği ve SMB Paylaşımları Uyumlu",
            severity="PASS",
            cis_ref="CIS Win 18.10.57",
            summary="RDP güvenli (kapalı veya NLA etkin) ve ekstra ağ paylaşımı yok.",
            evidence=evidence,
        )

    def _check_sql_services_and_updates(self) -> SecurityFinding:
        ok, data = self.ps.run_json(
            "$svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | "
            "Where-Object { $_.Name -like 'MSSQL*' -or $_.Name -like 'SQLSERVERAGENT*' } | "
            "Select-Object Name, State, StartName); "
            "if ($svcs.Count -eq 0) { "
            "  $svcs = @(Get-Service -ErrorAction SilentlyContinue | "
            "  Where-Object { $_.Name -like 'MSSQL*' -or $_.Name -like 'SQLSERVERAGENT*' } | ForEach-Object { "
            "    $sn = (Get-ItemProperty \"HKLM:\\SYSTEM\\CurrentControlSet\\Services\\$($_.Name)\" -Name ObjectName -ErrorAction SilentlyContinue).ObjectName; "
            "    @{Name=$_.Name; State=$_.Status.ToString(); StartName=$sn} "
            "  }) "
            "} "
            "$hf = Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $_.InstalledOn } | Sort-Object InstalledOn -Descending | Select-Object -First 1 HotFixID, InstalledOn; "
            "@{SqlServices=$svcs; LastHotFix=if($hf){@{ID=$hf.HotFixID; Date=$hf.InstalledOn.ToString('yyyy-MM-dd')}}else{$null}} | ConvertTo-Json -Compress"
        )
        if not ok or not isinstance(data, dict):
            return SecurityFinding(
                control_id="SEC-OS-10",
                category=self.CATEGORY,
                title="SQL Servis Hesapları ve Windows Güncellemeleri",
                severity="INFO",
                summary="Servis veya HotFix bilgisi alınamadı.",
            )
        raw_svcs = data.get("SqlServices") or []
        if isinstance(raw_svcs, dict):
            raw_svcs = [raw_svcs]
        svcs = [s for s in raw_svcs if isinstance(s, dict)]
        hf = data.get("LastHotFix") if isinstance(data.get("LastHotFix"), dict) else {}
        hf_date_str = str(hf.get("Date") or "")
        hf_id = str(hf.get("ID") or "Bilinmiyor")

        risky_svcs = [
            f"{s.get('Name')} ({s.get('StartName')})"
            for s in svcs
            if str(s.get("StartName") or "").lower() in ("localsystem", "nt authority\\system", "administrator")
        ]

        days_old = None
        if hf_date_str:
            try:
                days_old = (datetime.now() - datetime.strptime(hf_date_str, "%Y-%m-%d")).days
            except Exception:
                pass

        svc_lines = [f"- {s.get('Name')} [{s.get('State')}] -> {s.get('StartName')}" for s in svcs] or ["- Yerel SQL servisi tespit edilmedi."]
        evidence = (
            "SQL Servis Hesapları:\n" + "\n".join(svc_lines)
            + f"\nSon Windows Güncellemesi: {hf_id} ({hf_date_str or 'Tarih yok'})"
        )

        if risky_svcs:
            return SecurityFinding(
                control_id="SEC-OS-10",
                category=self.CATEGORY,
                title="SQL Server Servisi Yüksek Yetkili Hesapla Çalışıyor!",
                severity="HIGH",
                cis_ref="CIS SQL 2.x",
                summary="Aşağıdaki SQL servisi LocalSystem/Administrator ile çalışıyor: " + ", ".join(risky_svcs),
                evidence=evidence,
                remediation="SQL Server servislerini gMSA (Group Managed Service Account) veya düşük yetkili sanal servis hesabı (NT SERVICE\\MSSQLSERVER) ile çalıştırın.",
            )
        if days_old is not None and days_old > 90:
            return SecurityFinding(
                control_id="SEC-OS-10",
                category=self.CATEGORY,
                title=f"Windows Güvenlik Güncellemeleri Gecikmiş ({days_old} gün)",
                severity="HIGH",
                cis_ref="CIS Win Patching",
                summary=f"Son yüklenen Windows yaması ({hf_id}) {hf_date_str} tarihli ({days_old} gün önce). Sistem güncel güvenlik yamalarından yoksun olabilir.",
                evidence=evidence,
                remediation="Windows Update / WSUS üzerinden güncel güvenlik yamalarını en kısa sürede uygulayın.",
            )
        return SecurityFinding(
            control_id="SEC-OS-10",
            category=self.CATEGORY,
            title="Servis Hesapları ve Yama Durumu Uygun",
            severity="PASS",
            cis_ref="CIS Win Patching",
            summary=f"Yüksek yetkili SQL servisi tespit edilmedi. Son güncelleme: {hf_id} ({hf_date_str or 'Bilinmiyor'}).",
            evidence=evidence,
        )
