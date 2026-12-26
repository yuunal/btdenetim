<#
  BT Denetim Paneli - Windows'ta arka plan servisi kurulumu
  Bilgisayar açıldığında, kimse oturum açmadan kendiliğinden başlar; kapanırsa yeniden başlatılır.

  Kurulum (yönetici olarak PowerShell):  powershell -ExecutionPolicy Bypass -File .\servis_kur.ps1
  Farklı port:                           powershell -ExecutionPolicy Bypass -File .\servis_kur.ps1 -Port 9090
  HTTPS (kendinden imzalı sertifika): powershell -ExecutionPolicy Bypass -File .\servis_kur.ps1 -Https
  Yedeği ağ paylaşımına kopyala:       powershell -ExecutionPolicy Bypass -File .\servis_kur.ps1 -YedekKopya "\\sunucu\paylasim\btyedek"
  Kaldırma (veriler silinmez):           powershell -ExecutionPolicy Bypass -File .\servis_kur.ps1 -Kaldir
#>
param([int]$Port = 8081, [switch]$Kaldir, [switch]$Https, [string]$YedekKopya = "")
$ErrorActionPreference = "Stop"
$ad = "BT Denetim Paneli"

$yonetici = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $yonetici) { throw "Bu betiği yönetici olarak çalıştırın." }

if ($Kaldir) {
  Stop-ScheduledTask -TaskName $ad -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $ad -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName $ad -ErrorAction SilentlyContinue
  Write-Host "Servis ve güvenlik duvarı kuralı kaldırıldı. Veriler silinmedi."
  return
}

$dir = Split-Path -Parent $MyInvocation.MyCommand.Path
$betik = Join-Path $dir "bt_denetim.py"
if (-not (Test-Path $betik)) { throw "bt_denetim.py bu betikle aynı klasörde olmalı." }

$py = (Get-Command python.exe -ErrorAction SilentlyContinue).Source
if (-not $py -or $py -like "*WindowsApps*") { throw "Python bulunamadı. python.org'dan 'Install for all users' ve 'Add to PATH' seçeneğiyle kurun." }
if ($py -like "*\Users\*" -or $dir -like "*\Users\*") {
  Write-Warning "Python veya uygulama klasörü bir kullanıcı profilinde. Servis SYSTEM hesabıyla çalışacağı için erişemeyebilir. Python'u tüm kullanıcılar için kurun ve klasörü C:\BTDenetim gibi bir yere taşıyın."
}

# Eski (elle başlatılmış) kopya aynı portu tutuyorsa kapat
Stop-ScheduledTask -TaskName $ad -ErrorAction SilentlyContinue
foreach ($c in (Get-NetTCPConnection -LocalPort $Port -State Listen -ErrorAction SilentlyContinue)) {
  $cmd = (Get-CimInstance Win32_Process -Filter "ProcessId=$($c.OwningProcess)").CommandLine
  if ($cmd -like "*bt_denetim*") { Stop-Process -Id $c.OwningProcess -Force; Write-Host "Eski bt_denetim.py işlemi kapatıldı." }
  else { throw "Port $Port başka bir uygulama tarafından kullanılıyor. -Port ile farklı bir port seçin." }
}

$arg = "`"$betik`" --servis --port $Port"
if ($Https) {
  $eap = $ErrorActionPreference; $ErrorActionPreference = "Continue"
  & $py -c "import cryptography" 2>&1 | Out-Null
  $cry = $LASTEXITCODE; $ErrorActionPreference = $eap
  $sert = Join-Path $dir "sertifika\bt_denetim.crt"
  if ($cry -ne 0 -and -not (Test-Path $sert)) {
    Write-Host "HTTPS sertifikası için 'cryptography' paketi kuruluyor..."
    $ErrorActionPreference = "Continue"; & $py -m pip install cryptography 2>&1 | Write-Host; $ErrorActionPreference = $eap
    & $py -c "import cryptography" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { Write-Warning "cryptography kurulamadı (sunucu internete çıkamıyor olabilir). Servis HTTP ile açılacak. Çözüm için çevrimdışı kurulum adımlarına bakın: başka bir bilgisayarda 'pip download cryptography' ile .whl dosyalarını indirip bu sunucuda 'pip install --no-index --find-links KLASOR cryptography' çalıştırın, sonra bu betiği -Https ile yeniden çalıştırın." }
  }
  $arg += " --https"
}
if ($YedekKopya) { $arg += " --yedek-kopya `"$YedekKopya`"" }
$eylem = New-ScheduledTaskAction -Execute $py -Argument $arg -WorkingDirectory $dir
$tetik = New-ScheduledTaskTrigger -AtStartup
$ayar  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
$kim   = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $ad -Action $eylem -Trigger $tetik -Settings $ayar -Principal $kim -Force | Out-Null

Remove-NetFirewallRule -DisplayName $ad -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ad -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Any | Out-Null

Start-ScheduledTask -TaskName $ad
Start-Sleep -Seconds 4
try {
  $sema = if ($Https) { "https" } else { "http" }
  if ($Https) { [Net.ServicePointManager]::ServerCertificateValidationCallback = { $true } }
  $gun = Join-Path $dir "log\bt_denetim.log"
  if ($Https -and (Test-Path $gun) -and ((Get-Content $gun -Tail 20) -match "HTTPS başlatılamadı")) { $sema = "http"; Write-Warning "HTTPS başlatılamadı, servis HTTP ile çalışıyor. Neden günlükte: $gun" }
  Invoke-WebRequest "${sema}://localhost:$Port/api/oturum" -UseBasicParsing -TimeoutSec 8 | Out-Null
  Write-Host "Servis çalışıyor. Tarayıcıdan açın:"
  Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike "169.254.*" -and $_.IPAddress -ne "127.0.0.1" } | ForEach-Object { Write-Host "  ${sema}://$($_.IPAddress):$Port" }
  if ($Https) { Write-Host "Sertifika kendinden imzalıdır; tarayıcı ilk girişte uyarı verir. Uyarıyı kaldırmak için $dir\sertifika\bt_denetim.crt dosyasını istemcilerin 'Güvenilen Kök Sertifika Yetkilileri' deposuna ekleyin." }
  Write-Host "İlk açılışta yönetici hesabını tarayıcıdan oluşturacaksınız. Günlük: $dir\log\bt_denetim.log"
} catch {
  Write-Warning "Henüz yanıt yok. Günlük dosyasına bakın: $dir\log\bt_denetim.log"
}
