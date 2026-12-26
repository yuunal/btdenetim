<#
  BT Denetim - kurulum paketinin kullandigi servis (zamanlanmis gorev) kaydi.
  Kurulum sihirbazi tarafindan yonetici olarak cagrilir; elle de calistirilabilir:
    powershell -ExecutionPolicy Bypass -File kur_gorev.ps1 -Port 8081 -Dizin "C:\Program Files\BT Denetim" -Veri "C:\ProgramData\BT Denetim"
  Kaldirma (veriler silinmez): ... -Kaldir
#>
param([int]$Port = 8081, [string]$Dizin = "", [string]$Veri = "", [switch]$Https, [string]$YedekKopya = "", [switch]$Kaldir)
$ErrorActionPreference = "Stop"
$ad = "BT Denetim Paneli"
if ($Kaldir) {
  Stop-ScheduledTask -TaskName $ad -ErrorAction SilentlyContinue
  Unregister-ScheduledTask -TaskName $ad -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetFirewallRule -DisplayName $ad -ErrorAction SilentlyContinue
  Get-Process -Name bt_denetim -ErrorAction SilentlyContinue | Stop-Process -Force
  return
}
if (-not $Dizin) { $Dizin = Split-Path -Parent $MyInvocation.MyCommand.Path }
$exe = Join-Path $Dizin "bt_denetim.exe"
if (-not (Test-Path $exe)) { throw "bt_denetim.exe bulunamadi: $exe" }
if (-not $Veri) { $Veri = Join-Path $env:ProgramData "BT Denetim" }
New-Item -ItemType Directory -Force -Path $Veri | Out-Null

Stop-ScheduledTask -TaskName $ad -ErrorAction SilentlyContinue
$arg = "--servis --port $Port --veri `"$Veri`""
if ($Https) { $arg += " --https" }
if ($YedekKopya) { $arg += " --yedek-kopya `"$YedekKopya`"" }
$eylem = New-ScheduledTaskAction -Execute $exe -Argument $arg -WorkingDirectory $Dizin
$tetik = New-ScheduledTaskTrigger -AtStartup
$ayar  = New-ScheduledTaskSettingsSet -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew
$kim   = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
Register-ScheduledTask -TaskName $ad -Action $eylem -Trigger $tetik -Settings $ayar -Principal $kim -Force | Out-Null

Remove-NetFirewallRule -DisplayName $ad -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName $ad -Direction Inbound -Protocol TCP -LocalPort $Port -Action Allow -Profile Any | Out-Null
Start-ScheduledTask -TaskName $ad
