# Enable-DFIR-Logs.ps1
# Activa y verifica:
# 1. Security Log
# 2. Process Creation (4688)
# 3. Command Line Logging (4688 full)
# 4. PowerShell 4103 Module Logging
# 5. PowerShell 4104 Script Block Logging
# 6. Task Scheduler Operational
# 7. WMI Activity Operational
# Ejecutar como Administrador

Write-Host "==== ENABLE DFIR LOGGING ====" -ForegroundColor Cyan

# 1. Security Log
Write-Host "[1] Enabling Security Log..."
wevtutil sl Security /e:true

# 2. Process Creation 4688
Write-Host "[2] Enabling Process Creation auditing..."
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable

# 3. Command Line Logging
Write-Host "[3] Enabling Command Line logging..."
reg add "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit" /v ProcessCreationIncludeCmdLine_Enabled /t REG_DWORD /d 1 /f

# 4. PowerShell 4103
Write-Host "[4] Enabling PowerShell Module Logging (4103)..."
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging" -Name EnableModuleLogging -Value 1
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging\ModuleNames" -Name "*" -Value "*"

# 5. PowerShell 4104
Write-Host "[5] Enabling PowerShell Script Block Logging (4104)..."
New-Item -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Force | Out-Null
Set-ItemProperty -Path "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging" -Name EnableScriptBlockLogging -Value 1

# 6. Task Scheduler
Write-Host "[6] Enabling Task Scheduler Operational log..."
wevtutil sl Microsoft-Windows-TaskScheduler/Operational /e:true

# 7. WMI Activity
Write-Host "[7] Enabling WMI Activity Operational log..."
wevtutil sl Microsoft-Windows-WMI-Activity/Operational /e:true

# =============================
# VERIFICATION
# =============================

Write-Host ""
Write-Host "==== VERIFY STATUS ====" -ForegroundColor Green

Write-Host "`n[1] Security Log"
wevtutil gl Security | findstr enabled

Write-Host "`n[2] Process Creation"
auditpol /get /subcategory:"Process Creation"

Write-Host "`n[3] Command Line Logging"
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit /v ProcessCreationIncludeCmdLine_Enabled

Write-Host "`n[4] PowerShell 4103"
Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging -ErrorAction SilentlyContinue | Select EnableModuleLogging

Write-Host "`n[5] PowerShell 4104"
Get-ItemProperty HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging -ErrorAction SilentlyContinue | Select EnableScriptBlockLogging

Write-Host "`n[6] Task Scheduler"
wevtutil gl Microsoft-Windows-TaskScheduler/Operational | findstr enabled

Write-Host "`n[7] WMI Activity"
wevtutil gl Microsoft-Windows-WMI-Activity/Operational | findstr enabled

Write-Host ""ite-Host "DFIR logging configuration completed." -ForegroundColor Green