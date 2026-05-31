# ==========================================
# Export-Windows-DFIR-Full.ps1
# Windows Server 2022 DFIR Collector
# Security + Sysmon + PowerShell + WMI +
# Defender + Tasks + Services + RDP
# Run as Administrator
# ==========================================

# ----------------------------
# CONFIG
# ----------------------------

$BasePath = "C:\RDP-AI-Lab\logs"

if (!(Test-Path $BasePath)) {
    New-Item -ItemType Directory -Path $BasePath -Force | Out-Null
}

$Timestamp = Get-Date -Format "yyyyMMdd_HHmmss"

$TimelineCSV = "$BasePath\windows_dfir_timeline_$Timestamp.csv"
$SummaryTXT  = "$BasePath\windows_dfir_summary_$Timestamp.txt"

Write-Host ""
Write-Host "Starting DFIR collection..." -ForegroundColor Cyan

# ==================================================
# SECURITY LOG
# ==================================================
# 4624 Login Success
# 4625 Login Failed
# 4634 Logoff
# 4647 User initiated logoff
# 4648 Explicit Credentials (RunAs / PsExec)
# 4663 Object Access / File Auditing
# 4672 Special Admin Privileges
# 4688 Process Creation
# 4697 Service Installed
# 4698 Scheduled Task Created
# 4702 Scheduled Task Modified
# 4719 Audit Policy Changed
# 4720 User Created
# 4728 Global Group Add
# 4732 Local Group Add
# 4739 Domain/Policy Change
# 4776 NTLM Validation
# 4778 RDP Session Reconnect
# 4779 RDP Session Disconnect
# 5156 WFP Network Allow
# 5157 WFP Network Block

$SecurityIDs = @(
4624,4625,4634,4647,4648,
4663,4672,4688,
4697,4698,4702,
4719,4720,4728,4732,4739,
4776,4778,4779,
5156,5157
)

$Security = Get-WinEvent -FilterHashtable @{
    LogName='Security'
    ID=$SecurityIDs
} -ErrorAction SilentlyContinue

# ==================================================
# SYSTEM LOG
# ==================================================
# 7045 Service Installed

$System = Get-WinEvent -FilterHashtable @{
    LogName='System'
    ID=7045
} -ErrorAction SilentlyContinue

# ==================================================
# POWERSHELL LOGGING
# ==================================================
# 4103 Module Logging
# 4104 Script Block Logging

$PowerShell = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-PowerShell/Operational'
    ID=4103,4104
} -ErrorAction SilentlyContinue

# ==================================================
# SYSMON
# ==================================================
# 1  Process Create
# 3  Network Connection
# 7  DLL Load
# 8  CreateRemoteThread
# 10 Process Access
# 11 File Create
# 12 Registry Create/Delete
# 13 Registry SetValue
# 14 Registry Rename
# 19 WMI Filter
# 20 WMI Consumer
# 21 WMI Binding
# 22 DNS Query
# 23 File Delete

$SysmonIDs = @(
1,3,7,8,10,
11,
12,13,14,
19,20,21,
22,23
)

$Sysmon = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Sysmon/Operational'
    ID=$SysmonIDs
} -ErrorAction SilentlyContinue

# ==================================================
# WINDOWS DEFENDER
# ==================================================
# 1116 Malware Detected
# 1117 Action Taken
# 5007 Configuration Changed

$Defender = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-Windows Defender/Operational'
    ID=1116,1117,5007
} -ErrorAction SilentlyContinue

# ==================================================
# TASK SCHEDULER
# ==================================================

$Tasks = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-TaskScheduler/Operational'
} -ErrorAction SilentlyContinue

# ==================================================
# WMI ACTIVITY
# ==================================================
# 5857 Provider
# 5858 Error
# 5860 Permanent Event Consumer
# 5861 WMI Binding

$WMI = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-WMI-Activity/Operational'
    ID=5857,5858,5860,5861
} -ErrorAction SilentlyContinue

# ==================================================
# RDP / TERMINAL SERVICES
# ==================================================

$RDP1 = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'
} -ErrorAction SilentlyContinue

$RDP2 = Get-WinEvent -FilterHashtable @{
    LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational'
} -ErrorAction SilentlyContinue

# ==================================================
# COMBINE
# ==================================================

$AllEvents = @(
    $Security
    $System
    $PowerShell
    $Sysmon
    $Defender
    $Tasks
    $WMI
    $RDP1
    $RDP2
)

$AllEvents = $AllEvents |
Where-Object { $_ } |
Sort-Object TimeCreated

# ==================================================
# EXPORT TIMELINE CSV
# ==================================================

$AllEvents |
Select-Object `
    TimeCreated,
    RecordId,
    Id,
    LogName,
    MachineName,
    ProviderName,
    LevelDisplayName,
    Message |
Export-Csv `
    -Path $TimelineCSV `
    -NoTypeInformation `
    -Encoding UTF8

# ==================================================
# SUMMARY
# ==================================================

$Success = ($Security | Where {$_.Id -eq 4624}).Count
$Failed  = ($Security | Where {$_.Id -eq 4625}).Count
$Proc    = ($Sysmon | Where {$_.Id -eq 1}).Count
$Files   = ($Sysmon | Where {$_.Id -eq 11}).Count
$DNS     = ($Sysmon | Where {$_.Id -eq 22}).Count
$PS      = ($PowerShell | Where {$_.Id -eq 4104}).Count
$TasksC  = ($Security | Where {$_.Id -eq 4698}).Count
$Svc     = ($System | Where {$_.Id -eq 7045}).Count

@"
==================================
WINDOWS DFIR COLLECTION SUMMARY
==================================

Host: $env:COMPUTERNAME
Date: $(Get-Date)

Total Events:
$($AllEvents.Count)

Security:
4624 Success Logons: $Success
4625 Failed Logons: $Failed

Sysmon:
ProcessCreate: $Proc
FileCreate: $Files
DNS Queries: $DNS

PowerShell:
4104 ScriptBlock: $PS

Persistence Indicators:
4698 Tasks Created: $TasksC
7045 Services Installed: $Svc

Timeline:
$TimelineCSV

"@ | Out-File $SummaryTXT -Encoding UTF8

# ==================================================
# DONE
# ==================================================

Write-Host ""
Write-Host "DFIR collection completed" -ForegroundColor Green
Write-Host ""
Write-Host "Timeline CSV:"
Write-Host $TimelineCSV
Write-Host ""
Write-Host "Summary:"
Write-Host $SummaryTXT
Write-Host ""
Write-Host "Total events:" $AllEvents.Count