#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Install OGK-Agent Windows Service (LocalSystem), configure strict Windows ACLs on
    C:\ProgramData\OGK-Agent, configure SCM Service Recovery Options, and register Tray UI auto-start.
#>

param(
    [Parameter(Mandatory=$false)]
    [string]$PythonExe = (Get-Command python).Source,
    [Parameter(Mandatory=$false)]
    [string]$ProjectRoot = (Resolve-Path "$PSScriptRoot\..\..").Path,
    [Parameter(Mandatory=$false)]
    [switch]$ConfigureLocalDNS
)

$ErrorActionPreference = "Stop"
$DataDir = "C:\ProgramData\OGK-Agent"

Write-Host "[OGK] 1. Creating local storage directory: $DataDir" -ForegroundColor Cyan
New-Item -ItemType Directory -Force -Path $DataDir | Out-Null

Write-Host "[OGK] 2. Hardening Windows ACLs (only SYSTEM and Administrators have write permissions)..." -ForegroundColor Cyan
icacls $DataDir /inheritance:r | Out-Null
icacls $DataDir /grant:r "SYSTEM:(OI)(CI)F" "Administrators:(OI)(CI)F" "Users:(OI)(CI)RX" | Out-Null

Write-Host "[OGK] 3. Installing OGKAgent Windows Service (LocalSystem)..." -ForegroundColor Cyan
Stop-Service -Name "OGKAgent" -Force -ErrorAction SilentlyContinue
$VenvRoot = Split-Path (Split-Path $PythonExe -Parent) -Parent
$PyWin32Sys = Join-Path $VenvRoot "Lib\site-packages\pywin32_system32"
$Win32Dir = Join-Path $VenvRoot "Lib\site-packages\win32"
if ((Test-Path $PyWin32Sys) -and (Test-Path $Win32Dir)) {
    Copy-Item (Join-Path $PyWin32Sys "*.dll") $Win32Dir -Force -ErrorAction SilentlyContinue
    Copy-Item (Join-Path $PyWin32Sys "*.dll") (Split-Path $PythonExe -Parent) -Force -ErrorAction SilentlyContinue
}
Push-Location $ProjectRoot
try {
    & $PythonExe -m agent.src.service.windows_service --startup=auto install
    if ($LASTEXITCODE -ne 0) { throw "Failed to install OGKAgent Windows Service." }
} finally {
    Pop-Location
}

Write-Host "[OGK] 4. Configuring SCM Service Recovery Options (auto-restart on failure)..." -ForegroundColor Cyan
sc.exe failure OGKAgent reset= 86400 actions= restart/5000/restart/10000/restart/30000 | Out-Null
sc.exe failureflag OGKAgent 1 | Out-Null

Write-Host "[OGK] 5. Registering OGK Tray UI for interactive user sessions (HKLM Run)..." -ForegroundColor Cyan
$PythonW = Join-Path (Split-Path $PythonExe -Parent) "pythonw.exe"
if (-not (Test-Path $PythonW)) { $PythonW = $PythonExe }
$TrayScript = Join-Path $ProjectRoot "agent\src\tray\tray_app.py"
$TrayCmd = "`"$PythonW`" `"$TrayScript`""
Set-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" -Name "KidGateTray" -Value $TrayCmd

# Also register a logon Scheduled Task for interactive users so disabling Startup in Task Manager cannot hide Tray UI
try {
    $TrayAction = New-ScheduledTaskAction -Execute $PythonW -Argument "-m agent.src.tray.tray_app" -WorkingDirectory $ProjectRoot
    $TrayTrigger = New-ScheduledTaskTrigger -AtLogOn
    $TrayPrincipal = New-ScheduledTaskPrincipal -GroupId "BUILTIN\Users"
    $TraySettings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1) -MultipleInstances IgnoreNew
    Register-ScheduledTask -TaskName "KidGateTray" -Action $TrayAction -Trigger $TrayTrigger -Principal $TrayPrincipal -Settings $TraySettings -Force | Out-Null
} catch {
    Write-Host "[OGK] Note: KidGateTray logon task registration skipped: $_" -ForegroundColor Yellow
}

Write-Host "[OGK] Starting OGKAgent service..." -ForegroundColor Green
$serviceRunning = $false
try {
    Start-Service -Name "OGKAgent" -ErrorAction Stop
    Start-Sleep -Seconds 2
    $svc = Get-Service -Name "OGKAgent" -ErrorAction SilentlyContinue
    if ($svc -and $svc.Status -eq "Running") {
        $serviceRunning = $true
        Write-Host "[OGK] Service OGKAgent status: Running" -ForegroundColor Green
    }
} catch {
    Write-Host "[OGK] pywin32 Service could not start inside .venv, switching to SYSTEM Scheduled Task..." -ForegroundColor Yellow
}

if (-not $serviceRunning) {
    Stop-Service -Name "OGKAgent" -Force -ErrorAction SilentlyContinue
    Push-Location $ProjectRoot
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    try {
        & $PythonExe -m agent.src.service.windows_service remove 2>$null | Out-Null
        sc.exe delete OGKAgent 2>$null | Out-Null
        $global:LASTEXITCODE = 0
    } finally {
        $ErrorActionPreference = $prevPref
        Pop-Location
    }
    $Action = New-ScheduledTaskAction -Execute $PythonW -Argument "-m agent.src.service.windows_service --console" -WorkingDirectory $ProjectRoot
    $Trigger = New-ScheduledTaskTrigger -AtStartup
    $Principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $Settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Days 0) -RestartCount 99 -RestartInterval (New-TimeSpan -Minutes 1)
    Register-ScheduledTask -TaskName "KidGateAgent" -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings -Force | Out-Null
    Start-ScheduledTask -TaskName "KidGateAgent"
    Start-Sleep -Seconds 2
    $taskState = (Get-ScheduledTask -TaskName "KidGateAgent").State
    if ($taskState -eq "Running") {
        Write-Host "[OGK] KidGateAgent (SYSTEM Task) is RUNNING!" -ForegroundColor Green
    } else {
        throw "Failed to start KidGateAgent background task (state: $taskState)."
    }
}

if ($ConfigureLocalDNS) {
    Write-Host "[OGK] 6. Pointing active network adapters DNS to 127.0.0.1 (Local DNS Proxy)..." -ForegroundColor Cyan
    Get-NetAdapter | Where-Object { $_.Status -eq "Up" } | ForEach-Object {
        Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ServerAddresses ("127.0.0.1")
    }
}

Write-Host "[OGK] Installation complete!" -ForegroundColor Green
