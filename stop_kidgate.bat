@echo off
setlocal EnableExtensions
chcp 65001 >nul
title KidGate - Stop and Clean

set "KIDGATE_BAT=%~f0"
set "KIDGATE_DIR=%~dp0"
set "NO_PAUSE=0"
if /i "%~1"=="--no-pause" set "NO_PAUSE=1"

net session >nul 2>&1
if not errorlevel 1 goto :elevated

echo [KidGate] Requesting Administrator privileges...
if "%NO_PAUSE%"=="1" goto :elevate_nopause
powershell -NoProfile -Command "Start-Process -FilePath $env:KIDGATE_BAT -WorkingDirectory $env:KIDGATE_DIR -Verb RunAs"
exit /b %errorlevel%

:elevate_nopause
powershell -NoProfile -Command "Start-Process -FilePath $env:KIDGATE_BAT -ArgumentList '--no-pause' -WorkingDirectory $env:KIDGATE_DIR -Verb RunAs"
exit /b %errorlevel%

:elevated
echo [KidGate] Stopping KidGate / OGK-Agent and cleaning system state...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$raw = [System.IO.File]::ReadAllText($env:KIDGATE_BAT, [System.Text.Encoding]::UTF8); $parts = [regex]::Split($raw, '(?m)^::PS_START\r?\n', 2); if ($parts.Count -lt 2) { Write-Error 'Embedded PowerShell payload not found.'; exit 2 }; & ([scriptblock]::Create($parts[1]))"
set "RC=%errorlevel%"
echo.
if "%RC%"=="0" echo [OK] KidGate stopped and cleaned successfully.
if not "%RC%"=="0" echo [WARN] Cleanup finished with exit code %RC%. Check output above.
if "%NO_PAUSE%"=="0" pause
exit /b %RC%
::PS_START
#Requires -RunAsAdministrator
$ErrorActionPreference = "Continue"
$Utf8NoBom = [System.Text.UTF8Encoding]::new($false)

Write-Host "[1/6] Removing Windows service, scheduled task, and Run keys..." -ForegroundColor Cyan
try {
    Stop-Service -Name "OGKAgent" -Force -ErrorAction SilentlyContinue
    $scOut = & sc.exe delete OGKAgent 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "  - Deleted Windows Service OGKAgent."
    } elseif (($scOut -join " ") -match "1060") {
        Write-Host "  - Windows Service OGKAgent not installed (skipped)."
    } else {
        Write-Host ("  - sc.exe delete OGKAgent: " + ($scOut -join " "))
    }
} catch {
    Write-Host "  - OGKAgent cleanup note: $_"
}

try {
    & schtasks.exe /End /TN "KidGateAgent" 2>$null | Out-Null
    & schtasks.exe /Delete /TN "KidGateAgent" /F 2>$null | Out-Null
    Unregister-ScheduledTask -TaskName "KidGateAgent" -Confirm:$false -ErrorAction SilentlyContinue
    & schtasks.exe /End /TN "KidGateTray" 2>$null | Out-Null
    & schtasks.exe /Delete /TN "KidGateTray" /F 2>$null | Out-Null
    Unregister-ScheduledTask -TaskName "KidGateTray" -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "  - Scheduled Tasks KidGateAgent/KidGateTray stopped/removed (if present)."
} catch {
    Write-Host "  - KidGateAgent/KidGateTray task cleanup note: $_"
}

$RunKeys = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
)
foreach ($rk in $RunKeys) {
    if (Test-Path -LiteralPath $rk) {
        $existing = Get-ItemProperty -LiteralPath $rk -Name "KidGateTray" -ErrorAction SilentlyContinue
        if ($null -ne $existing) {
            Remove-ItemProperty -LiteralPath $rk -Name "KidGateTray" -Force -ErrorAction SilentlyContinue
            Write-Host "  - Removed KidGateTray from $rk"
        }
    }
}

Write-Host "[2/6] Terminating KidGate processes (Agent, Tray UI, Server)..." -ForegroundColor Cyan
$projectRoot = $null
if ($env:KIDGATE_DIR) {
    $candidateRoot = $env:KIDGATE_DIR.TrimEnd('\')
    if (Test-Path -LiteralPath (Join-Path $candidateRoot "agent\src\service\agent_core.py")) {
        $projectRoot = $candidateRoot
    }
}

function Get-KidGateTargetProcesses {
    $allProcs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue)
    $listenerPids = [System.Collections.Generic.HashSet[int]]::new()
    Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -in @(53, 47831) } |
        ForEach-Object { [void]$listenerPids.Add([int]$_.OwningProcess) }
    Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalPort -eq 53 } |
        ForEach-Object { [void]$listenerPids.Add([int]$_.OwningProcess) }

    $matchedIds = [System.Collections.Generic.HashSet[int]]::new()
    foreach ($p in $allProcs) {
        $id = [int]$p.ProcessId
        if ($id -eq $PID) { continue }
        $name = [string]$p.Name
        if ($name -notin @("python.exe", "pythonw.exe")) { continue }

        $exe = [string]$p.ExecutablePath
        $cmd = [string]$p.CommandLine
        $matchesProjectRoot = $false
        if ($projectRoot -and $exe) {
            $matchesProjectRoot = $exe.StartsWith($projectRoot, [System.StringComparison]::OrdinalIgnoreCase)
        }
        $isMatch = (
            $matchesProjectRoot -or
            ($cmd -match "mang-may-tinh-kidgate|agent\.src\.service|agent\.src\.tray|tray_app\.py|windows_service|agent\.main|server\.app\.main|OGK-Agent") -or
            ($listenerPids.Contains($id))
        )
        if ($isMatch) {
            [void]$matchedIds.Add($id)
        }
    }

    $added = $true
    while ($added) {
        $added = $false
        foreach ($p in $allProcs) {
            $id = [int]$p.ProcessId
            $ppid = [int]$p.ParentProcessId
            if ($id -ne $PID -and $matchedIds.Contains($ppid) -and -not $matchedIds.Contains($id)) {
                [void]$matchedIds.Add($id)
                $added = $true
            }
        }
    }

    return @($allProcs | Where-Object { $matchedIds.Contains([int]$_.ProcessId) })
}

$targets = Get-KidGateTargetProcesses
if ($targets.Count -eq 0) {
    Write-Host "  - No running KidGate processes found."
} else {
    $targetIdList = @($targets | ForEach-Object { [int]$_.ProcessId })
    foreach ($t in $targets) {
        $id = [int]$t.ProcessId
        Write-Host "  - Stopping PID=$id ($($t.Name))..."
        Stop-Process -Id $id -Force -ErrorAction SilentlyContinue
        & taskkill.exe /F /T /PID $id 2>$null | Out-Null
    }
    $deadline = (Get-Date).AddSeconds(5)
    while ((Get-Date) -lt $deadline) {
        $stillAlive = @(Get-Process -Id $targetIdList -ErrorAction SilentlyContinue)
        if ($stillAlive.Count -eq 0) { break }
        Start-Sleep -Milliseconds 250
    }
}

Write-Host "[3/6] Resetting active adapter DNS to DHCP and flushing DNS cache..." -ForegroundColor Cyan
$upAdapters = @(Get-NetAdapter | Where-Object { $_.Status -eq "Up" })
foreach ($ad in $upAdapters) {
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
    $v6 = @(Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses)
    if ($v6 -contains "::1") {
        & netsh interface ipv6 set dnsservers name="$($ad.Name)" source=dhcp 2>$null | Out-Null
    }
    Write-Host "  - Reset DNS on adapter '$($ad.Name)'."
}
& ipconfig /flushdns | Out-Null

Write-Host "[4/6] Clearing KidGate block from Windows hosts file..." -ForegroundColor Cyan
$HostsPath = "C:\Windows\System32\drivers\etc\hosts"
$BeginMarker = "# >>> KIDGATE-MANAGED-START >>>"
$EndMarker = "# <<< KIDGATE-MANAGED-END <<<"
if (Test-Path -LiteralPath $HostsPath) {
    $lines = [System.IO.File]::ReadAllLines($HostsPath)
    $foundMarker = $false
    $inside = $false
    $kept = [System.Collections.Generic.List[string]]::new()
    foreach ($line in $lines) {
        $trimmed = $line.Trim()
        if ($trimmed -eq $BeginMarker) {
            $foundMarker = $true
            $inside = $true
            continue
        }
        if ($trimmed -eq $EndMarker) {
            $foundMarker = $true
            $inside = $false
            continue
        }
        if (-not $inside) {
            $kept.Add($line)
        }
    }
    if ($foundMarker) {
        while ($kept.Count -gt 0 -and [string]::IsNullOrWhiteSpace($kept[$kept.Count - 1])) {
            $kept.RemoveAt($kept.Count - 1)
        }
        $newContent = if ($kept.Count -gt 0) { ($kept -join "`r`n") + "`r`n" } else { "" }
        [System.IO.File]::WriteAllText($HostsPath, $newContent, $Utf8NoBom)
        Write-Host "  - Stripped KidGate-managed block from hosts file."
    } else {
        Write-Host "  - No KidGate marker found in hosts file."
    }
}

Write-Host "[5/6] Deleting C:\ProgramData\OGK-Agent..." -ForegroundColor Cyan
$DataDir = "C:\ProgramData\OGK-Agent"
if (Test-Path -LiteralPath $DataDir) {
    try {
        Remove-Item -LiteralPath $DataDir -Recurse -Force -ErrorAction Stop
        Write-Host "  - Deleted $DataDir."
    } catch {
        Start-Sleep -Seconds 2
        try {
            Remove-Item -LiteralPath $DataDir -Recurse -Force -ErrorAction Stop
            Write-Host "  - Deleted $DataDir on retry."
        } catch {
            Write-Host "  - Failed to delete ${DataDir}: $_" -ForegroundColor Red
        }
    }
} else {
    Write-Host "  - $DataDir does not exist."
}

Write-Host "[6/6] Verifying cleanup..." -ForegroundColor Cyan
$ok = $true

$dirExists = Test-Path -LiteralPath $DataDir
Write-Host ("  - ProgramData\OGK-Agent removed: " + (-not $dirExists))
if ($dirExists) { $ok = $false }

& schtasks.exe /Query /TN "KidGateAgent" 2>$null | Out-Null
$taskExists = ($LASTEXITCODE -eq 0)
Write-Host ("  - Scheduled Task KidGateAgent removed: " + (-not $taskExists))
if ($taskExists) { $ok = $false }

& schtasks.exe /Query /TN "KidGateTray" 2>$null | Out-Null
$trayTaskExists = ($LASTEXITCODE -eq 0)
Write-Host ("  - Scheduled Task KidGateTray removed: " + (-not $trayTaskExists))
if ($trayTaskExists) { $ok = $false }

$runRemaining = @()
foreach ($rk in $RunKeys) {
    if (Test-Path -LiteralPath $rk) {
        if ($null -ne (Get-ItemProperty -LiteralPath $rk -Name "KidGateTray" -ErrorAction SilentlyContinue)) {
            $runRemaining += $rk
        }
    }
}
Write-Host ("  - KidGateTray Run keys removed: " + ($runRemaining.Count -eq 0))
if ($runRemaining.Count -gt 0) { $ok = $false }

$remProcs = Get-KidGateTargetProcesses
Write-Host ("  - Remaining KidGate processes: " + $remProcs.Count)
if ($remProcs.Count -gt 0) { $ok = $false }

$port53Tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -in @(53, 47831) })
$port53Udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq 53 })
$listenersRemain = ($port53Tcp.Count -gt 0 -or $port53Udp.Count -gt 0)
Write-Host ("  - Port 53/47831 listeners clear: " + (-not $listenersRemain))
if ($listenersRemain) { $ok = $false }

$dnsClean = $true
foreach ($ad in (Get-NetAdapter | Where-Object { $_.Status -eq "Up" })) {
    $v4 = @(Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses)
    $v6 = @(Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | Select-Object -ExpandProperty ServerAddresses)
    if (($v4 -contains "127.0.0.1") -or ($v6 -contains "::1")) {
        $dnsClean = $false
    }
}
Write-Host ("  - Adapter DNS clear of 127.0.0.1/::1: " + $dnsClean)
if (-not $dnsClean) { $ok = $false }

$hostsMatches = @(Select-String -Path $HostsPath -Pattern "KIDGATE" -ErrorAction SilentlyContinue)
Write-Host ("  - Hosts file clean: " + ($hostsMatches.Count -eq 0))
if ($hostsMatches.Count -gt 0) { $ok = $false }

if ($ok) { exit 0 } else { exit 1 }
