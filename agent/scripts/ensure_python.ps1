$ErrorActionPreference = "SilentlyContinue"

function Find-ValidPython {
    $cands = @()
    $cands += (Get-ChildItem (Join-Path $env:LOCALAPPDATA "Programs\Python\Python3*\python.exe") -EA 0 | Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    $cands += (Get-ChildItem (Join-Path $env:ProgramFiles "Python3*\python.exe") -EA 0 | Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    $cands += (Get-ChildItem "C:\Python3*\python.exe" -EA 0 | Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName)
    try {
        $p = & py -3 -c "import sys; print(sys.executable)" 2>$null
        if ($p) { $cands += $p }
    } catch {}
    $cands += (Get-Command python -All -EA 0 | Select-Object -ExpandProperty Source)

    foreach ($c in ($cands | Select-Object -Unique)) {
        if (-not $c -or -not (Test-Path $c)) { continue }
        if ($c -match "WindowsApps|msys64|mingw|ucrt64|clang64|cygwin|Git\\usr") { continue }
        try {
            $ok = & $c -c "import sys, venv; print(1 if sys.version_info>=(3,11) else 0)" 2>$null
            if ($ok -eq "1") { return $c }
        } catch {}
    }
    return $null
}

$py = Find-ValidPython
if (-not $py) {
    [Console]::Error.WriteLine("[Setup 1/4] Chua tim thay Python 3.11+ ban Windows chuan. Dang tu dong cai Python 3.12...")
    if (Get-Command winget -EA 0) {
        [Console]::Error.WriteLine("            -> Dang cai dat qua winget...")
        & winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements | ForEach-Object { [Console]::Error.WriteLine($_) }
        $py = Find-ValidPython
    }
}

if (-not $py) {
    [Console]::Error.WriteLine("            -> Dang tai bo cai chinh thuc tu python.org (co the mat 1-2 phut)...")
    try {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
        $url = "https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe"
        $out = Join-Path $env:TEMP "python-3.12.8-amd64.exe"
        Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing
        Start-Process -FilePath $out -ArgumentList "/quiet InstallAllUsers=0 PrependPath=1 Include_test=0" -Wait
        Remove-Item $out -Force -EA 0
        $py = Find-ValidPython
    } catch {
        [Console]::Error.WriteLine("[LOI] Khong tai duoc Python: $($_.Exception.Message)")
    }
}

if ($py) {
    Write-Output $py
    exit 0
} else {
    exit 1
}
