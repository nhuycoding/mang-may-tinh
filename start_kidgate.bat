@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"
title KidGate - All-in-One Launcher

:: 1. Tu dong xin quyen Administrator (UAC) neu chua co
net session >nul 2>&1
if errorlevel 1 (
    echo [KidGate] Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -WorkingDirectory '%~dp0' -Verb RunAs"
    exit /b 0
)

echo ============================================================================
echo   KidGate - He thong quan ly thoi gian va loc web an toan cho tre em
echo ============================================================================
echo.

:: 2. Kiem tra / Tao moi truong ao (.venv) & Cai dat thu vien
if not exist ".venv\Scripts\python.exe" call :setup_venv
if errorlevel 1 (
    pause
    exit /b 1
)

:: 3. Menu chon che do khoi dong
echo.
echo Chon che do khoi dong KidGate:
echo   [1] Test / Demo an toan (Dry-Run: Server + Agent gia lap tren cung 1 may^)
echo   [2] Chay thuc te All-in-One (Server + Agent khoa Windows that tren cung 1 may^)
echo   [3] Chi mo Server ^& Dashboard (May Phu huynh^)
echo   [4] Chay bo kiem thu tu dong (pytest^)
echo   [5] May Tre em (Chi chay Agent + Tray UI, ket noi toi Server Phu huynh^)
echo.
set /p "MODE=Nhap lua chon (1/2/3/4/5, mac dinh 1): "
if "!MODE!"=="" set "MODE=1"

if "!MODE!"=="4" (
    echo.
    ".venv\Scripts\python.exe" -m pytest -v tests/
    pause
    exit /b 0
)

if "!MODE!"=="5" goto :child_mode

:: 4. Kiem tra / Tu sinh file .env (chi can cho Server / All-in-One)
if not exist ".env" (
    echo [Setup 2/4] Dang tao file .env va sinh khoa bao mat ngau nhien...
    ".venv\Scripts\python.exe" -c "import os, base64, secrets, pathlib; txt = pathlib.Path('.env.example').read_text(encoding='utf-8'); txt = txt.replace('REPLACE_WITH_32_BYTE_BASE64URL_KEY', base64.urlsafe_b64encode(os.urandom(32)).decode()).replace('REPLACE_WITH_RANDOM_HEX_SECRET', secrets.token_hex(32)); pathlib.Path('.env').write_text(txt, encoding='utf-8')"
    if errorlevel 1 (
        echo [LOI] Khong tao duoc file .env!
        pause
        exit /b 1
    )
)

:: 5. Kiem tra / Tu sinh chung chi TLS (CA + Server cert)
if not exist "server\certs\fingerprint.json" (
    echo [Setup 3/4] Dang tao chung chi TLS 1.2+ noi bo...
    ".venv\Scripts\python.exe" -m server.scripts.generate_certs
    if errorlevel 1 (
        echo [LOI] Khong tao duoc chung chi TLS!
        pause
        exit /b 1
    )
)

:: 6. Kiem tra / Khoi tao SQLite DB & du lieu mau (seed)
if not exist "ogk_server.db" (
    echo [Setup 4/4] Dang khoi tao co so du lieu va nap du lieu mau...
    ".venv\Scripts\python.exe" -m server.scripts.init_db
    if errorlevel 1 (
        echo [LOI] Khoi tao DB that bai!
        pause
        exit /b 1
    )
    ".venv\Scripts\python.exe" -m server.scripts.seed
    if errorlevel 1 (
        echo [LOI] Nap du lieu mau that bai!
        pause
        exit /b 1
    )
)

:: 7. Khoi dong Server neu cong 8443 chua mo
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo.
    echo [Server] Dang khoi dong KidGate Server ^(https://127.0.0.1:8443^)...
    start "KidGate Server (HTTPS :8443)" /D "%~dp0" cmd /k ".venv\Scripts\python.exe -m server.app.main"
    timeout /t 3 /nobreak >nul
) else (
    echo.
    echo [Server] KidGate Server dang chay san tren cong 8443.
)

echo [Web] Dang mo trinh duyet tai https://127.0.0.1:8443/login ...
start "" "https://127.0.0.1:8443/login"

if "!MODE!"=="3" (
    for /f "delims=" %%i in ('.venv\Scripts\python.exe -c "import json; print(json.load(open('server/certs/fingerprint.json'))['server_cert_sha256'])"') do set "PARENT_PIN=%%i"
    echo.
    echo [OK] Server va Dashboard da san sang!
    echo      Tai khoan phu huynh demo: parent@ogk.local / ParentPass123!
    echo      Thong tin gui cho May Tre em (che do [5]^):
    for /f "delims=" %%a in ('powershell -NoProfile -Command "(Get-NetIPAddress -AddressFamily IPv4 | Where-Object { $_.IPAddress -notlike '127.*' -and $_.IPAddress -notlike '169.254.*' } | Select-Object -First 3 -ExpandProperty IPAddress) -join ', '"') do echo      - Dia chi IP LAN : https://%%a:8443
    echo      - Ma PIN TLS     : !PARENT_PIN!
    echo      ^(Luu y: Neu dung khac mang LAN, dung VPN ao hoac ngrok/tunnel toi cong 8443.^)
    pause
    exit /b 0
)

:: 8. Doc PIN & Enroll thiet bi (neu chua enroll)
for /f "delims=" %%i in ('.venv\Scripts\python.exe -c "import json; print(json.load(open('server/certs/fingerprint.json'))['server_cert_sha256'])"') do set "PIN=%%i"
if "!PIN!"=="" (
    echo [LOI] Khong doc duoc server_cert_sha256 tu server\certs\fingerprint.json!
    pause
    exit /b 1
)

set "DB_FILE=C:\ProgramData\OGK-Agent\ogk_agent.db"
set "DO_ENROLL=1"

echo.
if exist "!DB_FILE!" (
    echo [Agent] Phat hien thiet bi da enroll truoc do ^(!DB_FILE!^).
    set /p "CODE=Nhan [Enter] de chay luon, hoac nhap ma Pairing Code 8 ky tu moi de enroll lai: "
    if "!CODE!"=="" set "DO_ENROLL=0"
) else (
    echo [Agent] Huong dan lay ma ghep doi ^(Pairing Code^):
    echo         1. Dang nhap Dashboard: parent@ogk.local / ParentPass123!
    echo         2. Vao Devices ^& Commands -^> bam Generate Pairing Code ^(8 ky tu^)
    echo.
    set /p "CODE=Nhap ma Pairing Code (8 ky tu): "
)

if "!DO_ENROLL!"=="1" (
    if "!CODE!"=="" (
        echo [LOI] Ban chua nhap ma Pairing Code!
        pause
        exit /b 1
    )
    echo.
    echo [Agent] Dang ghep doi thiet bi voi Server...
    ".venv\Scripts\python.exe" -m agent.scripts.enroll --server https://127.0.0.1:8443 --code !CODE! --pin !PIN!
    if errorlevel 1 (
        echo.
        echo [LOI] Enroll that bai! Kiem tra Server dang chay va ma Pairing Code con han 10 phut.
        pause
        exit /b 1
    )
)

echo.
if "!MODE!"=="2" (
    echo [Agent] Dang khoi dong Che do THUC TE ^(co the khoa Windows that^)...
    echo         Nhan Ctrl+C hoac dong cua so de dung Agent va tu dong khoi phuc DNS.
    echo.
    ".venv\Scripts\python.exe" -m agent.main --console
) else (
    echo [Agent] Dang khoi dong Che do TEST AN TOAN ^(--dry-run^) + Tray UI...
    echo         Nhan Ctrl+C hoac dong cua so de dung Agent va tu dong khoi phuc DNS.
    echo.
    ".venv\Scripts\python.exe" -m agent.main --console --dry-run
)

echo.
echo [KidGate] Agent da dung.
pause
exit /b 0

:: ============================================================================
:: Che do [5]: May Tre em (Chi chay Agent + Tray UI, ket noi Server Phu huynh)
:: ============================================================================
:child_mode
echo.
echo ============================================================================
echo   Che do MAY TRE EM - Ket noi toi Server Phu huynh
echo ============================================================================
set "DB_FILE=C:\ProgramData\OGK-Agent\ogk_agent.db"
set "DO_CHILD_ENROLL=1"

if exist "!DB_FILE!" (
    echo [Agent] Phat hien may nay da ghep doi truoc do ^(!DB_FILE!^).
    set /p "REENROLL=Nhan [Enter] de ket noi lai ngay, hoac nhap 'y' de ghep doi Server/Ma moi: "
    if /i not "!REENROLL!"=="y" set "DO_CHILD_ENROLL=0"
)

if "!DO_CHILD_ENROLL!"=="1" (
    echo.
    echo Nhap thong tin tu may Phu huynh:
    set /p "SERVER_URL=1. Dia chi Server Phu huynh (vd: https://192.168.1.15:8443): "
    if "!SERVER_URL!"=="" (
        echo [LOI] Ban chua nhap dia chi Server Phu huynh!
        pause
        exit /b 1
    )
    set /p "CODE=2. Ma ghep doi Pairing Code (8 ky tu): "
    if "!CODE!"=="" (
        echo [LOI] Ban chua nhap ma Pairing Code!
        pause
        exit /b 1
    )
    set /p "PIN=3. Ma PIN TLS (neu dung link Cloudflare/ngrok/domain HTTPS thi nhan [Enter], dung IP LAN thi dan PIN): "
    if "!PIN!"=="" (
        set "PIN=AUTO"
        echo    -^> Dang dung che do AUTO ^(tu xac minh chung chi CA cong cong^).
    )
    echo.
    echo [Agent] Dang ghep doi voi Server !SERVER_URL! ...
    ".venv\Scripts\python.exe" -m agent.scripts.enroll --server "!SERVER_URL!" --code "!CODE!" --pin "!PIN!"
    if errorlevel 1 (
        echo.
        echo [LOI] Ghep doi that bai! Kiem tra lai IP/URL, Firewall cong 8443, ma Pairing Code va PIN.
        pause
        exit /b 1
    )
)

echo.
echo Chon che do chay tren May Tre em:
echo   [1] Test an toan (Dry-Run: gia lap man hinh khoa, khong khoa Windows that^)
echo   [2] Chay tam trong CMD (Khoa Windows that, nhung tat CMD / Restart se dung^)
echo   [3] Cai chay ngam vinh vien (Windows Service: tat CMD / Restart van giu kiem soat & lock^)
set /p "CHILD_RUN_MODE=Nhap lua chon (1/2/3, mac dinh 2): "
if "!CHILD_RUN_MODE!"=="" set "CHILD_RUN_MODE=2"

echo.
if "!CHILD_RUN_MODE!"=="1" (
    echo [Agent] Dang khoi dong May Tre em (Che do TEST AN TOAN --dry-run^) + Tray UI...
    echo         Nhan Ctrl+C hoac dong cua so de dung Agent va khoi phuc DNS.
    echo.
    ".venv\Scripts\python.exe" -m agent.main --console --dry-run
) else if "!CHILD_RUN_MODE!"=="3" (
    echo [Agent] Dang cai dat OGKAgent lam Windows Service chay ngam vinh vien...
    echo         ^(Se hien hop thoai UAC xin quyen Administrator neu can^)
    echo         De go bo sau nay, chay: uninstall_kidgate_service.bat
    echo.
    set "ROOT_DIR=%~dp0"
    if "!ROOT_DIR:~-1!"=="\" set "ROOT_DIR=!ROOT_DIR:~0,-1!"
    powershell -NoProfile -Command "Start-Process powershell -Verb RunAs -Wait -ArgumentList '-ExecutionPolicy Bypass -File ""!ROOT_DIR!\agent\scripts\install_agent.ps1"" -PythonExe ""!ROOT_DIR!\.venv\Scripts\python.exe"" -ProjectRoot ""!ROOT_DIR!"" -ConfigureLocalDNS'"
    echo.
    echo [OK] Da cai dat Windows Service OGKAgent! Tu nay Restart may hay dong CMD van hoat dong ngam.
    echo      Khoi dong Tray UI o khay he thong ^(khong cua so CMD^)...
    if exist "!ROOT_DIR!\.venv\Scripts\pythonw.exe" (
        start "" /D "!ROOT_DIR!" "!ROOT_DIR!\.venv\Scripts\pythonw.exe" -m agent.src.tray.tray_app
    ) else (
        start "KidGate Tray UI" /D "!ROOT_DIR!" /MIN ".venv\Scripts\python.exe" -m agent.src.tray.tray_app
    )
) else (
    echo [Agent] Dang khoi dong May Tre em (Che do THUC TE trong CMD^) + Tray UI...
    echo         Nhan Ctrl+C hoac dong cua so de dung Agent va khoi phuc DNS.
    echo.
    ".venv\Scripts\python.exe" -m agent.main --console
)
echo.
echo [KidGate] Agent da dung.
pause
exit /b 0

:: ============================================================================
:: Ham tim Python 3.11+ va tao .venv
:: ============================================================================
:setup_venv
echo [Setup 1/4] Dang tim Python 3.11+ (Windows chuan) va tao moi truong ao .venv...
call :find_sys_py

if "!SYS_PY!"=="" (
    echo [Setup 1/4] Chua tim thay Python 3.11+ ban Windows chuan.
    echo             Dang tu dong tai va cai dat Python 3.12 ^(co the mat 1-2 phut^)...
    where winget >nul 2>nul
    if not errorlevel 1 (
        echo             -^> Dang cai dat qua winget...
        winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements
    )
    call :find_sys_py
    if "!SYS_PY!"=="" (
        echo             -^> Dang tai bo cai chinh thuc tu python.org...
        powershell -NoProfile -Command "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12; $url = 'https://www.python.org/ftp/python/3.12.8/python-3.12.8-amd64.exe'; $out = Join-Path $env:TEMP 'python-3.12.8-amd64.exe'; Invoke-WebRequest -Uri $url -OutFile $out -UseBasicParsing; Start-Process -FilePath $out -ArgumentList '/quiet InstallAllUsers=0 PrependPath=1 Include_test=0' -Wait; Remove-Item $out -Force -EA 0"
        call :find_sys_py
    )
)

if "!SYS_PY!"=="" (
    echo [LOI] Tu dong cai dat Python that bai! Kiem tra ket noi mang hoac cai thu cong tu https://www.python.org/downloads/
    exit /b 1
)
if not exist "!SYS_PY!" (
    echo [LOI] Khong tim thay file Python tai: !SYS_PY!
    exit /b 1
)

if exist ".venv" (
    echo       Dang don dep thu muc .venv cu bi loi...
    rmdir /s /q ".venv"
)

echo       Dang dung Python: !SYS_PY!
"!SYS_PY!" -m venv .venv
if errorlevel 1 (
    echo [LOI] Khong tao duoc .venv!
    exit /b 1
)
if not exist ".venv\Scripts\python.exe" (
    echo [LOI] Moi truong .venv khong co Scripts\python.exe!
    rmdir /s /q ".venv"
    exit /b 1
)

echo [Setup 1/4] Dang cai dat thu vien tu requirements.txt ^(co the mat 1-3 phut^)...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r server\requirements.txt -r agent\requirements.txt
if errorlevel 1 (
    echo [LOI] Cai dat thu vien that bai! Kiem tra ket noi mang va thu lai.
    rmdir /s /q ".venv"
    exit /b 1
)
exit /b 0


:find_sys_py
set "SYS_PY="
for /f "delims=" %%p in ('powershell -NoProfile -Command "$cands = @(); $cands += (Get-ChildItem (Join-Path $env:LOCALAPPDATA 'Programs\Python\Python3*\python.exe') -EA 0 | Sort-Object FullName -Descending | Select-Object -Expand FullName); $cands += (Get-ChildItem (Join-Path $env:ProgramFiles 'Python3*\python.exe') -EA 0 | Sort-Object FullName -Descending | Select-Object -Expand FullName); $cands += (Get-ChildItem 'C:\Python3*\python.exe' -EA 0 | Sort-Object FullName -Descending | Select-Object -Expand FullName); try { $p = & py -3 -c 'import sys; print(sys.executable)' 2>$null; if ($p) { $cands += $p } } catch {}; $cands += (Get-Command python -All -EA 0 | Select-Object -Expand Source); $cands | Where-Object { $_ -and (Test-Path $_) -and ($_ -notmatch 'WindowsApps|msys64|mingw|ucrt64|clang64|cygwin|Git\\usr') } | Where-Object { try { $ok = & $_ -c 'import sys, venv; print(1 if sys.version_info>=(3,11) else 0)' 2>$null; $ok -eq '1' } catch { $false } } | Select-Object -First 1"') do set "SYS_PY=%%p"
exit /b 0
