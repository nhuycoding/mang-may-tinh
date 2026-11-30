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

:: 3. Kiem tra / Tu sinh file .env
if not exist ".env" (
    echo [Setup 2/4] Dang tao file .env va sinh khoa bao mat ngau nhien...
    ".venv\Scripts\python.exe" -c "import os, base64, secrets, pathlib; txt = pathlib.Path('.env.example').read_text(encoding='utf-8'); txt = txt.replace('REPLACE_WITH_32_BYTE_BASE64URL_KEY', base64.urlsafe_b64encode(os.urandom(32)).decode()).replace('REPLACE_WITH_RANDOM_HEX_SECRET', secrets.token_hex(32)); pathlib.Path('.env').write_text(txt, encoding='utf-8')"
    if errorlevel 1 (
        echo [LOI] Khong tao duoc file .env!
        pause
        exit /b 1
    )
)

:: 4. Kiem tra / Tu sinh chung chi TLS (CA + Server cert)
if not exist "server\certs\fingerprint.json" (
    echo [Setup 3/4] Dang tao chung chi TLS 1.2+ noi bo...
    ".venv\Scripts\python.exe" -m server.scripts.generate_certs
    if errorlevel 1 (
        echo [LOI] Khong tao duoc chung chi TLS!
        pause
        exit /b 1
    )
)

:: 5. Kiem tra / Khoi tao SQLite DB & du lieu mau (seed)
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

:: 6. Menu chon che do chay
echo.
echo Chon che do khoi dong KidGate:
echo   [1] Test / Demo an toan (Dry-Run: man hinh khoa gia lap, khong khoa Windows^)
echo   [2] Chay thuc te (Khoa Windows that khi het gio / ngoai lich / lenh tu xa^)
echo   [3] Chi mo Server ^& Dashboard (khong chay Agent^)
echo   [4] Chay bo kiem thu tu dong (pytest^)
echo.
set /p "MODE=Nhap lua chon (1/2/3/4, mac dinh 1): "
if "!MODE!"=="" set "MODE=1"

if "!MODE!"=="4" (
    echo.
    ".venv\Scripts\python.exe" -m pytest -v tests/
    pause
    exit /b 0
)

:: 7. Khoi dong Server neu cong 8443 chua mo
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 8443 -State Listen -ErrorAction SilentlyContinue) { exit 0 } else { exit 1 }"
if errorlevel 1 (
    echo.
    echo [Server] Dang khoi dong KidGate Server ^(https://127.0.0.1:8443^)...
    start "KidGate Server (HTTPS :8443)" cmd /k "cd /d "%~dp0" && .venv\Scripts\python.exe -m server.app.main"
    timeout /t 3 /nobreak >nul
) else (
    echo.
    echo [Server] KidGate Server dang chay san tren cong 8443.
)

echo [Web] Dang mo trinh duyet tai https://127.0.0.1:8443/login ...
start "" "https://127.0.0.1:8443/login"

if "!MODE!"=="3" (
    echo.
    echo [OK] Server va Dashboard da san sang!
    echo      Tai khoan phu huynh demo: parent@ogk.local / ParentPass123!
    pause
    exit /b 0
)

:: 8. Doc PIN & Enroll thiet bi (neu chua enroll)
for /f "delims=" %%i in ('".venv\Scripts\python.exe" -c "import json; print(json.load(open('server/certs/fingerprint.json'))['server_cert_sha256'])"') do set "PIN=%%i"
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
:: Ham tim Python 3.11+ va tao .venv
:: ============================================================================
:setup_venv
echo [Setup 1/4] Dang tim Python 3.11+ va tao moi truong ao .venv...
set "SYS_PY="

for /f "delims=" %%p in ('powershell -NoProfile -Command "$cands = @(); try { $p = & py -3 -c 'import sys; print(sys.executable)' 2>$null; if ($p) { $cands += $p } } catch {}; $cands += (Get-ChildItem \"$env:LOCALAPPDATA\Programs\Python\Python3*\python.exe\" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending | Select-Object -ExpandProperty FullName); $cands += (Get-Command python -All -ErrorAction SilentlyContinue | Where-Object { $_.Source -notlike '*WindowsApps*' } | Select-Object -ExpandProperty Source); $cands | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1"') do set "SYS_PY=%%p"

if "!SYS_PY!"=="" (
    echo [LOI] Khong tim thay Python 3.11+! Hay cai Python tu https://www.python.org/downloads/
    echo       ^(Nho tick chon "Add Python to PATH" khi cai dat.^)
    exit /b 1
)
if not exist "!SYS_PY!" (
    echo [LOI] Khong tim thay file Python tai: !SYS_PY!
    exit /b 1
)

echo       Dang dung Python: !SYS_PY!
"!SYS_PY!" -m venv .venv
if errorlevel 1 (
    echo [LOI] Khong tao duoc .venv!
    exit /b 1
)

echo [Setup 1/4] Dang cai dat thu vien tu requirements.txt ^(co the mat 1-3 phut^)...
".venv\Scripts\python.exe" -m pip install --upgrade pip
".venv\Scripts\python.exe" -m pip install -r server\requirements.txt -r agent\requirements.txt
if errorlevel 1 (
    echo [LOI] Cai dat thu vien that bai! Kiem tra ket noi mang va thu lai.
    exit /b 1
)
exit /b 0
