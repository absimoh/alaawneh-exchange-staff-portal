@echo off
setlocal
cd /d "%~dp0"
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js 20 or newer is required. Install it once from https://nodejs.org/
  pause
  exit /b 1
)
node -e "if(Number(process.versions.node.split('.')[0])<20)process.exit(1)"
if errorlevel 1 (
  echo This project needs Node.js version 20 or newer.
  pause
  exit /b 1
)
if not exist node_modules (
  echo Preparing the project on first run...
  call npm install
  if errorlevel 1 (
    echo Could not install packages. Check the internet connection and try again.
    pause
    exit /b 1
  )
)
start "Alaawneh Demo Server" /min cmd /c npm start
set /a tries=0
:wait_for_server
set /a tries+=1
powershell -NoProfile -Command "try { $r=Invoke-WebRequest -Uri 'http://127.0.0.1:3000/api/health' -TimeoutSec 2; if ($r.StatusCode -eq 200) { exit 0 } else { exit 1 } } catch { exit 1 }" >nul 2>nul
if not errorlevel 1 goto open_browser
if %tries% geq 30 goto server_failed
timeout /t 1 /nobreak >nul
goto wait_for_server
:open_browser
start "" "http://localhost:3000"
echo The local project is running. Close the minimized server window to stop it.
pause
exit /b 0
:server_failed
echo The server did not start. Check that port 3000 is free and review the server window.
pause
exit /b 1
