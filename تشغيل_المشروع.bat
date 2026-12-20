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
start "" "http://localhost:3000"
echo Keep this window open while you present the project.
call npm start
pause
