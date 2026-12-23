@echo off
rem Starts the backend in Ubuntu (WSL) and the website on http://localhost:4173
cd /d "%~dp0"
start "TrustForge backend" wsl -d Ubuntu -- bash ./run_local.sh
start "TrustForge website" cmd /k npm --prefix frontend run preview -- --port 4173 --strictPort
timeout /t 12 >nul
start "" http://localhost:4173
