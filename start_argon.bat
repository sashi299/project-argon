@echo off
echo ============================================================
echo   PROJECT ARGON v3.1 - OSINT ISOLATION WORKSTATION
echo ============================================================
start "ARGON Backend API" cmd /k "cd backend && uvicorn main:app --host 127.0.0.1 --port 8000 --reload"
start "ARGON Frontend UI" cmd /k "cd frontend && npm run dev"
echo [+] Backend API   : http://127.0.0.1:8000/docs
echo [+] Workstation UI: http://localhost:3000
