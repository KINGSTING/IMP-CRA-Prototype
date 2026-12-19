@echo off
start "CRA Backend" cmd /k "call venv\Scripts\activate && python -m uvicorn backend.main:app --host 0.0.0.0 --port 8000"
timeout /t 2 >nul
echo Starting Cloudflare Tunnel... share the https://xxxx.trycloudflare.com link below:
"C:\Program Files (x86)\cloudflared\cloudflared.exe" tunnel --url http://127.0.0.1:8000