Write-Host "=========================================" -ForegroundColor Cyan
Write-Host "     NetSentry NIDS - Quick Launcher     " -ForegroundColor Cyan
Write-Host "=========================================" -ForegroundColor Cyan

# Set PYTHONPATH
$env:PYTHONPATH = "backend"

# Start FastAPI Backend in background job
Write-Host "[*] Starting FastAPI Backend on http://localhost:8000..." -ForegroundColor Yellow
$BackendProcess = Start-Process python -ArgumentList "-m uvicorn app.main:app --host 0.0.0.0 --port 8000 --reload" -PassThru -NoNewWindow

Start-Sleep -Seconds 2

# Start Frontend
Write-Host "[*] Starting React Frontend on http://localhost:5173..." -ForegroundColor Green
Set-Location frontend
npm run dev
