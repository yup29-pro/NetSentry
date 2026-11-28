import asyncio
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.config import settings
from app.database import engine, Base
from app.capture.interfaces import sync_interfaces_to_db
from app.routers import capture, packets, alerts, statistics, investigation, analysis, websocket, threat_intel
from app.threat_intel.manager import threat_intel_manager
from app.alerts.manager import alert_manager

# Create DB tables
Base.metadata.create_all(bind=engine)

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Intelligent Network Intrusion Detection and Monitoring System (NetSentry)"
)

# Enable CORS for React frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Include API routers
app.include_router(capture.router)
app.include_router(packets.router)
app.include_router(alerts.router)
app.include_router(statistics.router)
app.include_router(investigation.router)
app.include_router(analysis.router)
app.include_router(threat_intel.router)
app.include_router(websocket.router)

@app.on_event("startup")
async def startup_event():
    # Set the event loop for background thread websocket broadcasting
    loop = asyncio.get_running_loop()
    websocket.ws_manager.set_loop(loop)
    # Hook unified alert manager to websocket dispatch
    alert_manager.dispatch_subscribers.append(websocket.ws_manager.dispatch_from_thread)
    # Sync network adapters
    sync_interfaces_to_db()
    # Start threat intelligence background update scheduler (6h cycle)
    threat_intel_manager.start_background_scheduler()

@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "version": settings.APP_VERSION
    }
