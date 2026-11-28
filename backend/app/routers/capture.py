from fastapi import APIRouter, HTTPException
from typing import List
from app.capture.interfaces import list_system_interfaces
from app.capture.packet_capture import capture_engine
from app.schemas.schemas import InterfaceInfo, CaptureStartRequest

router = APIRouter(prefix="/api", tags=["Capture & Interfaces"])

@router.get("/interfaces", response_model=List[InterfaceInfo])
def get_interfaces():
    return list_system_interfaces()

@router.post("/capture/start")
def start_capture(req: CaptureStartRequest):
    success, msg = capture_engine.start_capture(req.interface_name)
    if not success:
        raise HTTPException(status_code=400, detail=msg)
    return {"status": "success", "message": msg, "interface": req.interface_name}

@router.post("/capture/stop")
def stop_capture():
    success, msg = capture_engine.stop_capture()
    return {"status": "success", "message": msg}

@router.get("/capture/status")
def get_capture_status():
    return capture_engine.get_status()
