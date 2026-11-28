import os
import shutil
import tempfile
from fastapi import APIRouter, UploadFile, File, HTTPException
from app.capture.pcap_analyzer import PCAPAnalyzer

router = APIRouter(prefix="/api/analysis", tags=["PCAP Offline Analysis"])

@router.post("/pcap")
async def analyze_uploaded_pcap(file: UploadFile = File(...)):
    filename = file.filename.lower()
    if not (filename.endswith(".pcap") or filename.endswith(".pcapng") or filename.endswith(".cap")):
        raise HTTPException(status_code=400, detail="Invalid file type. Only .pcap, .pcapng, and .cap files are permitted.")

    # Save to safe temp file
    suffix = os.path.splitext(filename)[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp_path = tmp.name
        shutil.copyfileobj(file.file, tmp)

    try:
        analyzer = PCAPAnalyzer()
        results = analyzer.analyze_pcap_file(tmp_path)
        return results
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to analyze PCAP file: {str(e)}")
    finally:
        if os.path.exists(tmp_path):
            try:
                os.remove(tmp_path)
            except Exception:
                pass
