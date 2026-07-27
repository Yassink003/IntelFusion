import shutil
import tempfile
from pathlib import Path

from fastapi import APIRouter, UploadFile

from app.services.reverse_service import analyze_file

router = APIRouter(prefix="/reverse", tags=["reverse-engineering"])


@router.post("/analyze")
async def analyze(file: UploadFile):
    with tempfile.TemporaryDirectory() as tmp:
        dest = Path(tmp) / file.filename
        with dest.open("wb") as f:
            shutil.copyfileobj(file.file, f)
        result = analyze_file(str(dest))
    return result
