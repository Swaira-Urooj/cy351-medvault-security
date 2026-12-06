import os
from pathlib import Path
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse

from app.auth import User, current_user
from app.db import connect_db, record_audit_event


router = APIRouter(prefix="/api/v1/labs", tags=["labs"])
AuthenticatedUser = Annotated[User, Depends(current_user)]

UPLOAD_DIR = Path(os.environ.get("MEDVAULT_UPLOAD_DIR", "/tmp/medvault-uploads"))


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_lab_report(
    file: UploadFile,
    patient_id: UUID,
    test_type: str,
    user: AuthenticatedUser,
    response: Response,
) -> dict:
    # VULN-05: No role check — any user can upload lab reports (should be lab_staff only)
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
    file_id = uuid4()
    # VULN: No file type validation — any file can be uploaded
    file_path = UPLOAD_DIR / f"{file_id}_{file.filename}"
    content = await file.read()
    file_path.write_bytes(content)

    with connect_db() as connection:
        report = connection.execute(
            """
            INSERT INTO lab_reports (id, patient_id, uploader_id, test_type, file_name, file_path)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id, patient_id, uploader_id, test_type, file_name, created_at
            """,
            (file_id, patient_id, user.id, test_type, file.filename, str(file_path)),
        ).fetchone()
    response.headers["Cache-Control"] = "no-store"
    return dict(report)


@router.get("/{lab_id}/download")
def download_lab_report(
    lab_id: UUID, user: AuthenticatedUser, response: Response
) -> FileResponse:
    # VULN-03 (IDOR): No ownership check — any user can download any lab report
    with connect_db() as connection:
        report = connection.execute(
            "SELECT file_path, file_name FROM lab_reports WHERE id = %s",
            (lab_id,),
        ).fetchone()
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Lab report not found")
        if not Path(report["file_path"]).is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found on disk")
        record_audit_event(connection, user.id, "labs.download", f"lab:{lab_id}")
    return FileResponse(report["file_path"], filename=report["file_name"])
