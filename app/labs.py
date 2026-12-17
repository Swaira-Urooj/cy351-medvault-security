import os
from pathlib import Path
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Response, UploadFile, status
from fastapi.responses import FileResponse

from app.auth import User, current_user
from app.db import connect_db, record_audit_event
from app.clinical_access import has_care_relationship

router = APIRouter(prefix="/api/v1/labs", tags=["labs"])
AuthenticatedUser = Annotated[User, Depends(current_user)]
UPLOAD_DIR = Path(os.environ.get("MEDVAULT_UPLOAD_DIR", "/tmp/medvault-uploads")).resolve()
MAX_UPLOAD_BYTES = 5 * 1024 * 1024
ALLOWED_TYPES = {"application/pdf": (".pdf", b"%PDF-"), "image/png": (".png", b"\x89PNG\r\n\x1a\n"), "image/jpeg": (".jpg", b"\xff\xd8\xff")}


@router.post("/upload", status_code=status.HTTP_201_CREATED)
async def upload_lab_report(file: UploadFile, patient_id: UUID, test_type: str, user: AuthenticatedUser, response: Response) -> dict:
    if user.role != "lab_staff":
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Only lab staff can upload reports")
    if not test_type.strip() or len(test_type) > 120:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "Invalid test type")
    original_name = Path((file.filename or "report").replace("\\", "/")).name[:180]
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    await file.close()
    if not content or len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "File must be between 1 byte and 5 MB")
    content_type = file.content_type or ""
    expected = ALLOWED_TYPES.get(content_type)
    if expected is None or not content.startswith(expected[1]):
        raise HTTPException(status.HTTP_415_UNSUPPORTED_MEDIA_TYPE, "Only valid PDF, PNG, and JPEG files are accepted")
    UPLOAD_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
    file_id = uuid4()
    stored_name = f"{file_id}{expected[0]}"
    file_path = (UPLOAD_DIR / stored_name).resolve()
    if UPLOAD_DIR not in file_path.parents:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Invalid file path")
    wrote_file = False
    try:
        # Include transaction exit: commit failures must also clean up the file.
        with connect_db() as connection:
            patient = connection.execute("SELECT 1 FROM users WHERE id=%s AND role='patient'", (patient_id,)).fetchone()
            if patient is None:
                raise HTTPException(status.HTTP_404_NOT_FOUND, "Patient not found")
            with file_path.open('xb') as handle:
                wrote_file = True
                handle.write(content)
            report = connection.execute("""INSERT INTO lab_reports (id,patient_id,uploader_id,test_type,file_name,file_path)
                VALUES (%s,%s,%s,%s,%s,%s) RETURNING id,patient_id,uploader_id,test_type,file_name,created_at""",
                (file_id, patient_id, user.id, test_type.strip(), original_name, str(file_path))).fetchone()
            record_audit_event(connection, user.id, "labs.upload", f"lab:{file_id}")
    except Exception:
        if wrote_file:
            file_path.unlink(missing_ok=True)
        raise
    response.headers["Cache-Control"] = "no-store"
    return dict(report)


@router.get("/{lab_id}/download")
def download_lab_report(lab_id: UUID, user: AuthenticatedUser, response: Response) -> FileResponse:
    with connect_db() as connection:
        report = connection.execute("SELECT id,patient_id,uploader_id,file_path,file_name FROM lab_reports WHERE id=%s", (lab_id,)).fetchone()
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Lab report not found")
        permitted = (user.role == 'admin'
                     or (user.role == 'lab_staff' and report['uploader_id'] == user.id)
                     or (user.role == 'patient' and report['patient_id'] == user.id))
        if user.role == "doctor":
            permitted = has_care_relationship(connection, report['patient_id'], user.id)
        if not permitted:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Lab report not found")
        path = Path(report["file_path"]).resolve()
        if UPLOAD_DIR not in path.parents or not path.is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "File not found")
        record_audit_event(connection, user.id, "labs.download", f"lab:{lab_id}")
    response.headers["Cache-Control"] = "no-store"
    return FileResponse(path, filename=Path(report["file_name"]).name, content_disposition_type="attachment")
