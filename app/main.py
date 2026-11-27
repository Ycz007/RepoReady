import time
from pathlib import Path
from threading import BoundedSemaphore

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse

from .github_client import SCAN_SECONDS, fetch_snapshot, parse_repository, remaining_seconds
from .models import ScanError, ScanReport, ScanRequest
from .scanner import scan
from .scoring import calculate_score, rank_findings
from .snapshot import Snapshot, open_snapshot

app = FastAPI(title="RepoReady", version="1.0.0")
PAGE = Path(__file__).parent / "static" / "index.html"
SCAN_SLOTS = BoundedSemaphore(2)


@app.exception_handler(ScanError)
async def scan_error_handler(_: Request, error: ScanError) -> JSONResponse:
    detail = {"code": error.code, "message": error.message}
    headers = {"Cache-Control": "no-store"}
    if error.retry_after is not None:
        detail["retry_after"] = error.retry_after
        headers["Retry-After"] = str(error.retry_after)
    return JSONResponse({"error": detail}, status_code=error.status, headers=headers)


@app.exception_handler(RequestValidationError)
async def validation_error_handler(request: Request, _: RequestValidationError) -> JSONResponse:
    return await scan_error_handler(request, ScanError(422, "invalid_request", "请输入有效的仓库链接。"))


@app.get("/", include_in_schema=False)
def page() -> FileResponse:
    return FileResponse(PAGE, media_type="text/html; charset=utf-8")


@app.post("/api/scans", response_model=ScanReport)
def scan_repository(request: ScanRequest) -> JSONResponse:
    owner, name = parse_repository(request.repository_url)
    if not SCAN_SLOTS.acquire(blocking=False):
        raise ScanError(503, "scan_busy", "已有扫描正在进行，请稍后重试。")
    try:
        deadline = time.monotonic() + SCAN_SECONDS
        repository, archive = fetch_snapshot(owner, name, deadline)
        with archive, open_snapshot(archive) as zip_file:
            snapshot = Snapshot(zip_file, deadline)
            checks, findings = scan(snapshot)
            findings = rank_findings(findings)
            coverage = snapshot.coverage
            score = calculate_score(checks, findings, coverage)
            report = ScanReport(
                repository=repository, checks=checks, findings=findings, coverage=coverage, score=score,
            )
        remaining_seconds(deadline)
        return JSONResponse(report.model_dump(mode="json"), headers={"Cache-Control": "no-store"})
    finally:
        SCAN_SLOTS.release()
