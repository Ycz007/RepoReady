from typing import Literal

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    repository_url: str = Field(min_length=1, max_length=512)


class Repository(BaseModel):
    name: str
    default_branch: str
    commit_sha: str


class Check(BaseModel):
    label: str
    status: Literal["found", "missing", "unknown"]
    detail: str
    path: str | None = None
    line: int | None = None


class Finding(BaseModel):
    rule: str
    category: Literal["portability", "secrets"]
    title: str
    severity: Literal["high", "medium", "low", "info"]
    confidence: Literal["high", "medium", "low"]
    path: str
    line: int | None = None
    evidence: str


class Coverage(BaseModel):
    archive_files: int = 0
    indexed_files: int = 0
    scanned_text_files: int = 0
    skipped: dict[str, int] = Field(default_factory=dict)
    omitted_findings: int = 0
    partial: bool = False

    def skip(self, reason: str, count: int = 1, *, partial: bool = True) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + count
        self.partial |= partial


class Deduction(BaseModel):
    title: str
    points: int
    path: str | None = None
    line: int | None = None


class ScorePart(BaseModel):
    label: str
    points: int
    maximum: int
    deductions: list[Deduction]


class Score(BaseModel):
    total: int
    partial: bool
    parts: list[ScorePart]


class ScanReport(BaseModel):
    repository: Repository
    checks: list[Check]
    findings: list[Finding]
    coverage: Coverage
    score: Score


class ScanError(Exception):
    def __init__(self, status: int, code: str, message: str, retry_after: int | None = None):
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.retry_after = retry_after
