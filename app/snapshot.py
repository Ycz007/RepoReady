import io
import re
import stat
import zipfile
import zlib
from collections import Counter
from collections.abc import Iterator
from pathlib import PurePosixPath

from .github_client import remaining_seconds
from .models import Coverage, ScanError

MAX_FILE_BYTES = 512 * 1024
MAX_TEXT_BYTES = 32 * 1024 * 1024
MAX_TEXT_FILES = 3_000
MAX_ARCHIVE_FILES = 50_000
IGNORED_DIRECTORIES = {"node_modules", "vendor", ".venv", "dist", "build", "coverage", ".git"}
WINDOWS_SUFFIXES = {".bat", ".cmd", ".ps1", ".vbs"}
TEXT_ERRORS = (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError, EOFError, zlib.error)


def _priority(path: str) -> tuple[int, str, str]:
    file = PurePosixPath(path)
    name = file.name.lower()
    if name.startswith(".env") or file.suffix.lower() in {".pem", ".key", ".p12", ".pfx"}:
        rank = 0
    elif len(file.parts) == 1:
        rank = 1
    elif file.suffix.lower() in WINDOWS_SUFFIXES | {".sh", ".toml", ".yaml", ".yml", ".json", ".ini"}:
        rank = 2
    else:
        rank = 3
    return rank, path.casefold(), path


def _decode(data: bytes) -> str | None:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16")
    if b"\x00" in data:
        return None
    return data.decode("utf-8-sig")


class Snapshot:
    def __init__(self, archive: zipfile.ZipFile, deadline: float):
        self.archive = archive
        self.deadline = deadline
        self.coverage = Coverage()
        self.files: dict[str, zipfile.ZipInfo] = {}
        self.index_complete = True
        entries = [entry for entry in archive.infolist() if not entry.is_dir()]
        self.coverage.archive_files = len(entries)
        if len(entries) > MAX_ARCHIVE_FILES:
            raise ScanError(413, "archive_too_large", "源码归档超过 50,000 个文件的索引上限。")
        if not entries:
            raise ScanError(422, "empty_repository", "该提交的源码归档没有可扫描的文件。")

        roots = {entry.filename.partition("/")[0] for entry in entries}
        seen = Counter(entry.filename for entry in entries)
        for entry in entries:
            remaining_seconds(deadline)
            parts = entry.filename.split("/")
            if (len(roots) != 1 or len(parts) < 2 or "\\" in entry.filename
                    or any(part in {"", ".", ".."} for part in parts)
                    or re.search(r"[\x00-\x1f\x7f]", entry.orig_filename)
                    or seen[entry.filename] > 1):
                self.index_complete = False
                self.coverage.skip("invalid_entry")
                continue
            path = "/".join(parts[1:])
            mode = entry.external_attr >> 16
            if stat.S_ISLNK(mode) or stat.S_IFMT(mode) not in {0, stat.S_IFREG}:
                self.coverage.skip("special_entry")
                continue
            self.files[path] = entry
        self.coverage.indexed_files = len(self.files)

    def texts(self) -> Iterator[tuple[str, str]]:
        attempted_files = 0
        attempted_bytes = 0
        for path in sorted(self.files, key=_priority):
            remaining_seconds(self.deadline)
            entry = self.files[path]
            directories = PurePosixPath(path).parts[:-1]
            if any(directory.lower() in IGNORED_DIRECTORIES for directory in directories):
                self.coverage.skip("generated_or_vendor")
                continue
            if entry.file_size > MAX_FILE_BYTES:
                self.coverage.skip("file_size_limit")
                continue
            if attempted_files >= MAX_TEXT_FILES or attempted_bytes + entry.file_size > MAX_TEXT_BYTES:
                self.coverage.skip("text_budget")
                continue
            attempted_files += 1
            attempted_bytes += entry.file_size
            try:
                with self.archive.open(entry) as stream:
                    contents = stream.read(MAX_FILE_BYTES + 1)
                if len(contents) > MAX_FILE_BYTES:
                    self.coverage.skip("file_size_limit")
                    continue
                body = _decode(contents)
            except UnicodeError:
                self.coverage.skip("non_utf8")
                continue
            except TEXT_ERRORS:
                self.coverage.skip("unreadable")
                continue
            if body is None:
                self.coverage.skip("binary", partial=False)
                continue
            self.coverage.scanned_text_files += 1
            yield path, body


def open_snapshot(data: io.BytesIO) -> zipfile.ZipFile:
    try:
        return zipfile.ZipFile(data)
    except (zipfile.BadZipFile, UnicodeError, ValueError):
        raise ScanError(502, "invalid_archive", "GitHub 返回的源码归档无法读取。") from None
