import io
import re
import time
from urllib.parse import quote, urlsplit

import httpx

from .models import Repository, ScanError

API = "https://api.github.com"
MAX_ARCHIVE_BYTES = 25 * 1024 * 1024
SCAN_SECONDS = 60
REPO_PATH = re.compile(r"/([A-Za-z0-9-]{1,39})/([A-Za-z0-9_.-]{1,104})/?")


def parse_repository(value: str) -> tuple[str, str]:
    invalid = ScanError(422, "invalid_url", "请输入公开 GitHub 仓库的 HTTPS 主页链接。")
    try:
        url = urlsplit(value.strip())
    except ValueError:
        raise invalid from None
    match = REPO_PATH.fullmatch(url.path)
    if (url.scheme != "https" or url.netloc.lower() != "github.com"
            or url.query or url.fragment or not match or any(char.isspace() for char in value.strip())):
        raise invalid
    owner, name = match.groups()
    name = name.removesuffix(".git")
    if name in {"", ".", ".."} or len(name) > 100:
        raise invalid
    return owner, name


def remaining_seconds(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ScanError(504, "timeout", "扫描超时，请重试或选择规模较小的仓库。")
    return remaining


def _retry_after(response: httpx.Response) -> int | None:
    delay = response.headers.get("Retry-After")
    if delay and delay.isdecimal() and len(delay) <= 10:
        return int(delay)
    reset = response.headers.get("X-RateLimit-Reset")
    if response.headers.get("X-RateLimit-Remaining") == "0" and reset and reset.isdecimal() and len(reset) <= 12:
        return max(0, int(int(reset) - time.time()))
    return None


def _check_response(response: httpx.Response) -> None:
    if response.is_success:
        return
    if response.status_code in {403, 429}:
        wait = _retry_after(response)
        limited = response.status_code == 429 or wait is not None
        if not limited and response.is_stream_consumed:
            limited = "rate limit" in response.text.lower()
        if limited:
            raise ScanError(429, "github_rate_limit", "GitHub 暂时限制了请求频率，请稍后重试。", wait)
    if response.status_code in {404, 403, 451}:
        raise ScanError(404, "repository_unavailable", "无法访问该公开仓库，请检查链接和仓库可见性。")
    if response.status_code == 409:
        raise ScanError(422, "empty_repository", "该仓库没有可扫描的提交。")
    raise ScanError(502, "github_error", "GitHub 暂时未能返回仓库数据。")


def _api_json(client: httpx.Client, path: str, deadline: float) -> dict:
    response = client.get(
        API + path,
        headers={"Accept": "application/vnd.github+json"},
        timeout=min(12, remaining_seconds(deadline)),
    )
    remaining_seconds(deadline)
    _check_response(response)
    data = response.json()
    if not isinstance(data, dict):
        raise ValueError("Invalid GitHub response")
    return data


def _download_zip(client: httpx.Client, path: str, deadline: float) -> io.BytesIO:
    url = httpx.URL(API + path)
    for _ in range(4):
        with client.stream("GET", url, timeout=min(12, remaining_seconds(deadline))) as response:
            if response.is_redirect and "Location" in response.headers:
                url = response.url.join(response.headers["Location"])
                if (url.scheme != "https" or url.host not in {"api.github.com", "codeload.github.com"}
                        or url.port not in {None, 443} or url.username or url.password):
                    break
                continue
            _check_response(response)
            length = response.headers.get("Content-Length", "")
            if length.isdecimal() and (len(length) > 10 or int(length) > MAX_ARCHIVE_BYTES):
                raise ScanError(413, "archive_too_large", "源码归档超过 25 MiB 下载上限。")
            archive = io.BytesIO()
            for chunk in response.iter_bytes(chunk_size=64 * 1024):
                remaining_seconds(deadline)
                if archive.tell() + len(chunk) > MAX_ARCHIVE_BYTES:
                    raise ScanError(413, "archive_too_large", "源码归档超过 25 MiB 下载上限。")
                archive.write(chunk)
            archive.seek(0)
            return archive
    raise ScanError(502, "github_error", "GitHub 归档下载地址无效。")


def fetch_snapshot(owner: str, name: str, deadline: float) -> tuple[Repository, io.BytesIO]:
    try:
        with httpx.Client(headers={"User-Agent": "RepoReady/1.0"}, follow_redirects=False) as client:
            path = f"/repos/{owner}/{name}"
            metadata = _api_json(client, path, deadline)
            if metadata["private"]:
                raise ScanError(404, "repository_unavailable", "只支持可公开访问的 GitHub 仓库。")
            branch = metadata["default_branch"]
            if not branch:
                raise ScanError(422, "empty_repository", "该仓库没有可扫描的提交。")
            try:
                head = _api_json(client, f"{path}/branches/{quote(branch, safe='')}", deadline)
            except ScanError as error:
                if error.code == "repository_unavailable" and metadata.get("size") == 0:
                    raise ScanError(422, "empty_repository", "该仓库没有可扫描的提交。") from None
                raise
            sha = head["commit"]["sha"]
            if not re.fullmatch(r"[0-9a-f]{40}", sha):
                raise ValueError("Invalid commit SHA")
            repository = Repository(name=metadata["full_name"], default_branch=branch, commit_sha=sha)
            return repository, _download_zip(client, f"{path}/zipball/{sha}", deadline)
    except httpx.TimeoutException:
        raise ScanError(504, "timeout", "连接 GitHub 超时，请稍后重试。") from None
    except (httpx.HTTPError, KeyError, TypeError, ValueError):
        raise ScanError(502, "github_error", "无法读取 GitHub 仓库数据，请检查网络后重试。") from None
