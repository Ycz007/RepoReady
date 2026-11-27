import io
import stat
import unittest
import zipfile
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.main import app
from app.snapshot import MAX_FILE_BYTES

SHA = "a" * 40
URL = "https://github.com/demo/project.git/"
API = "https://api.github.com/repos/demo/project"
ARCHIVE = f"https://codeload.github.com/demo/project/legacy.zip/{SHA}"


def make_zip(files: dict[str, str | bytes]) -> bytes:
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, contents in files.items():
            archive.writestr("demo-project/" + name, contents)
        symlink = zipfile.ZipInfo("demo-project/linked.env")
        symlink.create_system = 3
        symlink.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(symlink, "target")
    return data.getvalue()


class ScanTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app)
        self.addCleanup(self.client.close)

    def upstream(self, archive=None, *, download_location=ARCHIVE, metadata=None, branch=None):
        responses = {
            API: metadata or httpx.Response(200, json={
                "default_branch": "stable/release", "full_name": "demo/project", "private": False, "size": 12,
            }),
            API + "/branches/stable%2Frelease": branch or httpx.Response(200, json={"commit": {"sha": SHA}}),
            API + "/zipball/" + SHA: httpx.Response(302, headers={"Location": download_location}),
            ARCHIVE: httpx.Response(200, content=archive if archive is not None else make_zip({"README.md": "# Demo"})),
        }
        requests = []

        def handler(request):
            address = str(request.url)
            requests.append(address)
            return responses[address]

        original_client = httpx.Client
        mocked = patch("app.github_client.httpx.Client", side_effect=lambda **options: original_client(
            **options, transport=httpx.MockTransport(handler),
        ))
        return mocked, requests

    def request(self, url=URL):
        return self.client.post("/api/scans", json={"repository_url": url})

    def test_snapshot_checks_risks_and_redaction(self):
        key = "sk-" + "A2bC3dE4fG5hJ6kL"
        access_key = "AKID" + "ABC123DEF456"
        bearer = "synthetic" + "Token123456"
        files = {
            "README.md": "# Demo\nnpm run dev\nExample at /Users/someone/demo\n",
            "package.json": '{"scripts":{"dev":"cmd /c scripts\\\\start.cmd"}}',
            "scripts/start.cmd": "@echo off\ntype C:\\Users\\someone\\project.txt\n",
            "tools/helper.ps1": "Write-Output OK\n",
            ".env": f"VALUE={key}\n",
            ".env.example": "VALUE=sk-your_api_key_12345\n",
            "config.ini": f"id={access_key}\nAuthorization: Bearer {bearer}\n",
            "private.pem": "-----BEGIN OPENSSH PRIVATE KEY-----\nsynthetic-body\n",
            key + ".cmd": "test",
            "large.txt": b"a" * (MAX_FILE_BYTES + 1),
            "../escaping.txt": "ignored",
            "asset.bin": b"\x00\x01",
        }
        upstream, requests = self.upstream(make_zip(files))
        with upstream:
            result = self.request()
        self.assertEqual(result.status_code, 200, result.text)
        self.assertEqual(requests, [API, API + "/branches/stable%2Frelease", API + "/zipball/" + SHA, ARCHIVE])
        for raw_value in (key, access_key, bearer, "synthetic-body", "someone"):
            self.assertNotIn(raw_value, result.text)
        report = result.json()
        self.assertEqual(report["repository"]["commit_sha"], SHA)
        self.assertTrue(all(item["status"] == "found" for item in report["checks"]))
        self.assertEqual(report["checks"][3]["line"], 2)
        self.assertEqual([part["points"] for part in report["score"]["parts"]], [40, 17, 0])
        self.assertEqual(report["score"]["total"], 57)
        self.assertTrue(report["score"]["partial"])
        findings = {(item["rule"], item["path"]): item for item in report["findings"]}
        self.assertEqual(report["findings"][0]["severity"], "high")
        self.assertEqual(findings["windows_script", "tools/helper.ps1"]["severity"], "info")
        self.assertEqual(findings["windows_reference", "package.json"]["severity"], "medium")
        self.assertEqual(findings["absolute_path", "scripts/start.cmd"]["line"], 2)
        self.assertEqual(findings["absolute_path", "README.md"]["severity"], "info")
        self.assertEqual(findings["api_key", ".env.example"]["confidence"], "low")
        self.assertEqual(report["coverage"]["skipped"], {
            "invalid_entry": 1, "special_entry": 1, "binary": 1, "file_size_limit": 1,
        })

    def test_clean_python_repository(self):
        data = io.BytesIO()
        with zipfile.ZipFile(data, "w") as archive:
            archive.writestr("root/README.md", "# Demo\nuvicorn server:app")
            archive.writestr("root/requirements.txt", "fastapi")
            archive.writestr("root/server.py", "app = object()")
        upstream, _ = self.upstream(data.getvalue())
        with upstream:
            report = self.request().json()
        self.assertEqual(report["score"]["total"], 100)
        self.assertFalse(report["score"]["partial"])
        self.assertEqual(report["checks"][2]["path"], "server.py")
        self.assertEqual(report["findings"], [])

    def test_unsupported_stack_and_binary(self):
        upstream, _ = self.upstream(make_zip({"README.md": "# Demo", "go.mod": "module demo"}))
        with upstream:
            report = self.request().json()
        self.assertEqual([check["status"] for check in report["checks"]], ["found", "unknown", "unknown", "unknown"])
        self.assertTrue(report["score"]["partial"])

    def test_fixture_context_and_text_budget(self):
        files = {
            "README.md": "# Demo\nnpm run start",
            "package.json": '{"scripts":{"start":"./start.cmd"}}',
            "tools/start.cmd": "@echo off",
            "tests/.env": "X=sk-" + "87Nb42Vr31Hd65Xt",
            "tests/test_main.py": 'PATH = "/home/config"',
            "workspace.txt": "A sample",
        }
        upstream, _ = self.upstream(make_zip(files))
        with upstream, patch("app.snapshot.MAX_TEXT_FILES", 4):
            report = self.request().json()
        self.assertEqual(report["coverage"]["skipped"]["text_budget"], 2)
        self.assertTrue(report["score"]["partial"])
        severities = {finding["rule"]: finding["severity"] for finding in report["findings"]}
        self.assertEqual(severities["tracked_env"], "low")
        self.assertEqual(severities["api_key"], "high")
        self.assertNotIn("windows_reference", severities)

    def test_invalid_links_and_payloads(self):
        for url in (
            "https://github.com.evil.test/demo/project",
            "https://github.com@evil.test/demo/project",
            "https://github.com/demo/project/tree/main",
            "https://github.com/demo/%2e%2e",
            "https://github.com/demo/.git",
        ):
            with self.subTest(url=url):
                response = self.request(url)
                self.assertEqual(response.status_code, 422)
                self.assertEqual(response.json()["error"]["code"], "invalid_url")
        self.assertEqual(self.client.post("/api/scans", json={}).json()["error"]["code"], "invalid_request")

    def test_limits_and_invalid_redirect(self):
        upstream, requests = self.upstream(download_location="https://other.invalid/archive.zip")
        with upstream:
            self.assertEqual(self.request().json()["error"]["code"], "github_error")
        self.assertEqual(len(requests), 3)
        upstream, _ = self.upstream()
        with upstream, patch("app.github_client.MAX_ARCHIVE_BYTES", 20):
            self.assertEqual(self.request().status_code, 413)
        upstream, _ = self.upstream(b"invalid")
        with upstream:
            self.assertEqual(self.request().json()["error"]["code"], "invalid_archive")

    def test_empty_repository_and_rate_limit(self):
        upstream, _ = self.upstream(metadata=httpx.Response(403, headers={"Retry-After": "12"}))
        with upstream:
            limited = self.request()
        self.assertEqual(limited.status_code, 429)
        self.assertEqual(limited.headers["Retry-After"], "12")
        self.assertEqual(limited.json()["error"]["code"], "github_rate_limit")
        upstream, _ = self.upstream(branch=httpx.Response(409))
        with upstream:
            self.assertEqual(self.request().json()["error"]["code"], "empty_repository")

    def test_page_and_openapi(self):
        self.assertIn('id="scan-form"', self.client.get("/").text)
        self.assertIn("/api/scans", self.client.get("/openapi.json").json()["paths"])


if __name__ == "__main__":
    unittest.main()
