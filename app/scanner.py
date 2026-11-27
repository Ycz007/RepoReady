import ast
import json
import posixpath
import re
import tomllib
from collections import Counter
from pathlib import PurePosixPath

from .github_client import remaining_seconds
from .models import Check, Finding
from .snapshot import Snapshot, WINDOWS_SUFFIXES

README = re.compile(r"readme(?:\.(?:md|rst|txt|markdown|adoc))?", re.I)
PYTHON_MANIFEST = re.compile(r"requirements(?:[-_.][\w.-]+)?\.txt|Pipfile|setup\.(?:py|cfg)|environment\.ya?ml|uv\.lock", re.I)
PYTHON_ENTRY = {"main.py", "app.py", "run.py", "server.py", "manage.py", "__main__.py"}
RUN_SCRIPTS = {"start", "dev", "serve", "preview"}
RUN_FILES = {"start", "run", "serve", "dev", "launch"}
RUN_COMMAND = re.compile(
    r"\b(?:(?:npm|pnpm|yarn|bun)\s+(?:run\s+)?(?:start|dev|serve|preview)\b"
    r"|(?:uvicorn|gunicorn|hypercorn|streamlit)\s+[\w.-]"
    r"|(?:flask\s+(?:--app\s+\S+\s+)?run|fastapi\s+(?:dev|run))\b"
    r"|docker[\s-]+compose\s+(?:--[\w-]+(?:\s+\S+)?\s+)*up\b"
    r"|docker\s+run\b|make\s+(?:run|serve|start)\b"
    r"|python(?:3(?:\.\d+)?)?\s+(?:(?:-m\s+[A-Za-z_]\w*(?:\.\w+)*\b)|[\w./-]+\.py\b)"
    r"|(?:node|deno)\s+[\w./-]+\.(?:m?js|ts)\b)",
    re.I,
)
PYTHON_TARGET = re.compile(r"\bpython(?:3(?:\.\d+)?)?\s+((?:\./)?[\w./-]+\.py)\b", re.I)
PYTHON_SERVER_TARGET = re.compile(r"\b(?:uvicorn|gunicorn|hypercorn)\s+([A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*):[A-Za-z_]\w*", re.I)
NON_START = re.compile(
    r"\bpython(?:3(?:\.\d+)?)?\s+(?:-m\s+(?:pip|pytest|venv|unittest|build|ruff|black|mypy|compileall|pydoc)"
    r"(?:\W|$)|(?:setup\.py|[\w./-]*tests?[\w./-]*\.py)\b)",
    re.I,
)
SCRIPT_REFERENCE = re.compile(r"[\w./\\-]+\.(?:bat|cmd|ps1|vbs)\b", re.I)
SCRIPT_LINE = re.compile(r"^\s*(?:[\x60>$#]\s*)*(?:&\s+|call\s+|cmd(?:\.exe)?\s+/c\s+|(?:powershell(?:\.exe)?|pwsh)(?:\s+-[\w-]+)*\s+)?[\"']?(?P<script>[\w./\\-]+\.(?:bat|cmd|ps1|vbs))\b", re.I)
LOCAL_PATH = re.compile(
    r"""(?<![\w/:\\])(?:(?P<drive>[A-Za-z]:)[\\/]+(?=[^/\\]|$)|/(?P<unix>Users|home|root|opt|srv|var|etc|mnt|Volumes|private|usr|tmp|workspace|Applications|Library)(?:/|(?=["'\s\]\),;]|$)))""",
)
SECRET_PATTERNS = (
    ("private_key", "疑似私钥", re.compile(r"-----BEGIN (?:[A-Z0-9][A-Z0-9 ]{0,45} )?PRIVATE KEY(?: BLOCK)?-----")),
    ("api_key", "疑似 API 密钥", re.compile(r"(?<![\w-])sk-[A-Za-z0-9_-]{12,}(?![\w-])")),
    ("access_key_id", "疑似访问密钥 ID", re.compile(r"(?<!\w)(?:AKIA|ASIA|AKID)[A-Z0-9]{12,20}(?!\w)")),
    ("bearer", "疑似 Bearer 凭证", re.compile(r"\bBearer[ \t]+[A-Za-z0-9_.~+/-]{12,}={0,4}", re.I)),
)
PLACEHOLDER = re.compile(r"example|placeholder|your[_ -]?(?:api|key|token|secret)|replace[_ -]?me|change[_ -]?me|x{8,}|0{8,}|\.\.\.", re.I)
EXAMPLE_ENV = re.compile(r"(?:^|[.-])(?:example|sample|template|dist|default|defaults)(?:[.-]|$)", re.I)
FIXTURE_DIRECTORIES = {"test", "tests", "fixtures", "testdata", "__tests__", "examples", "samples"}
SYSTEM_DIRECTORIES = {"etc", "var", "tmp", "usr", "opt", "srv", "mnt"}
MAX_FINDINGS_PER_GROUP = 200


def _safe_path(path: str) -> str:
    for _, _, pattern in SECRET_PATTERNS:
        path = pattern.sub("•••", path)
    return path


def _launch_script(path: str) -> bool:
    file = PurePosixPath(path)
    return file.stem.lower() in RUN_FILES and file.suffix.lower() in WINDOWS_SUFFIXES | {".sh"}


def _matches_startup(line: str, windows: set[str]) -> bool:
    if RUN_COMMAND.search(line) and not NON_START.search(line):
        return True
    match = SCRIPT_LINE.match(line)
    return bool(match and _script_path(match["script"]) in windows)


def _script_path(path: str, directory: str = "") -> str:
    return posixpath.normpath(posixpath.join(directory, path.replace("\\", "/"))).casefold()


def _python_entry(body: str) -> bool:
    try:
        module = ast.parse(body)
    except (SyntaxError, ValueError, RecursionError):
        return False
    for statement in module.body:
        if isinstance(statement, ast.If) and isinstance(statement.test, ast.Compare):
            condition = statement.test
            values = [condition.left, *condition.comparators]
            if (len(condition.ops) == 1 and isinstance(condition.ops[0], ast.Eq)
                    and any(isinstance(node, ast.Name) and node.id == "__name__" for node in values)
                    and any(isinstance(node, ast.Constant) and node.value == "__main__" for node in values)):
                return True
    return False


def scan(snapshot: Snapshot) -> tuple[list[Check], list[Finding]]:
    paths = snapshot.files
    roots = {path.casefold(): path for path in sorted(paths, reverse=True) if "/" not in path}
    readmes = [path for key, path in sorted(roots.items()) if README.fullmatch(key)]
    manifests = [path for key, path in sorted(roots.items()) if PYTHON_MANIFEST.fullmatch(key) or key == "package.json"]
    candidates = set(readmes) | {
        path for key, path in roots.items() if key in PYTHON_ENTRY | {"pyproject.toml", "package.json"}
    }
    windows = {path.casefold() for path in paths if PurePosixPath(path).suffix.lower() in WINDOWS_SUFFIXES}
    checked_texts: dict[str, str] = {}
    findings: list[Finding] = []
    counts: Counter[tuple[str, str, str]] = Counter()
    entries: list[str] = []
    documentation: tuple[str, int] | None = None

    def add(rule, category, title, severity, confidence, path, line, evidence):
        group = (rule, severity, confidence)
        counts[group] += 1
        if counts[group] > MAX_FINDINGS_PER_GROUP:
            snapshot.coverage.omitted_findings += 1
            return
        findings.append(Finding(
            rule=rule, category=category, title=title, severity=severity, confidence=confidence,
            path=_safe_path(path), line=line, evidence=evidence,
        ))

    for path in sorted(paths):
        remaining_seconds(snapshot.deadline)
        file = PurePosixPath(path)
        name = file.name.lower()
        if file.suffix.lower() in WINDOWS_SUFFIXES:
            add("windows_script", "portability", "发现 Windows 相关脚本", "info", "high", path, None, file.suffix.lower())
        if _launch_script(path) and (len(file.parts) == 1 or file.parts[0].lower() == "scripts"):
            entries.append(path)
        if name == ".env" or name.startswith(".env."):
            example = bool(EXAMPLE_ENV.search(name))
            fixture = any(part.casefold() in FIXTURE_DIRECTORIES for part in file.parts[:-1])
            title = "环境变量示例文件" if example else "环境变量文件已入库"
            evidence = "测试或示例目录 · 内容已隐藏" if fixture else "环境变量文件内容已隐藏"
            add("env_example" if example else "tracked_env", "secrets", title,
                "info" if example else ("low" if fixture else "medium"), "high", path, None, evidence)

    for path, body in snapshot.texts():
        if path in candidates:
            checked_texts[path] = body
        file = PurePosixPath(path)
        docs = file.suffix.lower() in {".md", ".rst", ".adoc"} or bool(README.fullmatch(file.name))
        fixture = any(part.casefold() in FIXTURE_DIRECTORIES for part in file.parts[:-1])
        readme = path in readmes
        launcher = _launch_script(path)
        for line_number, line in enumerate(body.splitlines(), 1):
            if line_number % 128 == 1:
                remaining_seconds(snapshot.deadline)
            for rule, title, pattern in SECRET_PATTERNS:
                match = pattern.search(line)
                if match:
                    placeholder = bool(PLACEHOLDER.search(match.group()))
                    severity = "low" if placeholder else ("medium" if rule in {"bearer", "access_key_id"} else "high")
                    confidence = "low" if placeholder else ("medium" if rule == "bearer" else "high")
                    add(rule, "secrets", title, severity, confidence, path, line_number,
                        "符合占位符特征，值已隐藏" if placeholder else "凭证值已隐藏")
            local_path = LOCAL_PATH.search(line)
            if local_path:
                drive = local_path.group("drive")
                unix = local_path.group("unix")
                evidence = f"{drive}\\…" if drive else f"/{unix}/…"
                title = "文档中的绝对路径" if docs else "疑似硬编码绝对路径"
                if fixture and not docs:
                    title = "测试或示例中的绝对路径"
                severity = "info" if docs or fixture else ("low" if unix in SYSTEM_DIRECTORIES else "medium")
                add("absolute_path", "portability", title, severity, "low" if severity == "low" else "medium",
                    path, line_number, evidence)
            if (readme and _matches_startup(line, windows)) or launcher:
                _record_windows_reference(add, path, line, line_number, windows)

    for path in readmes:
        for number, line in enumerate(checked_texts.get(path, "").splitlines(), 1):
            if not _matches_startup(line, windows):
                continue
            if documentation is None:
                documentation = (path, number)
            target = PYTHON_TARGET.search(line)
            if target and target.group(1).removeprefix("./") in paths:
                entries.append(target.group(1).removeprefix("./"))
            server = PYTHON_SERVER_TARGET.search(line)
            if server:
                module = server.group(1).replace(".", "/")
                entries.extend(candidate for candidate in (module + ".py", module + "/__init__.py") if candidate in paths)

    invalid_manifests: set[str] = set()
    package = roots.get("package.json")
    if package in checked_texts:
        try:
            package_data = json.loads(checked_texts[package])
            scripts = package_data.get("scripts", {})
            if not isinstance(scripts, dict):
                raise ValueError("Invalid package scripts")
            for name, command in scripts.items():
                if name in RUN_SCRIPTS and isinstance(command, str) and command.strip():
                    entries.append(package)
                    _record_windows_reference(add, package, command, None, windows)
        except (ValueError, AttributeError, RecursionError):
            invalid_manifests.add(package)

    project = roots.get("pyproject.toml")
    if project in checked_texts:
        try:
            config = tomllib.loads(checked_texts[project])
            standard = config.get("project", {})
            poetry = config.get("tool", {}).get("poetry", {})
            if standard or poetry or config.get("build-system"):
                manifests.append(project)
            if standard.get("scripts") or poetry.get("scripts"):
                entries.append(project)
        except (ValueError, AttributeError, RecursionError):
            invalid_manifests.add(project)

    for key in sorted(PYTHON_ENTRY):
        path = roots.get(key)
        if path in checked_texts and _python_entry(checked_texts[path]):
            entries.append(path)

    supported = bool(
        manifests or project or any(PurePosixPath(path).suffix.lower() == ".py" for path in paths)
        or any(key in {"package-lock.json", "pnpm-lock.yaml", "yarn.lock"} for key in roots)
    )
    dependency_candidates = {path for path in (package, project) if path is not None}
    uncertain_dependency = not dependency_candidates <= checked_texts.keys() or bool(invalid_manifests)
    uncertain_entry = not candidates <= checked_texts.keys() or bool(invalid_manifests)
    checks = [
        _check("README", readmes, snapshot.index_complete, "找到根目录 README。", "归档根目录未找到 README。"),
        _check("依赖清单", [path for path in manifests if path not in invalid_manifests],
               snapshot.index_complete and supported and not uncertain_dependency,
               "找到 Python 或 Node.js 的依赖或项目清单。", "未找到支持的依赖清单。"),
        _check("启动入口", entries, snapshot.index_complete and supported and not uncertain_entry,
               "找到脚本、命令配置或 Python 入口。", "未找到支持的启动入口。"),
        _check("启动说明", [documentation[0]] if documentation else [],
               snapshot.index_complete and set(readmes) <= checked_texts.keys() and (supported or not readmes),
               "README 中找到可识别的启动命令。", "README 中未找到可识别的启动命令。",
               documentation[1] if documentation else None),
    ]
    return checks, findings


def _record_windows_reference(add, path: str, command: str, line: int | None, windows: set[str]) -> None:
    for match in SCRIPT_REFERENCE.finditer(command):
        target = match.group()
        candidates = {_script_path(target), _script_path(target, posixpath.dirname(path))}
        if not candidates & windows or path.casefold() in candidates:
            continue
        suffix = PurePosixPath(target.replace("\\", "/").lower()).suffix
        uses_pwsh = suffix == ".ps1" and bool(re.search(r"\bpwsh\b", command, re.I))
        add("windows_reference", "portability", "启动命令引用 Windows 相关脚本",
            "low" if uses_pwsh else "medium", "high", path, line, f"脚本类型 {suffix}")
        break


def _check(label, paths, can_determine, found, missing, line=None) -> Check:
    if paths:
        return Check(label=label, status="found", detail=found, path=_safe_path(paths[0]), line=line)
    if can_determine:
        return Check(label=label, status="missing", detail=missing)
    return Check(label=label, status="unknown", detail="当前规则或可读取内容不足以判断。")
