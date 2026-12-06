from __future__ import annotations

import io
import json
import re
import shutil
import stat
import subprocess
import sys
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from .config import Settings
from .database import Database, TERMINAL, now
from .markdown_preview import render_markdown_preview
from .presentation import issue_view, task_view
from .search import find_matches
from .source_navigation import IDENTIFIER, find_symbol_definition, highlight_source_lines


RESERVED = {".git", ".hg", ".svn", "fm_agent", ".codegraph"}
SEARCH_TIMEOUT_SECONDS = 3


class ServiceError(ValueError):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def safe_path(value: str) -> str:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value:
        raise ServiceError("无效的相对路径")
    parts = value.split("/")
    if any(part in {"", ".", ".."} for part in parts) or PurePosixPath(value).is_absolute() or ":" in parts[0]:
        raise ServiceError("上传路径必须是工程内的相对路径")
    if any(part.lower() in RESERVED or part.lower().endswith(".fm_agent_runs") for part in parts):
        raise ServiceError("不能上传版本库或验证运行目录")
    return value


def contained_file(root: Path, relative: str) -> Path:
    relative = safe_path(relative)
    candidate = (root / relative).resolve()
    if not candidate.is_relative_to(root.resolve()) or not candidate.is_file():
        raise ServiceError("文件不存在", 404)
    return candidate


def decode_text_info(data: bytes) -> tuple[str, str]:
    if b"\x00" in data:
        raise ServiceError("该文件为二进制文件，无法预览")
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding), "UTF-8" if encoding == "utf-8-sig" else "GB18030"
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", errors="replace"), "UTF-8 (replacement)"


def decode_text(data: bytes) -> str:
    return decode_text_info(data)[0]


class TaskService:
    def __init__(self, settings: Settings, database: Database, manager):
        self.settings = settings
        self.database = database
        self.manager = manager

    def create(self, name: str, sources: list[tuple[str, bytes]], materials: list[tuple[str, bytes]],
               *, project_name: str = "", intents: list[tuple[str, bytes]] | None = None) -> dict:
        intents = list(intents or [])
        if not sources:
            raise ServiceError("请选择工程目录或 ZIP 文件")
        if len(sources) > self.settings.max_files or max(len(materials), len(intents)) > self.settings.max_material_files:
            raise ServiceError("上传文件数量超过限制", 413)
        if sum(len(data) for _, data in sources) > self.settings.max_upload_bytes:
            raise ServiceError("工程源码总大小超过限制", 413)
        if any(sum(len(data) for _, data in uploads) > self.settings.max_material_bytes for uploads in (materials, intents)):
            raise ServiceError("验证材料总大小超过限制", 413)
        paths = [safe_path(path) for path, _ in sources]
        if len(set(path.casefold() for path in paths)) != len(paths):
            raise ServiceError("上传文件包含重名路径")
        folded_paths = {path.casefold() for path in paths}
        for path in folded_paths:
            parts = path.split("/")
            if any("/".join(parts[:index]) in folded_paths for index in range(1, len(parts))):
                raise ServiceError("上传路径中存在同名文件和目录")
        for path, data in materials + intents:
            safe_path(path)
            if "/" in path or Path(path).suffix.lower() not in {".md", ".txt"}:
                raise ServiceError("验证材料仅支持 Markdown 或 TXT 文件")
            decode_text(data)
        for uploads in (materials, intents):
            if len({path.casefold() for path, _ in uploads}) != len(uploads):
                raise ServiceError("验证材料包含重名文件")
        task_id = str(uuid.uuid4())
        root = self.settings.task_dir(task_id)
        try:
            project = root / "project"
            project.mkdir(parents=True)
            for relative, data in sources:
                destination = project / relative
                destination.parent.mkdir(parents=True, exist_ok=True)
                destination.write_bytes(data)
            for category, uploads in (("domain", materials), ("intent", intents)):
                directory = root / "materials" / category
                directory.mkdir(parents=True)
                for filename, data in uploads:
                    (directory / filename).write_bytes(data)
            (root / "manifest.json").write_text(json.dumps(paths, ensure_ascii=False), encoding="utf-8")
            self._initialize_git(project)
            task = self.database.create({
                "id": task_id, "name": str(name).strip()[:120] or "未命名验证任务",
                "project_name": str(project_name).strip()[:160] or "工程源码", "file_count": len(paths),
                "status": "queued", "phase": "等待调度", "stage": 0,
                "created_at": now(), "updated_at": now(), "finished_at": None,
                "total": 0, "specs": 0, "verified": 0, "errors": 0,
                "source_file": "", "function_name": "", "error": "", "demo": self.settings.demo,
            })
        except BaseException:
            shutil.rmtree(root, ignore_errors=True)
            raise
        self.manager.notify()
        return task

    @staticmethod
    def _initialize_git(project: Path) -> None:
        env_options = ["-c", "core.hooksPath=/dev/null", "-c", "commit.gpgsign=false",
                       "-c", "user.name=FM-Agent Web", "-c", "user.email=local@fm-agent.invalid"]
        for arguments in (["init", "--quiet"], ["add", "--force", "--all"],
                          ["commit", "--quiet", "--allow-empty", "-m", "Uploaded project snapshot"]):
            subprocess.run(["git", *env_options, "-C", str(project), *arguments],
                           check=True, capture_output=True, timeout=60)

    def unzip(self, data: bytes) -> list[tuple[str, bytes]]:
        sources = []
        total = 0
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                if len(archive.infolist()) > self.settings.max_files * 2:
                    raise ServiceError("ZIP 条目数量超过限制", 413)
                for entry in archive.infolist():
                    if entry.is_dir():
                        continue
                    path = safe_path(entry.filename)
                    if stat.S_ISLNK(entry.external_attr >> 16):
                        raise ServiceError("ZIP 不能包含符号链接")
                    total += entry.file_size
                    if total > self.settings.max_upload_bytes or len(sources) >= self.settings.max_files:
                        raise ServiceError("ZIP 解压后超过工程大小或文件数量限制", 413)
                    sources.append((path, archive.read(entry)))
        except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as exc:
            raise ServiceError("无法读取 ZIP 文件") from exc
        roots = {path.split("/", 1)[0] for path, _ in sources}
        if len(roots) == 1 and all("/" in path for path, _ in sources):
            sources = [(path.split("/", 1)[1], data) for path, data in sources]
        return sources

    def detail(self, task_id: str) -> dict:
        last_event = self.database.last_event_id(task_id)
        issues = self.database.issues(task_id)
        task = task_view(self.database.get(task_id), len(issues))
        root = self.settings.task_dir(task_id)
        task["issues"] = [issue_view(task_id, issue) for issue in issues]
        task["files"] = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        task["file_count"] = len(task["files"])
        task["materials"] = self.materials(task_id)
        task["original_report"] = (root / "project/fm_agent/report.html").is_file()
        task["last_event_id"] = last_event
        task["reports"] = self.report_availability(task_id)
        return task

    def list_tasks(self) -> list[dict]:
        return [task_view(task, len(self.database.issues(task["id"]))) for task in self.database.tasks()]

    def tree(self, task_id: str) -> list[dict]:
        self.database.get(task_id)
        root = self.settings.task_dir(task_id)
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        entries = []
        for relative in manifest:
            try:
                path = contained_file(root / "project", relative)
                data = path.read_bytes()
                is_text = b"\x00" not in data
            except (OSError, ServiceError):
                continue
            entries.append({"path": relative, "size": len(data), "is_text": is_text,
                            "is_source": path.suffix.lower() in {".py", ".c", ".h", ".cpp", ".cc", ".hpp", ".java", ".rs", ".go", ".js", ".jsx", ".ts", ".tsx", ".ets", ".erl", ".v", ".sv", ".scala"}})
        return entries

    def materials(self, task_id: str) -> list[dict]:
        self.database.get(task_id)
        root = self.settings.task_dir(task_id) / "materials"
        entries = []
        for category, folder_name in (("domain", "领域规约"), ("intent", "设计意图")):
            directory = root / category
            paths = list(directory.iterdir()) if directory.is_dir() else []
            if category == "domain":
                paths.extend(path for path in root.iterdir() if path.is_file())
            for path in sorted(paths):
                if path.is_file() and path.suffix.lower() in {".md", ".txt"}:
                    entries.append({"category": category, "folder_name": folder_name,
                                    "path": path.name, "size": path.stat().st_size, "kind": "material"})
        return entries

    def _material_path(self, task_id: str, category: str, name: str) -> Path:
        if category not in {"domain", "intent"} or "/" in safe_path(name):
            raise ServiceError("验证材料不存在", 404)
        if not any(item["category"] == category and item["path"] == name for item in self.materials(task_id)):
            raise ServiceError("验证材料不存在", 404)
        root = self.settings.task_dir(task_id) / "materials"
        directory = root / category
        if category == "domain" and not (directory / name).is_file():
            directory = root
        return contained_file(directory, name)

    def material(self, task_id: str, category: str, name: str) -> dict:
        path = self._material_path(task_id, category, name)
        content, encoding = decode_text_info(path.read_bytes())
        folder = "领域规约" if category == "domain" else "设计意图"
        return {"path": name, "display_path": f"{folder}/{name}", "content": content,
                "encoding": encoding, "size": path.stat().st_size,
                "categories": [{"key": "original", "title": folder, "description": "上传的原始验证材料",
                                "content": content, "start_line": 0, "content_start_line": 1,
                                "end_line": len(content.splitlines()), "rendered_html": render_markdown_preview(content)}]}

    def source(self, task_id: str, relative: str) -> dict:
        self.database.get(task_id)
        root = self.settings.task_dir(task_id)
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        if relative not in manifest:
            raise ServiceError("仅可浏览本任务上传的文件", 404)
        path = contained_file(root / "project", relative)
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ServiceError("文件超过 2 MB，请在本地编辑器中查看", 413)
        data = path.read_bytes()
        content, encoding = decode_text_info(data)
        return {"path": relative, "content": content, "size": len(data), "encoding": encoding,
                "highlighted_lines": highlight_source_lines(content, relative)}

    def definition(self, task_id: str, relative: str, symbol: str, line: int) -> dict:
        if len(symbol) > 128 or not IDENTIFIER.fullmatch(symbol):
            raise ServiceError("符号名称不正确")
        self.source(task_id, relative)
        sources = []
        for entry in self.tree(task_id):
            if entry["is_text"] and entry["is_source"]:
                try:
                    sources.append((entry["path"], self.source(task_id, entry["path"])["content"]))
                except ServiceError:
                    continue
        result = find_symbol_definition(sources, symbol, relative, max(1, line))
        return {"found": bool(result), "definition": result}

    def search(self, task_id: str, query: str, *, match_case: bool = False,
               whole_word: bool = False, use_regex: bool = False) -> dict:
        self.database.get(task_id)
        if not query or len(query) > 200 or "\n" in query or "\r" in query:
            raise ServiceError("搜索内容须为 1–200 个字符且不能换行")
        expression = query if use_regex else re.escape(query)
        if whole_word:
            expression = rf"(?<!\w)(?:{expression})(?!\w)"
        try:
            pattern = re.compile(expression, 0 if match_case else re.IGNORECASE)
        except re.error as exc:
            raise ServiceError(f"正则表达式无效：{exc}") from exc
        if pattern.match(""):
            raise ServiceError("搜索表达式不能匹配空字符串")
        root = self.settings.task_dir(task_id)
        entries = [("source", None, item["path"], item["path"], root / "project" / item["path"])
                   for item in self.tree(task_id) if item["is_text"]]
        entries.extend(("material", item["category"], item["path"], f"{item['folder_name']}/{item['path']}",
                        self._material_path(task_id, item["category"], item["path"])) for item in self.materials(task_id))
        documents = []
        for kind, category, relative, display, path in entries:
            try:
                if path.stat().st_size > 2 * 1024 * 1024 or path.is_symlink():
                    continue
                content = decode_text(path.read_bytes())
            except (OSError, ServiceError):
                continue
            documents.append({"kind": kind, "category": category, "path": relative,
                              "display_path": display, "content": content})
        if not use_regex:
            return find_matches(documents, expression, match_case)
        try:
            process = subprocess.run([sys.executable, str(Path(__file__).with_name("search.py"))],
                                     input=json.dumps({"entries": documents, "expression": expression,
                                                       "match_case": match_case}, ensure_ascii=False),
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
                                     encoding="utf-8", timeout=SEARCH_TIMEOUT_SECONDS, check=True)
        except subprocess.TimeoutExpired as exc:
            raise ServiceError("正则表达式搜索超时，请简化表达式后重试", 408) from exc
        return json.loads(process.stdout)

    def report_availability(self, task_id: str) -> dict:
        root = self.settings.task_dir(task_id)
        return {"zh_html": (root / "reports/report.html").is_file(),
                "zh_md": (root / "reports/report.md").is_file(),
                "zh_json": (root / "reports/report.json").is_file(),
                "original_html": (root / "project/fm_agent/report.html").is_file()}

    def resume(self, task_id: str) -> dict:
        with self.manager.lock:
            task = self.database.get(task_id)
            if bool(task.get("demo", False)) != self.settings.demo:
                raise ServiceError("任务与当前服务的演示模式不一致，请切换到对应服务", 409)
            if task["status"] not in {"failed", "cancelled"} or task_id in self.manager.active or self.manager.is_enriching(task_id):
                raise ServiceError("仅可继续已停止的失败或取消任务", 409)
            task = self.database.update(task_id, status="queued", phase="等待继续验证", error="", finished_at=None, resume=True)
        self.manager.notify()
        return task

    def rerun(self, task_id: str) -> dict:
        task = self.detail(task_id)
        root = self.settings.task_dir(task_id)
        return self.create(task["name"] + "（重新验证）", [
            (path, contained_file(root / "project", path).read_bytes()) for path in task["files"]
        ], [(item["path"], self._material_path(task_id, "domain", item["path"]).read_bytes())
            for item in task["materials"] if item["category"] == "domain"],
            project_name=task["project_name"],
            intents=[(item["path"], self._material_path(task_id, "intent", item["path"]).read_bytes())
                     for item in task["materials"] if item["category"] == "intent"])

    def delete(self, task_id: str) -> None:
        with self.manager.lock:
            task = self.database.get(task_id)
            if task["status"] not in TERMINAL or task_id in self.manager.active or self.manager.is_enriching(task_id):
                raise ServiceError("请先停止任务再删除", 409)
            shutil.rmtree(self.settings.task_dir(task_id))
            self.database.delete(task_id)
            self.manager.current_issues.pop(task_id, None)
