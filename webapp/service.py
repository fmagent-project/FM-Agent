from __future__ import annotations

import io
import json
import shutil
import stat
import subprocess
import uuid
import zipfile
from pathlib import Path, PurePosixPath

from .config import Settings
from .database import Database, TERMINAL, now


RESERVED = {".git", ".hg", ".svn", "fm_agent", ".codegraph"}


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


def decode_text(data: bytes) -> str:
    if b"\x00" in data:
        raise ServiceError("该文件为二进制文件，无法预览")
    for encoding in ("utf-8-sig", "gb18030"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            pass
    return data.decode("utf-8", errors="replace")


class TaskService:
    def __init__(self, settings: Settings, database: Database, manager):
        self.settings = settings
        self.database = database
        self.manager = manager

    def create(self, name: str, sources: list[tuple[str, bytes]], materials: list[tuple[str, bytes]]) -> dict:
        if not sources:
            raise ServiceError("请选择工程目录或 ZIP 文件")
        if len(sources) > self.settings.max_files or len(materials) > 20:
            raise ServiceError("上传文件数量超过限制", 413)
        if sum(len(data) for _, data in sources + materials) > self.settings.max_upload_bytes:
            raise ServiceError("工程与材料总大小超过限制", 413)
        paths = [safe_path(path) for path, _ in sources]
        if len(set(path.casefold() for path in paths)) != len(paths):
            raise ServiceError("上传文件包含重名路径")
        for path, _ in materials:
            safe_path(path)
            if "/" in path or Path(path).suffix.lower() not in {".md", ".txt"}:
                raise ServiceError("验证材料仅支持 Markdown 或 TXT 文件")
        if len({path.casefold() for path, _ in materials}) != len(materials):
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
            (root / "materials").mkdir()
            for filename, data in materials:
                (root / "materials" / filename).write_bytes(data)
            (root / "manifest.json").write_text(json.dumps(paths, ensure_ascii=False), encoding="utf-8")
            self._initialize_git(project)
            task = self.database.create({
                "id": task_id, "name": str(name).strip()[:120] or "未命名验证任务",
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
        task = self.database.get(task_id)
        root = self.settings.task_dir(task_id)
        task["issues"] = self.database.issues(task_id)
        task["files"] = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        task["materials"] = sorted(path.name for path in (root / "materials").iterdir())
        task["original_report"] = (root / "project/fm_agent/report.html").is_file()
        return task

    def source(self, task_id: str, relative: str) -> dict:
        self.database.get(task_id)
        root = self.settings.task_dir(task_id)
        manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        if relative not in manifest:
            raise ServiceError("仅可浏览本任务上传的文件", 404)
        path = contained_file(root / "project", relative)
        if path.stat().st_size > 2 * 1024 * 1024:
            raise ServiceError("文件超过 2 MB，请在本地编辑器中查看", 413)
        return {"path": relative, "content": decode_text(path.read_bytes())}

    def resume(self, task_id: str) -> dict:
        with self.manager.lock:
            task = self.database.get(task_id)
            if task["status"] not in {"failed", "cancelled"} or task_id in self.manager.active:
                raise ServiceError("仅可继续已停止的失败或取消任务", 409)
            task = self.database.update(task_id, status="queued", phase="等待继续验证", error="", finished_at=None, resume=True)
        self.manager.notify()
        return task

    def rerun(self, task_id: str) -> dict:
        task = self.detail(task_id)
        root = self.settings.task_dir(task_id)
        return self.create(task["name"] + "（重新验证）", [
            (path, contained_file(root / "project", path).read_bytes()) for path in task["files"]
        ], [(path.name, path.read_bytes()) for path in (root / "materials").iterdir()])

    def delete(self, task_id: str) -> None:
        with self.manager.lock:
            task = self.database.get(task_id)
            if task["status"] not in TERMINAL or task_id in self.manager.active:
                raise ServiceError("请先停止任务再删除", 409)
            shutil.rmtree(self.settings.task_dir(task_id))
            self.database.delete(task_id)
