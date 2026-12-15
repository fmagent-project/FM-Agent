from __future__ import annotations

import argparse
import email.parser
import email.policy
import json
import mimetypes
import re
import secrets
import signal
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

from .config import Settings
from .database import Database, TERMINAL
from .runner import TaskManager
from .presentation import issue_view, task_view
from .requirements import Preprocessor
from .service import ServiceError, TaskService, decode_text


REVIEW_KINDS = {"requirements": "intent", "domain": "domain"}


class Application:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.database = Database(settings.data_dir / "tasks.sqlite3")
        self.manager = TaskManager(settings, self.database)
        self.preprocessor = Preprocessor(settings, self.database, decode_text)
        self.service = TaskService(settings, self.database, self.manager, self.preprocessor)
        self.csrf_token = secrets.token_urlsafe(32)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(self, address: tuple[str, int], app: Application):
        self.app = app
        super().__init__(address, Handler)


class Handler(BaseHTTPRequestHandler):
    server_version = "FM-Agent-Web/1.0"

    @property
    def app(self) -> Application:
        return self.server.app

    def end_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        policy = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        if getattr(self, "report_preview", False):
            policy = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; sandbox allow-scripts; frame-ancestors 'none'"
        self.send_header("Content-Security-Policy", policy)
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def _json(self, payload, status: int = 200) -> None:
        self._bytes(json.dumps(payload, ensure_ascii=False).encode(), "application/json; charset=utf-8", status)

    def _bytes(self, body: bytes, content_type: str, status: int = 200, attachment: str = "") -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        if attachment:
            self.send_header("Content-Disposition", f'attachment; filename="{attachment}"')
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        self._dispatch(self._get)

    def do_POST(self) -> None:
        self._dispatch(self._post, mutation=True)

    def do_DELETE(self) -> None:
        self._dispatch(self._delete, mutation=True)

    def _dispatch(self, action, mutation: bool = False) -> None:
        self.connection.settimeout(30)
        try:
            origin = self.headers.get("Origin")
            hostname = urlsplit("http://" + self.headers.get("Host", "")).hostname
            if self.server.server_address[0] in {"127.0.0.1", "::1"} and hostname not in {"localhost", "127.0.0.1", "::1"}:
                raise ServiceError("请通过本机地址访问工作台", 403)
            if origin and urlsplit(origin).netloc != self.headers.get("Host"):
                raise ServiceError("仅允许同源请求", 403)
            if mutation and not secrets.compare_digest(self.headers.get("X-FM-Web-Token", ""), self.app.csrf_token):
                raise ServiceError("请刷新页面后重试", 403)
            action()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            self.close_connection = True
        except KeyError:
            self._json({"error": "任务不存在"}, 404)
        except ServiceError as exc:
            self._json({"error": str(exc)}, exc.status)
        except (ValueError, UnicodeError):
            self._json({"error": "请求格式错误"}, 400)
        except Exception:
            traceback.print_exc()
            self._json({"error": "服务器错误，请查看服务端日志"}, 500)

    def _route(self) -> tuple[str, dict]:
        parsed = urlsplit(self.path)
        return parsed.path, parse_qs(parsed.query)

    def _get(self) -> None:
        path, query = self._route()
        static = {"/": "index.html", "/static/app.js": "app.js", "/static/i18n.js": "i18n.js", "/static/styles.css": "styles.css"}
        if path in static:
            file = Path(__file__).parent / "static" / static[path]
            content_type = mimetypes.guess_type(file.name)[0] or "application/octet-stream"
            self._bytes(file.read_bytes(), content_type + "; charset=utf-8")
            return
        if path == "/api/config":
            settings = self.app.settings
            self._json({"demo": settings.demo, "demo_mode": settings.demo,
                        "max_concurrent_tasks": settings.max_workers,
                        "max_files": settings.max_files, "max_project_files": settings.max_files,
                        "max_upload_bytes": settings.max_upload_bytes, "max_project_bytes": settings.max_upload_bytes,
                        "max_material_files": settings.max_material_files, "max_material_bytes": settings.max_material_bytes,
                        "max_requirement_files": settings.max_requirement_files,
                        "max_requirement_bytes": settings.max_requirement_bytes,
                        "token": self.app.csrf_token})
            return
        if path == "/api/health":
            self._json({"status": "ok"})
            return
        if path == "/api/tasks":
            self._json({"tasks": self.app.service.list_tasks()})
            return
        review = re.fullmatch(r"/api/tasks/([0-9a-f-]{36})/(requirements|domain)", path)
        if review:
            self._json(self.app.service.review(review.group(1), REVIEW_KINDS[review.group(2)]))
            return
        match = re.fullmatch(r"/api/tasks/([0-9a-f-]{36})(?:/(source|events|report|logs|tree|material|definition|search|reports|download))?", path)
        if not match:
            raise ServiceError("页面不存在", 404)
        task_id, action = match.groups()
        self.app.database.get(task_id)
        if action is None:
            self._json(self.app.service.detail(task_id))
        elif action == "source":
            self._json(self.app.service.source(task_id, query.get("path", [""])[0]))
        elif action == "tree":
            self._json({"files": self.app.service.tree(task_id), "materials": self.app.service.materials(task_id)})
        elif action == "material":
            self._json(self.app.service.material(task_id, query.get("category", [""])[0], query.get("name", [""])[0]))
        elif action == "definition":
            self._json(self.app.service.definition(task_id, query.get("path", [""])[0],
                                                   query.get("symbol", [""])[0], int(query.get("line", ["1"])[0])))
        elif action == "search":
            self._json(self.app.service.search(task_id, query.get("q", [""])[0],
                                              match_case=query.get("case", ["0"])[0] == "1",
                                              whole_word=query.get("word", ["0"])[0] == "1",
                                              use_regex=query.get("regex", ["0"])[0] == "1"))
        elif action == "reports":
            self._json(self.app.service.report_availability(task_id))
        elif action == "events":
            after = max(0, int(self.headers.get("Last-Event-ID") or query.get("after", ["0"])[0]))
            self._events(task_id, after)
        elif action == "logs":
            log = self.app.settings.task_dir(task_id) / "run.log"
            if log.is_file():
                with log.open("rb") as stream:
                    stream.seek(max(0, log.stat().st_size - 128 * 1024))
                    content = stream.read().decode("utf-8", errors="replace")
            else:
                content = ""
            self._json({"log": content, "lines": content.splitlines()[-max(1, min(1000, int(query.get("lines", ["500"])[0]))):]})
        elif action in {"report", "download"}:
            kind = query.get("kind", ["html"])[0]
            kind = {"zh-html": "html", "zh-md": "md", "zh-json": "json", "original-html": "original"}.get(kind, kind)
            if kind not in {"html", "md", "json", "original"}:
                raise ServiceError("报告格式不存在", 404)
            root = self.app.settings.task_dir(task_id)
            file = root / "project/fm_agent/report.html" if kind == "original" else root / "reports" / f"report.{kind}"
            if not file.is_file():
                raise ServiceError("报告尚未生成", 404)
            suffix = "html" if kind == "original" else kind
            mime = {"html": "text/html", "md": "text/markdown", "json": "application/json"}[suffix]
            self.report_preview = query.get("preview", ["0"])[0] == "1" and suffix == "html"
            self._bytes(file.read_bytes(), mime + "; charset=utf-8",
                        attachment="" if self.report_preview else f"fm-agent-report.{suffix}")

    def _post(self) -> None:
        path, query = self._route()
        if path == "/api/tasks":
            fields, files = self._multipart()
            sources = files.get("source_files", [])
            if "source_paths" in fields:
                source_paths = json.loads(fields["source_paths"])
                if not isinstance(source_paths, list) or len(source_paths) != len(sources) or not all(isinstance(item, str) for item in source_paths):
                    raise ServiceError("源码文件与路径清单不一致")
                sources = [(relative, upload[1]) for relative, upload in zip(source_paths, sources)]
            archives = files.get("archive", [])
            if archives:
                if sources or len(archives) != 1:
                    raise ServiceError("请选择一个 ZIP 或一个工程目录")
                sources = self.app.service.unzip(archives[0][1])
            task = self.app.service.create(fields.get("name", ""), sources,
                                           files.get("domain_files", files.get("materials", [])),
                                           project_name=fields.get("project_name", ""), intents=files.get("intent_files", []),
                                           requirements=files.get("requirement_files", []),
                                           organize_domain=fields.get("organize_domain") == "1")
            self._json(task_view(task), 201)
            return
        issue_match = re.fullmatch(r"/api/issues/([0-9a-z_-]{1,140})/(mark|retry)", path)
        if issue_match:
            issue_id, action = issue_match.groups()
            if action == "mark":
                task_id, issue = self.app.database.mark_issue(issue_id)
                self.app.manager.publish_reports(task_id)
                self._json(issue_view(task_id, issue))
            else:
                task_id, issue = self.app.database.issue(issue_id)
                self.app.manager.retry_translation(task_id, issue["fingerprint"], language=query.get("language", ["zh"])[0])
                self._json(issue_view(task_id, self.app.database.issue(issue_id)[1]))
            return
        review = re.fullmatch(r"/api/tasks/([0-9a-f-]{36})/(requirements|domain)/(preview|confirm|regenerate)", path)
        if review:
            task_id, route, action = review.groups()
            kind = REVIEW_KINDS[route]
            if action == "regenerate":
                _fields, files = self._multipart() if self.headers.get("Content-Length", "0") != "0" else ({}, {})
                task = self.app.service.regenerate_review(task_id, kind, files.get("files", []))
                self._json(task_view(task))
                return
            body = self._json_body()
            if action == "preview":
                self._json(self.app.service.preview_review(task_id, kind, body.get("markdown")))
            else:
                self._json(task_view(self.app.service.confirm_review(task_id, kind, body.get("markdown"))))
            return
        if re.fullmatch(r"/api/tasks/[0-9a-f-]{36}/revise", path):
            task = self.app.service.revise_intent(path.split("/")[3])
            self._json(task_view(task), 201)
            return
        match = re.fullmatch(r"/api/tasks/([0-9a-f-]{36})/(stop|end|resume|rerun)", path)
        if not match:
            raise ServiceError("接口不存在", 404)
        task_id, action = match.groups()
        if action in {"stop", "end"}:
            task = self.app.manager.stop(task_id)
        elif action == "resume":
            task = self.app.service.resume(task_id)
        else:
            task = self.app.service.rerun(task_id)
        self._json(task_view(task, len(self.app.database.issues(task["id"]))), 201 if action == "rerun" else 200)

    def _delete(self) -> None:
        match = re.fullmatch(r"/api/tasks/([0-9a-f-]{36})", self._route()[0])
        if not match:
            raise ServiceError("接口不存在", 404)
        self.app.service.delete(match.group(1))
        self._json({"ok": True})

    def _json_body(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0 or length > self.app.settings.max_material_bytes * 2:
            raise ServiceError("请求内容为空或过大", 413 if length > 0 else 400)
        body = json.loads(self.rfile.read(length).decode("utf-8"))
        if not isinstance(body, dict):
            raise ServiceError("请求格式错误")
        return body

    def _multipart(self) -> tuple[dict, dict]:
        content_type = self.headers.get("Content-Type", "")
        if not content_type.startswith("multipart/form-data;"):
            raise ServiceError("上传必须使用 multipart/form-data")
        length = int(self.headers.get("Content-Length", "0"))
        if length <= 0:
            raise ServiceError("上传内容为空")
        settings = self.app.settings
        if length > settings.max_upload_bytes + settings.max_material_bytes * 2 + settings.max_requirement_bytes + 2 * 1024 * 1024:
            raise ServiceError("上传超过服务端大小限制", 413)
        body = self.rfile.read(length)
        if len(body) != length:
            raise ServiceError("上传未完成")
        message = email.parser.BytesParser(policy=email.policy.default).parsebytes(
            f"Content-Type: {content_type}\r\nMIME-Version: 1.0\r\n\r\n".encode("ascii") + body
        )
        if not message.is_multipart():
            raise ServiceError("无效的上传内容")
        fields, files = {}, {}
        for part in message.iter_parts():
            name = part.get_param("name", header="content-disposition")
            filename = part.get_filename()
            data = part.get_payload(decode=True) or b""
            if filename is None:
                fields[name] = data.decode("utf-8")
            else:
                files.setdefault(name, []).append((filename, data))
        return fields, files

    def _events(self, task_id: str, after: int) -> None:
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("X-Accel-Buffering", "no")
        self.send_header("Connection", "close")
        self.end_headers()
        self.close_connection = True
        heartbeat = time.monotonic()
        while not self.app.manager.stopping.is_set():
            events = self.app.database.events(task_id, after)
            for event in events:
                after = event["id"]
                kind, payload = event["kind"], event["data"]
                if kind == "task":
                    kind, payload = "task.updated", {"task": task_view(payload, len(self.app.database.issues(task_id)))}
                elif kind in {"issue", "issue.created", "issue.updated"}:
                    kind = "issue.updated" if kind == "issue" else kind
                    payload = {"issue": issue_view(task_id, payload)}
                elif kind == "reports":
                    kind = "report.updated"
                data = json.dumps(payload, ensure_ascii=False)
                self.wfile.write(f"id: {after}\nevent: {kind}\ndata: {data}\n\n".encode())
            self.wfile.flush()
            with self.app.manager.lock:
                thread = self.app.manager.active.get(task_id)
                active = (thread is not None and thread.is_alive()) or self.app.manager.is_enriching(task_id)
            if not events and self.app.database.get(task_id)["status"] in TERMINAL and not active:
                self.wfile.write(b"event: done\ndata: {}\n\n")
                self.wfile.flush()
                return
            if time.monotonic() - heartbeat >= 10:
                self.wfile.write(b": heartbeat\n\n")
                self.wfile.flush()
                heartbeat = time.monotonic()
            if len(events) < 200:
                self.app.manager.stopping.wait(0.3)


def main() -> None:
    parser = argparse.ArgumentParser(description="FM-Agent 本地 Web 验证工作台")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8080)
    parser.add_argument("--data-dir", type=Path)
    parser.add_argument("--workers", type=int, default=5)
    parser.add_argument("--demo", action="store_true", help="演示界面，不调用模型")
    parser.add_argument("--no-translate", action="store_true", help="禁用额外的中文解读模型调用")
    args = parser.parse_args()
    if args.workers < 1 or not 0 <= args.port <= 65535:
        parser.error("并发数必须为正整数，端口须在 0 到 65535 之间")
    overrides = {"data_dir": args.data_dir.expanduser().resolve()} if args.data_dir else {}
    app = Application(Settings(max_workers=args.workers, demo=args.demo, translate=not args.no_translate, **overrides))
    server = Server((args.host, args.port), app)
    app.manager.start()
    app.service.recover_preprocessing()

    def stop(signum, frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print(f"FM-Agent Web: http://{args.host}:{server.server_port}", flush=True)
    print(f"任务数据：{app.settings.data_dir}", flush=True)
    try:
        server.serve_forever(poll_interval=0.3)
    finally:
        app.preprocessor.shutdown()
        app.manager.shutdown()
        server.server_close()


if __name__ == "__main__":
    main()
