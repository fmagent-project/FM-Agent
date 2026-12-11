from __future__ import annotations

import json
import logging
import os
import re
import signal
import subprocess
import sys
import threading
from concurrent.futures import Future, ThreadPoolExecutor
from pathlib import Path

from .artifacts import read_json, scan
from .config import Settings
from .database import Database, TERMINAL, now
from .reports import generate
from .service import ServiceError, contained_file, decode_text
from . import spec_trace


STAGES = {1: "生成验证阶段计划", 2: "生成领域上下文", 3: "提取源码函数", 4: "收集待验证文件", 5: "生成调用层次", 6: "生成规约并验证"}
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
DEMO_ENGLISH = {
    "description": "Demo finding: checks live progress and source navigation; it does not indicate a real defect.",
    "counterexample": "Demo mode does not execute project code, so no real counterexample is available.",
    "suggestion": "Run a real analysis task to obtain findings for your project.",
}


class TaskManager:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database
        self.lock = threading.RLock()
        self.active: dict[str, threading.Thread] = {}
        self.processes: dict[str, subprocess.Popen] = {}
        self.translation_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="web-finding-interpretation")
        self.translation_jobs: dict[str, Future] = {}
        self.translation_processes: dict[str, tuple[str, subprocess.Popen]] = {}
        self.current_issues: dict[str, set[str]] = {}
        self.report_lock = threading.RLock()
        self.stopping = threading.Event()
        self.wake = threading.Event()
        self.scheduler = threading.Thread(target=self._schedule, name="web-task-scheduler", daemon=True)

    def start(self) -> None:
        self.settings.tasks_dir.mkdir(parents=True, exist_ok=True)
        for task in self.database.tasks():
            if task["status"] in {"running", "cancelling"}:
                self.database.update(task["id"], status="failed", phase="服务重启，任务中断", finished_at=now(), error="可点击继续验证以保留已有结果。")
            if bool(task.get("demo", False)) != self.settings.demo:
                if task["status"] == "queued":
                    self.database.update(task["id"], phase="等待演示服务" if task.get("demo") else "等待真实验证服务")
                continue
            if self.settings.translate and not self.settings.demo:
                for issue in self.database.issues(task["id"]):
                    if not issue.get("chinese") and not issue.get("translation_error"):
                        self.queue_translation(task["id"], issue["fingerprint"])
                    else:
                        self.queue_translation(task["id"], issue["fingerprint"], language="en")
            elif self.settings.demo:
                for issue in self.database.issues(task["id"]):
                    if issue["fingerprint"] == "demo" and not issue.get("english"):
                        self.database.save_issue(task["id"], {"fingerprint": "demo", "english": DEMO_ENGLISH,
                                                             "english_status": "ready"})
            else:
                for issue in self.database.issues(task["id"]):
                    if not issue.get("english"):
                        self.database.save_issue(task["id"], {"fingerprint": issue["fingerprint"], "english_status": "failed",
                                                             "english_error": "当前已关闭问题解读，原始验证证据已保留。"})
        self.scheduler.start()

    def notify(self) -> None:
        self.wake.set()

    def _schedule(self) -> None:
        while not self.stopping.is_set():
            with self.lock:
                self.active = {task_id: thread for task_id, thread in self.active.items() if thread.is_alive()}
                queued = [task for task in reversed(self.database.tasks())
                          if task["status"] == "queued" and bool(task.get("demo", False)) == self.settings.demo]
                for task in queued[:max(0, self.settings.max_workers - len(self.active))]:
                    if self.stopping.is_set():
                        break
                    task_id = task["id"]
                    self.database.update(task_id, status="running", phase="开始验证", started_at=now())
                    thread = threading.Thread(target=self._run, args=(task_id,), daemon=True)
                    self.active[task_id] = thread
                    thread.start()
            self.wake.wait(0.5)
            self.wake.clear()

    @staticmethod
    def terminate(process: subprocess.Popen) -> None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            process.wait(timeout=3)
            return
        try:
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            pass
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        process.wait(timeout=3)

    def stop(self, task_id: str) -> dict:
        with self.lock:
            task = self.database.get(task_id)
            if task["status"] in TERMINAL or task["status"] == "cancelling":
                return task
            if task["status"] == "queued":
                task = self.database.update(task_id, status="cancelled", phase="已取消", finished_at=now())
                self.publish_reports(task_id)
                return task
            task = self.database.update(task_id, status="cancelling", phase="正在停止")
            process = self.processes.get(task_id)
            processes = [value for owner, value in self.translation_processes.values() if owner == task_id]
            if process:
                processes.append(process)
        for process in processes:
            threading.Thread(target=self.terminate, args=(process,), daemon=True).start()
        return task

    def shutdown(self) -> None:
        self.stopping.set()
        self.notify()
        self.scheduler.join(timeout=3)
        with self.lock:
            tasks = list(self.active)
            threads = list(self.active.values())
        for task_id in tasks:
            self.stop(task_id)
        with self.lock:
            translating = [process for _, process in self.translation_processes.values()]
        for process in translating:
            self.terminate(process)
        for thread in threads:
            thread.join(timeout=10)
        self.translation_pool.shutdown(wait=True, cancel_futures=True)

    def is_enriching(self, task_id: str) -> bool:
        with self.lock:
            return any(key.startswith(task_id + "_") and not future.done()
                       for key, future in self.translation_jobs.items())

    def generate_reports(self, task_id: str) -> None:
        with self.lock, self.report_lock:
            generate(self.settings.task_dir(task_id), self.database.get(task_id), self.database.issues(task_id))

    def publish_reports(self, task_id: str) -> None:
        with self.lock:
            try:
                task = self.database.get(task_id)
                if (task["status"] == "completed" and not task.get("demo")
                        and task_id in self.current_issues and not self.is_enriching(task_id)):
                    self.database.prune_issues(task_id, self.current_issues[task_id])
                self.generate_reports(task_id)
            except Exception:
                logging.exception("Failed to generate reports for task %s", task_id)
                try:
                    self.database.get(task_id)
                except KeyError:
                    return
                self.database.event(task_id, "log", {"line": "报告生成失败，验证结果已保留，请查看服务端日志。", "stream": "system"})
            else:
                self.database.event(task_id, "reports", {"available": True})

    def _cancelled(self, task_id: str) -> bool:
        return self.stopping.is_set() or self.database.get(task_id)["status"] in {"cancelling", "cancelled"}

    def _run(self, task_id: str) -> None:
        try:
            code = self._demo(task_id) if self.settings.demo else self._real(task_id)
            if self._cancelled(task_id):
                status, phase, error = "cancelled", "已取消", ""
            elif code != 0:
                status, phase, error = "failed", "验证失败", f"验证进程退出码 {code}，请查看运行日志。"
            else:
                status, phase, error = "completed", "验证完成", ""
                if self._cancelled(task_id):
                    status, phase = "cancelled", "已取消"
            with self.lock:
                if self.database.get(task_id)["status"] == "cancelling":
                    status, phase, error = "cancelled", "已取消", ""
                self.database.update(task_id, status=status, phase=phase, error=error, exit_code=code, finished_at=now())
        except Exception as exc:
            self.database.update(task_id, status="cancelled" if self._cancelled(task_id) else "failed",
                                 phase="任务中断", error=str(exc)[:1000], finished_at=now())
        finally:
            try:
                if not self.settings.demo:
                    self.refresh(task_id)
                self.publish_reports(task_id)
            finally:
                with self.lock:
                    self.processes.pop(task_id, None)
                self.notify()

    def build_command(self, task_id: str) -> list[str]:
        root = self.settings.task_dir(task_id)
        command = [sys.executable, "-u", str(self.settings.app_root / "main.py"),
                   str(root / "project"), "--all-bugs", "--one-phase"]
        if self.database.get(task_id).get("resume"):
            command.append("--resume")
        materials = sorted(path for path in (root / "materials").rglob("*") if path.is_file() and path.suffix.lower() in {".md", ".txt"})
        for index, path in enumerate(materials):
            if path.suffix.lower() == ".txt":
                staged = root / "pipeline_materials" / path.relative_to(root / "materials")
                staged = staged.with_name(staged.name + ".md")
                staged.parent.mkdir(parents=True, exist_ok=True)
                staged.write_text(decode_text(path.read_bytes()), encoding="utf-8")
                materials[index] = staged
        if materials:
            command.extend(["--domain-knowledge", *(str(path) for path in materials)])
        return command

    def _spawn(self, task_id: str, command: list[str], **kwargs) -> subprocess.Popen:
        with self.lock:
            if self._cancelled(task_id):
                raise RuntimeError("任务已取消")
            process = subprocess.Popen(command, cwd=self.settings.app_root, start_new_session=True, **kwargs)
            self.processes[task_id] = process
            return process

    def _real(self, task_id: str) -> int:
        root = self.settings.task_dir(task_id)
        watcher_stop = threading.Event()
        process = self._spawn(task_id, self.build_command(task_id), stdin=subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              text=True, encoding="utf-8", errors="replace", bufsize=1)

        def watch():
            while not watcher_stop.wait(self.settings.scan_interval):
                try:
                    self.refresh(task_id)
                except (OSError, ValueError):
                    continue

        watcher = threading.Thread(target=watch, daemon=True)
        watcher.start()
        completed = False
        try:
            with (root / "run.log").open("a", encoding="utf-8") as log, process.stdout:
                for line in process.stdout:
                    line = ANSI.sub("", line).rstrip("\r\n")
                    log.write(line + "\n")
                    log.flush()
                    self.database.event(task_id, "log", {"line": line[:16000]})
                    if line == "[Pipeline] Done.":
                        completed = True
                    stage = re.search(r"\[Pipeline\] Stage ([1-6])/6", line)
                    if stage:
                        number = int(stage.group(1))
                        self.database.update(task_id, stage=number, phase=STAGES[number])
            code = process.wait()
            if code == 0 and not completed:
                raise RuntimeError("进程退出但未完成验证流程，请检查模型配置和运行日志。")
            return code
        finally:
            watcher_stop.set()
            watcher.join(timeout=5)
            if process.poll() is None:
                self.terminate(process)
            self.refresh(task_id)

    def refresh(self, task_id: str) -> None:
        progress, issues = scan(self.settings.task_dir(task_id) / "project")
        with self.lock:
            self.current_issues[task_id] = {issue["fingerprint"] for issue in issues}
        current = self.database.get(task_id)
        changes = {key: value for key, value in progress.items() if current.get(key) != value}
        if changes:
            self.database.update(task_id, **changes)
        for issue in issues:
            if not self.settings.translate:
                issue.update(enrichment_status="failed", translation_error="当前已关闭中文解读，原始验证证据已保留。")
                issue.update(english_status="failed", english_error="当前已关闭问题解读，原始验证证据已保留。")
            self.database.save_issue(task_id, issue)
            if self.settings.translate and not self.settings.demo and not self._cancelled(task_id):
                self.queue_translation(task_id, issue["fingerprint"])
                saved = self.database.issue(f"{task_id}_{issue['fingerprint']}")[1]
                if saved.get("chinese") or saved.get("translation_error"):
                    self.queue_translation(task_id, issue["fingerprint"], language="en")

    def queue_translation(self, task_id: str, fingerprint: str, *, retry: bool = False, language: str = "zh") -> None:
        if language not in {"zh", "en"}:
            raise ServiceError("不支持的解读语言")
        issue_id = f"{task_id}_{fingerprint}"
        job_id = issue_id + ("_en" if language == "en" else "")
        field, error_field, status_field = ("english", "english_error", "english_status") if language == "en" else ("chinese", "translation_error", "enrichment_status")
        with self.lock:
            if self.stopping.is_set():
                return
            future = self.translation_jobs.get(job_id)
            if future is not None and not future.done():
                return
            _, issue = self.database.issue(issue_id)
            if not retry and (issue.get(field) or issue.get(error_field)):
                return
            self.database.save_issue(task_id, {"fingerprint": fingerprint, field: None, error_field: None, status_field: "enriching"})
            self.translation_jobs[job_id] = self.translation_pool.submit(self._translate_issue, task_id, fingerprint, retry=retry, language=language)

    def retry_translation(self, task_id: str, fingerprint: str, *, language: str = "zh") -> None:
        if language not in {"zh", "en"}:
            raise ServiceError("不支持的解读语言")
        if bool(self.database.get(task_id).get("demo", False)) != self.settings.demo:
            raise ServiceError("任务与当前服务的演示模式不一致，请切换到对应服务", 409)
        if not self.settings.translate:
            raise ServiceError("当前已关闭问题解读，请移除 --no-translate 后重试")
        if self.settings.demo:
            _, issue = self.database.issue(f"{task_id}_{fingerprint}")
            patch = {"fingerprint": fingerprint, "enrichment_status": "ready"}
            if language == "en":
                patch.update(english=DEMO_ENGLISH, english_error=None, english_status="ready")
            self.database.save_issue(task_id, patch)
            return
        self.queue_translation(task_id, fingerprint, retry=True, language=language)

    def _translate_issue(self, task_id: str, fingerprint: str, *, retry: bool = False, language: str = "zh") -> None:
        issue_id = f"{task_id}_{fingerprint}"
        job_id = issue_id + ("_en" if language == "en" else "")
        field, error_field, status_field = ("english", "english_error", "english_status") if language == "en" else ("chinese", "translation_error", "enrichment_status")
        root = self.settings.task_dir(task_id)
        process = None
        issue = None
        refresh_english = False

        def cancelled() -> bool:
            if retry:
                return self.stopping.is_set() or self.database.get(task_id)["status"] == "cancelling"
            return self._cancelled(task_id)

        try:
            with self.lock:
                if cancelled():
                    raise RuntimeError("任务已停止")
                _, issue = self.database.issue(issue_id)
            directory = root / "translation" / fingerprint
            if language == "en":
                directory = directory / "en"
            (directory / "trace").mkdir(parents=True, exist_ok=True)
            output = directory / "result.json"
            output.unlink(missing_ok=True)
            source = ""
            try:
                path = contained_file(root / "project", issue["source_file"])
                lines = decode_text(path.read_bytes()).splitlines()
                start = max(0, int(issue.get("start_line") or 1) - 8)
                end = max(start + 28, int(issue.get("end_line") or start) + 7)
                source = "\n".join(f"{number + 1}: {line}" for number, line in enumerate(lines[start:end], start))[:12000]
            except (OSError, ServiceError):
                pass
            request = {"finding": {"file": issue["source_file"], "function": issue["function_name"],
                                    "evidence": issue["raw"], "validation": issue.get("validation", {}), "source": source},
                       "language": language, "trace_dir": str(directory / "trace"), "output": str(output)}
            rules: list[dict] = []
            if language == "en":
                request["finding"]["chinese_interpretation"] = issue.get("chinese")
            else:
                rules = spec_trace.candidates(root, issue, decode_text)
                if rules:
                    request["finding"]["spec_candidates"] = spec_trace.prompt_candidates(rules)
                    offered = {item["id"] for item in request["finding"]["spec_candidates"]}
                    rules = [rule for rule in rules if rule["rule_id"] in offered]
            with self.lock:
                if cancelled():
                    raise RuntimeError("任务已停止")
                process = subprocess.Popen([sys.executable, "-m", "webapp.translate"], cwd=self.settings.app_root,
                                           start_new_session=True, stdin=subprocess.PIPE,
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
                self.translation_processes[job_id] = (task_id, process)
            process.communicate(json.dumps(request, ensure_ascii=False), timeout=self.settings.translation_timeout)
            translation = read_json(output)
            if process.returncode or not isinstance(translation, dict):
                raise ValueError("模型调用失败，原始验证证据已保留。")
            if language == "zh":
                corpus = spec_trace.evidence_corpus(issue["raw"], issue.get("validation", {}), source)
                translation["violated_specs"] = spec_trace.verify(translation.get("violated_specs"), rules, corpus)
                translation["trace_candidates"] = len(rules)
            with self.lock:
                if language == "en" and self.database.issue(issue_id)[1].get("chinese") != issue.get("chinese"):
                    refresh_english = True
                else:
                    patch = {"fingerprint": fingerprint, field: translation, error_field: None, status_field: "ready"}
                    if language == "zh":
                        patch.update(english=None, english_error=None, english_status="pending")
                        refresh_english = not self.settings.demo
                    self.database.save_issue(task_id, patch)
        except Exception as exc:
            message = "解读超时" if isinstance(exc, subprocess.TimeoutExpired) else "英文解读失败，原始验证证据已保留。" if language == "en" else "中文解读失败，原始验证证据已保留。"
            with self.lock:
                if language == "en" and issue and self.database.issue(issue_id)[1].get("chinese") != issue.get("chinese"):
                    refresh_english = True
                else:
                    self.database.save_issue(task_id, {"fingerprint": fingerprint, field: None,
                                                       error_field: message, status_field: "failed"})
                    refresh_english = language == "zh" and not self.settings.demo
        finally:
            try:
                if process is not None and process.poll() is None:
                    self.terminate(process)
                    process.communicate()
            finally:
                with self.lock:
                    self.translation_processes.pop(job_id, None)
                    self.translation_jobs.pop(job_id, None)
                    if refresh_english and not cancelled():
                        self.queue_translation(task_id, fingerprint, language="en")
                    self.publish_reports(task_id)

    def _demo(self, task_id: str) -> int:
        root = self.settings.task_dir(task_id)
        files = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
        for stage, phase in STAGES.items():
            if self._cancelled(task_id):
                return -15
            self.database.update(task_id, stage=stage, phase="演示：" + phase, total=1)
            line = f"[演示] Stage {stage}/6: {phase}"
            with (root / "run.log").open("a", encoding="utf-8") as log:
                log.write(line + "\n")
            self.database.event(task_id, "log", {"line": line})
            self.stopping.wait(0.25)
        issue = {"fingerprint": "demo", "source_file": files[0], "function_name": "演示函数",
                 "start_line": 1, "end_line": 1, "confirmation_status": "pending", "validation": {},
                 "raw": {"spec_claim": "演示：输入有效时返回结果", "actual_behavior": "演示：边界输入返回空值",
                         "code_evidence": "演示数据，不是验证证据", "trigger_condition": "演示边界条件"},
                 "chinese": {"description": "演示问题：用于检查实时进度和源码跳转，不代表真实缺陷。",
                             "counterexample": "演示模式未执行代码，无法给出真实反例。", "suggestion": "使用真实验证模式获取工程结论。",
                             "severity": "中", "confidence": 86},
                 "english": DEMO_ENGLISH, "english_status": "ready"}
        rules = spec_trace.candidates(root, issue, decode_text)
        issue["chinese"].update(trace_candidates=len(rules), violated_specs=[
            {**rule, "evidence_quote": "演示边界条件", "reason": "演示：展示问题与规约条款的追溯，不代表真实违反。"}
            for rule in rules[:1]])
        issue["english"] = {**DEMO_ENGLISH, "spec_reasons": {
            rule["rule_id"]: "Demo: shows how a finding traces to a clause; not a real violation." for rule in rules[:1]}}
        self.database.save_issue(task_id, issue)
        self.database.update(task_id, verified=1, specs=1, source_file=files[0], function_name="演示函数")
        return 0
