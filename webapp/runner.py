from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import sys
import threading
from pathlib import Path

from .artifacts import read_json, scan
from .config import Settings
from .database import Database, TERMINAL, now
from .reports import generate


STAGES = {1: "生成验证阶段计划", 2: "生成领域上下文", 3: "提取源码函数", 4: "收集待验证文件", 5: "生成调用层次", 6: "生成规约并验证"}
ANSI = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")


class TaskManager:
    def __init__(self, settings: Settings, database: Database):
        self.settings = settings
        self.database = database
        self.lock = threading.RLock()
        self.active: dict[str, threading.Thread] = {}
        self.processes: dict[str, subprocess.Popen] = {}
        self.stopping = threading.Event()
        self.wake = threading.Event()
        self.scheduler = threading.Thread(target=self._schedule, name="web-task-scheduler", daemon=True)

    def start(self) -> None:
        self.settings.tasks_dir.mkdir(parents=True, exist_ok=True)
        for task in self.database.tasks():
            if task["status"] in {"running", "cancelling"}:
                self.database.update(task["id"], status="failed", phase="服务重启，任务中断", finished_at=now(), error="可点击继续验证以保留已有结果。")
        self.scheduler.start()

    def notify(self) -> None:
        self.wake.set()

    def _schedule(self) -> None:
        while not self.stopping.is_set():
            with self.lock:
                self.active = {task_id: thread for task_id, thread in self.active.items() if thread.is_alive()}
                queued = [task for task in reversed(self.database.tasks()) if task["status"] == "queued"]
                for task in queued[:max(0, self.settings.max_workers - len(self.active))]:
                    if self.stopping.is_set():
                        break
                    task_id = task["id"]
                    self.database.update(task_id, status="running", phase="开始验证")
                    thread = threading.Thread(target=self._run, args=(task_id,), daemon=True)
                    self.active[task_id] = thread
                    thread.start()
            self.wake.wait(0.5)
            self.wake.clear()

    @staticmethod
    def terminate(process: subprocess.Popen) -> None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=3)
        except ProcessLookupError:
            pass

    def stop(self, task_id: str) -> dict:
        with self.lock:
            task = self.database.get(task_id)
            if task["status"] in TERMINAL or task["status"] == "cancelling":
                return task
            if task["status"] == "queued":
                task = self.database.update(task_id, status="cancelled", phase="已取消", finished_at=now())
                generate(self.settings.task_dir(task_id), task, self.database.issues(task_id))
                self.database.event(task_id, "reports", {"available": True})
                return task
            task = self.database.update(task_id, status="cancelling", phase="正在停止")
            process = self.processes.get(task_id)
        if process:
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
        for thread in threads:
            thread.join(timeout=10)

    def _cancelled(self, task_id: str) -> bool:
        return self.stopping.is_set() or self.database.get(task_id)["status"] == "cancelling"

    def _run(self, task_id: str) -> None:
        try:
            code = self._demo(task_id) if self.settings.demo else self._real(task_id)
            if self._cancelled(task_id):
                status, phase, error = "cancelled", "已取消", ""
            elif code != 0:
                status, phase, error = "failed", "验证失败", f"验证进程退出码 {code}，请查看运行日志。"
            else:
                if self.settings.translate and not self.settings.demo:
                    self._translate(task_id)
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
                generate(self.settings.task_dir(task_id), self.database.get(task_id), self.database.issues(task_id))
                self.database.event(task_id, "reports", {"available": True})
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
        materials = sorted((root / "materials").iterdir())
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
        current = self.database.get(task_id)
        changes = {key: value for key, value in progress.items() if current.get(key) != value}
        if changes:
            self.database.update(task_id, **changes)
        previous = {issue["fingerprint"]: issue for issue in self.database.issues(task_id)}
        for issue in issues:
            existing = previous.get(issue["fingerprint"], {})
            self.database.save_issue(task_id, {**existing, **issue})

    def _translate(self, task_id: str) -> None:
        root = self.settings.task_dir(task_id)
        issues = self.database.issues(task_id)
        if not issues:
            return
        (root / "translation" / "trace").mkdir(parents=True, exist_ok=True)
        self.database.update(task_id, phase="生成中文解读")
        for issue in issues:
            if self._cancelled(task_id):
                break
            if issue.get("chinese"):
                continue
            output = root / "translation.json"
            output.unlink(missing_ok=True)
            request = {"finding": {"evidence": issue["raw"], "validation": issue["validation"]},
                       "trace_dir": str(root / "translation" / "trace"), "output": str(output)}
            process = self._spawn(task_id, [sys.executable, "-m", "webapp.translate"], stdin=subprocess.PIPE,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, text=True)
            try:
                process.communicate(json.dumps(request, ensure_ascii=False), timeout=self.settings.translation_timeout)
                translation = read_json(output)
                if process.returncode or not isinstance(translation, dict):
                    raise ValueError("模型调用失败，原始验证证据已保留。")
                issue["chinese"] = translation
                issue.pop("translation_error", None)
            except (subprocess.TimeoutExpired, ValueError) as exc:
                self.terminate(process)
                issue["translation_error"] = "解读超时" if isinstance(exc, subprocess.TimeoutExpired) else str(exc)
            self.database.save_issue(task_id, issue)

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
                             "counterexample": "演示模式未执行代码，无法给出真实反例。", "suggestion": "使用真实验证模式获取工程结论。"}}
        self.database.save_issue(task_id, issue)
        self.database.update(task_id, verified=1, specs=1, source_file=files[0], function_name="演示函数")
        return 0
