from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path


TERMINAL = {"completed", "failed", "cancelled"}


def now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


class Database:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)
        with self.connect() as connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.executescript("""
                CREATE TABLE IF NOT EXISTS tasks (
                    id TEXT PRIMARY KEY, payload TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS issues (
                    task_id TEXT NOT NULL, fingerprint TEXT NOT NULL,
                    payload TEXT NOT NULL, PRIMARY KEY (task_id, fingerprint)
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, task_id TEXT NOT NULL,
                    kind TEXT NOT NULL, payload TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS task_events ON events(task_id, id);
            """)

    @contextmanager
    def connect(self):
        connection = sqlite3.connect(self.path, timeout=30)
        connection.row_factory = sqlite3.Row
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def create(self, task: dict) -> dict:
        with self.connect() as connection:
            connection.execute("INSERT INTO tasks VALUES (?, ?)", (
                task["id"], json.dumps(task, ensure_ascii=False)
            ))
        return task

    def get(self, task_id: str) -> dict:
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM tasks WHERE id=?", (task_id,)).fetchone()
        if row is None:
            raise KeyError("任务不存在")
        return json.loads(row["payload"])

    def tasks(self) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute("SELECT payload FROM tasks ORDER BY rowid DESC").fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def update(self, task_id: str, **changes) -> dict:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT payload FROM tasks WHERE id=?", (task_id,)).fetchone()
            if row is None:
                raise KeyError("任务不存在")
            task = json.loads(row["payload"])
            task.update(changes, updated_at=now(), revision=int(task.get("revision", 0)) + 1)
            connection.execute("UPDATE tasks SET payload=? WHERE id=?", (
                json.dumps(task, ensure_ascii=False), task_id
            ))
            connection.execute("INSERT INTO events(task_id, kind, payload) VALUES (?, 'task', ?)", (
                task_id, json.dumps(task, ensure_ascii=False)
            ))
        return task

    def event(self, task_id: str, kind: str, payload: dict) -> None:
        with self.connect() as connection:
            connection.execute("INSERT INTO events(task_id, kind, payload) VALUES (?, ?, ?)", (
                task_id, kind, json.dumps(payload, ensure_ascii=False)
            ))

    def events(self, task_id: str, after: int) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute(
                "SELECT id, kind, payload FROM events WHERE task_id=? AND id>? ORDER BY id LIMIT 200",
                (task_id, after),
            ).fetchall()
        return [{"id": row["id"], "kind": row["kind"], "data": json.loads(row["payload"])} for row in rows]

    def issues(self, task_id: str) -> list[dict]:
        with self.connect() as connection:
            rows = connection.execute("SELECT payload FROM issues WHERE task_id=? ORDER BY rowid", (task_id,)).fetchall()
        return [json.loads(row["payload"]) for row in rows]

    def save_issue(self, task_id: str, issue: dict) -> bool:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            previous = connection.execute(
                "SELECT payload FROM issues WHERE task_id=? AND fingerprint=?",
                (task_id, issue["fingerprint"]),
            ).fetchone()
            if previous:
                saved = json.loads(previous["payload"])
                issue = {**saved, **issue, "is_marked": bool(saved.get("is_marked")),
                         "revision": int(saved.get("revision", 0))}
                if saved == issue:
                    return False
                issue["revision"] += 1
            else:
                issue = {**issue, "revision": 1}
            connection.execute("INSERT OR REPLACE INTO issues VALUES (?, ?, ?)", (
                task_id, issue["fingerprint"], json.dumps(issue, ensure_ascii=False)
            ))
            connection.execute("INSERT INTO events(task_id, kind, payload) VALUES (?, ?, ?)", (
                task_id, "issue.created" if previous is None else "issue.updated", json.dumps(issue, ensure_ascii=False)
            ))
        return True

    def issue(self, issue_id: str) -> tuple[str, dict]:
        task_id, separator, fingerprint = issue_id.partition("_")
        if not separator:
            raise KeyError("问题不存在")
        with self.connect() as connection:
            row = connection.execute("SELECT payload FROM issues WHERE task_id=? AND fingerprint=?", (task_id, fingerprint)).fetchone()
        if row is None:
            raise KeyError("问题不存在")
        return task_id, json.loads(row["payload"])

    def mark_issue(self, issue_id: str) -> tuple[str, dict]:
        task_id, _, fingerprint = issue_id.partition("_")
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute("SELECT payload FROM issues WHERE task_id=? AND fingerprint=?", (task_id, fingerprint)).fetchone()
            if row is None:
                raise KeyError("问题不存在")
            issue = json.loads(row["payload"])
            issue["is_marked"] = not issue.get("is_marked", False)
            issue["revision"] = int(issue.get("revision", 0)) + 1
            connection.execute("UPDATE issues SET payload=? WHERE task_id=? AND fingerprint=?", (
                json.dumps(issue, ensure_ascii=False), task_id, fingerprint
            ))
            connection.execute("INSERT INTO events(task_id, kind, payload) VALUES (?, 'issue.updated', ?)", (
                task_id, json.dumps(issue, ensure_ascii=False)
            ))
        return task_id, issue

    def prune_issues(self, task_id: str, fingerprints: set[str]) -> None:
        with self.connect() as connection:
            connection.execute("BEGIN IMMEDIATE")
            rows = connection.execute("SELECT fingerprint FROM issues WHERE task_id=?", (task_id,)).fetchall()
            for row in rows:
                fingerprint = row["fingerprint"]
                if fingerprint in fingerprints:
                    continue
                connection.execute("DELETE FROM issues WHERE task_id=? AND fingerprint=?", (task_id, fingerprint))
                connection.execute("INSERT INTO events(task_id, kind, payload) VALUES (?, 'issue.deleted', ?)", (
                    task_id, json.dumps({"task_id": task_id, "id": f"{task_id}_{fingerprint}"})
                ))

    def last_event_id(self, task_id: str) -> int:
        with self.connect() as connection:
            row = connection.execute("SELECT COALESCE(MAX(id), 0) AS last_id FROM events WHERE task_id=?", (task_id,)).fetchone()
        return row["last_id"]

    def delete(self, task_id: str) -> None:
        with self.connect() as connection:
            for table in ("issues", "events"):
                connection.execute(f"DELETE FROM {table} WHERE task_id=?", (task_id,))
            connection.execute("DELETE FROM tasks WHERE id=?", (task_id,))
