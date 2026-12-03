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
            task.update(changes, updated_at=now())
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
            previous = connection.execute(
                "SELECT payload FROM issues WHERE task_id=? AND fingerprint=?",
                (task_id, issue["fingerprint"]),
            ).fetchone()
            if previous and json.loads(previous["payload"]) == issue:
                return False
            connection.execute("INSERT OR REPLACE INTO issues VALUES (?, ?, ?)", (
                task_id, issue["fingerprint"], json.dumps(issue, ensure_ascii=False)
            ))
        self.event(task_id, "issue", issue)
        return True

    def delete(self, task_id: str) -> None:
        with self.connect() as connection:
            for table in ("issues", "events"):
                connection.execute(f"DELETE FROM {table} WHERE task_id=?", (task_id,))
            connection.execute("DELETE FROM tasks WHERE id=?", (task_id,))
