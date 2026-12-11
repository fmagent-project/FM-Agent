from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path


@dataclass(frozen=True)
class Settings:
    app_root: Path = field(default_factory=lambda: Path(__file__).resolve().parent.parent)
    data_dir: Path = field(default_factory=lambda: Path(os.environ.get(
        "FM_WEB_DATA_DIR", str(Path(__file__).resolve().parent.parent / "webapp_data")
    )).expanduser().resolve())
    max_workers: int = 5
    max_files: int = 200
    max_upload_bytes: int = 10 * 1024 * 1024
    max_material_files: int = 20
    max_material_bytes: int = 5 * 1024 * 1024
    max_requirement_files: int = 10
    max_requirement_bytes: int = 20 * 1024 * 1024
    preprocess_timeout: int = 600
    demo: bool = False
    translate: bool = True
    translation_timeout: int = 120
    scan_interval: float = 0.75

    @property
    def tasks_dir(self) -> Path:
        return self.data_dir / "tasks"

    def task_dir(self, task_id: str) -> Path:
        return self.tasks_dir / task_id
