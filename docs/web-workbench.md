# Local Web Workbench

English | [中文](web-workbench_zh.md)

Upload projects, manage verification tasks, follow live progress, navigate source code, and export Chinese reports in your browser.
Use the `English` / `中文` button in the top-right corner to switch the interface and finding descriptions, counterexamples, and suggested fixes. Your choice is saved in the browser. Interpretations are cached per language, so switching does not rerun verification or repeat completed model calls. Source code, original evidence, logs, and downloadable Chinese reports retain their original content.

## Start

Install the project dependencies and your model backend, configure `fm-agent.toml` / `.env`, then run:

```bash
./start-web.sh
```

Open <http://127.0.0.1:8080>. Press Ctrl+C to stop. To preview the interface without model calls, run `./start-web.sh --demo`.

| Option | Purpose |
| --- | --- |
| `--port 8090` | Set the port; default: 8080 |
| `--workers 2` | Concurrent project tasks; default: 5 |
| `--data-dir /path/to/data` | Set the task data directory |
| `--no-translate` | Disable additional finding interpretation calls in both languages |

## Use

1. Click **新建验证任务** (New verification task), select a project directory, and choose files. Exclude `.git`, dependency directories, and previous verification outputs.
2. Optionally upload domain specifications and design intent as `.md` / `.txt` files, then submit.
3. Follow progress, findings, and logs. Click a finding to locate its source. Full-text search, Ctrl+click definition navigation, issue bookmarks, and severity filters are available.
4. Click **查看报告** (View report) to preview Chinese HTML, download Markdown / JSON, or view the original tool's HTML report.

The workbench uses the existing model configuration and verification pipeline. MISMATCH findings are static reasoning candidates; original evidence retains separate dynamic validation results. Chinese interpretation and its English translation make additional model calls without changing verification conclusions, severity, or confidence between languages. Existing tasks receive missing English translations in the background when the service starts. Failed translations can be retried in the currently selected language.

## Tasks and Data

- Stopping preserves results. Failed or cancelled tasks can resume; rerunning creates a new task and keeps the original.
- Deleting a task removes its source copy, materials, logs, and reports after confirmation.
- Data is stored in `webapp_data/` by default. Override it with `--data-dir` or `FM_WEB_DATA_DIR`. Do not share one data directory between service instances.
- Default per-task limits: 200 files and 10 MB of source; 20 files and 5 MB for each material category.
- The service listens locally by default and has no login. Verification agents may execute project code, so only accept trusted projects. Use `--host 0.0.0.0` to share on a trusted LAN.
- When using a reverse proxy, disable response buffering for SSE event endpoints.
