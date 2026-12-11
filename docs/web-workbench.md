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
2. Optionally upload domain specifications (`.md` / `.txt`) and design intent (`.md` / `.txt` / `.docx`), then submit. DOCX requirement documents are organized and reviewed first; see below.
3. Follow progress, findings, and logs. Click a finding to locate its source. Full-text search, Ctrl+click definition navigation, issue bookmarks, and severity filters are available.
4. Click **查看报告** (View report) to preview Chinese HTML, download Markdown / JSON, or view the original tool's HTML report.

The workbench uses the existing model configuration and verification pipeline. MISMATCH findings are static reasoning candidates; original evidence retains separate dynamic validation results. Chinese interpretation and its English translation make additional model calls without changing verification conclusions, severity, or confidence between languages. Existing tasks receive missing English translations in the background when the service starts. Failed translations can be retried in the currently selected language.

### Requirement and domain preprocessing

Design intent can be uploaded as Markdown / TXT or as DOCX requirement documents. Domain specifications are used as uploaded unless "Organize domain specifications with the model" is selected. When preprocessing is needed, the task runs these steps and code analysis does not start before confirmation:

1. **Requirement preprocessing**: Word text and tables (including heading levels) are extracted. Long documents are split into segments, organized by the model, and merged.
2. **Domain specification review**: Selected Markdown / TXT domain material is categorized the same way.
3. **Human review**: Results appear in 11 fixed categories: functional behavior, preconditions and scope, state machine and lifecycle, data bounds, error handling, safety invariants, interfaces, timing, concurrency, resources and persistence, and open questions. Each category can be previewed or edited as Markdown, and you can add source files and regenerate.

On confirmation, each rule receives a category-scoped ID: `Spec-Func-001`, `Spec-State-002`, and so on for design intent, and `Spec-Domain-Func-001` and so on for domain specifications. IDs are renumbered after edits; requirement numbers in the text are kept. Open questions are not numbered and are not offered for tracing. The confirmed results are saved as `需求文档整理-设计意图.md` and `领域规约-结构化.md`, passed to the analysis pipeline, and shown by category in the project tree. The original DOCX and domain files are not passed to the pipeline.

After a task ends, **Adjust design intent** creates a new task with the current design intent awaiting review, so you can edit and confirm it before analyzing again. The original task is kept. Preprocessing uses the same model configuration as analysis; demo mode categorizes by keywords without calling a model.

### Specification tracing

The Chinese interpretation also links each finding to the specification clauses it violates. Candidate clauses are:

- Uploaded design intent and domain specifications: list items in Markdown and non-empty lines in TXT. Items that already start with a `【ID】` prefix keep that ID; the rest receive per-file `Spec-Intent-…` / `Spec-Domain-…` IDs. Uploaded files are never rewritten.
- The generated precondition and postcondition of the function: `Spec-Code-…-Pre` / `-Post`.

The model may cite only the offered IDs, and each citation must include a verbatim quote from the original evidence or the source code. Citations with an unknown ID or a quote that does not match are discarded, so weak evidence produces "none located" rather than a guess. Expand "Violated specifications" on a finding card and click an ID to open the clause in its material or at the function; the Chinese reports include the same trace. Interpretations generated before specification tracing was enabled need "Reinterpret" to add a trace.

## Tasks and Data

- Stopping preserves results. Failed or cancelled tasks can resume; rerunning creates a new task and keeps the original.
- Deleting a task removes its source copy, materials, logs, and reports after confirmation.
- Data is stored in `webapp_data/` by default. Override it with `--data-dir` or `FM_WEB_DATA_DIR`. Do not share one data directory between service instances.
- Default per-task limits: 200 files and 10 MB of source; 20 files and 5 MB for each material category; 10 files and 20 MB for DOCX requirement documents.
- The service listens locally by default and has no login. Verification agents may execute project code, so only accept trusted projects. Use `--host 0.0.0.0` to share on a trusted LAN.
- When using a reverse proxy, disable response buffering for SSE event endpoints.
