"use strict";

const byId = (id) => document.getElementById(id);
const statuses = { queued: "排队中", running: "验证中", cancelling: "停止中", completed: "已完成", failed: "失败", cancelled: "已取消" };
const confirmations = { pending: "等待动态验证", confirmed: "动态验证已确认", not_confirmed: "动态验证未确认", error: "动态验证出错" };
const terminal = new Set(["completed", "failed", "cancelled"]);
const ignored = new Set([".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__", "fm_agent", ".codegraph"]);
const stages = ["阶段计划", "领域上下文", "函数提取", "验证范围", "调用层次", "规约与验证"];
let config;
let selected = null;
let task = null;
let stream = null;
let selectionVersion = 0;
let sourceVersion = 0;
let taskListVersion = 0;
let sourcePath = "";
let projectFiles = [];
let logLines = [];
let noticeTimer;

function notify(message) {
  clearTimeout(noticeTimer);
  byId("message").textContent = message;
  byId("message").hidden = false;
  noticeTimer = setTimeout(() => { byId("message").hidden = true; }, 7000);
}

async function request(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "X-FM-Web-Token": config?.token || "", ...options.headers } });
  const payload = await response.json();
  if (!response.ok) throw new Error(payload.error || "请求失败");
  return payload;
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

async function loadTasks() {
  const version = ++taskListVersion;
  const payload = await request("/api/tasks");
  if (version !== taskListVersion) return;
  const nodes = payload.tasks.map((item) => {
    const button = element("button", `task-item${item.id === selected ? " selected" : ""}`);
    button.append(element("strong", "", item.name), element("span", `task-state state-${item.status}`, statuses[item.status]), element("small", "", new Date(item.created_at).toLocaleString("zh-CN")));
    button.addEventListener("click", () => selectTask(item.id).catch(showError));
    return button;
  });
  byId("tasks").replaceChildren(...(nodes.length ? nodes : [element("p", "muted", "暂无任务，点击新建开始验证。") ]));
}

function showError(error) { notify(error.message); }

function renderTask() {
  if (!task) return;
  byId("empty").hidden = true;
  byId("detail").hidden = false;
  byId("task-name").textContent = task.name;
  byId("task-created").textContent = `${task.demo ? "演示任务 · " : ""}创建于 ${new Date(task.created_at).toLocaleString("zh-CN")}`;
  byId("task-status").textContent = statuses[task.status];
  byId("task-status").className = `badge state-${task.status}`;
  byId("phase").textContent = task.phase;
  byId("counts").textContent = `规约 ${task.specs}/${task.total} · 验证 ${task.verified}/${task.total} · 错误 ${task.errors}`;
  byId("progress").value = task.stage;
  byId("stages").replaceChildren(...stages.map((label, index) => element("span", index + 1 <= task.stage ? "reached" : "", `${index + 1}. ${label}`)));
  byId("current-function").textContent = task.source_file ? `当前函数：${task.source_file} · ${task.function_name}` : "等待生成验证范围";
  byId("task-error").textContent = task.error;
  byId("stop").hidden = terminal.has(task.status);
  byId("stop").disabled = task.status === "cancelling";
  byId("resume").hidden = !["failed", "cancelled"].includes(task.status);
  byId("delete").hidden = !terminal.has(task.status);
  for (const kind of ["html", "md", "json", "original"]) {
    const link = byId(`report-${kind}`);
    link.href = `/api/tasks/${selected}/report?kind=${kind}`;
    link.hidden = !terminal.has(task.status) || (kind === "original" && !task.original_report);
  }
}

function renderFiles() {
  const filter = byId("file-filter").value.toLowerCase();
  const files = (task?.files || []).filter((path) => path.toLowerCase().includes(filter));
  byId("files").replaceChildren(...files.map((path) => {
    const button = element("button", path === sourcePath ? "file selected" : "file", path);
    button.title = path;
    button.addEventListener("click", () => openSource(path).catch(showError));
    return button;
  }));
}

async function openSource(path, start = null, end = null) {
  const version = ++sourceVersion;
  const taskId = selected;
  const payload = await request(`/api/tasks/${taskId}/source?path=${encodeURIComponent(path)}`);
  if (version !== sourceVersion || taskId !== selected) return;
  sourcePath = path;
  byId("source-name").textContent = path;
  byId("source-location").textContent = start ? `L${start}${end && end !== start ? `–L${end}` : ""}` : "";
  const lines = payload.content.split("\n").map((line, index) => {
    const number = index + 1;
    const row = element("span", "source-line" + (start && number >= start && number <= (end || start) ? " highlighted" : ""));
    row.dataset.line = String(number);
    row.append(element("span", "line-number", number), document.createTextNode(line || " "));
    return row;
  });
  byId("source").replaceChildren(...lines);
  renderFiles();
  if (start) byId("source").querySelector(`[data-line="${start}"]`)?.scrollIntoView({ block: "center", behavior: "smooth" });
}

function renderIssues() {
  const issues = task?.issues || [];
  byId("issue-count").textContent = issues.length;
  byId("issues").replaceChildren(...issues.map((issue, index) => {
    const card = element("article", "issue");
    card.append(element("h3", "", `${index + 1}. ${issue.function_name}`));
    const location = element("button", "location", `${issue.source_file}:${issue.start_line || "?"}`);
    location.addEventListener("click", () => openSource(issue.source_file, issue.start_line, issue.end_line).catch(showError));
    card.append(location, element("div", `confirmation confirmation-${issue.confirmation_status}`, confirmations[issue.confirmation_status] || "未知"));
    const chinese = issue.chinese || {};
    for (const [label, text] of [["问题描述", chinese.description], ["反例（静态推理）", chinese.counterexample], ["修改建议", chinese.suggestion]]) {
      card.append(element("h4", "", label), element("p", "", text || "中文解读尚未生成，请查看原始证据。"));
    }
    if (issue.translation_error) card.append(element("p", "error-text", issue.translation_error));
    const evidence = element("details");
    evidence.append(element("summary", "", "原始验证证据"));
    for (const [key, label] of Object.entries({ spec_claim: "规约要求", actual_behavior: "实际行为", code_evidence: "代码证据", trigger_condition: "触发条件" })) {
      evidence.append(element("h4", "", label), element("pre", "evidence", String(issue.raw[key] || "—")));
    }
    const validation = element("details");
    validation.append(element("summary", "", "原始动态验证结果"), element("pre", "evidence", JSON.stringify(issue.validation || {}, null, 2)));
    card.append(evidence, validation);
    return card;
  }));
  if (!issues.length) byId("issues").append(element("p", "empty-issues", terminal.has(task.status) ? "当前没有问题候选，请结合任务状态与验证错误数判断结果。" : "验证过程中发现的问题将在这里实时出现。"));
}

async function refreshDetail() {
  const taskId = selected;
  if (!taskId) return;
  const payload = await request(`/api/tasks/${taskId}`);
  if (taskId !== selected) return;
  task = payload;
  renderTask();
  renderIssues();
  renderFiles();
}

async function selectTask(taskId) {
  const version = ++selectionVersion;
  stream?.close();
  selected = taskId;
  sourceVersion++;
  sourcePath = "";
  logLines = [];
  byId("source").replaceChildren();
  byId("source-name").textContent = "选择文件或点击问题位置";
  byId("source-location").textContent = "";
  byId("logs").textContent = "";
  const payload = await request(`/api/tasks/${taskId}`);
  if (version !== selectionVersion) return;
  task = payload;
  renderTask();
  renderIssues();
  renderFiles();
  loadTasks().catch(showError);
  const events = new EventSource(`/api/tasks/${taskId}/events`);
  stream = events;
  events.addEventListener("task", (event) => {
    if (selected !== taskId) return;
    task = { ...task, ...JSON.parse(event.data) };
    renderTask();
  });
  events.addEventListener("issue", (event) => {
    if (selected !== taskId) return;
    const issue = JSON.parse(event.data);
    const existing = task.issues.findIndex((item) => item.fingerprint === issue.fingerprint);
    if (existing < 0) task.issues.push(issue); else task.issues[existing] = issue;
    renderIssues();
  });
  events.addEventListener("log", (event) => {
    if (selected !== taskId) return;
    logLines.push(JSON.parse(event.data).line);
    if (logLines.length > 800) logLines = logLines.slice(-800);
    byId("logs").textContent = logLines.join("\n");
    byId("logs").scrollTop = byId("logs").scrollHeight;
  });
  events.addEventListener("reports", () => { if (selected === taskId) refreshDetail().catch(showError); });
  events.addEventListener("done", () => {
    events.close();
    if (selected === taskId) refreshDetail().catch(showError);
    loadTasks().catch(showError);
  });
}

function summarizeUpload() {
  const size = projectFiles.reduce((total, file) => total + file.size, 0);
  byId("upload-summary").textContent = projectFiles.length ? `${projectFiles.length} 个文件 · ${(size / 1024 / 1024).toFixed(2)} MB` : "请选择工程目录或 ZIP 文件";
}

byId("folder").addEventListener("change", () => {
  byId("archive").value = "";
  projectFiles = Array.from(byId("folder").files).filter((file) => !file.webkitRelativePath.split("/").slice(1).some((part) => ignored.has(part) || part.endsWith(".fm_agent_runs")));
  summarizeUpload();
});
byId("archive").addEventListener("change", () => {
  byId("folder").value = "";
  projectFiles = [];
  byId("upload-summary").textContent = byId("archive").files[0]?.name || "请选择工程目录或 ZIP 文件";
});
byId("file-filter").addEventListener("input", renderFiles);
for (const id of ["new-task", "empty-new"]) byId(id).addEventListener("click", () => byId("create-dialog").showModal());
byId("close-dialog").addEventListener("click", () => byId("create-dialog").close());
byId("refresh").addEventListener("click", () => loadTasks().catch(showError));

byId("create-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!config) return;
  const archive = byId("archive").files[0];
  const materials = Array.from(byId("materials").files);
  if (!archive && !projectFiles.length) { notify("请先选择工程目录或 ZIP 文件"); return; }
  if (projectFiles.length > config.max_files) { notify("文件数量超过服务端限制"); return; }
  const total = [...projectFiles, ...materials, ...(archive ? [archive] : [])].reduce((size, file) => size + file.size, 0);
  if (total > config.max_upload_bytes) { notify("上传总大小超过服务端限制"); return; }
  byId("submit-task").disabled = true;
  byId("submit-task").textContent = "正在上传…";
  try {
    const form = new FormData();
    form.append("name", byId("name").value);
    if (archive) form.append("archive", archive);
    for (const file of projectFiles) form.append("source_files", file, file.webkitRelativePath.split("/").slice(1).join("/"));
    for (const file of materials) form.append("materials", file);
    const created = await request("/api/tasks", { method: "POST", body: form });
    byId("create-dialog").close();
    byId("create-form").reset();
    projectFiles = [];
    summarizeUpload();
    await selectTask(created.id);
  } catch (error) { showError(error); }
  finally { byId("submit-task").disabled = false; byId("submit-task").textContent = "上传并开始验证"; }
});

for (const action of ["stop", "resume", "rerun", "delete"]) {
  byId(action).addEventListener("click", async () => {
    const taskId = selected;
    if (!taskId) return;
    if (action === "delete" && !confirm("删除此任务的源码副本、日志和报告？此操作不可恢复。")) return;
    byId(action).disabled = true;
    try {
      const result = await request(`/api/tasks/${taskId}${action === "delete" ? "" : `/${action}`}`, { method: action === "delete" ? "DELETE" : "POST" });
      if (action === "delete" && selected === taskId) {
        stream?.close(); selected = null; task = null; selectionVersion++; sourceVersion++;
        byId("detail").hidden = true; byId("empty").hidden = false;
      } else if (selected === taskId) await selectTask(action === "rerun" ? result.id : taskId);
      await loadTasks();
    } catch (error) { showError(error); }
    finally { byId(action).disabled = false; }
  });
}

async function start() {
  config = await request("/api/config");
  byId("mode").textContent = config.demo ? "演示模式 · 不执行真实验证" : "本地运行";
  byId("upload-limits").textContent = `上限 ${config.max_files} 个文件、${config.max_upload_bytes / 1024 / 1024} MB；目录上传会跳过依赖、版本库和运行产物。`;
  await loadTasks();
  setInterval(() => loadTasks().catch(() => {}), 3000);
}
start().catch(showError);
