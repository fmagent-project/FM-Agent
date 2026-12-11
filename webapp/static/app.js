"use strict";

const $ = (selector, root = document) => root.querySelector(selector);
const $$ = (selector, root = document) => [...root.querySelectorAll(selector)];

const state = {
  config: null,
  tasks: [],
  selectedTask: null,
  treeFiles: [],
  materialFiles: [],
  logs: [],
  eventSource: null,
  selectedSource: null,
  sourceHistory: [],
  currentDocument: null,
  selectedIssue: null,
  uploadFiles: [],
  archiveFile: null,
  selectedUploadPaths: new Set(),
  projectName: "",
  domainFiles: [],
  intentFiles: [],
  materialCategoryPayload: null,
  contentSearch: null,
  contentSearchTimer: null,
  contentSearchRequest: 0,
  durationTimer: null,
  panelResize: null,
  selectionRequest: 0,
  documentRequest: 0,
  taskListRequest: 0,
  removedIssues: new Set(),
  serviceStatus: "connecting",
  uploadPercent: null,
  creatingTask: false,
  requirementReview: null,
  requirementCategories: [],
  selectedRequirementCategory: null,
  requirementViewMode: "preview",
  requirementPreviewRequest: 0,
  newRequirementFiles: [],
};

const STATUS = {
  queued: "排队中", running: "验证中", cancelling: "停止中",
  completed: "验证完成", failed: "失败", cancelled: "已取消",
  preprocessing: "需求预处理中", awaiting_confirmation: "待确认设计意图", preprocess_failed: "预处理失败",
  domain_preprocessing: "领域规约整理中", awaiting_domain_confirmation: "待确认领域规约",
  domain_preprocess_failed: "领域规约整理失败",
};

const DOMAIN_STATUSES = new Set(["domain_preprocessing", "awaiting_domain_confirmation", "domain_preprocess_failed"]);
const REQUIREMENT_STATUSES = new Set(["preprocessing", "awaiting_confirmation", "preprocess_failed", ...DOMAIN_STATUSES]);
const isReviewMode = task => REQUIREMENT_STATUSES.has(task?.status);
const isDomainReview = () => DOMAIN_STATUSES.has(state.selectedTask?.status);
const reviewRoute = () => isDomainReview() ? "domain" : "requirements";
const isDocx = file => file.name.toLowerCase().endsWith(".docx");

const PHASE_STAGE = {
  "生成验证阶段计划": 1,
  "生成领域上下文": 2,
  "提取源码函数": 3,
  "收集待验证文件": 4,
  "生成调用层次": 5,
  "生成规约并验证": 6,
  "静态推理验证": 6,
};

async function api(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { "X-FM-Web-Token": state.config?.token || "", ...options.headers } });
  let payload;
  try { payload = await response.json(); } catch { payload = {}; }
  if (!response.ok) throw new Error(payload.error || tr("请求失败（{status}）", { status: response.status }));
  return payload;
}

function toast(message, kind = "info") {
  const node = document.createElement("div");
  node.className = `toast ${kind}`;
  node.textContent = tr(message);
  $("#toast-region").append(node);
  setTimeout(() => node.remove(), 4300);
}

function formatBytes(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

function formatDate(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString(I18n.locale, { hour12: false });
}

function shortDate(value) {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "" : `${date.getMonth() + 1}/${date.getDate()} ${String(date.getHours()).padStart(2,"0")}:${String(date.getMinutes()).padStart(2,"0")}`;
}

function elapsed(task) {
  if (!task?.started_at) return "—";
  const start = new Date(task.started_at).getTime();
  const end = task.finished_at ? new Date(task.finished_at).getTime() : Date.now();
  if (!Number.isFinite(start) || !Number.isFinite(end)) return "—";
  let seconds = Math.max(0, Math.floor((end - start) / 1000));
  const hours = Math.floor(seconds / 3600); seconds %= 3600;
  const minutes = Math.floor(seconds / 60); seconds %= 60;
  return hours ? `${hours}:${String(minutes).padStart(2,"0")}:${String(seconds).padStart(2,"0")}` : `${minutes}:${String(seconds).padStart(2,"0")}`;
}

async function boot() {
  I18n.apply();
  updateServiceStatus();
  bindEvents();
  try {
    const [config] = await Promise.all([api("/api/config"), loadTasks()]);
    state.config = config;
    state.serviceStatus = "online"; updateServiceStatus();
    $("#concurrency-label").textContent = tr("并行上限 {count}", { count: config.max_concurrent_tasks });
    $("#demo-banner").classList.toggle("hidden", !config.demo_mode);
  } catch (error) {
    state.serviceStatus = "offline"; updateServiceStatus();
    toast(error.message, "error");
  }
  setInterval(refreshTasksQuietly, 5000);
}

function bindEvents() {
  $("#sidebar-toggle").addEventListener("click", toggleTaskSidebar);
  $("#file-panel-toggle").addEventListener("click", toggleFilePanel);
  $("#source-back").addEventListener("click", navigateSourceBack);
  $("#source-code").addEventListener("click", followSourceSymbol);
  document.addEventListener("keydown", event => {
    if (event.key === "Control") $("#source-code").classList.add("ctrl-navigation");
    if (event.altKey && event.key === "ArrowLeft" && state.sourceHistory.length) {
      event.preventDefault(); navigateSourceBack();
    }
  });
  document.addEventListener("keyup", event => { if (event.key === "Control") $("#source-code").classList.remove("ctrl-navigation"); });
  window.addEventListener("blur", () => $("#source-code").classList.remove("ctrl-navigation"));
  const panelResizer = $("#source-issue-resizer");
  panelResizer.addEventListener("pointerdown", startPanelResize);
  panelResizer.addEventListener("pointermove", movePanelResize);
  panelResizer.addEventListener("pointerup", stopPanelResize);
  panelResizer.addEventListener("pointercancel", stopPanelResize);
  panelResizer.addEventListener("dblclick", resetPanelWidths);
  panelResizer.addEventListener("keydown", resizePanelsWithKeyboard);
  window.addEventListener("resize", constrainPanelWidths);
  $("#new-task-button").addEventListener("click", openCreateDialog);
  $$(".new-task-trigger").forEach(button => button.addEventListener("click", openCreateDialog));
  $$('[data-close]').forEach(button => button.addEventListener("click", () => $("#" + button.dataset.close).close()));
  $("#task-search").addEventListener("input", renderTaskList);
  $("#tree-search").addEventListener("input", renderFileTree);
  $("#project-search-input").addEventListener("input", queueContentSearch);
  [["search-case", "case"], ["search-word", "word"], ["search-regex", "regex"]].forEach(([id]) => {
    $("#" + id).addEventListener("click", event => {
      const button = event.currentTarget;
      button.setAttribute("aria-pressed", String(button.getAttribute("aria-pressed") !== "true"));
      queueContentSearch();
    });
  });
  $("#severity-filter").addEventListener("change", () => renderIssues(false));
  $("#directory-picker").addEventListener("click", () => $("#directory-input").click());
  $("#directory-input").addEventListener("change", onDirectorySelected);
  $("#archive-picker").addEventListener("click", () => $("#archive-input").click());
  $("#archive-input").addEventListener("change", onArchiveSelected);
  $("#select-all-files").addEventListener("change", event => {
    state.selectedUploadPaths = event.target.checked ? new Set(state.uploadFiles.map(item => item.path)) : new Set();
    renderUploadTree();
  });
  $("#domain-input").addEventListener("change", event => { state.domainFiles = [...event.target.files]; renderMaterials(); });
  $("#intent-input").addEventListener("change", event => { state.intentFiles = [...event.target.files]; renderMaterials(); });
  $("#create-form").addEventListener("submit", createTask);
  $$(".inspector-tab").forEach(tab => tab.addEventListener("click", () => selectInspectorTab(tab.dataset.tab)));
  $("#collapse-tree").addEventListener("click", () => {
    $$(".tree-children", $("#file-tree")).forEach(node => node.classList.add("collapsed"));
    $$(".tree-toggle", $("#file-tree")).forEach(node => node.textContent = "›");
  });
  $("#end-task-button").addEventListener("click", endTask);
  $("#resume-button").addEventListener("click", resumeTask);
  $("#rerun-button").addEventListener("click", rerunTask);
  $("#delete-button").addEventListener("click", deleteTask);
  $("#report-button").addEventListener("click", openReports);
  $("#more-button").addEventListener("click", event => { event.stopPropagation(); setMoreMenuOpen($("#more-menu").classList.contains("hidden")); });
  document.addEventListener("click", () => setMoreMenuOpen(false));
  document.addEventListener("keydown", event => {
    if (event.key === "Escape" && !$("#more-menu").classList.contains("hidden")) {
      setMoreMenuOpen(false); $("#more-button").focus();
    }
  });
  $("#language-toggle").addEventListener("click", switchLanguage);
  $("#organize-domain").addEventListener("change", renderMaterials);
  $("#adjust-intent-button").addEventListener("click", reviseIntent);
  $("#requirement-regenerate").addEventListener("click", regenerateRequirements);
  $("#requirement-retry").addEventListener("click", regenerateRequirements);
  $("#requirement-confirm").addEventListener("click", confirmRequirements);
  $("#requirement-new-files").addEventListener("change", event => {
    state.newRequirementFiles = [...event.target.files]; renderRequirementStage();
  });
  $("#requirement-category-content").addEventListener("input", onRequirementCategoryInput);
  $("#requirement-view-preview").addEventListener("click", () => setRequirementViewMode("preview"));
  $("#requirement-view-edit").addEventListener("click", () => setRequirementViewMode("edit"));
}

function toggleTaskSidebar() {
  const shell = $("#app-shell");
  const collapsed = shell.classList.toggle("sidebar-collapsed");
  const button = $("#sidebar-toggle");
  button.textContent = collapsed ? "›" : "‹";
  button.title = collapsed ? tr("展开验证记录") : tr("收起验证记录");
  button.setAttribute("aria-expanded", String(!collapsed));
  requestAnimationFrame(constrainPanelWidths);
}

function toggleFilePanel() {
  const workspace = $("#workspace");
  const collapsed = workspace.classList.toggle("file-panel-collapsed");
  const button = $("#file-panel-toggle");
  button.textContent = collapsed ? "›" : "‹";
  button.title = collapsed ? tr("展开工程目录") : tr("收起工程目录");
  button.setAttribute("aria-expanded", String(!collapsed));
  requestAnimationFrame(constrainPanelWidths);
  setTimeout(constrainPanelWidths, 220);
}

function panelWidthBounds() {
  const workspace = $("#workspace");
  const source = $(".source-panel");
  const resizer = $("#source-issue-resizer");
  const available = workspace.getBoundingClientRect().right - source.getBoundingClientRect().left;
  const maximum = Math.max(320, Math.min(760, available - resizer.offsetWidth - 360));
  return { minimum: Math.min(320, maximum), maximum };
}

function setInspectorWidth(width) {
  const bounds = panelWidthBounds();
  const next = Math.round(Math.max(bounds.minimum, Math.min(bounds.maximum, width)));
  $("#workspace").style.setProperty("--inspector-width", `${next}px`);
  const resizer = $("#source-issue-resizer");
  resizer.setAttribute("aria-valuemin", String(Math.round(bounds.minimum)));
  resizer.setAttribute("aria-valuemax", String(Math.round(bounds.maximum)));
  resizer.setAttribute("aria-valuenow", String(next));
}

function startPanelResize(event) {
  if (event.button !== 0) return;
  const resizer = event.currentTarget;
  state.panelResize = {
    pointerId: event.pointerId,
    startX: event.clientX,
    startWidth: $(".inspector").getBoundingClientRect().width,
  };
  resizer.setPointerCapture(event.pointerId);
  resizer.classList.add("active");
  document.body.classList.add("resizing-panels");
  event.preventDefault();
}

function movePanelResize(event) {
  if (!state.panelResize || event.pointerId !== state.panelResize.pointerId) return;
  setInspectorWidth(state.panelResize.startWidth - (event.clientX - state.panelResize.startX));
}

function stopPanelResize(event) {
  if (!state.panelResize || event.pointerId !== state.panelResize.pointerId) return;
  const resizer = event.currentTarget;
  if (resizer.hasPointerCapture(event.pointerId)) resizer.releasePointerCapture(event.pointerId);
  resizer.classList.remove("active");
  document.body.classList.remove("resizing-panels");
  state.panelResize = null;
}

function resetPanelWidths() {
  $("#workspace").style.removeProperty("--inspector-width");
  requestAnimationFrame(constrainPanelWidths);
}

function resizePanelsWithKeyboard(event) {
  if (!["ArrowLeft", "ArrowRight"].includes(event.key)) return;
  const current = $(".inspector").getBoundingClientRect().width;
  setInspectorWidth(current + (event.key === "ArrowLeft" ? 24 : -24));
  event.preventDefault();
}

function constrainPanelWidths() {
  const workspace = $("#workspace");
  const width = $(".inspector").getBoundingClientRect().width;
  if (!width) return;
  if (workspace.style.getPropertyValue("--inspector-width")) {
    setInspectorWidth(width);
    return;
  }
  const bounds = panelWidthBounds();
  const resizer = $("#source-issue-resizer");
  resizer.setAttribute("aria-valuemin", String(Math.round(bounds.minimum)));
  resizer.setAttribute("aria-valuemax", String(Math.round(bounds.maximum)));
  resizer.setAttribute("aria-valuenow", String(Math.round(width)));
}

async function loadTasks() {
  const request = ++state.taskListRequest;
  const payload = await api("/api/tasks");
  if (request !== state.taskListRequest) return payload;
  state.tasks = payload.tasks;
  renderTaskList();
  return payload;
}

async function refreshTasksQuietly() {
  try {
    await loadTasks();
    if (state.selectedTask) {
      const latest = state.tasks.find(item => item.id === state.selectedTask.id);
      if (latest && Number(latest.revision || 0) >= Number(state.selectedTask.revision || 0)) {
        applyTaskUpdate(latest);
      }
    }
  } catch { /* SSE and the status indicator already communicate connectivity. */ }
}

function renderTaskList() {
  const list = $("#task-list");
  const needle = $("#task-search").value.trim().toLowerCase();
  const tasks = state.tasks.filter(task => `${task.name} ${task.project_name}`.toLowerCase().includes(needle));
  $("#task-count").textContent = state.tasks.length;
  list.replaceChildren();
  if (!tasks.length) {
    const empty = document.createElement("div"); empty.className = "sidebar-empty";
    empty.textContent = state.tasks.length ? tr("没有匹配的任务") : tr("尚无验证记录\n创建任务后将在这里持续保存");
    list.append(empty); return;
  }
  tasks.forEach(task => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `task-item ${state.selectedTask?.id === task.id ? "active" : ""}`;
    const indicator = document.createElement("span"); indicator.className = `task-indicator ${task.status}`;
    const copy = document.createElement("span"); copy.className = "task-copy";
    const title = document.createElement("strong"); title.textContent = task.name;
    const meta = document.createElement("span"); meta.className = "task-meta";
    const project = document.createElement("span"); project.textContent = task.project_name;
    const info = document.createElement("span"); info.className = task.issue_count ? "task-issues" : "";
    info.textContent = task.issue_count ? tr("{count} 个问题", { count: task.issue_count }) : shortDate(task.created_at);
    meta.append(project, info); copy.append(title, meta); button.append(indicator, copy);
    button.addEventListener("click", () => selectTask(task.id)); list.append(button);
  });
}

async function selectTask(taskId) {
  const request = ++state.selectionRequest;
  state.documentRequest += 1;
  if (state.eventSource) { state.eventSource.close(); state.eventSource = null; }
  try {
    const task = await api(`/api/tasks/${taskId}`);
    if (request !== state.selectionRequest) return;
    const [tree, logs] = await Promise.all([
      api(`/api/tasks/${taskId}/tree`), api(`/api/tasks/${taskId}/logs?lines=500`),
    ]);
    if (request !== state.selectionRequest) return;
    state.selectedTask = task;
    setMoreMenuOpen(false);
    state.removedIssues.clear();
    state.selectedSource = null; state.selectedIssue = null; state.sourceHistory = []; state.currentDocument = null;
    clearTimeout(state.contentSearchTimer); state.contentSearchRequest += 1; state.contentSearch = null;
    $("#project-search-input").value = "";
    $("#project-search-results").classList.add("hidden"); $("#file-tree").classList.remove("hidden");
    $("#tree-search").closest(".tree-search").classList.remove("hidden");
    $("#empty-state").classList.add("hidden"); $("#task-view").classList.remove("hidden");
    state.treeFiles = tree.files; state.materialFiles = tree.materials || [];
    state.logs = logs.lines.map(line => ({ line, stream: "process" }));
    state.requirementReview = null; state.requirementCategories = []; state.selectedRequirementCategory = null;
    state.requirementViewMode = "preview"; state.requirementPreviewRequest += 1;
    state.newRequirementFiles = []; $("#requirement-new-files").value = "";
    renderTaskList(); renderTaskHeader(); renderTaskMode(); renderFileTree(); renderIssues(false); renderLogs(); clearSource();
    requestAnimationFrame(constrainPanelWidths);
    connectEvents(taskId, task.last_event_id || 0);
    if (isReviewMode(task)) { renderRequirementStage(); await loadRequirementReview(); }
  } catch (error) { if (request === state.selectionRequest) toast(error.message, "error"); }
}

function renderTaskHeader() {
  const task = state.selectedTask; if (!task) return;
  $("#task-title").textContent = task.name;
  $("#task-project").textContent = task.project_name;
  $("#task-created").textContent = tr("创建于 {date}", { date: formatDate(task.created_at) });
  $("#task-id").textContent = `ID ${task.id.slice(0, 8)}`;
  const status = $("#task-status"); status.textContent = tr(STATUS[task.status] || task.status); status.className = `status-pill ${task.status}`;
  $("#task-phase").textContent = tr(task.phase);
  $("#phase-icon").className = `phase-icon ${task.status}`;
  const totalFunctions = Number(task.progress_total) || 0;
  const verificationCompleted = Number(task.progress_completed) || 0;
  const specCompleted = Number(task.spec_completed) || (
    task.status === "completed" && totalFunctions && verificationCompleted >= totalFunctions
      ? totalFunctions : 0
  );
  task.display_spec_completed = specCompleted;
  $("#spec-metric").textContent = totalFunctions ? `${specCompleted}/${totalFunctions}` : specCompleted || "0";
  $("#processed-metric").textContent = task.progress_total ? `${task.progress_completed}/${task.progress_total}` : task.progress_completed || "0";
  const functionProgress = $("#task-function-progress");
  let functionProgressText = totalFunctions ? tr("已识别 {count} 个函数", { count: totalFunctions }) : tr("等待提取函数");
  if (task.progress_source_file || task.progress_function) {
    const location = [task.progress_source_file, task.progress_function ? `${task.progress_function}()` : ""].filter(Boolean).join(" › ");
    functionProgressText = tr("最近处理：{location}", { location });
  } else if (Number(task.stage_number) === 6 && totalFunctions) {
    functionProgressText = tr("正在生成函数规约");
  }
  if (task.status === "completed" && Number(task.verification_error_count) > 0) {
    functionProgressText = tr("验证中有 {count} 个错误", { count: task.verification_error_count });
  }
  functionProgress.textContent = functionProgressText;
  functionProgress.title = functionProgressText;
  $("#issue-metric").textContent = task.issue_count || 0;
  $("#duration-metric").textContent = elapsed(task);
  $("#file-count").textContent = state.materialFiles.length
    ? tr("{count} 个文件 · {materials} 份材料", { count: task.file_count, materials: state.materialFiles.length })
    : tr("{count} 个文件", { count: task.file_count });
  renderActivitySteps(task);
  const endButton = $("#end-task-button");
  endButton.classList.toggle("hidden", !["queued","running","cancelling"].includes(task.status));
  endButton.disabled = task.status === "cancelling";
  endButton.textContent = task.status === "cancelling" ? tr("正在结束…") : tr("结束任务");
  $("#resume-button").classList.toggle("hidden", !["failed","cancelled"].includes(task.status));
  $("#rerun-button").classList.toggle("hidden", task.status !== "completed");
  $("#adjust-intent-button").classList.toggle("hidden", !task.can_revise_intent || !["completed", "failed", "cancelled"].includes(task.status));
  $("#task-error").classList.toggle("hidden", !task.error || task.status === "completed");
  $("#task-error").textContent = tr(task.error || "");
  $("#issue-tab-count").textContent = task.issue_count || 0;
  $("#marked-tab-count").textContent = (task.issues || []).filter(issue => issue.is_marked).length;
  renderIssueOverview(task.issues || []);
  clearInterval(state.durationTimer);
  if (task.status === "running") state.durationTimer = setInterval(() => { $("#duration-metric").textContent = elapsed(state.selectedTask); }, 1000);
}

function renderIssueOverview(issues) {
  const counts = { high: 0, medium: 0, low: 0, pending: 0 };
  issues.forEach(issue => {
    if (issue.severity === "高") counts.high += 1;
    else if (issue.severity === "中") counts.medium += 1;
    else if (issue.severity === "低") counts.low += 1;
    else counts.pending += 1;
  });
  $("#overview-issue-total").textContent = issues.length;
  $("#overview-issue-high").textContent = counts.high;
  $("#overview-issue-medium").textContent = counts.medium;
  $("#overview-issue-low").textContent = counts.low;
  $("#overview-issue-pending").textContent = counts.pending;
}

function renderActivitySteps(task) {
  let currentStage = Number(task.stage_number) || PHASE_STAGE[task.phase] || 0;
  if (!currentStage && task.progress_total > 0) currentStage = 6;
  if (!currentStage && task.status !== "completed") currentStage = 1;
  $$(".activity-step", $("#activity-steps")).forEach((step, index) => {
    const number = index + 1;
    const detail = $("small", step);
    step.className = "activity-step";
    detail.textContent = "";
    if (task.status === "completed" || number < currentStage) {
      step.classList.add("completed");
      if (task.status === "completed" && number === 6) detail.textContent = task.verification_error_count
        ? tr("{count} 个错误", { count: task.verification_error_count }) : tr("全部完成");
      return;
    }
    if (number !== currentStage) return;
    if (task.status === "failed") {
      step.classList.add("failed"); detail.textContent = tr("在此失败");
    } else if (task.status === "cancelled") {
      step.classList.add("cancelled"); detail.textContent = tr("在此结束");
    } else if (task.status === "queued") {
      step.classList.add("waiting"); detail.textContent = tr("等待开始");
    } else {
      step.classList.add("current");
      detail.textContent = number === 6 && task.progress_total
        ? tr("规约 {specs}/{total} · 验证 {verified}/{total}", { specs: task.display_spec_completed || task.spec_completed || 0, total: task.progress_total, verified: task.progress_completed })
        : (task.status === "cancelling" ? tr("正在结束") : tr("进行中"));
    }
  });
}

function connectEvents(taskId, after) {
  const source = new EventSource(`/api/tasks/${taskId}/events?after=${after}`);
  state.eventSource = source;
  const handleTask = event => {
    const payload = JSON.parse(event.data);
    if (state.eventSource !== source || !state.selectedTask || payload.task.id !== state.selectedTask.id) return;
    if (Number(payload.task.revision || 0) < Number(state.selectedTask.revision || 0)) return;
    const item = state.tasks.find(task => task.id === payload.task.id); if (item) Object.assign(item, payload.task);
    renderTaskList();
    applyTaskUpdate(payload.task);
  };
  source.addEventListener("task.updated", handleTask);
  source.addEventListener("issue.created", event => upsertIssue(JSON.parse(event.data).issue, true));
  source.addEventListener("issue.updated", event => upsertIssue(JSON.parse(event.data).issue, false));
  source.addEventListener("issue.deleted", event => {
    const issue = JSON.parse(event.data);
    if (state.eventSource !== source || state.selectedTask?.id !== issue.task_id) return;
    state.removedIssues.add(issue.id);
    state.selectedTask.issues = state.selectedTask.issues.filter(item => item.id !== issue.id);
    state.selectedTask.issue_count = state.selectedTask.issues.length;
    renderTaskHeader(); renderIssues();
  });
  source.addEventListener("log", event => {
    if (state.eventSource !== source || state.selectedTask?.id !== taskId) return;
    const item = JSON.parse(event.data); state.logs.push(item); if (state.logs.length > 1000) state.logs.shift(); appendLog(item);
  });
  source.addEventListener("report.updated", async () => {
    if (state.selectedTask?.id !== taskId) return;
    try {
      const reports = await api(`/api/tasks/${taskId}/reports`);
      if (state.selectedTask?.id === taskId) state.selectedTask.reports = reports;
    } catch (error) { toast(error.message, "error"); }
  });
  source.addEventListener("done", () => source.close());
  source.onerror = () => {
    if (state.eventSource !== source || state.selectedTask?.id !== taskId) { source.close(); return; }
    const pending = state.selectedTask.issues.some(issue => !["ready", "failed"].includes(issue.enrichment_status));
    if (["completed", "failed", "cancelled"].includes(state.selectedTask.status) && !pending) source.close();
  };
}

function upsertIssue(issue, notify) {
  if (!state.selectedTask || issue.task_id !== state.selectedTask.id) return;
  if (state.removedIssues.has(issue.id)) return;
  const index = state.selectedTask.issues.findIndex(item => item.id === issue.id);
  if (index >= 0 && Number(issue.revision || 0) < Number(state.selectedTask.issues[index].revision || 0)) return;
  if (index >= 0) state.selectedTask.issues[index] = issue; else state.selectedTask.issues.push(issue);
  state.selectedTask.issue_count = state.selectedTask.issues.length;
  renderTaskHeader(); renderIssues();
  if (notify && index < 0) toast(tr("发现 MISMATCH：{function}", { function: issue.function_name }));
}

function buildTree(files, rootName, kind = "source") {
  const root = { name: rootName, kind, dirs: new Map(), files: [] };
  files.forEach(entry => {
    const parts = entry.path.split("/"); let node = root;
    parts.slice(0, -1).forEach(part => {
      if (!node.dirs.has(part)) node.dirs.set(part, { name: part, dirs: new Map(), files: [] });
      node = node.dirs.get(part);
    });
    node.files.push({ ...entry, name: parts.at(-1) });
  });
  return root;
}

function renderFileTree() {
  const container = $("#file-tree"); container.replaceChildren();
  const needle = $("#tree-search").value.trim().toLowerCase();
  const projectName = state.selectedTask?.project_name || state.projectName || tr("工程源码");
  const sourceFiles = !needle || projectName.toLowerCase().includes(needle)
    ? state.treeFiles
    : state.treeFiles.filter(file => file.path.toLowerCase().includes(needle));
  if (!needle || sourceFiles.length) renderTreeNode(buildTree(sourceFiles, projectName), container, 0, true);
  [["domain", tr("领域规约")], ["intent", tr("设计意图")]].forEach(([category, folderName]) => {
    const categoryFiles = state.materialFiles.filter(file => file.category === category ||
      (category === "domain" && file.category === "domain-source"));
    if (!categoryFiles.length) return;
    const visibleFiles = !needle || folderName.includes(needle)
      ? categoryFiles
      : categoryFiles.filter(file => file.path.toLowerCase().includes(needle));
    if (visibleFiles.length) renderTreeNode(buildTree(visibleFiles, folderName, category), container, 0, true);
  });
}

function queueContentSearch() {
  clearTimeout(state.contentSearchTimer);
  const request = ++state.contentSearchRequest;
  const query = $("#project-search-input").value;
  const searching = Boolean(query.trim());
  $("#project-search-results").classList.toggle("hidden", !searching);
  $("#file-tree").classList.toggle("hidden", searching);
  $("#tree-search").closest(".tree-search").classList.toggle("hidden", searching);
  if (!searching) { state.contentSearch = null; return; }
  $("#project-search-results").textContent = tr("正在搜索…");
  state.contentSearchTimer = setTimeout(async () => {
    const taskId = state.selectedTask?.id;
    if (!taskId) return;
    const options = new URLSearchParams({ q: query });
    [["search-case", "case"], ["search-word", "word"], ["search-regex", "regex"]].forEach(([id, key]) => {
      if ($("#" + id).getAttribute("aria-pressed") === "true") options.set(key, "1");
    });
    try {
      const results = await api(`/api/tasks/${taskId}/search?${options}`);
      if (request !== state.contentSearchRequest || taskId !== state.selectedTask?.id) return;
      state.contentSearch = results; renderContentSearchResults();
    } catch (error) {
      if (request === state.contentSearchRequest) {
        $("#project-search-results").textContent = error.message;
      }
    }
  }, 280);
}

function renderContentSearchResults() {
  const container = $("#project-search-results"); container.replaceChildren();
  const result = state.contentSearch;
  if (!result) return;
  const summary = document.createElement("div"); summary.className = "search-summary";
  summary.textContent = tr("{matches} 处结果 · {files} 个文件", { matches: result.total_matches, files: result.files.length }) + (result.truncated ? tr(" · 只显示前 1000 处") : "");
  container.append(summary);
  if (!result.files.length) {
    const empty = document.createElement("p"); empty.className = "search-empty";
    empty.textContent = tr("当前工程及验证材料中未找到匹配内容"); container.append(empty); return;
  }
  result.files.forEach(file => {
    const group = document.createElement("details"); group.className = "search-file-group"; group.open = true;
    const heading = document.createElement("summary");
    const path = document.createElement("span"); path.textContent = file.display_path; path.title = file.display_path;
    const count = document.createElement("b"); count.textContent = file.matches.length;
    heading.append(path, count); group.append(heading);
    file.matches.forEach(match => {
      const button = document.createElement("button"); button.type = "button"; button.className = "search-match";
      const line = document.createElement("span"); line.className = "search-match-line"; line.textContent = match.line;
      const preview = document.createElement("span"); preview.className = "search-match-preview";
      const start = match.preview_column; const end = start + match.preview_length;
      preview.append(document.createTextNode(match.preview.slice(0, start)));
      const hit = document.createElement("mark"); hit.textContent = match.preview.slice(start, end); preview.append(hit);
      preview.append(document.createTextNode(match.preview.slice(end)));
      button.append(line, preview);
      button.addEventListener("click", () => {
        const searchMatch = { line: match.line, column: match.column, length: match.length };
        if (file.kind === "material") openMaterial(file, { searchMatch });
        else openSource(file.path, match.line, match.line, { searchMatch });
      });
      group.append(button);
    });
    container.append(group);
  });
}

function renderTreeNode(node, parent, depth, root = false) {
  const wrap = document.createElement("div"); wrap.className = "tree-node";
  const row = document.createElement("div"); row.className = "tree-row"; row.style.paddingLeft = `${depth * 13 + 4}px`;
  const toggle = document.createElement("span"); toggle.className = "tree-toggle"; toggle.textContent = "⌄";
  const icon = document.createElement("span"); icon.className = `tree-icon ${node.kind !== "source" ? `material-folder ${node.kind}` : ""}`; icon.textContent = "▰";
  const label = document.createElement("span"); label.className = "tree-label"; label.textContent = node.name || tr("工程");
  row.append(toggle, icon, label); wrap.append(row);
  const children = document.createElement("div"); children.className = "tree-children";
  [...node.dirs.values()].sort((a,b) => a.name.localeCompare(b.name)).forEach(child => renderTreeNode(child, children, depth + 1));
  node.files.sort((a,b) => a.name.localeCompare(b.name)).forEach(file => {
    const fileKey = treeFileKey(file);
    const fileRow = document.createElement("div"); fileRow.className = `tree-row ${state.selectedSource === fileKey ? "active" : ""}`; fileRow.style.paddingLeft = `${(depth + 1) * 13 + 4}px`;
    const spacer = document.createElement("span"); spacer.className = "tree-toggle";
    const fileIcon = document.createElement("span"); fileIcon.className = `tree-icon file ${file.kind === "material" ? "material-file" : ""}`; fileIcon.textContent = file.kind === "material" ? tr("文") : file.is_source ? "<>" : "•";
    const name = document.createElement("span"); name.className = "tree-label"; name.textContent = file.display_name || file.name; name.title = file.path;
    fileRow.append(spacer, fileIcon, name);
    fileRow.addEventListener("click", () => file.kind === "material" ? openMaterial(file) : openSource(file.path));
    children.append(fileRow);
  });
  row.addEventListener("click", () => { children.classList.toggle("collapsed"); toggle.textContent = children.classList.contains("collapsed") ? "›" : "⌄"; });
  wrap.append(children); parent.append(wrap);
}

function treeFileKey(file) {
  return file.kind === "material" ? `material:${file.category}:${file.path}` : `source:${file.path}`;
}

async function openSource(path, startLine = null, endLine = null, options = {}) {
  const taskId = state.selectedTask?.id;
  if (!taskId) return;
  const request = ++state.documentRequest;
  const selection = state.selectionRequest;
  try {
    const payload = await api(
      `/api/tasks/${taskId}/source?path=${encodeURIComponent(path)}`,
      options.signal ? { signal: options.signal } : {},
    );
    if (request !== state.documentRequest || selection !== state.selectionRequest || state.selectedTask?.id !== taskId) return;
    if (options.recordHistory !== false) rememberCurrentDocument();
    state.selectedSource = `source:${path}`; renderFileTree();
    state.materialCategoryPayload = null;
    state.currentDocument = { kind: "source", path, startLine, endLine, scrollTop: 0, searchMatch: options.searchMatch || null, ruleId: options.ruleId || null };
    renderTextFile(payload, path, startLine, endLine, false, options.restoreScroll, options.searchMatch, options.ruleId);
    updateSourceBackButton();
  } catch (error) { if (request === state.documentRequest && selection === state.selectionRequest) toast(error.name === "AbortError" ? tr("源码加载超时，请重试") : error.message, "error"); }
}

async function openMaterial(file, options = {}) {
  const taskId = state.selectedTask?.id;
  if (!taskId) return;
  const request = ++state.documentRequest;
  const selection = state.selectionRequest;
  try {
    const payload = await api(`/api/tasks/${taskId}/material?category=${encodeURIComponent(file.category)}&name=${encodeURIComponent(file.path)}`);
    if (request !== state.documentRequest || selection !== state.selectionRequest || state.selectedTask?.id !== taskId) return;
    if (options.recordHistory !== false) rememberCurrentDocument();
    state.selectedSource = treeFileKey(file); renderFileTree();
    state.currentDocument = { kind: "material", category: file.category, path: file.path, startLine: null, endLine: null, scrollTop: 0, categoryKey: options.categoryKey || null, searchMatch: options.searchMatch || null, ruleId: options.ruleId || null };
    state.materialCategoryPayload = payload.categories?.length ? payload : null;
    if (state.materialCategoryPayload) {
      renderMaterialCategories(payload, options);
    } else {
      state.materialCategoryPayload = null;
      renderTextFile(payload, payload.display_path, options.searchMatch?.line, options.searchMatch?.line, true, options.restoreScroll, options.searchMatch);
    }
    updateSourceBackButton();
  } catch (error) { if (request === state.documentRequest && selection === state.selectionRequest) toast(error.message, "error"); }
}

function rememberCurrentDocument() {
  if (!state.currentDocument) return;
  const scrollArea = state.materialCategoryPayload ? $("#material-category-content") : $("#source-code");
  state.sourceHistory.push({ ...state.currentDocument, scrollTop: scrollArea.scrollTop });
  if (state.sourceHistory.length > 100) state.sourceHistory.shift();
  updateSourceBackButton();
}

async function navigateSourceBack() {
  const target = state.sourceHistory.pop();
  if (!target) return;
  updateSourceBackButton();
  if (target.kind === "material") {
    const file = state.materialFiles.find(item => item.category === target.category && item.path === target.path);
    if (file) await openMaterial(file, { recordHistory: false, restoreScroll: target.scrollTop, categoryKey: target.categoryKey, searchMatch: target.searchMatch, ruleId: target.ruleId });
    return;
  }
  await openSource(target.path, target.startLine, target.endLine, { recordHistory: false, restoreScroll: target.scrollTop, searchMatch: target.searchMatch, ruleId: target.ruleId });
}

function updateSourceBackButton() {
  $("#source-back").disabled = !state.sourceHistory.length;
}

async function followSourceSymbol(event) {
  if (!event.ctrlKey || state.currentDocument?.kind !== "source") return;
  const token = event.target.closest(".symbol-token");
  if (!token || !$("#source-code").contains(token)) return;
  event.preventDefault();
  const row = token.closest(".code-line");
  const symbol = token.dataset.symbol;
  const line = Number(row?.dataset.line || 1);
  const taskId = state.selectedTask.id;
  const request = state.documentRequest;
  const selection = state.selectionRequest;
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 10000);
  token.classList.add("resolving");
  try {
    const result = await api(
      `/api/tasks/${taskId}/definition?path=${encodeURIComponent(state.currentDocument.path)}&symbol=${encodeURIComponent(symbol)}&line=${line}`,
      { signal: controller.signal },
    );
    if (request !== state.documentRequest || selection !== state.selectionRequest || state.selectedTask?.id !== taskId) return;
    if (!result.found) { toast(tr("未找到“{symbol}”的定义", { symbol })); return; }
    const definition = result.definition;
    await openSource(definition.path, definition.line, definition.line, { signal: controller.signal });
  } catch (error) {
    toast(error.name === "AbortError" ? tr("定义查找超时，请重试") : error.message, "error");
  } finally {
    clearTimeout(timeout);
    token.classList.remove("resolving");
  }
}

function renderTextFile(payload, displayPath, startLine = null, endLine = null, material = false, restoreScroll = null, searchMatch = null, ruleId = null) {
  $("#material-category-view").classList.add("hidden");
  $("#source-empty").classList.add("hidden"); $("#source-code").classList.remove("hidden");
  $("#source-file-icon").textContent = material ? tr("文") : "</>";
  $("#source-path").textContent = displayPath;
  const location = startLine ? `L${startLine}${endLine && endLine !== startLine ? `–L${endLine}` : ""}` : "";
  $("#source-location").textContent = [location, payload.encoding].filter(Boolean).join(" · ");
  const code = $("#source-code"); code.replaceChildren();
  payload.content.split("\n").forEach((text, index) => {
    const lineNumber = index + 1; const row = document.createElement("div");
    row.className = `code-line ${startLine && lineNumber >= startLine && lineNumber <= (endLine || startLine) ? "hit" : ""}`; row.dataset.line = lineNumber;
    const number = document.createElement("span"); number.className = "line-number"; number.textContent = lineNumber;
    const value = document.createElement("span"); value.className = "line-text";
    if (!material && payload.highlighted_lines?.[index] != null) value.innerHTML = payload.highlighted_lines[index] || " ";
    else value.textContent = text || " ";
    if (searchMatch?.line === lineNumber) markSearchText(value, searchMatch.column, searchMatch.length);
    row.append(number, value); code.append(row);
  });
  requestAnimationFrame(() => {
    if (restoreScroll != null) { code.scrollTop = restoreScroll; return; }
    if (!startLine) { code.scrollTop = 0; return; }
    const hit = $(`.code-line[data-line="${startLine}"]`, code); if (hit) { hit.classList.add("focus"); hit.scrollIntoView({ block: "center" }); }
  });
}

function markSearchText(element, column, length) {
  if (!length) return;
  const start = column - 1, end = start + length;
  const walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
  const nodes = []; while (walker.nextNode()) nodes.push(walker.currentNode);
  let offset = 0;
  nodes.forEach(node => {
    const size = node.textContent.length;
    const left = Math.max(0, start - offset), right = Math.min(size, end - offset);
    if (right > left) {
      let segment = node;
      if (left) segment = segment.splitText(left);
      if (right - left < segment.textContent.length) segment.splitText(right - left);
      const mark = document.createElement("mark"); mark.className = "source-search-hit";
      segment.parentNode.replaceChild(mark, segment); mark.append(segment);
    }
    offset += size;
  });
}

function countMaterialRules(content) {
  const bullets = String(content || "").split("\n").filter(line => /^\s*(?:[-*+] |\d+[.)] )/.test(line));
  if (!bullets.length) return String(content || "").trim() ? 1 : 0;
  return bullets.filter(line => !line.includes("识别到明确约束")).length;
}

function renderMaterialCategories(payload, options = {}) {
  $("#source-empty").classList.add("hidden"); $("#source-code").classList.add("hidden");
  $("#material-category-view").classList.remove("hidden");
  $("#source-file-icon").textContent = tr("文"); $("#source-path").textContent = payload.display_path;
  $("#source-location").textContent = payload.encoding || "";
  const categories = payload.categories.filter(category => category.start_line != null);
  const searched = categories.find(category => options.searchMatch?.line >= category.start_line && options.searchMatch?.line <= category.end_line);
  const current = categories.find(category => category.key === options.categoryKey) || searched || categories[0];
  if (!current) return;
  state.currentDocument.categoryKey = current.key;
  state.currentDocument.searchMatch = options.searchMatch || null;
  state.currentDocument.ruleId = options.ruleId || null;
  const list = $("#material-category-list"); list.replaceChildren();
  categories.forEach(category => {
    const button = document.createElement("button"); button.type = "button";
    button.className = `requirement-category-item ${category.key === current.key ? "active" : ""} ${category.key === "questions" ? "questions" : ""}`;
    const label = document.createElement("span"); label.textContent = tr(category.title);
    const count = document.createElement("b"); count.textContent = countMaterialRules(category.content);
    button.append(label, count);
    button.addEventListener("click", () => renderMaterialCategories(payload, { categoryKey: category.key }));
    list.append(button);
  });
  $("#material-category-title").textContent = tr(current.title);
  $("#material-category-title").classList.toggle("search-title-hit", options.searchMatch?.line === current.start_line);
  $("#material-category-description").textContent = tr(current.description);
  const content = $("#material-category-content"); content.replaceChildren();
  let hit = null;
  if (typeof current.rendered_html === "string") {
    // HTML is produced server-side with raw Markdown HTML disabled.
    content.innerHTML = current.rendered_html;
    content.querySelectorAll("a[href]").forEach(link => {
      if (/^https?:/i.test(link.getAttribute("href"))) {
        link.target = "_blank"; link.rel = "noopener noreferrer";
      }
    });
    if (options.searchMatch) {
      const line = options.searchMatch.line;
      let span = Infinity;
      content.querySelectorAll("[data-source-start][data-source-end]").forEach(element => {
        const start = Number(element.dataset.sourceStart), end = Number(element.dataset.sourceEnd);
        if (start <= line && line <= end && end - start <= span) {
          hit = element; span = end - start;
        }
      });
      if (hit) {
        hit.classList.add("markdown-search-hit");
        const raw = payload.content.split("\n")[line - 1] || "";
        const needle = raw.slice(options.searchMatch.column - 1, options.searchMatch.column - 1 + options.searchMatch.length);
        const offset = hit.textContent.indexOf(needle);
        if (needle && offset >= 0) markSearchText(hit, offset + 1, needle.length);
      }
    }
    if (options.ruleId) {
      const target = [...content.querySelectorAll("li, p")].find(element => element.textContent.includes(options.ruleId));
      if (target) { hit = target; hit.classList.add("trace-focus"); }
    }
  } else {
    const lines = payload.content.split("\n");
    for (let number = current.start_line + 1; number <= current.end_line; number++) {
      const row = document.createElement("div"); row.className = `material-category-line ${options.searchMatch?.line === number ? "hit" : ""}`;
      row.dataset.line = number;
      const lineNumber = document.createElement("span"); lineNumber.textContent = number;
      const text = document.createElement("span"); text.textContent = lines[number - 1] || " ";
      if (options.searchMatch?.line === number) markSearchText(text, options.searchMatch.column, options.searchMatch.length);
      row.append(lineNumber, text); content.append(row);
    }
    hit = options.searchMatch && $(`.material-category-line[data-line="${options.searchMatch.line}"]`, content);
  }
  requestAnimationFrame(() => {
    if (options.restoreScroll != null) { content.scrollTop = options.restoreScroll; return; }
    if (hit) hit.scrollIntoView({ block: "center" });
    else content.scrollTop = 0;
  });
}

function clearSource() {
  state.materialCategoryPayload = null;
  $("#source-empty").classList.remove("hidden"); $("#source-code").classList.add("hidden");
  $("#material-category-view").classList.add("hidden");
  $("#source-code").replaceChildren(); $("#source-file-icon").textContent = "</>"; $("#source-path").textContent = tr("选择文件查看源码"); $("#source-location").textContent = "";
  updateSourceBackButton();
}

function captureIssueListView(list) {
  const listRect = list.getBoundingClientRect();
  const cards = $$(".issue-card", list);
  const anchor = cards.find(card => card.getBoundingClientRect().bottom > listRect.top + 1);
  return {
    scrollTop: list.scrollTop,
    anchorId: anchor?.dataset.issueId || null,
    anchorOffset: anchor ? anchor.getBoundingClientRect().top - listRect.top : 0,
    openReports: new Set($$("details.raw-report[open]", list).map(details => details.closest(".issue-card")?.dataset.issueId).filter(Boolean)),
    openTraces: new Set($$("details.issue-trace[open]", list).map(details => details.closest(".issue-card")?.dataset.issueId).filter(Boolean)),
  };
}

function restoreIssueListView(list, view) {
  view.openTraces.forEach(id => {
    const details = $(`.issue-card[data-issue-id="${id}"] details.issue-trace`, list);
    if (details) details.open = true;
  });
  view.openReports.forEach(id => {
    const details = $(`.issue-card[data-issue-id="${id}"] details.raw-report`, list);
    if (details) details.open = true;
  });
  if (!view.anchorId) { list.scrollTop = view.scrollTop; return; }
  const anchor = $(`.issue-card[data-issue-id="${view.anchorId}"]`, list);
  if (!anchor) { list.scrollTop = view.scrollTop; return; }
  const listTop = list.getBoundingClientRect().top;
  list.scrollTop += anchor.getBoundingClientRect().top - listTop - view.anchorOffset;
}

function renderIssueCollection(list, issues, emptyTitle, emptyCopy, preservePosition) {
  const view = preservePosition ? captureIssueListView(list) : null;
  list.replaceChildren();
  if (!issues.length) {
    const empty = document.createElement("div"); empty.className = "no-issues";
    const icon = document.createElement("span"); icon.className = "check-circle"; icon.textContent = list.id === "marked-issue-list" ? "☆" : "✓";
    const title = document.createElement("strong"); title.textContent = emptyTitle;
    const copy = document.createElement("p"); copy.textContent = emptyCopy;
    empty.append(icon, title, copy); list.append(empty);
  } else {
    issues.forEach(issue => list.append(issueCard(issue)));
  }
  if (view) restoreIssueListView(list, view);
}

function renderIssues(preservePosition = true) {
  const filter = $("#severity-filter").value;
  const allIssues = state.selectedTask?.issues || [];
  const issues = allIssues.filter(issue => filter === "all" || (filter === "pending" ? !issue.severity : issue.severity === filter));
  const issueCopy = state.selectedTask?.status === "running" ? tr("验证仍在进行，新问题会实时显示在这里。") : tr("可切换筛选条件查看其他问题。");
  renderIssueCollection(
    $("#issue-list"), issues, filter === "all" ? tr("尚未发现 MISMATCH") : tr("该级别暂无问题"), issueCopy, preservePosition,
  );
  renderIssueCollection(
    $("#marked-issue-list"), allIssues.filter(issue => issue.is_marked), tr("尚未标记问题"), tr("点击问题右上角的五角星，即可在这里集中查看。"), preservePosition,
  );
  $("#marked-tab-count").textContent = allIssues.filter(issue => issue.is_marked).length;
}

function issueCard(issue) {
  const english = I18n.language === "en";
  const description = english ? issue.description_en : issue.description_zh;
  const counterexample = english ? issue.counterexample_en : issue.counterexample_zh;
  const suggestionText = english ? issue.suggestion_en : issue.suggestion_zh;
  const enrichmentStatus = english ? issue.enrichment_status_en : issue.enrichment_status;
  const enrichmentError = english ? issue.enrichment_error_en : issue.enrichment_error;
  const card = document.createElement("article");
  card.dataset.issueId = issue.id;
  card.className = `issue-card ${state.selectedIssue === issue.id ? "selected" : ""} ${issue.is_marked ? "marked" : ""}`;
  const head = document.createElement("div"); head.className = "issue-card-head";
  const severity = document.createElement("span"); const level = issue.severity || "待";
  severity.className = `severity ${issue.severity === "高" ? "high" : issue.severity === "低" ? "low" : issue.severity ? "" : "pending"}`; severity.textContent = tr(level); severity.title = tr(level);
  const title = document.createElement("div"); title.className = "issue-title";
  const strong = document.createElement("strong"); strong.textContent = description || tr("{function} 存在静态不一致候选", { function: issue.function_name });
  const path = document.createElement("code"); path.textContent = `${issue.source_file}:${issue.start_line || "?"}`;
  title.append(strong, path); const confidence = document.createElement("span"); confidence.className = "confidence"; confidence.textContent = issue.confidence == null ? "—" : `${issue.confidence}%`;
  const mark = document.createElement("button"); mark.type = "button"; mark.className = `mark-button ${issue.is_marked ? "active" : ""}`;
  mark.textContent = issue.is_marked ? "★" : "☆"; mark.title = issue.is_marked ? tr("取消标记") : tr("标记此问题");
  mark.setAttribute("aria-label", mark.title); mark.setAttribute("aria-pressed", String(Boolean(issue.is_marked)));
  mark.addEventListener("click", event => { event.stopPropagation(); toggleIssueMarked(issue, mark); });
  head.append(severity, title, confidence, mark);
  head.addEventListener("click", () => selectIssue(issue));
  const body = document.createElement("div"); body.className = "issue-card-body";
  if (enrichmentStatus === "failed") {
    const error = document.createElement("p"); error.className = "enrich-error"; error.textContent = tr(enrichmentError || (english ? "英文说明生成失败" : "中文说明生成失败")); body.append(error);
  } else if (enrichmentStatus !== "ready") {
    const pending = document.createElement("p"); pending.textContent = tr(english ? "已发现问题，正在生成英文说明、问题反例和修改建议…" : "已发现问题，正在生成中文说明、问题反例和修改建议…"); body.append(pending);
  }
  if (counterexample) {
    const example = document.createElement("section"); example.className = "counterexample";
    const label = document.createElement("h4"); label.textContent = tr("问题反例（静态推理）");
    const content = document.createElement("p"); content.textContent = counterexample;
    example.append(label, content); body.append(example);
  }
  if (suggestionText) { const label = document.createElement("h4"); label.textContent = tr("修改建议"); const suggestion = document.createElement("p"); suggestion.textContent = suggestionText; body.append(label, suggestion); }
  const traceSection = issueTrace(issue, english);
  if (traceSection) body.append(traceSection);
  const rawDetails = document.createElement("details"); rawDetails.className = "raw-report";
  const rawSummary = document.createElement("summary"); rawSummary.textContent = tr("查看解读前的原始验证报告");
  const rawContent = document.createElement("pre"); rawContent.textContent = JSON.stringify(issue.raw || {}, null, 2);
  rawDetails.append(rawSummary, rawContent); body.append(rawDetails);
  const actions = document.createElement("div"); actions.className = "issue-actions";
  const locate = document.createElement("button"); locate.type = "button"; locate.className = "link-button"; locate.textContent = tr("定位源码 →"); locate.addEventListener("click", () => openSource(issue.source_file, issue.start_line, issue.end_line));
  const status = document.createElement("span"); status.className = `enrich-state ${enrichmentStatus === "enriching" ? "loading" : ""}`;
  status.textContent = enrichmentStatus === "ready" ? tr(english ? "英文解读已完成" : "中文解读已完成") : enrichmentStatus === "failed" ? "" : tr(english ? "生成英文说明" : "生成中文说明");
  actions.append(locate, status);
  if (enrichmentStatus === "failed" || enrichmentStatus === "ready") { const retry = document.createElement("button"); retry.type = "button"; retry.className = "link-button"; retry.textContent = enrichmentStatus === "ready" ? tr("重新解读") : tr("重新生成"); retry.addEventListener("click", () => retryEnrichment(issue.id)); actions.append(retry); }
  body.append(actions); card.append(head, body); return card;
}

const SPEC_KIND_NAMES = { intent: "设计意图", domain: "领域规约", code: "函数规约" };

function issueTrace(issue, english) {
  const rules = issue.violated_specs;
  const tracing = rules == null && ["pending", "enriching"].includes(issue.enrichment_status);
  if (rules == null && !tracing) return null;
  const trace = document.createElement("details"); trace.className = "issue-trace";
  const heading = document.createElement("summary");
  heading.textContent = tracing ? tr("违反的规约 · 待追溯")
    : rules.length ? tr("违反的规约 · {count} 条", { count: rules.length }) : tr("违反的规约 · 未定位");
  trace.append(heading);
  (rules || []).forEach(rule => {
    const item = document.createElement("div"); item.className = "issue-trace-item";
    const button = document.createElement("button"); button.type = "button"; button.className = "issue-trace-link";
    const kind = tr(SPEC_KIND_NAMES[rule.kind] || "规约");
    button.textContent = `【${rule.rule_id}】${kind}${rule.category ? ` · ${rule.category}` : ""} ↗`;
    button.title = rule.source_line ? `${rule.source_file}:${rule.source_line}` : rule.source_file;
    button.addEventListener("click", () => navigateToSpec(rule));
    const content = document.createElement("p"); content.textContent = rule.content;
    const reason = document.createElement("small");
    reason.textContent = tr("对应证据：“{quote}” · {reason}", { quote: rule.evidence_quote, reason: (english && rule.reason_en) || rule.reason });
    item.append(button, content, reason); trace.append(item);
  });
  if (!rules?.length) {
    const empty = document.createElement("p"); empty.className = "issue-trace-empty";
    empty.textContent = tracing ? tr("正在根据原始验证证据查找对应条款…")
      : issue.trace_candidates ? tr("现有证据不足以可靠定位违反的具体条款，请人工核对原始报告。") : tr("没有可追溯的规约条款。");
    trace.append(empty);
  }
  return trace;
}

function navigateToSpec(rule) {
  if (rule.kind === "code") {
    openSource(rule.source_file, rule.source_line, rule.source_line, { ruleId: rule.rule_id });
    return;
  }
  const file = state.materialFiles.find(item => item.category === rule.kind && item.path === rule.source_file);
  if (!file) { toast(tr("对应规约文件不在当前任务的材料中"), "error"); return; }
  openMaterial(file, { ruleId: rule.rule_id, searchMatch: { line: rule.source_line || 1, column: 1, length: 0 } });
}

function selectIssue(issue) {
  state.selectedIssue = issue.id;
  $$(".issue-card", $(".inspector")).forEach(card => card.classList.toggle("selected", card.dataset.issueId === String(issue.id)));
  openSource(issue.source_file, issue.start_line, issue.end_line);
}

async function toggleIssueMarked(issue, button) {
  const selection = state.selectionRequest;
  button.disabled = true;
  try {
    const updated = await api(`/api/issues/${issue.id}/mark`, { method: "POST" });
    if (selection !== state.selectionRequest) return;
    upsertIssue(updated, false);
    toast(updated.is_marked ? tr("已加入标记问题") : tr("已取消问题标记"));
  } catch (error) {
    button.disabled = false;
    toast(error.message, "error");
  }
}

async function retryEnrichment(id) {
  const selection = state.selectionRequest;
  const language = I18n.language;
  try { const issue = await api(`/api/issues/${id}/retry?language=${language}`, { method: "POST" }); if (selection !== state.selectionRequest) return; upsertIssue(issue, false); toast(tr(language === "en" ? "已重新提交英文解读" : "已重新提交中文解读")); }
  catch (error) { toast(error.message, "error"); }
}

function selectInspectorTab(name) {
  $$(".inspector-tab").forEach(tab => tab.classList.toggle("active", tab.dataset.tab === name));
  $("#issues-tab").classList.toggle("hidden", name !== "issues");
  $("#marked-tab").classList.toggle("hidden", name !== "marked");
  $("#logs-tab").classList.toggle("hidden", name !== "logs");
  if (name === "logs") $("#log-output").scrollTop = $("#log-output").scrollHeight;
}

function renderLogs() { const output = $("#log-output"); output.replaceChildren(); state.logs.forEach(appendLog); output.scrollTop = output.scrollHeight; }
function appendLog(item) {
  const output = $("#log-output"); const nearBottom = output.scrollHeight - output.scrollTop - output.clientHeight < 60;
  const line = document.createElement("div"); line.className = `log-line ${item.stream === "system" ? "system" : ""}`; line.textContent = item.line; output.append(line);
  while (output.children.length > 1000) output.firstChild.remove(); if (nearBottom) output.scrollTop = output.scrollHeight;
}

function openCreateDialog() {
  resetCreateForm(); $("#create-dialog").showModal();
}

function resetCreateForm() {
  state.uploadPercent = null;
  state.uploadFiles = []; state.archiveFile = null; state.selectedUploadPaths.clear(); state.projectName = ""; state.domainFiles = []; state.intentFiles = [];
  $("#archive-summary").textContent = "";
  $("#create-form").reset(); $("#upload-tree-wrap").classList.add("hidden"); $("#upload-tree").replaceChildren(); $("#material-files").replaceChildren();
  $("#submit-task").disabled = true; $("#submit-task").textContent = tr("新建任务"); $("#upload-progress-wrap").classList.add("hidden"); $("#upload-progress-wrap").classList.remove("processing");
}

function onDirectorySelected(event) {
  const files = [...event.target.files]; if (!files.length) return;
  state.archiveFile = null; $("#archive-input").value = "";
  const first = files[0].webkitRelativePath || files[0].name; const root = first.split("/")[0];
  state.projectName = root || tr("未命名工程");
  state.uploadFiles = files.map(file => {
    const full = file.webkitRelativePath || file.name;
    const path = full.startsWith(root + "/") ? full.slice(root.length + 1) : full;
    return { file, path };
  }).sort((a,b) => a.path.localeCompare(b.path));
  state.selectedUploadPaths = new Set(state.uploadFiles.map(item => item.path));
  $("#task-name-input").value = state.projectName; $("#upload-root-name").textContent = state.projectName; $("#upload-tree-wrap").classList.remove("hidden");
  renderUploadTree();
}

function onArchiveSelected(event) {
  const file = event.target.files[0]; if (!file) return;
  if (!file.name.toLowerCase().endsWith(".zip")) {
    event.target.value = ""; toast(tr("请选择 ZIP 文件"), "error"); return;
  }
  state.archiveFile = file; state.uploadFiles = []; state.selectedUploadPaths.clear();
  state.projectName = file.name.slice(0, -4) || file.name;
  $("#directory-input").value = ""; $("#task-name-input").value = state.projectName;
  $("#upload-tree-wrap").classList.add("hidden"); $("#upload-tree").replaceChildren();
  updateUploadSummary();
}

function renderUploadTree() {
  const container = $("#upload-tree"); container.replaceChildren();
  state.uploadFiles.forEach(item => {
    const row = document.createElement("label"); row.className = "upload-file"; row.style.setProperty("--depth", Math.max(0, item.path.split("/").length - 1));
    const check = document.createElement("input"); check.type = "checkbox"; check.checked = state.selectedUploadPaths.has(item.path);
    check.addEventListener("change", () => { check.checked ? state.selectedUploadPaths.add(item.path) : state.selectedUploadPaths.delete(item.path); updateUploadSummary(); });
    const name = document.createElement("span"); name.textContent = item.path; name.title = item.path; row.append(check, name); container.append(row);
  }); updateUploadSummary();
}

function updateUploadSummary() {
  const archive = state.archiveFile;
  $("#archive-summary").textContent = archive ? tr("{name} · {size} · 上传后解压验证", { name: archive.name, size: formatBytes(archive.size) }) : "";
  if (archive) {
    const limitOk = !state.config || archive.size <= state.config.max_project_bytes;
    if (!limitOk) $("#archive-summary").textContent += ` · ${tr("ZIP 文件超过上传大小限制")}`;
    updateCreateAction(limitOk); return;
  }
  const selected = state.uploadFiles.filter(item => state.selectedUploadPaths.has(item.path)); const bytes = selected.reduce((sum,item) => sum + item.file.size, 0);
  $("#upload-stats").textContent = tr("已选 {selected}/{total} 个文件 · {size}", { selected: selected.length, total: state.uploadFiles.length, size: formatBytes(bytes) });
  const all = selected.length === state.uploadFiles.length && selected.length > 0; const some = selected.length > 0 && !all;
  $("#select-all-files").checked = all; $("#select-all-files").indeterminate = some;
  const limitOk = !state.config || (selected.length <= state.config.max_project_files && bytes <= state.config.max_project_bytes);
  if (!limitOk) $("#upload-stats").textContent += tr(" · 超出限制");
  updateCreateAction(selected.length > 0 && limitOk);
}

function renderMaterials() {
  const wrap = $("#material-files"); wrap.replaceChildren();
  const intents = state.intentFiles.filter(file => !isDocx(file)), requirements = state.intentFiles.filter(isDocx);
  const domainLabel = $("#organize-domain").checked ? tr("领域规约（待整理）") : tr("领域规约");
  [[domainLabel, state.domainFiles], [tr("设计意图"), intents], [tr("需求文档（待整理）"), requirements]].forEach(([type, files]) => files.forEach(file => {
    const chip = document.createElement("span"); chip.className = "material-chip";
    const kind = document.createElement("b"); kind.textContent = type; const name = document.createElement("span"); name.textContent = `${file.name} · ${formatBytes(file.size)}`;
    chip.append(kind, name); wrap.append(chip);
  }));
  updateUploadSummary();
}

function updateCreateAction(sourceReady = null) {
  $$(".material-limit-note", $("#material-files")).forEach(node => node.remove());
  const selected = state.uploadFiles.filter(item => state.selectedUploadPaths.has(item.path));
  if (sourceReady == null) {
    const bytes = selected.reduce((sum,item) => sum + item.file.size, 0);
    sourceReady = state.archiveFile ? !state.config || state.archiveFile.size <= state.config.max_project_bytes
      : selected.length > 0 && (!state.config || (selected.length <= state.config.max_project_files && bytes <= state.config.max_project_bytes));
  }
  const intents = state.intentFiles.filter(file => !isDocx(file)), documents = state.intentFiles.filter(isDocx);
  const sum = files => files.reduce((total, file) => total + file.size, 0);
  const requirementReady = !state.config || (
    intents.length <= state.config.max_material_files && sum(intents) <= state.config.max_material_bytes
    && documents.length <= (state.config.max_requirement_files ?? 10)
    && sum(documents) <= (state.config.max_requirement_bytes ?? 20 * 1024 * 1024)
  );
  const domainBytes = state.domainFiles.reduce((sum, file) => sum + file.size, 0);
  const domainReady = !state.config || (
    state.domainFiles.length <= state.config.max_material_files
    && domainBytes <= state.config.max_material_bytes
  );
  const submit = $("#submit-task");
  submit.disabled = state.creatingTask || !sourceReady || !requirementReady || !domainReady;
  submit.textContent = tr("新建任务");
  if (!requirementReady) {
    const note = document.createElement("span"); note.className = "material-chip material-limit-note"; note.textContent = tr("设计意图数量或总大小超出限制"); $("#material-files").append(note);
  }
  if (!domainReady) {
    const note = document.createElement("span"); note.className = "material-chip material-limit-note"; note.textContent = tr("领域规约数量或总大小超出限制"); $("#material-files").append(note);
  }
}

async function createTask(event) {
  event.preventDefault(); const selected = state.uploadFiles.filter(item => state.selectedUploadPaths.has(item.path)); if (!selected.length && !state.archiveFile) return;
  const form = new FormData(); form.append("name", $("#task-name-input").value.trim() || state.projectName); form.append("project_name", state.projectName);
  if (state.archiveFile) form.append("archive", state.archiveFile, state.archiveFile.name);
  else {
    form.append("source_paths", JSON.stringify(selected.map(item => item.path)));
    selected.forEach(item => form.append("source_files", item.file, item.file.name));
  }
  state.domainFiles.forEach(file => form.append("domain_files", file, file.name));
  state.intentFiles.forEach(file => form.append(isDocx(file) ? "requirement_files" : "intent_files", file, file.name));
  const preprocessing = state.intentFiles.some(isDocx) || ($("#organize-domain").checked && state.domainFiles.length > 0);
  if ($("#organize-domain").checked) form.append("organize_domain", "1");
  state.creatingTask = true;
  const submit = $("#submit-task"); submit.disabled = true; $("#upload-progress-wrap").classList.remove("hidden");
  try {
    const task = await uploadForm("/api/tasks", form, percent => {
      state.uploadPercent = percent;
      $("#upload-progress").style.width = `${percent}%`; $("#upload-progress-text").textContent = percent >= 100 ? tr("正在创建任务…") : tr("正在上传… {percent}%", { percent });
    });
    $("#create-dialog").close(); await loadTasks(); await selectTask(task.id);
    toast(tr(preprocessing ? "任务已创建，正在整理规约材料" : "任务已创建，正在排队验证"));
  } catch (error) {
    toast(error.message, "error"); submit.disabled = false;
  } finally { state.creatingTask = false; }
}

function uploadForm(url, form, onProgress) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest(); request.open("POST", url);
    request.setRequestHeader("X-FM-Web-Token", state.config.token); request.responseType = "json";
    request.upload.onprogress = event => { if (event.lengthComputable) onProgress(Math.round(event.loaded / event.total * 100)); };
    request.onload = () => request.status >= 200 && request.status < 300 ? resolve(request.response) : reject(new Error(request.response?.error || tr("上传失败（{status}）", { status: request.status })));
    request.onerror = () => reject(new Error(tr("上传连接失败"))); request.send(form);
  });
}

async function endTask() {
  if (!state.selectedTask || !confirm(tr("确定结束当前任务吗？已发现的问题、日志和中间结果都会保留。"))) return;
  const taskId = state.selectedTask.id;
  try {
    const task = await api(`/api/tasks/${taskId}/end`, { method: "POST" });
    if (state.selectedTask?.id === taskId) { Object.assign(state.selectedTask, task); renderTaskHeader(); }
  }
  catch (error) { toast(error.message, "error"); }
}
async function resumeTask() {
  const taskId = state.selectedTask?.id;
  if (!taskId) return;
  try { await api(`/api/tasks/${taskId}/resume`, { method: "POST" }); if (state.selectedTask?.id === taskId) await selectTask(taskId); toast(tr("任务已进入继续验证队列")); }
  catch (error) { toast(error.message, "error"); }
}
async function rerunTask() {
  const taskId = state.selectedTask?.id;
  if (!taskId) return;
  try { const task = await api(`/api/tasks/${taskId}/rerun`, { method: "POST" }); await loadTasks(); if (state.selectedTask?.id === taskId) await selectTask(task.id); toast(tr("已基于原材料创建新的验证任务")); }
  catch (error) { toast(error.message, "error"); }
}
async function deleteTask() {
  if (!state.selectedTask || !confirm(tr("将永久删除“{name}”的服务器端源码副本、材料、日志和报告。此操作不可撤销，是否继续？", { name: state.selectedTask.name }))) return;
  try {
    const id = state.selectedTask.id; await api(`/api/tasks/${id}`, { method: "DELETE" });
    if (state.selectedTask?.id === id) {
      if (state.eventSource) { state.eventSource.close(); state.eventSource = null; }
      state.selectionRequest += 1; state.documentRequest += 1;
      state.selectedTask = null; $("#task-view").classList.add("hidden"); $("#empty-state").classList.remove("hidden");
    }
    await loadTasks(); toast(tr("任务数据已删除"));
  } catch (error) { toast(error.message, "error"); }
}

async function openReports() {
  if (!state.selectedTask) return;
  const taskId = state.selectedTask.id;
  try {
    const reports = await api(`/api/tasks/${taskId}/reports`);
    if (state.selectedTask?.id !== taskId) return;
    state.selectedTask.reports = reports;
  } catch (error) { toast(error.message, "error"); return; }
  renderReportOptions(); $("#report-dialog").showModal();
}

function renderReportOptions() {
  const options = [
    ["zh_html", tr("中文 HTML 报告"), tr("适合直接在浏览器查看和归档"), "zh-html"],
    ["zh_md", tr("中文 Markdown"), tr("便于纳入工程文档或评审流程"), "zh-md"],
    ["zh_json", tr("中文 JSON 数据"), tr("便于后续接入软件工厂处理"), "zh-json"],
    ["original_html", tr("原工具 HTML"), tr("保留原工具生成的交互式报告"), "original-html"],
  ];
  const wrap = $("#report-options"); wrap.replaceChildren(); options.forEach(([key,title,copy,kind]) => {
    const card = document.createElement("div"); card.className = `report-option ${state.selectedTask.reports[key] ? "" : "unavailable"}`;
    const strong = document.createElement("strong"); strong.textContent = tr(title); const p = document.createElement("p"); p.textContent = state.selectedTask.reports[key] ? tr(copy) : tr("报告尚未生成");
    const link = document.createElement("a"); const browserPreview = kind.endsWith("html");
    link.textContent = browserPreview ? tr("浏览器查看 →") : tr("下载报告 →");
    link.href = `/api/tasks/${state.selectedTask.id}/download?kind=${kind}${browserPreview ? "&preview=1" : ""}`;
    if (browserPreview) link.target = "_blank"; card.append(strong,p,link); wrap.append(card);
  });
}

function updateServiceStatus() {
  const label = { connecting: "服务连接中", online: "服务正常", offline: "服务异常" }[state.serviceStatus];
  $("#service-status").className = "service-status" + (state.serviceStatus === "connecting" ? "" : " " + state.serviceStatus);
  $("#service-status [data-service-label]").textContent = tr(label);
}

function setMoreMenuOpen(open) {
  $("#more-menu").classList.toggle("hidden", !open);
  $("#more-button").setAttribute("aria-expanded", String(open));
}

function switchLanguage() {
  I18n.setLanguage(I18n.language === "zh" ? "en" : "zh");
  updateServiceStatus();
  if (state.config) $("#concurrency-label").textContent = tr("并行上限 {count}", { count: state.config.max_concurrent_tasks });
  $("#sidebar-toggle").title = tr($("#app-shell").classList.contains("sidebar-collapsed") ? "展开验证记录" : "收起验证记录");
  $("#file-panel-toggle").title = tr($("#workspace").classList.contains("file-panel-collapsed") ? "展开工程目录" : "收起工程目录");
  renderTaskList();
  if (state.selectedTask) {
    renderTaskHeader(); renderFileTree(); renderIssues();
    if (state.contentSearch) renderContentSearchResults();
    else if ($("#project-search-input").value.trim()) $("#project-search-results").textContent = tr("正在搜索…");
  }
  if (state.materialCategoryPayload && state.currentDocument?.kind === "material") {
    const scrollTop = $("#material-category-content").scrollTop;
    renderMaterialCategories(state.materialCategoryPayload, { categoryKey: state.currentDocument.categoryKey, restoreScroll: scrollTop, searchMatch: state.currentDocument.searchMatch });
  } else if (!state.currentDocument) $("#source-path").textContent = tr("选择文件查看源码");
  if ($("#create-dialog").open) {
    renderMaterials();
    if (state.uploadPercent != null) $("#upload-progress-text").textContent = state.uploadPercent >= 100
      ? tr("正在创建任务…") : tr("正在上传… {percent}%", { percent: state.uploadPercent });
  }
  if ($("#report-dialog").open) renderReportOptions();
  if (isReviewMode(state.selectedTask)) renderRequirementStage();
  requestAnimationFrame(constrainPanelWidths);
}

// ------------------------------------------------ requirement preprocessing review

function applyTaskUpdate(latest) {
  const previous = state.selectedTask.status;
  Object.assign(state.selectedTask, latest);
  if (isReviewMode({ status: previous }) !== isReviewMode(latest)) { selectTask(latest.id); return; }
  renderTaskHeader(); renderTaskMode();
  if (isReviewMode(latest) && latest.status !== previous) loadRequirementReview();
}

function renderTaskMode() {
  const review = isReviewMode(state.selectedTask);
  $("#task-view").classList.toggle("requirement-mode", review);
  $("#requirement-stage").classList.toggle("hidden", !review);
  $("#verification-stage").classList.toggle("hidden", review);
}

async function loadRequirementReview() {
  const task = state.selectedTask;
  if (!isReviewMode(task)) return;
  const taskId = task.id, status = task.status;
  try {
    const review = await api(`/api/tasks/${taskId}/${reviewRoute()}`);
    if (state.selectedTask?.id !== taskId || state.selectedTask.status !== status) return;
    state.requirementReview = review;
    state.requirementCategories = (review.categories || []).map(category => ({ ...category }));
    state.selectedRequirementCategory = state.requirementCategories[0]?.key || null;
    state.requirementViewMode = "preview"; state.requirementPreviewRequest += 1;
    renderRequirementStage();
  } catch (error) { toast(error.message, "error"); }
}

function renderRequirementStage() {
  const task = state.selectedTask; const review = state.requirementReview || {};
  if (!isReviewMode(task)) return;
  const domain = isDomainReview();
  const processing = task.status === (domain ? "domain_preprocessing" : "preprocessing");
  const ready = task.status === (domain ? "awaiting_domain_confirmation" : "awaiting_confirmation");
  const failed = !processing && !ready;
  const requirementStep = $("#requirement-step"), domainStep = $("#domain-step");
  requirementStep.className = domain ? "completed" : "active"; domainStep.className = domain ? "active" : "";
  $("small", requirementStep).textContent = domain && !task.has_intent_sources ? tr("未上传，已跳过") : tr("提取并确认设计意图");
  $("small", domainStep).textContent = !domain && !task.has_domain_sources ? tr("未选择整理，跳过") : tr("分类并人工确认");
  $("#requirement-stage-label").textContent = tr(domain ? "领域规约整理" : "需求预处理");
  $("#requirement-new-files-button").textContent = tr(domain ? "＋ 添加或替换 Markdown/TXT" : "＋ 添加或替换 DOCX");
  $("#requirement-new-files").accept = domain ? ".md,.txt,text/markdown,text/plain" : ".docx,application/vnd.openxmlformats-officedocument.wordprocessingml.document";
  $("#requirement-new-files-label").textContent = state.newRequirementFiles.length
    ? tr("已选择 {count} 个文件，重新生成时一并处理", { count: state.newRequirementFiles.length })
    : tr(domain ? "可选择新的领域规约，重新生成时一并处理" : "可选择新的需求文档，重新生成时一并处理");
  $("#requirement-review-title").textContent = tr(domain ? "分类确认领域规约" : "分类确认设计意图");
  $("#requirement-review-note").textContent = tr(domain
    ? "请重点检查条款依据、数值、单位与待确认事项；不确定的内容不要作为确定规约。"
    : "请重点检查需求编号、数值、单位、状态转换，以及模型标记为“待确认”的内容。");
  const nextDomain = !domain && task.has_domain_sources;
  $("#requirement-confirm").textContent = tr(domain ? "确认领域规约并开始验证" : nextDomain ? "确认设计意图并继续" : "确认设计意图并开始验证");
  $("#requirement-processing-title").textContent = tr(domain ? "正在生成适合 FM-Agent 的领域规约" : "正在生成适合 FM-Agent 的设计意图");
  $("#requirement-failure-title").textContent = tr(domain ? "领域规约整理失败" : "需求预处理失败");
  $("#requirement-processing").classList.toggle("hidden", !processing);
  $("#requirement-review").classList.toggle("hidden", !ready);
  $("#requirement-failure").classList.toggle("hidden", !failed);
  $("#requirement-reupload").classList.toggle("hidden", processing);
  $("#requirement-state-icon").className = `requirement-state-icon ${processing ? "loading" : ready ? "ready" : "failed"}`;
  $("#requirement-state-title").textContent = processing ? tr(domain ? "正在整理领域规约" : "正在整理需求文档")
    : ready ? tr(domain ? "领域规约已生成，等待人工确认" : "设计意图已生成，等待人工确认") : tr(domain ? "领域规约整理失败" : "需求预处理失败");
  $("#requirement-state-copy").textContent = processing
    ? tr(domain ? "正在读取 Markdown/TXT，并由大模型分类整理成可追溯的领域条款。" : "正在提取 Word 正文和表格，并由大模型生成设计意图。")
    : ready ? tr("由{model}整理，确认后才会进入代码验证。", { model: tr(review.model || "当前配置的模型") })
      : tr("原始材料和源码均已保留，可以修正模型配置后重新生成。");
  $("#requirement-failure-message").textContent = review.error || task.error || tr("未知错误");
  const sources = $("#requirement-review-sources"); sources.replaceChildren();
  (review.documents || []).forEach(info => {
    const chip = document.createElement("span"); chip.className = "intent-review-source";
    const kind = document.createElement("b"); kind.textContent = domain ? "MD/TXT" : "DOCX";
    const detail = info.characters ? tr(" · {characters} 字符 · {chunks} 个分段", { characters: Number(info.characters).toLocaleString(I18n.locale), chunks: info.chunks }) : "";
    chip.append(kind, document.createTextNode(` ${info.name}${detail}`)); sources.append(chip);
  });
  if (ready) renderRequirementCategories();
  setRequirementBusy(false);
}

function countRequirementRules(content) {
  return String(content || "").split("\n")
    .filter(line => /^(?:[-*+] |\d+[.)] )/.test(line) && !line.includes("识别到明确约束")).length;
}

function saveCurrentRequirementCategory() {
  if (state.requirementViewMode !== "edit") return;
  const category = state.requirementCategories.find(item => item.key === state.selectedRequirementCategory);
  const content = $("#requirement-category-content").value;
  if (category && category.content !== content) {
    category.content = content;
    // Editing one category can shift rule numbers, so every preview is rebuilt.
    state.requirementCategories.forEach(item => { item.rendered_html = null; });
  }
}

function setRequirementViewMode(mode) {
  if (state.requirementViewMode === mode) return;
  saveCurrentRequirementCategory();
  state.requirementViewMode = mode;
  renderRequirementCategories();
  if (mode === "edit") $("#requirement-category-content").focus();
}

function showRequirementPreview(html) {
  const preview = $("#requirement-category-preview");
  if (!html) { preview.textContent = tr("本类别暂无内容"); return; }
  // HTML is rendered server-side with raw Markdown HTML disabled.
  preview.innerHTML = html;
  preview.querySelectorAll("a[href]").forEach(link => {
    if (/^https?:/i.test(link.getAttribute("href"))) { link.target = "_blank"; link.rel = "noopener noreferrer"; }
  });
}

async function loadRequirementCategoryPreview(category, requestId) {
  const taskId = state.selectedTask?.id; const categories = state.requirementCategories;
  const snapshot = categories.map(item => item.content);
  $("#requirement-category-preview").textContent = tr("正在生成预览…");
  try {
    const result = await api(`/api/tasks/${taskId}/${reviewRoute()}/preview`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ markdown: composeRequirementMarkdown() }),
    });
    if (requestId !== state.requirementPreviewRequest || state.selectedTask?.id !== taskId
        || state.requirementCategories !== categories || categories.some((item, index) => item.content !== snapshot[index])) return;
    const updated = new Map(result.categories.map(item => [item.key, item]));
    categories.forEach(item => {
      const next = updated.get(item.key);
      if (next) { item.content = next.content; item.rendered_html = next.rendered_html; }
    });
    renderRequirementCategories();
  } catch (error) {
    if (requestId === state.requirementPreviewRequest && state.requirementViewMode === "preview")
      $("#requirement-category-preview").textContent = tr("预览失败：{message}。可切换到编辑查看原文。", { message: error.message });
  }
}

function renderRequirementCategories() {
  const requestId = ++state.requirementPreviewRequest;
  const list = $("#requirement-category-list"); list.replaceChildren();
  state.requirementCategories.forEach(category => {
    const button = document.createElement("button"); button.type = "button";
    button.className = `requirement-category-item ${category.key === state.selectedRequirementCategory ? "active" : ""} ${category.key === "questions" ? "questions" : ""}`;
    const title = document.createElement("span"); title.textContent = tr(category.title);
    const count = document.createElement("b"); count.textContent = countRequirementRules(category.content);
    button.append(title, count);
    button.addEventListener("click", () => {
      saveCurrentRequirementCategory(); state.selectedRequirementCategory = category.key; renderRequirementCategories();
    });
    list.append(button);
  });
  const current = state.requirementCategories.find(item => item.key === state.selectedRequirementCategory);
  if (!current) return;
  $("#requirement-category-title").textContent = tr(current.title);
  $("#requirement-category-description").textContent = tr(current.description || "");
  $("#requirement-category-count").textContent = tr("{count} 条", { count: countRequirementRules(current.content) });
  $("#requirement-category-content").value = current.content || "";
  const previewMode = state.requirementViewMode === "preview";
  $("#requirement-category-preview").classList.toggle("hidden", !previewMode);
  $("#requirement-category-content").classList.toggle("hidden", previewMode);
  $("#requirement-view-preview").setAttribute("aria-pressed", String(previewMode));
  $("#requirement-view-edit").setAttribute("aria-pressed", String(!previewMode));
  if (previewMode) {
    if (current.rendered_html == null) loadRequirementCategoryPreview(current, requestId);
    else showRequirementPreview(current.rendered_html);
  }
}

function onRequirementCategoryInput() {
  saveCurrentRequirementCategory();
  const current = state.requirementCategories.find(item => item.key === state.selectedRequirementCategory);
  if (!current) return;
  const count = countRequirementRules(current.content);
  $("#requirement-category-count").textContent = tr("{count} 条", { count });
  const badge = $(".requirement-category-item.active b", $("#requirement-category-list"));
  if (badge) badge.textContent = count;
}

function composeRequirementMarkdown() {
  saveCurrentRequirementCategory();
  // Category headings stay in Chinese: the server parses them to assign rule IDs.
  const lines = isDomainReview() ? ["# 领域规约（经人工确认）"] : ["# 设计意图（由需求文档整理）"];
  state.requirementCategories.forEach(category => {
    lines.push("", `## ${category.title}`, "", String(category.content || "").trim() || "- 未识别到明确约束。");
  });
  return `${lines.join("\n").trim()}\n`;
}

function setRequirementBusy(busy, message = "") {
  ["#requirement-confirm", "#requirement-regenerate", "#requirement-retry", "#requirement-new-files-button"]
    .forEach(selector => { const node = $(selector); node.disabled = busy; node.classList.toggle("disabled", busy); });
  const label = $("#requirement-action-state"); label.textContent = message; label.classList.toggle("loading", busy);
}

async function confirmRequirements() {
  const task = state.selectedTask; if (!task) return;
  const domain = isDomainReview();
  setRequirementBusy(true, tr("正在保存确认结果…"));
  try {
    const updated = await api(`/api/tasks/${task.id}/${reviewRoute()}/confirm`, {
      method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ markdown: composeRequirementMarkdown() }),
    });
    toast(tr(updated.status === "queued" ? "已确认，任务进入验证队列" : domain ? "已确认领域规约" : "已确认设计意图，正在整理领域规约"));
    if (state.selectedTask?.id === task.id) applyTaskUpdate(updated);
  } catch (error) { setRequirementBusy(false); toast(error.message, "error"); }
}

async function regenerateRequirements() {
  const task = state.selectedTask; if (!task) return;
  if (isReviewMode(task) && task.status.startsWith("awaiting") && !confirm(tr("重新生成会覆盖当前未确认的修改，是否继续？"))) return;
  const files = state.newRequirementFiles;
  setRequirementBusy(true, tr("正在提交…"));
  try {
    let options = { method: "POST" };
    if (files.length) {
      const form = new FormData(); files.forEach(file => form.append("files", file, file.name));
      options = { method: "POST", body: form };
    }
    const updated = await api(`/api/tasks/${task.id}/${reviewRoute()}/regenerate`, options);
    state.newRequirementFiles = []; $("#requirement-new-files").value = "";
    toast(tr("已重新提交整理"));
    if (state.selectedTask?.id === task.id) applyTaskUpdate(updated);
  } catch (error) { setRequirementBusy(false); toast(error.message, "error"); }
}

async function reviseIntent() {
  const task = state.selectedTask; if (!task) return;
  if (!confirm(tr("将基于当前设计意图创建一个新任务，确认修改后重新验证；原任务保留。是否继续？"))) return;
  try {
    const created = await api(`/api/tasks/${task.id}/revise`, { method: "POST" });
    await loadTasks(); await selectTask(created.id);
    toast(tr("已创建调整设计意图的新任务"));
  } catch (error) { toast(error.message, "error"); }
}

boot();
