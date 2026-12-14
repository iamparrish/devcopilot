/**
 * Application bootstrap and UI event orchestration for DevCopilot.
 */

import { analyzeCode, fetchMeta, mapErrorToDisplay } from "./api.js";
import {
  clearClientApiConfig,
  loadClientApiConfig,
  saveClientApiConfig,
} from "./client_config.js";
import { clearHistoryEntries, loadHistory, saveHistoryEntry } from "./history.js";
import { renderResults } from "./render.js";
import { loadSamples } from "./samples.js";
import { initTheme } from "./theme.js";

const MAX_CODE_CHARS = 20_000;
const MAX_UPLOAD_BYTES = 150_000;
const TOAST_DURATION_MS = 2600;
const STEPPER_TICK_MS = 850;
const PIPELINE_MESSAGES = [
  "Validating payload and checking rate limits…",
  "Running deterministic static pattern rules…",
  "Running Gemini line-by-line lifecycle review…",
  "Merging findings and computing ship verdict…",
];

function collectDomRefs() {
  return {
    aiStatusPill: document.getElementById("ai-status-pill"),
    aiStatusText: document.getElementById("ai-status-text"),
    apiConfigBtn: document.getElementById("api-config-btn"),
    apiConfigDialog: document.getElementById("api-config-dialog"),
    apiConfigForm: document.getElementById("api-config-form"),
    apiKeyInput: document.getElementById("api-key-input"),
    apiModelSelect: document.getElementById("api-model-select"),
    apiBackendInput: document.getElementById("api-backend-input"),
    apiPersistCheckbox: document.getElementById("api-persist-checkbox"),
    apiClearBtn: document.getElementById("api-clear-btn"),
    apiCancelBtn: document.getElementById("api-cancel-btn"),
    themeButtons: document.querySelectorAll("[data-theme-choice]"),
    modeTabs: Array.from(document.querySelectorAll("#mode-tabs [role='radio']")),
    lifecycleChips: Array.from(document.querySelectorAll("[data-lifecycle-mode]")),
    modeDescription: document.getElementById("mode-description"),
    languageSelect: document.getElementById("language-select"),
    sampleMenuBtn: document.getElementById("sample-menu-btn"),
    sampleMenu: document.getElementById("sample-menu"),
    uploadFileBtn: document.getElementById("upload-file-btn"),
    fileUploadInput: document.getElementById("file-upload-input"),
    clearBtn: document.getElementById("clear-btn"),
    dropzone: document.getElementById("editor-dropzone"),
    dropOverlay: document.getElementById("drop-overlay"),
    gutter: document.getElementById("editor-gutter"),
    editorFrameLabel: document.getElementById("editor-frame-label"),
    codeInput: document.getElementById("code-input"),
    charCounter: document.getElementById("char-counter"),
    errorLogWrap: document.getElementById("error-log-wrap"),
    errorLogInput: document.getElementById("error-log-input"),
    useAiSwitch: document.getElementById("use-ai-switch"),
    analyzeBtn: document.getElementById("analyze-btn"),
    cancelBtn: document.getElementById("cancel-btn"),
    shortcutHint: document.getElementById("analyze-shortcut-hint"),
    emptyState: document.getElementById("empty-state"),
    loadingState: document.getElementById("loading-state"),
    pipelineSteps: Array.from(document.querySelectorAll("#pipeline-stepper .step-pill")),
    loadingStatusText: document.getElementById("loading-status-text"),
    errorState: document.getElementById("error-state"),
    errorTitle: document.getElementById("error-title"),
    errorMessage: document.getElementById("error-message"),
    errorRequestId: document.getElementById("error-request-id"),
    retryBtn: document.getElementById("retry-btn"),
    resultsOutput: document.getElementById("results-output"),
    heroDemoBtn: document.getElementById("hero-demo-btn"),
    emptyDemoBtn: document.getElementById("empty-demo-btn"),
    quickDemoBtns: Array.from(document.querySelectorAll("[data-quick-demo]")),
    heroPasteBtn: document.getElementById("hero-paste-btn"),
    copyCiBtn: document.getElementById("copy-ci-btn"),
    ciCliSnippet: document.getElementById("ci-cli-snippet"),
    footerVersion: document.getElementById("footer-version"),
    historyOpenBtn: document.getElementById("history-open-btn"),
    historyBackdrop: document.getElementById("history-backdrop"),
    historyCloseBtn: document.getElementById("history-close-btn"),
    historyList: document.getElementById("history-list"),
    historyNote: document.getElementById("history-note"),
    historyClearBtn: document.getElementById("history-clear-btn"),
    shortcutsOpenBtn: document.getElementById("shortcuts-open-btn"),
    shortcutsDialog: document.getElementById("shortcuts-dialog"),
    shortcutsCloseBtn: document.getElementById("shortcuts-close-btn"),
    toastRegion: document.getElementById("toast-region"),
  };
}

function createInitialState() {
  return {
    mode: "review",
    useAi: true,
    maxCodeChars: MAX_CODE_CHARS,
    modeDescriptions: {
      review: "General review covering bugs, performance, maintainability, and style.",
      security: "OWASP-style audit for injection, secrets, unsafe deserialization, and weak crypto.",
      debug: "Correlate code with an error log or stack trace to pinpoint root cause.",
      diff: "Analyze a unified git diff for risk, PR metadata, and review comments.",
      tests: "Generate edge-case unit tests and identify untested code paths.",
    },
    inFlightController: null,
    activeRequestSeq: 0,
    stepperTimer: null,
    gutterTimer: null,
    lastFocusedBeforeModal: null,
    samplesByMode: {},
  };
}

function showToast(toastRegion, text) {
  const toast = document.createElement("div");
  toast.className = "toast";
  toast.textContent = text;
  toastRegion.appendChild(toast);
  window.setTimeout(() => toast.remove(), TOAST_DURATION_MS);
}

async function copyTextWithToast(toastRegion, text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showToast(toastRegion, `${label} copied to clipboard`);
  } catch {
    showToast(toastRegion, `Could not copy ${label} automatically`);
  }
}

function downloadFileWithToast(toastRegion, filename, content, mime) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
  showToast(toastRegion, `Downloaded ${filename}`);
}

function syncEditorFrameLabel(refs) {
  if (!refs.editorFrameLabel) return;
  const opt = refs.languageSelect.selectedOptions && refs.languageSelect.selectedOptions[0];
  const langName = opt ? opt.textContent : "Auto-detect";
  refs.editorFrameLabel.textContent = `Source Buffer · ${langName}`;
}

function syncGutterAndCounter(refs, state) {
  const text = refs.codeInput.value;
  const lineCount = text ? text.split(/\r?\n/).length : 1;
  const len = text.length;
  refs.charCounter.textContent = `${len.toLocaleString()} / ${state.maxCodeChars.toLocaleString()} chars · ${lineCount} line${lineCount === 1 ? "" : "s"}`;
  if (len > state.maxCodeChars) refs.charCounter.dataset.state = "limit";
  else if (len >= state.maxCodeChars * 0.85) refs.charCounter.dataset.state = "warn";
  else refs.charCounter.dataset.state = "ok";
  syncEditorFrameLabel(refs);

  window.clearTimeout(state.gutterTimer);
  state.gutterTimer = window.setTimeout(() => {
    refs.gutter.textContent = Array.from({ length: lineCount }, (_, idx) => String(idx + 1)).join("\n");
    refs.gutter.scrollTop = refs.codeInput.scrollTop;
  }, 30);
}

function renderSampleMenu(refs, state) {
  refs.sampleMenu.replaceChildren();
  const samples = state.samplesByMode[state.mode] || [];
  if (samples.length === 0) {
    const empty = document.createElement("div");
    empty.className = "sample-empty";
    empty.textContent = "No samples available for this mode.";
    refs.sampleMenu.appendChild(empty);
    return;
  }
  for (const sample of samples) {
    const item = document.createElement("button");
    item.type = "button";
    item.className = "sample-item";
    item.setAttribute("role", "menuitem");

    const title = document.createElement("span");
    title.className = "sample-item-title";
    title.textContent = sample.title;
    const meta = document.createElement("span");
    meta.className = "sample-item-meta";
    meta.textContent = sample.meta;

    item.append(title, meta);
    item.addEventListener("click", () => {
      refs.codeInput.value = sample.code;
      refs.languageSelect.value = sample.language;
      refs.errorLogInput.value = sample.errorLog || "";
      syncGutterAndCounter(refs, state);
      refs.sampleMenu.hidden = true;
      refs.sampleMenuBtn.setAttribute("aria-expanded", "false");
      showToast(refs.toastRegion, `Loaded sample: ${sample.title}`);
    });
    refs.sampleMenu.appendChild(item);
  }
}

function applyModeSelection(refs, state, nextMode) {
  state.mode = nextMode;
  for (const tab of refs.modeTabs) {
    const active = tab.dataset.mode === nextMode;
    tab.setAttribute("aria-checked", active ? "true" : "false");
    tab.tabIndex = active ? 0 : -1;
  }
  for (const chip of refs.lifecycleChips) {
    if (chip.dataset.lifecycleMode === nextMode) chip.setAttribute("aria-current", "true");
    else chip.removeAttribute("aria-current");
  }
  refs.modeDescription.textContent = state.modeDescriptions[nextMode] || "";
  refs.errorLogWrap.hidden = nextMode !== "debug";
  refs.codeInput.placeholder =
    nextMode === "diff"
      ? "Paste a unified git diff (diff --git a/... b/...) or drop a .diff/.patch file…"
      : "Paste source code, a snippet, or drop a file here…";
  renderSampleMenu(refs, state);
}

function bindModeControls(refs, state) {
  refs.modeTabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => applyModeSelection(refs, state, tab.dataset.mode));
    tab.addEventListener("keydown", (event) => {
      let nextIdx = null;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIdx = (idx + 1) % refs.modeTabs.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIdx = (idx - 1 + refs.modeTabs.length) % refs.modeTabs.length;
      }
      if (nextIdx === null) return;
      event.preventDefault();
      const nextTab = refs.modeTabs[nextIdx];
      applyModeSelection(refs, state, nextTab.dataset.mode);
      nextTab.focus();
    });
  });

  refs.lifecycleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      applyModeSelection(refs, state, chip.dataset.lifecycleMode);
      refs.codeInput.focus();
    });
  });

  refs.sampleMenuBtn.addEventListener("click", () => {
    const nextOpen = refs.sampleMenu.hidden;
    refs.sampleMenu.hidden = !nextOpen;
    refs.sampleMenuBtn.setAttribute("aria-expanded", nextOpen ? "true" : "false");
  });

  document.addEventListener("click", (event) => {
    if (
      !refs.sampleMenu.hidden &&
      !refs.sampleMenu.contains(event.target) &&
      !refs.sampleMenuBtn.contains(event.target)
    ) {
      refs.sampleMenu.hidden = true;
      refs.sampleMenuBtn.setAttribute("aria-expanded", "false");
    }
  });
}

async function handleUploadedFile(refs, state, file) {
  if (!file) return;
  if (file.size > MAX_UPLOAD_BYTES) {
    showToast(refs.toastRegion, "File is too large; maximum code size is 20,000 characters.");
    return;
  }
  const text = await file.text();
  if (text.includes("\u0000")) {
    showToast(refs.toastRegion, "Binary files are not supported.");
    return;
  }
  if (text.length > state.maxCodeChars) {
    showToast(refs.toastRegion, `File exceeds ${state.maxCodeChars.toLocaleString()} characters.`);
    return;
  }
  refs.codeInput.value = text;
  if (file.name.endsWith(".diff") || file.name.endsWith(".patch")) {
    applyModeSelection(refs, state, "diff");
    refs.languageSelect.value = "diff";
  }
  syncGutterAndCounter(refs, state);
  showToast(refs.toastRegion, `Loaded ${file.name}`);
}

function bindEditorAndUpload(refs, state, setViewState) {
  refs.codeInput.addEventListener("scroll", () => {
    refs.gutter.scrollTop = refs.codeInput.scrollTop;
  });
  refs.codeInput.addEventListener("input", () => syncGutterAndCounter(refs, state));
  refs.languageSelect.addEventListener("change", () => syncEditorFrameLabel(refs));

  refs.uploadFileBtn.addEventListener("click", () => refs.fileUploadInput.click());
  refs.fileUploadInput.addEventListener("change", () => {
    const file = refs.fileUploadInput.files && refs.fileUploadInput.files[0];
    handleUploadedFile(refs, state, file);
    refs.fileUploadInput.value = "";
  });

  ["dragenter", "dragover"].forEach((evName) => {
    refs.dropzone.addEventListener(evName, (event) => {
      event.preventDefault();
      refs.dropzone.dataset.dragover = "true";
      refs.dropOverlay.hidden = false;
    });
  });
  ["dragleave", "drop"].forEach((evName) => {
    refs.dropzone.addEventListener(evName, (event) => {
      event.preventDefault();
      refs.dropzone.dataset.dragover = "false";
      refs.dropOverlay.hidden = true;
    });
  });
  refs.dropzone.addEventListener("drop", (event) => {
    const file = event.dataTransfer && event.dataTransfer.files && event.dataTransfer.files[0];
    if (file) handleUploadedFile(refs, state, file);
  });

  refs.clearBtn.addEventListener("click", () => {
    if (state.inFlightController) state.inFlightController.abort();
    refs.codeInput.value = "";
    refs.errorLogInput.value = "";
    refs.languageSelect.value = "auto";
    setViewState("empty");
    syncGutterAndCounter(refs, state);
    refs.codeInput.focus();
  });

  refs.useAiSwitch.addEventListener("click", () => {
    state.useAi = !state.useAi;
    refs.useAiSwitch.setAttribute("aria-checked", state.useAi ? "true" : "false");
  });
}

function buildResultHandlers(refs, retryWithAi, openApiConfig) {
  return {
    onCopy: (text, label) => copyTextWithToast(refs.toastRegion, text, label),
    onDownload: (filename, content, mime) => downloadFileWithToast(refs.toastRegion, filename, content, mime),
    onRetryWithAi: retryWithAi,
    onOpenApiConfig: openApiConfig,
  };
}

function createApiConfigControls(refs, state, refreshMeta) {
  const openApiConfig = () => {
    const cfg = loadClientApiConfig();
    refs.apiKeyInput.value = cfg.apiKey;
    refs.apiModelSelect.value = cfg.model;
    refs.apiBackendInput.value = cfg.backendUrl;
    refs.apiPersistCheckbox.checked = cfg.persist;
    state.lastFocusedBeforeModal = document.activeElement;
    if (typeof refs.apiConfigDialog.showModal === "function") refs.apiConfigDialog.showModal();
    else refs.apiConfigDialog.setAttribute("open", "true");
    refs.apiKeyInput.focus();
  };

  const closeApiConfig = () => {
    if (typeof refs.apiConfigDialog.close === "function" && refs.apiConfigDialog.open) {
      refs.apiConfigDialog.close();
    } else {
      refs.apiConfigDialog.removeAttribute("open");
    }
    if (state.lastFocusedBeforeModal instanceof HTMLElement) state.lastFocusedBeforeModal.focus();
  };

  refs.apiConfigBtn.addEventListener("click", openApiConfig);
  refs.apiCancelBtn.addEventListener("click", closeApiConfig);
  refs.apiConfigDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeApiConfig();
  });
  refs.apiConfigForm.addEventListener("submit", (event) => {
    event.preventDefault();
    saveClientApiConfig({
      apiKey: refs.apiKeyInput.value,
      model: refs.apiModelSelect.value,
      backendUrl: refs.apiBackendInput.value,
      persist: refs.apiPersistCheckbox.checked,
    });
    closeApiConfig();
    refreshMeta();
    showToast(refs.toastRegion, "API settings saved");
  });
  refs.apiClearBtn.addEventListener("click", () => {
    clearClientApiConfig();
    refs.apiKeyInput.value = "";
    refs.apiBackendInput.value = "";
    closeApiConfig();
    refreshMeta();
    showToast(refs.toastRegion, "Cleared saved API settings");
  });

  return { openApiConfig, closeApiConfig };
}

function createHistoryControls(refs, state, setViewState, retryWithAi, openApiConfig) {
  const renderHistoryDrawer = () => {
    const historyState = loadHistory();
    refs.historyNote.hidden = historyState.available;
    refs.historyList.replaceChildren();
    if (historyState.items.length === 0) {
      const empty = document.createElement("p");
      empty.className = "mode-description";
      empty.textContent = "No saved analyses yet.";
      refs.historyList.appendChild(empty);
      return;
    }
    for (const item of historyState.items) {
      const btn = document.createElement("button");
      btn.type = "button";
      btn.className = "history-item";
      const top = document.createElement("strong");
      top.textContent = `${item.mode.toUpperCase()} · ${item.verdict} (${item.score}/100)`;
      const sub = document.createElement("span");
      sub.className = "mode-description";
      sub.textContent = `${new Date(item.savedAt).toLocaleString()} · ${item.id.slice(0, 8)}`;
      btn.append(top, sub);
      btn.addEventListener("click", () => {
        applyModeSelection(refs, state, item.mode);
        refs.codeInput.value = item.code;
        refs.languageSelect.value = item.language || "auto";
        refs.errorLogInput.value = item.errorLog || "";
        syncGutterAndCounter(refs, state);
        renderResults(refs.resultsOutput, item.response, item.code, buildResultHandlers(refs, retryWithAi, openApiConfig));
        setViewState("results");
        closeHistory();
      });
      refs.historyList.appendChild(btn);
    }
  };

  const openHistory = () => {
    state.lastFocusedBeforeModal = document.activeElement;
    renderHistoryDrawer();
    refs.historyBackdrop.hidden = false;
    refs.historyCloseBtn.focus();
  };

  const closeHistory = () => {
    refs.historyBackdrop.hidden = true;
    if (state.lastFocusedBeforeModal instanceof HTMLElement) state.lastFocusedBeforeModal.focus();
  };

  refs.historyOpenBtn.addEventListener("click", openHistory);
  refs.historyCloseBtn.addEventListener("click", closeHistory);
  refs.historyBackdrop.addEventListener("click", (event) => {
    if (event.target === refs.historyBackdrop) closeHistory();
  });
  refs.historyClearBtn.addEventListener("click", () => {
    clearHistoryEntries();
    renderHistoryDrawer();
    showToast(refs.toastRegion, "Cleared analysis history");
  });

  return { closeHistory };
}

function createShortcutsControls(refs, state) {
  const openShortcuts = () => {
    state.lastFocusedBeforeModal = document.activeElement;
    if (typeof refs.shortcutsDialog.showModal === "function") refs.shortcutsDialog.showModal();
    else refs.shortcutsDialog.setAttribute("open", "true");
    refs.shortcutsCloseBtn.focus();
  };

  const closeShortcuts = () => {
    if (typeof refs.shortcutsDialog.close === "function" && refs.shortcutsDialog.open) {
      refs.shortcutsDialog.close();
    } else {
      refs.shortcutsDialog.removeAttribute("open");
    }
    if (state.lastFocusedBeforeModal instanceof HTMLElement) state.lastFocusedBeforeModal.focus();
  };

  refs.shortcutsOpenBtn.addEventListener("click", openShortcuts);
  refs.shortcutsCloseBtn.addEventListener("click", closeShortcuts);
  refs.shortcutsDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeShortcuts();
  });

  return { openShortcuts, closeShortcuts };
}

function createAnalysisRunner(refs, state, setViewState, openApiConfig) {
  const stopStepper = () => {
    window.clearInterval(state.stepperTimer);
    state.stepperTimer = null;
  };

  const startStepper = () => {
    stopStepper();
    let activeStep = 0;
    const messages = state.useAi
      ? PIPELINE_MESSAGES
      : [
          PIPELINE_MESSAGES[0],
          PIPELINE_MESSAGES[1],
          "Skipping Gemini (static-only mode)…",
          PIPELINE_MESSAGES[3],
        ];
    const applyStep = (stepIdx) => {
      refs.pipelineSteps.forEach((elNode, idx) => {
        elNode.dataset.state = idx < stepIdx ? "done" : idx === stepIdx ? "active" : "pending";
      });
      refs.loadingStatusText.textContent = messages[stepIdx] || messages[0];
    };
    applyStep(0);
    state.stepperTimer = window.setInterval(() => {
      activeStep = Math.min(activeStep + 1, messages.length - 1);
      applyStep(activeStep);
    }, STEPPER_TICK_MS);
  };

  const setBusy = (busy) => {
    refs.analyzeBtn.disabled = busy;
    refs.analyzeBtn.setAttribute("aria-busy", busy ? "true" : "false");
    refs.analyzeBtn.firstElementChild.textContent = busy ? "Analyzing…" : "Analyze";
    refs.cancelBtn.hidden = !busy;
  };

  const retryWithAi = () => {
    state.useAi = true;
    refs.useAiSwitch.setAttribute("aria-checked", "true");
    runAnalysis();
  };

  async function runAnalysis() {
    if (state.inFlightController) return;
    const code = refs.codeInput.value.trim();
    const errorLog = refs.errorLogInput.value.trim();
    if (!code) {
      showToast(refs.toastRegion, "Enter or load source code before analyzing.");
      refs.codeInput.focus();
      return;
    }
    if (code.length > state.maxCodeChars) {
      showToast(refs.toastRegion, `Code exceeds ${state.maxCodeChars.toLocaleString()} characters.`);
      return;
    }
    if (state.mode === "debug" && !errorLog) {
      showToast(refs.toastRegion, "Debug mode requires an error log or stack trace.");
      refs.errorLogInput.focus();
      return;
    }

    const requestSeq = ++state.activeRequestSeq;
    const controller = new AbortController();
    state.inFlightController = controller;
    setBusy(true);
    setViewState("loading");
    startStepper();

    try {
      const result = await analyzeCode(
        {
          mode: state.mode,
          code,
          language: refs.languageSelect.value || "auto",
          error_log: state.mode === "debug" ? errorLog : null,
          use_ai: state.useAi,
        },
        { signal: controller.signal }
      );
      if (requestSeq !== state.activeRequestSeq) return;
      renderResults(refs.resultsOutput, result, code, buildResultHandlers(refs, retryWithAi, openApiConfig));
      setViewState("results");
      saveHistoryEntry({ code, language: refs.languageSelect.value || "auto", errorLog, response: result });
      const heading = document.getElementById("results-heading");
      if (heading) heading.focus();
    } catch (err) {
      if (requestSeq !== state.activeRequestSeq) return;
      const mapped = mapErrorToDisplay(err);
      if (err && err.kind === "aborted") {
        setViewState("empty");
        showToast(refs.toastRegion, "Analysis canceled");
      } else {
        refs.errorTitle.textContent = mapped.title;
        refs.errorMessage.textContent = mapped.message;
        refs.errorRequestId.textContent = mapped.requestId ? `Request ID: ${mapped.requestId}` : "";
        setViewState("error");
      }
    } finally {
      if (requestSeq === state.activeRequestSeq) {
        stopStepper();
        state.inFlightController = null;
        setBusy(false);
      }
    }
  }

  return { runAnalysis, retryWithAi };
}

function bindKeyboardShortcuts(refs, state, actions) {
  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      actions.runAnalysis();
      return;
    }
    if (event.key === "Escape") {
      if (!refs.historyBackdrop.hidden) actions.closeHistory();
      else if (refs.apiConfigDialog.open) actions.closeApiConfig();
      else if (refs.shortcutsDialog.open) actions.closeShortcuts();
      else if (!refs.sampleMenu.hidden) {
        refs.sampleMenu.hidden = true;
        refs.sampleMenuBtn.setAttribute("aria-expanded", "false");
      } else if (state.inFlightController) {
        state.inFlightController.abort();
      }
      return;
    }
    const activeTag = document.activeElement ? document.activeElement.tagName : "";
    if (activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT") return;
    if (event.key === "?" || (event.key === "/" && event.shiftKey)) {
      event.preventDefault();
      actions.openShortcuts();
    } else if (event.key === "/" && !event.shiftKey) {
      event.preventDefault();
      refs.codeInput.focus();
    }
  });
}

function refreshMetaStatus(refs, state) {
  const clientCfg = loadClientApiConfig();
  return fetchMeta()
    .then((meta) => {
      if (meta.version) refs.footerVersion.textContent = `v${meta.version}`;
      if (meta.limits && meta.limits.max_code_chars) {
        state.maxCodeChars = meta.limits.max_code_chars;
        syncGutterAndCounter(refs, state);
      }
      if (Array.isArray(meta.modes)) {
        for (const item of meta.modes) state.modeDescriptions[item.id] = item.description;
        applyModeSelection(refs, state, state.mode);
      }
      const available = Boolean(meta.ai_available);
      refs.aiStatusPill.dataset.available = available ? "true" : "false";
      refs.apiConfigBtn.hidden = !(meta.static_host || clientCfg.backendUrl || clientCfg.apiKey);
      if (meta.static_host) {
        refs.aiStatusText.textContent = available
          ? "Gemini API connected"
          : "Static mode · Add API key";
      } else {
        refs.aiStatusText.textContent = available ? "Gemini ready" : "AI offline: static mode";
      }
    })
    .catch(() => {
      refs.aiStatusPill.dataset.available = "false";
      refs.apiConfigBtn.hidden = false;
      refs.aiStatusText.textContent = "AI status unavailable";
    });
}

function loadStartupData(refs, state) {
  loadSamples().then((samples) => {
    state.samplesByMode = samples;
    renderSampleMenu(refs, state);
  });
  refreshMetaStatus(refs, state);
}

function init() {
  const refs = collectDomRefs();
  const state = createInitialState();
  initTheme(refs.themeButtons);
  if (/Mac|iPhone|iPad/.test(navigator.platform || "")) {
    refs.shortcutHint.textContent = "Cmd+Enter";
  }

  const setViewState = (view) => {
    refs.emptyState.hidden = view !== "empty";
    refs.loadingState.hidden = view !== "loading";
    refs.errorState.hidden = view !== "error";
    refs.resultsOutput.hidden = view !== "results";
  };

  let openApiRef = () => {};
  const { runAnalysis, retryWithAi } = createAnalysisRunner(refs, state, setViewState, () => openApiRef());
  const { openApiConfig, closeApiConfig } = createApiConfigControls(refs, state, () =>
    refreshMetaStatus(refs, state)
  );
  openApiRef = openApiConfig;
  const { closeHistory } = createHistoryControls(refs, state, setViewState, retryWithAi, openApiConfig);
  const { openShortcuts, closeShortcuts } = createShortcutsControls(refs, state);

  bindModeControls(refs, state);
  bindEditorAndUpload(refs, state, setViewState);
  bindKeyboardShortcuts(refs, state, {
    runAnalysis,
    closeHistory,
    openShortcuts,
    closeShortcuts,
    closeApiConfig,
  });

  refs.analyzeBtn.addEventListener("click", runAnalysis);
  refs.retryBtn.addEventListener("click", runAnalysis);
  refs.cancelBtn.addEventListener("click", () => {
    if (state.inFlightController) state.inFlightController.abort();
  });

  const runDemoForMode = async (demoMode = "security") => {
    if (!state.samplesByMode[demoMode]) state.samplesByMode = await loadSamples();
    applyModeSelection(refs, state, demoMode);
    const sample = (state.samplesByMode[demoMode] || [])[0];
    if (!sample) {
      showToast(refs.toastRegion, "Sample failed to load");
      return;
    }
    refs.codeInput.value = sample.code;
    refs.languageSelect.value = sample.language;
    refs.errorLogInput.value = sample.errorLog || "";
    syncGutterAndCounter(refs, state);
    runAnalysis();
  };

  refs.heroDemoBtn.addEventListener("click", () => runDemoForMode("security"));
  refs.emptyDemoBtn.addEventListener("click", () => runDemoForMode("security"));
  refs.quickDemoBtns.forEach((btn) => {
    btn.addEventListener("click", () => runDemoForMode(btn.dataset.quickDemo || "security"));
  });
  refs.heroPasteBtn.addEventListener("click", () => refs.codeInput.focus());
  refs.copyCiBtn.addEventListener("click", () =>
    copyTextWithToast(refs.toastRegion, refs.ciCliSnippet.textContent || "", "CI command")
  );

  applyModeSelection(refs, state, "review");
  syncGutterAndCounter(refs, state);
  loadStartupData(refs, state);
}

init();
