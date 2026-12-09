/**
 * Application bootstrap and UI event orchestration for DevCopilot.
 */

import { analyzeCode, fetchMeta, mapErrorToDisplay } from "./api.js";
import { clearHistoryEntries, loadHistory, saveHistoryEntry } from "./history.js";
import { indicatorMove, prefersReducedMotion, revealOnScroll, ripple } from "./motion.js";
import { renderResults } from "./render.js";
import { loadSamples } from "./samples.js";
import { initTheme } from "./theme.js";

const MAX_CODE_CHARS = 20_000;
const PIPELINE_MESSAGES = [
  "Validating payload and checking rate limits…",
  "Running deterministic static pattern rules…",
  "Running Gemini line-by-line lifecycle review…",
  "Merging findings and computing ship verdict…",
];

function init() {
  const refs = {
    topbar: document.getElementById("topbar"),
    scrollProgress: document.getElementById("scroll-progress"),
    backToTopBtn: document.getElementById("back-to-top-btn"),
    aiStatusPill: document.getElementById("ai-status-pill"),
    aiStatusText: document.getElementById("ai-status-text"),
    themeButtons: document.querySelectorAll("[data-theme-choice]"),
    modeTabsContainer: document.getElementById("mode-tabs"),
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
    codeInput: document.getElementById("code-input"),
    charCounter: document.getElementById("char-counter"),
    errorLogWrap: document.getElementById("error-log-wrap"),
    errorLogInput: document.getElementById("error-log-input"),
    useAiSwitch: document.getElementById("use-ai-switch"),
    analyzeBtn: document.getElementById("analyze-btn"),
    cancelBtn: document.getElementById("cancel-btn"),
    shortcutHint: document.getElementById("analyze-shortcut-hint"),
    resultsPane: document.getElementById("results-pane"),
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

  const state = {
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
    lastFocusedBeforeModal: null,
    samplesByMode: {},
    wasOverLimit: false,
  };

  initTheme(refs.themeButtons);
  revealOnScroll("[data-reveal]");

  if (/Mac|iPhone|iPad/.test(navigator.platform || "")) {
    refs.shortcutHint.textContent = "Cmd+Enter";
  }

  // Pause background aurora animations when tab is hidden
  document.addEventListener("visibilitychange", () => {
    document.body.classList.toggle("animations-paused", document.hidden);
  });

  // Topbar glass border, scroll progress bar, and back-to-top button
  let scrollRaf = 0;
  const syncScrollChrome = () => {
    scrollRaf = 0;
    const y = window.scrollY || 0;
    if (refs.topbar) {
      refs.topbar.classList.toggle("is-scrolled", y > 8);
    }
    if (refs.scrollProgress) {
      const maxScroll = Math.max(1, document.documentElement.scrollHeight - window.innerHeight);
      const pct = Math.min(1, Math.max(0, y / maxScroll));
      refs.scrollProgress.style.setProperty("--scroll-pct", String(pct));
    }
    if (refs.backToTopBtn) {
      const visible = y > 360;
      refs.backToTopBtn.hidden = !visible;
      refs.backToTopBtn.classList.toggle("is-visible", visible);
    }
  };
  window.addEventListener(
    "scroll",
    () => {
      if (!scrollRaf) {
        scrollRaf = requestAnimationFrame(syncScrollChrome);
      }
    },
    { passive: true }
  );
  syncScrollChrome();

  if (refs.backToTopBtn) {
    refs.backToTopBtn.addEventListener("click", () => {
      window.scrollTo({ top: 0, behavior: prefersReducedMotion() ? "auto" : "smooth" });
    });
  }

  // Subtle cursor spotlight on hover-capable desktops
  if (
    typeof window.matchMedia === "function" &&
    window.matchMedia("(hover: hover)").matches &&
    !prefersReducedMotion()
  ) {
    let spotRaf = 0;
    let lastX = 0;
    let lastY = 0;
    window.addEventListener(
      "pointermove",
      (event) => {
        lastX = event.clientX;
        lastY = event.clientY;
        if (!spotRaf) {
          spotRaf = requestAnimationFrame(() => {
            spotRaf = 0;
            document.body.style.setProperty("--mx", `${lastX}px`);
            document.body.style.setProperty("--my", `${lastY}px`);
          });
        }
      },
      { passive: true }
    );
  }

  // Click ripples on primary buttons
  document.addEventListener("click", (event) => {
    const btn = event.target instanceof Element ? event.target.closest(".btn-primary") : null;
    if (btn && !btn.disabled) {
      ripple(btn, event);
    }
  });

  const showToast = (text) => {
    const toast = document.createElement("div");
    toast.className = "toast";
    toast.tabIndex = 0;
    const msg = document.createElement("span");
    msg.textContent = text;
    const bar = document.createElement("span");
    bar.className = "toast-bar";
    bar.setAttribute("aria-hidden", "true");
    toast.append(msg, bar);
    refs.toastRegion.appendChild(toast);

    let remaining = 2600;
    let startedAt = Date.now();
    let timerId = window.setTimeout(() => toast.remove(), remaining);

    const pause = () => {
      window.clearTimeout(timerId);
      remaining = Math.max(300, remaining - (Date.now() - startedAt));
    };
    const resume = () => {
      startedAt = Date.now();
      timerId = window.setTimeout(() => toast.remove(), remaining);
    };
    toast.addEventListener("mouseenter", pause);
    toast.addEventListener("mouseleave", resume);
    toast.addEventListener("focusin", pause);
    toast.addEventListener("focusout", resume);
  };

  const copyText = async (text, label) => {
    try {
      await navigator.clipboard.writeText(text);
      showToast(`${label} copied to clipboard`);
    } catch {
      showToast(`Could not copy ${label} automatically`);
    }
  };

  const downloadFile = (filename, content, mime) => {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${filename}`);
  };

  const syncAnalyzeReadyPulse = () => {
    const hasCode = refs.codeInput.value.trim().length > 0;
    const withinLimit = refs.codeInput.value.length <= state.maxCodeChars;
    const noResultsYet = refs.resultsOutput.hidden && !state.inFlightController;
    refs.analyzeBtn.dataset.ready = hasCode && withinLimit && noResultsYet ? "true" : "false";
  };

  let gutterTimer = null;
  const syncGutterAndCounter = () => {
    const text = refs.codeInput.value;
    const lineCount = text ? text.split(/\r?\n/).length : 1;
    const len = text.length;
    refs.charCounter.textContent = `${len.toLocaleString()} / ${state.maxCodeChars.toLocaleString()} chars · ${lineCount} line${lineCount === 1 ? "" : "s"}`;

    const overLimit = len > state.maxCodeChars;
    if (overLimit) {
      refs.charCounter.dataset.state = "limit";
      if (!state.wasOverLimit && !prefersReducedMotion()) {
        refs.charCounter.classList.remove("is-shaking");
        void refs.charCounter.offsetWidth;
        refs.charCounter.classList.add("is-shaking");
      }
    } else if (len >= state.maxCodeChars * 0.85) {
      refs.charCounter.dataset.state = "warn";
    } else {
      refs.charCounter.dataset.state = "ok";
    }
    state.wasOverLimit = overLimit;
    syncAnalyzeReadyPulse();

    window.clearTimeout(gutterTimer);
    gutterTimer = window.setTimeout(() => {
      const nums = Array.from({ length: lineCount }, (_, idx) => String(idx + 1)).join("\n");
      refs.gutter.textContent = nums;
      refs.gutter.scrollTop = refs.codeInput.scrollTop;
    }, 30);
  };

  refs.codeInput.addEventListener("scroll", () => {
    refs.gutter.scrollTop = refs.codeInput.scrollTop;
  });
  refs.codeInput.addEventListener("input", syncGutterAndCounter);

  const renderSampleMenu = () => {
    refs.sampleMenu.replaceChildren();
    const list = state.samplesByMode[state.mode] || [];
    for (const sample of list) {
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
        syncGutterAndCounter();
        refs.sampleMenu.hidden = true;
        refs.sampleMenuBtn.setAttribute("aria-expanded", "false");
        showToast(`Loaded sample: ${sample.title}`);
      });
      refs.sampleMenu.appendChild(item);
    }
  };

  const setMode = (nextMode) => {
    state.mode = nextMode;
    let activeTab = null;
    for (const tab of refs.modeTabs) {
      const active = tab.dataset.mode === nextMode;
      tab.setAttribute("aria-checked", active ? "true" : "false");
      tab.tabIndex = active ? 0 : -1;
      if (active) activeTab = tab;
    }
    indicatorMove(refs.modeTabsContainer, activeTab);

    for (const chip of refs.lifecycleChips) {
      if (chip.dataset.lifecycleMode === nextMode) {
        chip.setAttribute("aria-current", "true");
      } else {
        chip.removeAttribute("aria-current");
      }
    }
    refs.modeDescription.textContent = state.modeDescriptions[nextMode] || "";
    refs.errorLogWrap.hidden = nextMode !== "debug";
    refs.codeInput.placeholder =
      nextMode === "diff"
        ? "Paste a unified git diff (diff --git a/... b/...) or drop a .diff/.patch file…"
        : "Paste source code, a snippet, or drop a file here…";
    renderSampleMenu();
  };

  window.addEventListener("resize", () => {
    const activeTab = refs.modeTabs.find((tab) => tab.dataset.mode === state.mode) || null;
    indicatorMove(refs.modeTabsContainer, activeTab);
  });

  refs.modeTabs.forEach((tab, idx) => {
    tab.addEventListener("click", () => setMode(tab.dataset.mode));
    tab.addEventListener("keydown", (event) => {
      let nextIdx = null;
      if (event.key === "ArrowRight" || event.key === "ArrowDown") {
        nextIdx = (idx + 1) % refs.modeTabs.length;
      } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
        nextIdx = (idx - 1 + refs.modeTabs.length) % refs.modeTabs.length;
      }
      if (nextIdx !== null) {
        event.preventDefault();
        const nextTab = refs.modeTabs[nextIdx];
        setMode(nextTab.dataset.mode);
        nextTab.focus();
      }
    });
  });

  refs.lifecycleChips.forEach((chip) => {
    chip.addEventListener("click", () => {
      setMode(chip.dataset.lifecycleMode);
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

  const loadUploadedFile = async (file) => {
    if (!file) return;
    if (file.size > 150_000) {
      showToast("File is too large; maximum code size is 20,000 characters.");
      return;
    }
    const text = await file.text();
    if (text.includes("\u0000")) {
      showToast("Binary files are not supported.");
      return;
    }
    if (text.length > state.maxCodeChars) {
      showToast(`File exceeds ${state.maxCodeChars.toLocaleString()} characters.`);
      return;
    }
    refs.codeInput.value = text;
    if (file.name.endsWith(".diff") || file.name.endsWith(".patch")) {
      setMode("diff");
      refs.languageSelect.value = "diff";
    }
    syncGutterAndCounter();
    showToast(`Loaded ${file.name}`);
  };

  refs.uploadFileBtn.addEventListener("click", () => refs.fileUploadInput.click());
  refs.fileUploadInput.addEventListener("change", () => {
    const file = refs.fileUploadInput.files && refs.fileUploadInput.files[0];
    loadUploadedFile(file);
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
    if (file) loadUploadedFile(file);
  });

  refs.clearBtn.addEventListener("click", () => {
    refs.codeInput.value = "";
    refs.errorLogInput.value = "";
    refs.languageSelect.value = "auto";
    refs.emptyState.hidden = false;
    refs.loadingState.hidden = true;
    refs.errorState.hidden = true;
    refs.resultsOutput.hidden = true;
    syncGutterAndCounter();
    refs.codeInput.focus();
  });

  refs.useAiSwitch.addEventListener("click", () => {
    state.useAi = !state.useAi;
    refs.useAiSwitch.setAttribute("aria-checked", state.useAi ? "true" : "false");
  });

  const setViewState = (view) => {
    refs.emptyState.hidden = view !== "empty";
    refs.loadingState.hidden = view !== "loading";
    refs.errorState.hidden = view !== "error";
    refs.resultsOutput.hidden = view !== "results";
    syncAnalyzeReadyPulse();
  };

  const stopStepper = () => {
    window.clearInterval(state.stepperTimer);
    state.stepperTimer = null;
  };

  const startStepper = () => {
    stopStepper();
    let activeStep = 0;
    const applyStep = (stepIdx) => {
      refs.pipelineSteps.forEach((elNode, idx) => {
        if (idx < stepIdx) elNode.dataset.state = "done";
        else if (idx === stepIdx) elNode.dataset.state = "active";
        else elNode.dataset.state = "pending";
      });
      refs.loadingStatusText.textContent = PIPELINE_MESSAGES[stepIdx] || PIPELINE_MESSAGES[0];
    };
    applyStep(0);
    state.stepperTimer = window.setInterval(() => {
      activeStep = Math.min(activeStep + 1, PIPELINE_MESSAGES.length - 1);
      applyStep(activeStep);
    }, 850);
  };

  const setBusy = (busy) => {
    refs.analyzeBtn.disabled = busy;
    refs.analyzeBtn.setAttribute("aria-busy", busy ? "true" : "false");
    refs.analyzeBtn.firstElementChild.textContent = busy ? "Analyzing…" : "Analyze";
    refs.cancelBtn.hidden = !busy;
    syncAnalyzeReadyPulse();
  };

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
        setMode(item.mode);
        refs.codeInput.value = item.code;
        refs.languageSelect.value = item.language || "auto";
        refs.errorLogInput.value = item.errorLog || "";
        syncGutterAndCounter();
        renderResults(refs.resultsOutput, item.response, item.code, {
          onCopy: copyText,
          onDownload: downloadFile,
          onRetryWithAi: () => {
            state.useAi = true;
            refs.useAiSwitch.setAttribute("aria-checked", "true");
            runAnalysis();
          },
        });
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
    if (state.lastFocusedBeforeModal instanceof HTMLElement) {
      state.lastFocusedBeforeModal.focus();
    }
  };

  refs.historyOpenBtn.addEventListener("click", openHistory);
  refs.historyCloseBtn.addEventListener("click", closeHistory);
  refs.historyBackdrop.addEventListener("click", (event) => {
    if (event.target === refs.historyBackdrop) closeHistory();
  });
  refs.historyClearBtn.addEventListener("click", () => {
    clearHistoryEntries();
    renderHistoryDrawer();
    showToast("Cleared analysis history");
  });

  const openShortcuts = () => {
    state.lastFocusedBeforeModal = document.activeElement;
    if (typeof refs.shortcutsDialog.showModal === "function") {
      refs.shortcutsDialog.showModal();
    } else {
      refs.shortcutsDialog.setAttribute("open", "true");
    }
    refs.shortcutsCloseBtn.focus();
  };

  const closeShortcuts = () => {
    if (typeof refs.shortcutsDialog.close === "function" && refs.shortcutsDialog.open) {
      refs.shortcutsDialog.close();
    } else {
      refs.shortcutsDialog.removeAttribute("open");
    }
    if (state.lastFocusedBeforeModal instanceof HTMLElement) {
      state.lastFocusedBeforeModal.focus();
    }
  };

  refs.shortcutsOpenBtn.addEventListener("click", openShortcuts);
  refs.shortcutsCloseBtn.addEventListener("click", closeShortcuts);
  refs.shortcutsDialog.addEventListener("cancel", (event) => {
    event.preventDefault();
    closeShortcuts();
  });

  const runAnalysis = async () => {
    if (state.inFlightController) return;

    const code = refs.codeInput.value.trim();
    const errorLog = refs.errorLogInput.value.trim();
    if (!code) {
      showToast("Enter or load source code before analyzing.");
      refs.codeInput.focus();
      return;
    }
    if (code.length > state.maxCodeChars) {
      showToast(`Code exceeds ${state.maxCodeChars.toLocaleString()} characters.`);
      return;
    }
    if (state.mode === "debug" && !errorLog) {
      showToast("Debug mode requires an error log or stack trace.");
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
      renderResults(refs.resultsOutput, result, code, {
        onCopy: copyText,
        onDownload: downloadFile,
        onRetryWithAi: () => {
          state.useAi = true;
          refs.useAiSwitch.setAttribute("aria-checked", "true");
          runAnalysis();
        },
      });
      setViewState("results");
      saveHistoryEntry({
        code,
        language: refs.languageSelect.value || "auto",
        errorLog,
        response: result,
      });

      const heading = document.getElementById("results-heading");
      if (heading) heading.focus();
    } catch (err) {
      if (requestSeq !== state.activeRequestSeq) return;
      const mapped = mapErrorToDisplay(err);
      if (err && err.kind === "aborted") {
        setViewState("empty");
        showToast("Analysis canceled");
      } else {
        refs.errorTitle.textContent = mapped.title;
        refs.errorMessage.textContent = mapped.message;
        refs.errorRequestId.textContent = mapped.requestId
          ? `Request ID: ${mapped.requestId}`
          : "";
        setViewState("error");
      }
    } finally {
      if (requestSeq === state.activeRequestSeq) {
        stopStepper();
        state.inFlightController = null;
        setBusy(false);
      }
    }
  };

  refs.analyzeBtn.addEventListener("click", runAnalysis);
  refs.retryBtn.addEventListener("click", runAnalysis);
  refs.cancelBtn.addEventListener("click", () => {
    if (state.inFlightController) {
      state.inFlightController.abort();
    }
  });

  const runDemo = async () => {
    if (!state.samplesByMode.security) {
      state.samplesByMode = await loadSamples();
    }
    setMode("security");
    const sample = (state.samplesByMode.security || [])[0];
    if (!sample) {
      showToast("Sample failed to load");
      return;
    }
    refs.codeInput.value = sample.code;
    refs.languageSelect.value = sample.language;
    refs.errorLogInput.value = "";
    syncGutterAndCounter();
    runAnalysis();
  };

  refs.heroDemoBtn.addEventListener("click", runDemo);
  refs.emptyDemoBtn.addEventListener("click", runDemo);
  refs.heroPasteBtn.addEventListener("click", () => refs.codeInput.focus());
  refs.copyCiBtn.addEventListener("click", () => {
    copyText(refs.ciCliSnippet.textContent || "", "CI command");
    refs.copyCiBtn.textContent = "✓ Copied";
    window.setTimeout(() => {
      refs.copyCiBtn.textContent = "Copy CI command";
    }, 1500);
  });

  document.addEventListener("keydown", (event) => {
    if ((event.ctrlKey || event.metaKey) && event.key === "Enter") {
      event.preventDefault();
      runAnalysis();
      return;
    }
    if (event.key === "Escape") {
      if (!refs.historyBackdrop.hidden) {
        closeHistory();
      } else if (refs.shortcutsDialog.open) {
        closeShortcuts();
      } else if (!refs.sampleMenu.hidden) {
        refs.sampleMenu.hidden = true;
        refs.sampleMenuBtn.setAttribute("aria-expanded", "false");
      } else if (state.inFlightController) {
        state.inFlightController.abort();
      }
      return;
    }

    const activeTag = document.activeElement ? document.activeElement.tagName : "";
    const typingInField =
      activeTag === "INPUT" || activeTag === "TEXTAREA" || activeTag === "SELECT";
    if (typingInField) return;

    if (event.key === "?" || (event.key === "/" && event.shiftKey)) {
      event.preventDefault();
      openShortcuts();
    } else if (event.key === "/" && !event.shiftKey) {
      event.preventDefault();
      refs.codeInput.focus();
    }
  });

  setMode("review");
  syncGutterAndCounter();

  loadSamples().then((samples) => {
    state.samplesByMode = samples;
    renderSampleMenu();
  });

  fetchMeta()
    .then((meta) => {
      if (meta.version) {
        refs.footerVersion.textContent = `v${meta.version}`;
      }
      if (meta.limits && meta.limits.max_code_chars) {
        state.maxCodeChars = meta.limits.max_code_chars;
        syncGutterAndCounter();
      }
      if (Array.isArray(meta.modes)) {
        for (const m of meta.modes) {
          state.modeDescriptions[m.id] = m.description;
        }
        setMode(state.mode);
      }
      const available = Boolean(meta.ai_available);
      refs.aiStatusPill.dataset.available = available ? "true" : "false";
      refs.aiStatusText.textContent = available ? "Gemini ready" : "AI offline: static mode";
    })
    .catch(() => {
      refs.aiStatusPill.dataset.available = "false";
      refs.aiStatusText.textContent = "AI status unavailable";
    });
}

init();
