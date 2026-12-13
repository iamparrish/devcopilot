/**
 * HTTP client and error taxonomy for DevCopilot backend endpoints.
 */

import { loadClientApiConfig } from "./client_config.js";
import { runBrowserHybridAnalysis } from "./static_fallback.js";

const DEFAULT_TIMEOUT_MS = 60_000;
let staticHostDetected = false;

function isGitHubPagesHost() {
  return (
    typeof window !== "undefined" &&
    Boolean(window.location && window.location.hostname.endsWith(".github.io"))
  );
}

export class ApiError extends Error {
  /**
   * @param {string} message
   * @param {{ status?: number, requestId?: string | null, kind?: string }} details
   */
  constructor(message, details = {}) {
    super(message);
    this.name = "ApiError";
    this.status = details.status ?? 0;
    this.requestId = details.requestId ?? null;
    this.kind = details.kind ?? "unknown";
  }
}

const KIND_ERROR_MESSAGES = {
  aborted: {
    title: "Analysis canceled",
    message: "The request was canceled before completion.",
  },
  timeout: {
    title: "Request timed out",
    message: "The analysis exceeded the 60-second client timeout. Try a smaller snippet or static mode.",
  },
  offline: {
    title: "Unable to reach server",
    message: "Network connection failed or the DevCopilot server is offline.",
  },
};

const STATUS_ERROR_META = {
  429: {
    title: "Rate limit reached (429)",
    fallback: "Too many requests in the past minute. Please wait briefly and retry.",
  },
  413: {
    title: "Payload too large (413)",
    fallback: "Your submission exceeds the 100 KB server limit.",
  },
  422: {
    title: "Validation error (422)",
    fallback: "Please check your code, language, or error log input.",
  },
};

function mapApiErrorInstance(err) {
  const kindEntry = KIND_ERROR_MESSAGES[err.kind];
  if (kindEntry) {
    return { ...kindEntry, requestId: err.requestId };
  }
  const statusEntry = STATUS_ERROR_META[err.status];
  if (statusEntry) {
    return {
      title: statusEntry.title,
      message: err.message || statusEntry.fallback,
      requestId: err.requestId,
    };
  }
  if (err.status >= 500) {
    return {
      title: `Server error (${err.status})`,
      message: err.message || "The server encountered an unexpected error.",
      requestId: err.requestId,
    };
  }
  return {
    title: "Request failed",
    message: err.message || "Unexpected error during analysis.",
    requestId: err.requestId,
  };
}

/**
 * Map HTTP status codes and network failures to user-friendly error text.
 * @param {unknown} err
 * @returns {{ title: string, message: string, requestId: string | null }}
 */
export function mapErrorToDisplay(err) {
  if (err instanceof ApiError) {
    return mapApiErrorInstance(err);
  }
  return {
    title: "Unexpected error",
    message: err instanceof Error ? err.message : "An unknown error occurred.",
    requestId: null,
  };
}

/**
 * Fetch API metadata (modes, limits, version, ai_available).
 * @returns {Promise<object>}
 */
export async function fetchMeta() {
  const clientCfg = loadClientApiConfig();
  if (clientCfg.backendUrl) {
    const response = await fetch(`${clientCfg.backendUrl}/api/meta`, { method: "GET" });
    if (!response.ok) {
      throw new ApiError("Failed to load API metadata from configured backend.", {
        status: response.status,
      });
    }
    staticHostDetected = false;
    return response.json();
  }
  if (isGitHubPagesHost()) {
    staticHostDetected = true;
    return { static_host: true, ai_available: Boolean(clientCfg.apiKey), version: "1.0.0" };
  }
  const response = await fetch("/api/meta", { method: "GET" });
  if (response.status === 404 || response.status === 405 || response.status === 501) {
    staticHostDetected = true;
    return { static_host: true, ai_available: Boolean(clientCfg.apiKey), version: "1.0.0" };
  }
  if (!response.ok) {
    throw new ApiError("Failed to load API metadata.", { status: response.status });
  }
  staticHostDetected = false;
  return response.json();
}

async function parseJsonSafe(response) {
  try {
    return await response.json();
  } catch {
    return null;
  }
}

function throwForHttpError(response, data) {
  const retryAfter = response.headers.get("retry-after");
  let msg = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
  if (response.status === 429 && retryAfter) {
    msg = `${msg} Retry after ${retryAfter}s.`;
  }
  throw new ApiError(msg, {
    status: response.status,
    requestId: (data && data.request_id) || response.headers.get("x-request-id"),
    kind: "http",
  });
}

function normalizeCatchError(err, userCanceled, timedOut) {
  if (err instanceof ApiError) {
    return err;
  }
  if (err && err.name === "AbortError") {
    if (userCanceled) return new ApiError("Analysis canceled.", { kind: "aborted" });
    if (timedOut) return new ApiError("Request timed out after 60s.", { kind: "timeout" });
    return new ApiError("Analysis aborted.", { kind: "aborted" });
  }
  return new ApiError("Network error while contacting DevCopilot.", { kind: "offline" });
}

/**
 * Submit code or diff for hybrid or static-only analysis with a 60s timeout.
 * @param {object} payload
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<object>}
 */
export async function analyzeCode(payload, options = {}) {
  const clientCfg = loadClientApiConfig();
  const controller = new AbortController();
  let timedOut = false;
  let userCanceled = false;

  const onExternalAbort = () => {
    userCanceled = true;
    controller.abort();
  };

  if (options.signal) {
    if (options.signal.aborted) {
      throw new ApiError("Analysis canceled.", { kind: "aborted" });
    }
    options.signal.addEventListener("abort", onExternalAbort, { once: true });
  }

  const timer = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, DEFAULT_TIMEOUT_MS);

  try {
    if (!clientCfg.backendUrl && (staticHostDetected || isGitHubPagesHost())) {
      staticHostDetected = true;
      return await runBrowserHybridAnalysis(payload, clientCfg, { signal: controller.signal });
    }
    const baseUrl = clientCfg.backendUrl || "";
    const response = await fetch(`${baseUrl}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });
    if (!clientCfg.backendUrl && (response.status === 404 || response.status === 405 || response.status === 501)) {
      staticHostDetected = true;
      return await runBrowserHybridAnalysis(payload, clientCfg, { signal: controller.signal });
    }
    const data = await parseJsonSafe(response);
    if (!response.ok) {
      throwForHttpError(response, data);
    }
    return data;
  } catch (err) {
    throw normalizeCatchError(err, userCanceled, timedOut);
  } finally {
    window.clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener("abort", onExternalAbort);
    }
  }
}
