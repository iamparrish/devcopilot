/**
 * HTTP client and error taxonomy for DevCopilot backend endpoints.
 */

const DEFAULT_TIMEOUT_MS = 60_000;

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

/**
 * Map HTTP status codes and network failures to user-friendly error text.
 * @param {unknown} err
 * @returns {{ title: string, message: string, requestId: string | null }}
 */
export function mapErrorToDisplay(err) {
  if (err instanceof ApiError) {
    if (err.kind === "aborted") {
      return {
        title: "Analysis canceled",
        message: "The request was canceled before completion.",
        requestId: err.requestId,
      };
    }
    if (err.kind === "timeout") {
      return {
        title: "Request timed out",
        message: "The analysis exceeded the 60-second client timeout. Try a smaller snippet or static mode.",
        requestId: err.requestId,
      };
    }
    if (err.kind === "offline") {
      return {
        title: "Unable to reach server",
        message: "Network connection failed or the DevCopilot server is offline.",
        requestId: err.requestId,
      };
    }
    if (err.status === 429) {
      return {
        title: "Rate limit reached (429)",
        message: err.message || "Too many requests in the past minute. Please wait briefly and retry.",
        requestId: err.requestId,
      };
    }
    if (err.status === 413) {
      return {
        title: "Payload too large (413)",
        message: err.message || "Your submission exceeds the 100 KB server limit.",
        requestId: err.requestId,
      };
    }
    if (err.status === 422) {
      return {
        title: "Validation error (422)",
        message: err.message || "Please check your code, language, or error log input.",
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
  const response = await fetch("/api/meta", { method: "GET" });
  if (!response.ok) {
    throw new ApiError("Failed to load API metadata.", { status: response.status });
  }
  return response.json();
}

/**
 * Submit code or diff for hybrid or static-only analysis with a 60s timeout.
 * @param {object} payload
 * @param {{ signal?: AbortSignal }} [options]
 * @returns {Promise<object>}
 */
export async function analyzeCode(payload, options = {}) {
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
    const response = await fetch("/api/analyze", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
      signal: controller.signal,
    });

    const headerRequestId = response.headers.get("x-request-id");
    let data = null;
    try {
      data = await response.json();
    } catch {
      data = null;
    }

    if (!response.ok) {
      const retryAfter = response.headers.get("retry-after");
      let msg = data && typeof data.error === "string" ? data.error : `HTTP ${response.status}`;
      if (response.status === 429 && retryAfter) {
        msg = `${msg} Retry after ${retryAfter}s.`;
      }
      throw new ApiError(msg, {
        status: response.status,
        requestId: (data && data.request_id) || headerRequestId,
        kind: "http",
      });
    }

    return data;
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    if (err && err.name === "AbortError") {
      if (userCanceled) {
        throw new ApiError("Analysis canceled.", { kind: "aborted" });
      }
      if (timedOut) {
        throw new ApiError("Request timed out after 60s.", { kind: "timeout" });
      }
      throw new ApiError("Analysis aborted.", { kind: "aborted" });
    }
    throw new ApiError("Network error while contacting DevCopilot.", { kind: "offline" });
  } finally {
    window.clearTimeout(timer);
    if (options.signal) {
      options.signal.removeEventListener("abort", onExternalAbort);
    }
  }
}
