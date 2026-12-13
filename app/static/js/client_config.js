/**
 * Browser-local API configuration storage for static hosting (e.g. GitHub Pages).
 * Credentials stay strictly in the user's browser (sessionStorage by default).
 */

const CONFIG_KEY = "devcopilot-client-api-v1";
export const DEFAULT_BROWSER_MODEL = "gemini-3.5-flash-lite";
export const FALLBACK_BROWSER_MODEL = "gemini-2.5-flash";

/**
 * Read saved API configuration from sessionStorage or localStorage.
 * @returns {{ apiKey: string, model: string, backendUrl: string, persist: boolean }}
 */
export function loadClientApiConfig() {
  const defaults = {
    apiKey: "",
    model: DEFAULT_BROWSER_MODEL,
    backendUrl: "",
    persist: false,
  };
  try {
    const sessRaw = window.sessionStorage.getItem(CONFIG_KEY);
    const localRaw = window.localStorage.getItem(CONFIG_KEY);
    const raw = sessRaw || localRaw;
    if (!raw) return defaults;
    const parsed = JSON.parse(raw);
    return {
      apiKey: typeof parsed.apiKey === "string" ? parsed.apiKey.trim() : "",
      model:
        typeof parsed.model === "string" && parsed.model.trim()
          ? parsed.model.trim()
          : DEFAULT_BROWSER_MODEL,
      backendUrl:
        typeof parsed.backendUrl === "string" ? parsed.backendUrl.trim().replace(/\/+$/, "") : "",
      persist: Boolean(localRaw && !sessRaw),
    };
  } catch {
    return defaults;
  }
}

/**
 * Save API configuration to sessionStorage (default) or localStorage when persist=true.
 * @param {{ apiKey?: string, model?: string, backendUrl?: string, persist?: boolean }} cfg
 */
export function saveClientApiConfig(cfg) {
  const clean = {
    apiKey: String(cfg.apiKey || "").trim(),
    model: String(cfg.model || DEFAULT_BROWSER_MODEL).trim() || DEFAULT_BROWSER_MODEL,
    backendUrl: String(cfg.backendUrl || "").trim().replace(/\/+$/, ""),
  };
  try {
    window.sessionStorage.removeItem(CONFIG_KEY);
    window.localStorage.removeItem(CONFIG_KEY);
    if (!clean.apiKey && !clean.backendUrl && clean.model === DEFAULT_BROWSER_MODEL) {
      return;
    }
    const target = cfg.persist ? window.localStorage : window.sessionStorage;
    target.setItem(CONFIG_KEY, JSON.stringify(clean));
  } catch {
    // Ignore storage quota or privacy-mode errors.
  }
}

/**
 * Remove any saved client API key or custom backend URL.
 */
export function clearClientApiConfig() {
  try {
    window.sessionStorage.removeItem(CONFIG_KEY);
    window.localStorage.removeItem(CONFIG_KEY);
  } catch {
    // Ignore storage errors.
  }
}
