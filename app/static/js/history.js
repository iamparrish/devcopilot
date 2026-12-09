/**
 * Recent analysis history stored safely in localStorage (last 10 items).
 */

const HISTORY_KEY = "devcopilot-history-v1";
const MAX_HISTORY_ITEMS = 10;

/**
 * Read persisted history items safely.
 * @returns {{ available: boolean, items: Array<object> }}
 */
export function loadHistory() {
  try {
    const raw = window.localStorage.getItem(HISTORY_KEY);
    if (!raw) {
      return { available: true, items: [] };
    }
    const parsed = JSON.parse(raw);
    return {
      available: true,
      items: Array.isArray(parsed) ? parsed.slice(0, MAX_HISTORY_ITEMS) : [],
    };
  } catch {
    return { available: false, items: [] };
  }
}

/**
 * Prepend a completed analysis to local history and return updated list.
 * @param {{ code: string, language: string, errorLog: string, response: object }} entry
 * @returns {{ available: boolean, items: Array<object> }}
 */
export function saveHistoryEntry(entry) {
  const state = loadHistory();
  if (!state.available) {
    return state;
  }
  const record = {
    id: entry.response.request_id,
    savedAt: new Date().toISOString(),
    mode: entry.response.mode,
    verdict: entry.response.ship_verdict.label,
    score: entry.response.scores.overall,
    code: entry.code,
    language: entry.language,
    errorLog: entry.errorLog || "",
    response: entry.response,
  };
  const next = [record, ...state.items.filter((x) => x.id !== record.id)].slice(
    0,
    MAX_HISTORY_ITEMS
  );
  try {
    window.localStorage.setItem(HISTORY_KEY, JSON.stringify(next));
    return { available: true, items: next };
  } catch {
    return { available: false, items: [] };
  }
}

/**
 * Clear all saved history entries.
 * @returns {{ available: boolean, items: Array<object> }}
 */
export function clearHistoryEntries() {
  try {
    window.localStorage.removeItem(HISTORY_KEY);
    return { available: true, items: [] };
  } catch {
    return { available: false, items: [] };
  }
}
