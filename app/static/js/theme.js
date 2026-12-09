/**
 * Light / Dark / System theme controller with safe localStorage persistence.
 */

const STORAGE_KEY = "devcopilot-theme";

/**
 * Read saved theme choice safely.
 * @returns {"light" | "dark" | "system"}
 */
export function getSavedTheme() {
  try {
    const val = window.localStorage.getItem(STORAGE_KEY);
    if (val === "light" || val === "dark" || val === "system") {
      return val;
    }
  } catch {
    // Storage disabled or blocked; fall back to system preference.
  }
  return "system";
}

/**
 * Apply theme choice to document root and update toggle button states.
 * @param {"light" | "dark" | "system"} choice
 * @param {NodeListOf<HTMLButtonElement> | HTMLButtonElement[]} buttons
 */
export function applyTheme(choice, buttons) {
  if (choice === "light" || choice === "dark") {
    document.documentElement.setAttribute("data-theme", choice);
  } else {
    document.documentElement.removeAttribute("data-theme");
  }

  for (const btn of buttons) {
    const active = btn.dataset.themeChoice === choice;
    btn.setAttribute("aria-pressed", active ? "true" : "false");
  }

  try {
    window.localStorage.setItem(STORAGE_KEY, choice);
  } catch {
    // Ignore storage quota / privacy mode errors.
  }
}

/**
 * Initialize theme buttons and apply persisted choice.
 * @param {NodeListOf<HTMLButtonElement> | HTMLButtonElement[]} buttons
 */
export function initTheme(buttons) {
  const initial = getSavedTheme();
  applyTheme(initial, buttons);
  for (const btn of buttons) {
    btn.addEventListener("click", () => {
      const choice = btn.dataset.themeChoice;
      if (choice === "light" || choice === "dark" || choice === "system") {
        applyTheme(choice, buttons);
      }
    });
  }
}
