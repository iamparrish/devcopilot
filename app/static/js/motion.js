/**
 * Pure math/easing helpers and reduced-motion-aware DOM animation utilities.
 */

const INDICATOR_BASE_WIDTH = 100;

/**
 * Clamp a numeric value within [min, max].
 * @param {number} value
 * @param {number} min
 * @param {number} max
 * @returns {number}
 */
export function clamp(value, min, max) {
  return Math.min(max, Math.max(min, value));
}

/**
 * Cubic ease-out curve for progress in [0, 1].
 * @param {number} t
 * @returns {number}
 */
export function easeOutCubic(t) {
  const p = clamp(t, 0, 1);
  return 1 - Math.pow(1 - p, 3);
}

/**
 * Compute integer display value during a count-up animation.
 * @param {number} from
 * @param {number} to
 * @param {number} progress
 * @returns {number}
 */
export function computeCountUpValue(from, to, progress) {
  const eased = easeOutCubic(progress);
  return Math.round(from + (to - from) * eased);
}

/**
 * Compute GPU transform parameters for a fixed-width sliding indicator.
 * @param {number} offsetLeft
 * @param {number} targetWidth
 * @param {number} [baseWidth]
 * @returns {{ x: number, scaleX: number }}
 */
export function computeIndicatorMetrics(offsetLeft, targetWidth, baseWidth = INDICATOR_BASE_WIDTH) {
  const safeBase = baseWidth > 0 ? baseWidth : 1;
  return {
    x: Math.max(0, offsetLeft),
    scaleX: Math.max(0.1, targetWidth / safeBase),
  };
}

/**
 * Return true when the user prefers reduced motion.
 * @returns {boolean}
 */
export function prefersReducedMotion() {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * Animate an integer counter inside an element from 0 to `to`.
 * Jumps directly to `to` when reduced motion is enabled.
 * @param {HTMLElement} el
 * @param {number} to
 * @param {number} [duration]
 */
export function countUp(el, to, duration = 900) {
  const target = Math.round(to);
  if (prefersReducedMotion() || duration <= 0 || typeof requestAnimationFrame !== "function") {
    el.textContent = String(target);
    return;
  }
  const start = performance.now();
  el.textContent = "0";
  const step = (now) => {
    const progress = clamp((now - start) / duration, 0, 1);
    el.textContent = String(computeCountUpValue(0, target, progress));
    if (progress < 1) {
      requestAnimationFrame(step);
    }
  };
  requestAnimationFrame(step);
}

/**
 * Reveal matching elements once as they enter the viewport.
 * @param {string} selector
 */
export function revealOnScroll(selector) {
  const nodes = Array.from(document.querySelectorAll(selector));
  if (nodes.length === 0) return;

  if (prefersReducedMotion() || typeof IntersectionObserver !== "function") {
    nodes.forEach((node) => node.classList.add("is-revealed"));
    return;
  }

  const observer = new IntersectionObserver(
    (entries) => {
      for (const entry of entries) {
        if (entry.isIntersecting) {
          entry.target.classList.add("is-revealed");
          observer.unobserve(entry.target);
        }
      }
    },
    { threshold: 0.12, rootMargin: "0px 0px -24px 0px" }
  );

  nodes.forEach((node) => observer.observe(node));
}

/**
 * Create a transient CSS-animated ripple span on pointer click.
 * @param {HTMLElement} button
 * @param {MouseEvent} event
 */
export function ripple(button, event) {
  if (prefersReducedMotion()) return;
  const rect = button.getBoundingClientRect();
  const hasCoords = event && typeof event.clientX === "number" && event.clientX > 0;
  const x = hasCoords ? event.clientX - rect.left : rect.width / 2;
  const y = hasCoords ? event.clientY - rect.top : rect.height / 2;

  const span = document.createElement("span");
  span.className = "btn-ripple";
  span.style.setProperty("--rx", `${Math.round(x)}px`);
  span.style.setProperty("--ry", `${Math.round(y)}px`);
  button.appendChild(span);

  const cleanup = () => span.remove();
  span.addEventListener("animationend", cleanup, { once: true });
  window.setTimeout(cleanup, 600);
}

/**
 * Move the sliding pill indicator inside a tab container using GPU transforms.
 * @param {HTMLElement} container
 * @param {HTMLElement | null} target
 */
export function indicatorMove(container, target) {
  if (!container || !target) return;
  const indicator = container.querySelector(".mode-indicator");
  if (!indicator) return;
  const { x, scaleX } = computeIndicatorMetrics(target.offsetLeft, target.offsetWidth);
  indicator.style.setProperty("--ind-x", `${x}px`);
  indicator.style.setProperty("--ind-sx", String(scaleX));
}
