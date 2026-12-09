import test from "node:test";
import assert from "node:assert/strict";
import {
  clamp,
  computeCountUpValue,
  computeIndicatorMetrics,
  countUp,
  easeOutCubic,
} from "../../app/static/js/motion.js";

test("clamp constrains values to inclusive bounds", () => {
  assert.equal(clamp(-5, 0, 100), 0);
  assert.equal(clamp(42, 0, 100), 42);
  assert.equal(clamp(150, 0, 100), 100);
});

test("easeOutCubic monotonically maps [0, 1] with decelerating curve", () => {
  assert.equal(easeOutCubic(0), 0);
  assert.equal(easeOutCubic(1), 1);
  assert.ok(easeOutCubic(0.5) > 0.5);
  assert.equal(easeOutCubic(1.5), 1);
});

test("computeCountUpValue interpolates smoothly between endpoints", () => {
  assert.equal(computeCountUpValue(0, 90, 0), 0);
  assert.equal(computeCountUpValue(0, 90, 1), 90);
  assert.ok(computeCountUpValue(0, 90, 0.5) > 45);
});

test("computeIndicatorMetrics calculates transform translateX and scaleX", () => {
  const m = computeIndicatorMetrics(124, 150, 100);
  assert.equal(m.x, 124);
  assert.equal(m.scaleX, 1.5);
});

test("countUp jumps to final value immediately when reduced motion is preferred", () => {
  const originalWindow = globalThis.window;
  globalThis.window = {
    matchMedia: () => ({ matches: true }),
  };
  try {
    const mockEl = { textContent: "" };
    countUp(mockEl, 88, 900);
    assert.equal(mockEl.textContent, "88");
  } finally {
    if (originalWindow === undefined) {
      delete globalThis.window;
    } else {
      globalThis.window = originalWindow;
    }
  }
});
