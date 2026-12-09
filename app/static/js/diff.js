/**
 * Pure LCS-based line diff builder for comparing original and improved code.
 */

const MAX_DP_CELLS = 160_000;

function buildLcsTable(a, b) {
  const n = a.length;
  const m = b.length;
  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      dp[i][j] =
        a[i] === b[j]
          ? dp[i + 1][j + 1] + 1
          : dp[i + 1][j] >= dp[i][j + 1]
            ? dp[i + 1][j]
            : dp[i][j + 1];
    }
  }
  return dp;
}

function backtrackLcsDiff(a, b, dp) {
  const result = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      result.push({ type: "equal", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      result.push({ type: "del", text: a[i] });
      i += 1;
    } else {
      result.push({ type: "add", text: b[j] });
      j += 1;
    }
  }
  while (i < a.length) {
    result.push({ type: "del", text: a[i] });
    i += 1;
  }
  while (j < b.length) {
    result.push({ type: "add", text: b[j] });
    j += 1;
  }
  return result;
}

/**
 * Compute an ordered line diff between two multi-line strings.
 * @param {string} originalText
 * @param {string} improvedText
 * @returns {Array<{ type: "equal" | "add" | "del", text: string }>}
 */
export function computeLineDiff(originalText, improvedText) {
  const a = originalText ? originalText.split(/\r?\n/) : [];
  const b = improvedText ? improvedText.split(/\r?\n/) : [];

  if (a.length === 0 && b.length === 0) return [];
  if (a.length === 0) return b.map((text) => ({ type: "add", text }));
  if (b.length === 0) return a.map((text) => ({ type: "del", text }));

  // Guard quadratic DP memory for very large snippets (> 400 lines)
  if (a.length * b.length > MAX_DP_CELLS) {
    return [
      ...a.map((text) => ({ type: "del", text })),
      ...b.map((text) => ({ type: "add", text })),
    ];
  }

  return backtrackLcsDiff(a, b, buildLcsTable(a, b));
}
