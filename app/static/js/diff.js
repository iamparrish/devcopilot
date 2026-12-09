/**
 * Pure LCS-based line diff builder for comparing original and improved code.
 */

/**
 * Compute an ordered line diff between two multi-line strings.
 * @param {string} originalText
 * @param {string} improvedText
 * @returns {Array<{ type: "equal" | "add" | "del", text: string }>}
 */
export function computeLineDiff(originalText, improvedText) {
  const a = originalText ? originalText.split(/\r?\n/) : [];
  const b = improvedText ? improvedText.split(/\r?\n/) : [];

  const n = a.length;
  const m = b.length;

  if (n === 0 && m === 0) {
    return [];
  }
  if (n === 0) {
    return b.map((text) => ({ type: "add", text }));
  }
  if (m === 0) {
    return a.map((text) => ({ type: "del", text }));
  }

  // Guard quadratic DP memory for very large snippets (> 400 lines)
  if (n * m > 160_000) {
    return [
      ...a.map((text) => ({ type: "del", text })),
      ...b.map((text) => ({ type: "add", text })),
    ];
  }

  const dp = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) {
        dp[i][j] = dp[i + 1][j + 1] + 1;
      } else {
        dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
      }
    }
  }

  const result = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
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

  while (i < n) {
    result.push({ type: "del", text: a[i] });
    i += 1;
  }
  while (j < m) {
    result.push({ type: "add", text: b[j] });
    j += 1;
  }

  return result;
}
