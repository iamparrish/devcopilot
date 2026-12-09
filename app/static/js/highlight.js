/**
 * Lightweight, DOM-free syntax tokenizer for code viewer rendering.
 */

const KEYWORDS = new Set([
  "async",
  "await",
  "break",
  "case",
  "catch",
  "class",
  "const",
  "continue",
  "def",
  "default",
  "elif",
  "else",
  "except",
  "export",
  "false",
  "False",
  "finally",
  "for",
  "from",
  "func",
  "function",
  "if",
  "import",
  "in",
  "interface",
  "let",
  "None",
  "null",
  "pass",
  "raise",
  "return",
  "switch",
  "throw",
  "true",
  "True",
  "try",
  "type",
  "undefined",
  "var",
  "while",
  "with",
  "yield",
]);

const TOKEN_RE =
  /(\/\/.*$|#.*$|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`|\b\d+(?:\.\d+)?\b|\b[A-Za-z_][A-Za-z0-9_]*\b)/;

/**
 * Tokenize a single line of source code into typed spans without touching the DOM.
 * @param {string} line
 * @param {string} [language]
 * @returns {Array<{ type: "kw" | "str" | "cmt" | "num" | "plain", text: string }>}
 */
export function tokenizeLine(line, language = "plaintext") {
  if (!line) {
    return [{ type: "plain", text: "" }];
  }

  if (language === "diff") {
    if (line.startsWith("+") && !line.startsWith("+++")) {
      return [{ type: "str", text: line }];
    }
    if (line.startsWith("-") && !line.startsWith("---")) {
      return [{ type: "num", text: line }];
    }
    if (line.startsWith("@@")) {
      return [{ type: "kw", text: line }];
    }
  }

  const tokens = [];
  let remaining = line;

  while (remaining.length > 0) {
    const match = TOKEN_RE.exec(remaining);
    if (!match) {
      tokens.push({ type: "plain", text: remaining });
      break;
    }

    if (match.index > 0) {
      tokens.push({ type: "plain", text: remaining.slice(0, match.index) });
    }

    const value = match[0];
    let type = "plain";
    if (value.startsWith("//") || value.startsWith("#")) {
      type = "cmt";
    } else if (value.startsWith('"') || value.startsWith("'") || value.startsWith("`")) {
      type = "str";
    } else if (/^\d/.test(value)) {
      type = "num";
    } else if (KEYWORDS.has(value)) {
      type = "kw";
    }

    tokens.push({ type, text: value });
    remaining = remaining.slice(match.index + value.length);
  }

  return tokens;
}
