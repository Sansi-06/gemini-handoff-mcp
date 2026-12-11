import path from "node:path";

function findBraceEnd(lines, start) {
  let depth = 0, seen = false, paren = 0, passed = !lines[start].includes("(");
  for (let i = start; i < lines.length && i - start <= 1500; i += 1) {
    for (const ch of lines[i]) {
      if (!passed) {
        if (ch === "(") paren += 1;
        else if (ch === ")" && --paren <= 0) passed = true;
        continue;
      }
      if (ch === "{") { depth += 1; seen = true; }
      else if (ch === "}" && --depth <= 0 && seen) return i + 1;
    }
  }
  return Math.min(lines.length, start + 1);
}

function findIndentEnd(lines, start, base) {
  let last = start;
  for (let i = start + 1; i < lines.length; i += 1) {
    const t = lines[i].trim();
    if (!t || t.startsWith("#")) continue;
    if (lines[i].match(/^\s*/)[0].length <= base) return last + 1;
    last = i;
  }
  return last + 1;
}

const JS_PATS = [
  ["class", /^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][\w$]*)/],
  ["fn", /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][\w$]*)/],
  ["const", /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/],
  ["type", /^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][\w$]*)/],
  ["test", /^\s*(?:describe|test|it)\s*\(\s*["'`]([^"'`]{1,60})["'`]/],
  ["method", /^\s{2,4}(?:async\s+)?(#?[A-Za-z_$][\w$]*)\s*\([^)]*\)\s*\{/],
];
const SKIP_METHOD = new Set(["if", "for", "while", "switch", "catch"]);

export function extractFileOutline(filePath, content, maxSymbols = 80) {
  const ext = path.extname(filePath).toLowerCase();
  const lines = String(content ?? "").split(/\r?\n/);
  const syms = [];
  if (ext === ".md" || ext === ".mdx") {
    let fence = false;
    for (let i = 0; i < lines.length; i += 1) {
      const t = lines[i].trim();
      if (t.startsWith("```")) { fence = !fence; continue; }
      if (fence) continue;
      const m = t.match(/^(#{1,4})\s+(.+?)\s*#*$/);
      if (m) syms.push({ kind: `h${m[1].length}`, name: m[2].slice(0, 80), startLine: i + 1, endLine: i + 1 });
    }
    for (let i = 0; i < syms.length; i += 1) syms[i].endLine = i + 1 < syms.length ? syms[i + 1].startLine - 1 : lines.length;
  } else if (ext === ".py") {
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(/^(\s*)(?:async\s+)?(def|class)\s+([A-Za-z_]\w*)/);
      if (m) syms.push({ kind: m[2], name: m[3], startLine: i + 1, endLine: findIndentEnd(lines, i, m[1].length) });
    }
  } else if ([".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"].includes(ext)) {
    for (let i = 0; i < lines.length; i += 1) {
      for (const [kind, re] of JS_PATS) {
        const m = lines[i].match(re);
        if (m) {
          if (kind === "method" && SKIP_METHOD.has(m[1])) continue;
          syms.push({ kind, name: m[1], startLine: i + 1, endLine: lines[i].includes("{") ? findBraceEnd(lines, i) : i + 1 });
          break;
        }
      }
    }
  } else if (ext === ".json") {
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(/^  "([^"]{1,60})"\s*:/);
      if (m) syms.push({ kind: "key", name: m[1], startLine: i + 1, endLine: i + 1 });
    }
  } else {
    const re = ext === ".go"
      ? /^\s*(func(?:\s*\([^)]*\))?\s+[A-Za-z_]\w*|type\s+[A-Za-z_]\w*)/
      : ext === ".rs"
        ? /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl)\s+([A-Za-z_][\w:<>]*)/
        : /^\s*(?:public|private|protected|static|final|async|\s)*(class|interface|enum|struct|def|func)\s+([A-Za-z_]\w*)/;
    for (let i = 0; i < lines.length; i += 1) {
      const m = lines[i].match(re);
      if (m) syms.push({ kind: m[2] ? m[1] : "sym", name: (m[2] || m[1]).slice(0, 80), startLine: i + 1, endLine: lines[i].includes("{") ? findBraceEnd(lines, i) : i + 1 });
    }
  }
  return { totalLines: lines.length, symbols: syms.slice(0, maxSymbols), truncated: syms.length > maxSymbols };
}
