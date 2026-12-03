import path from "node:path";

function findBraceBlockEnd(lines, startIdx) {
  let depth = 0;
  let seenOpen = false;
  let parenDepth = 0;
  let passedParams = !lines[startIdx].includes("(");
  for (let i = startIdx; i < lines.length; i += 1) {
    const line = lines[i];
    for (let j = 0; j < line.length; j += 1) {
      const ch = line[j];
      if (!passedParams) {
        if (ch === "(") parenDepth += 1;
        else if (ch === ")") {
          parenDepth -= 1;
          if (parenDepth <= 0) passedParams = true;
        }
        continue;
      }
      if (ch === "{") {
        depth += 1;
        seenOpen = true;
      } else if (ch === "}") {
        depth -= 1;
        if (seenOpen && depth <= 0) {
          return i + 1;
        }
      }
    }
    if (seenOpen && i - startIdx > 1500) {
      return i + 1;
    }
  }
  return Math.min(lines.length, startIdx + 1);
}

function findIndentBlockEnd(lines, startIdx, baseIndent) {
  let lastNonEmpty = startIdx;
  for (let i = startIdx + 1; i < lines.length; i += 1) {
    const raw = lines[i];
    if (!raw.trim() || raw.trim().startsWith("#")) {
      continue;
    }
    const indent = raw.match(/^\s*/)[0].length;
    if (indent <= baseIndent) {
      return lastNonEmpty + 1;
    }
    lastNonEmpty = i;
  }
  return lastNonEmpty + 1;
}

function extractMarkdownOutline(lines) {
  const symbols = [];
  let inFence = false;
  for (let i = 0; i < lines.length; i += 1) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("```")) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;
    const m = trimmed.match(/^(#{1,4})\s+(.+?)\s*#*$/);
    if (m) {
      symbols.push({
        kind: `h${m[1].length}`,
        name: m[2].slice(0, 80),
        startLine: i + 1,
        endLine: i + 1,
      });
    }
  }
  for (let i = 0; i < symbols.length; i += 1) {
    symbols[i].endLine = i + 1 < symbols.length ? symbols[i + 1].startLine - 1 : lines.length;
  }
  return symbols;
}

function extractPythonOutline(lines) {
  const symbols = [];
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const m = line.match(/^(\s*)(?:async\s+)?(def|class)\s+([A-Za-z_][A-Za-z0-9_]*)/);
    if (m) {
      symbols.push({
        kind: m[2],
        name: m[3],
        startLine: i + 1,
        endLine: findIndentBlockEnd(lines, i, m[1].length),
      });
    }
  }
  return symbols;
}

function extractJsTsOutline(lines) {
  const symbols = [];
  const patterns = [
    { kind: "class", re: /^\s*(?:export\s+(?:default\s+)?)?(?:abstract\s+)?class\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
    { kind: "fn", re: /^\s*(?:export\s+(?:default\s+)?)?(?:async\s+)?function\s*\*?\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
    { kind: "const", re: /^\s*export\s+(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=/ },
    { kind: "type", re: /^\s*(?:export\s+)?(?:interface|type)\s+([A-Za-z_$][A-Za-z0-9_$]*)/ },
    { kind: "test", re: /^\s*(?:describe|test|it)\s*\(\s*["'`]([^"'`]{1,60})["'`]/ },
    { kind: "method", re: /^\s{2,4}(?:async\s+)?(?:#?[A-Za-z_$][A-Za-z0-9_$]*)\s*\([^)]*\)\s*\{/ },
  ];

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    for (const p of patterns) {
      const m = line.match(p.re);
      if (m) {
        let name = m[1];
        if (!name && p.kind === "method") {
          const mm = line.match(/^\s*(?:async\s+)?(#?[A-Za-z_$][A-Za-z0-9_$]*)\s*\(/);
          name = mm ? mm[1] : "";
          if (!name || ["if", "for", "while", "switch", "catch"].includes(name)) continue;
        }
        symbols.push({
          kind: p.kind,
          name,
          startLine: i + 1,
          endLine: line.includes("{") ? findBraceBlockEnd(lines, i) : i + 1,
        });
        break;
      }
    }
  }
  return symbols;
}

function extractCStyleOutline(lines, ext) {
  const symbols = [];
  const re =
    ext === ".go"
      ? /^\s*(func(?:\s*\([^)]*\))?\s+[A-Za-z_][A-Za-z0-9_]*|type\s+[A-Za-z_][A-Za-z0-9_]*)/
      : ext === ".rs"
        ? /^\s*(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(fn|struct|enum|trait|impl)\s+([A-Za-z_][A-Za-z0-9_:<>]*)/
        : /^\s*(?:public|private|protected|static|final|async|\s)*(class|interface|enum|struct|def|func)\s+([A-Za-z_][A-Za-z0-9_]*)/;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    const m = line.match(re);
    if (m) {
      symbols.push({
        kind: m[2] ? m[1] : "decl",
        name: (m[2] || m[1]).trim().slice(0, 80),
        startLine: i + 1,
        endLine: line.includes("{") ? findBraceBlockEnd(lines, i) : i + 1,
      });
    }
  }
  return symbols;
}

function extractJsonOutline(lines) {
  const symbols = [];
  for (let i = 0; i < lines.length; i += 1) {
    const m = lines[i].match(/^\s{1,4}"([^"]{1,64})"\s*:/);
    if (m) {
      symbols.push({ kind: "key", name: m[1], startLine: i + 1, endLine: i + 1 });
    }
  }
  return symbols;
}

export function extractFileOutline(filePath, content) {
  const lines = content.length === 0 ? [] : content.split(/\r?\n/);
  const ext = path.extname(filePath).toLowerCase();
  let symbols = [];

  if ([".md", ".markdown", ".mdx"].includes(ext)) {
    symbols = extractMarkdownOutline(lines);
  } else if (ext === ".py") {
    symbols = extractPythonOutline(lines);
  } else if ([".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx"].includes(ext)) {
    symbols = extractJsTsOutline(lines);
  } else if (ext === ".json") {
    symbols = extractJsonOutline(lines);
  } else {
    symbols = extractCStyleOutline(lines, ext);
  }

  return { totalLines: lines.length, symbols: symbols.slice(0, 80) };
}
