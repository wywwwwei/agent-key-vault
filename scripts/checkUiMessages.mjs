import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, relative, resolve } from "node:path";
import ts from "typescript";

const ROOT_DIR = resolve(".");
const WEB_DIR = resolve("packages/clients/web");
const EN_PATH = join(WEB_DIR, "i18n/locales/en.json");
const ZH_PATH = join(WEB_DIR, "i18n/locales/zh-CN.json");

const en = JSON.parse(readFileSync(EN_PATH, "utf8"));
const zh = JSON.parse(readFileSync(ZH_PATH, "utf8"));

function extractPlaceholders(str) {
  const matches = str.match(/\{\{([a-zA-Z0-9_]+)\}\}/g) ?? [];
  return [...new Set(matches)].sort();
}

function collectSourceFiles(dir) {
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      if (entry === "node_modules" || entry === "dist") continue;
      out.push(...collectSourceFiles(full));
    } else if (full.endsWith(".ts") || full.endsWith(".tsx")) {
      out.push(full);
    }
  }
  return out;
}

const errors = [];

// 1. Check parity and non-empty values between en.json and zh-CN.json
for (const key of Object.keys(en)) {
  if (typeof en[key] !== "string" || !en[key].trim()) {
    errors.push(`en.json has empty value for key "${key}"`);
  }
  if (!(key in zh) || typeof zh[key] !== "string" || !zh[key].trim()) {
    errors.push(`zh-CN.json missing or empty key "${key}"`);
    continue;
  }
  const enParams = extractPlaceholders(en[key]);
  const zhParams = extractPlaceholders(zh[key]);
  if (JSON.stringify(enParams) !== JSON.stringify(zhParams)) {
    errors.push(
      `Placeholder mismatch for "${key}": en=${enParams.join(",")} vs zh=${zhParams.join(",")}`
    );
  }
}

for (const key of Object.keys(zh)) {
  if (!(key in en)) {
    errors.push(`zh-CN.json has extra key "${key}" not present in en.json`);
  }
}

// 2. Check all static t("...") calls in web sources exist in both dictionaries
const keyCallRe = /\bt\(\s*["']([^"']+)["']/g;
const sourceFiles = collectSourceFiles(WEB_DIR);
for (const file of sourceFiles) {
  const content = readFileSync(file, "utf8");
  for (const match of content.matchAll(keyCallRe)) {
    const key = match[1];
    if (!(key in en) || !(key in zh)) {
      errors.push(`Missing translation key "${key}" referenced in ${relative(ROOT_DIR, file)}`);
    }
  }
}

// 3. AST check for hardcoded UI copy in packages/clients/web/**/*.tsx
const UI_ATTR_NAMES = new Set(["title", "placeholder", "aria-label", "alt"]);
const TECHNICAL_TEXT_ALLOWLIST = new Set([
  "testnet",
  "sandbox",
  "production",
  "npm run build:mcp",
]);
const UI_FEEDBACK_CALLEES = new Set([
  "setError",
  "setActionError",
  "setPanelError",
  "setLockError",
  "onNotify",
  "pushToast",
]);

function hasNaturalLanguageText(text) {
  const trimmed = text.trim();
  if (!trimmed) return false;
  if (TECHNICAL_TEXT_ALLOWLIST.has(trimmed)) return false;
  // Require at least one CJK char or a word with >= 2 ASCII letters
  return /[\u4e00-\u9fff]/.test(trimmed) || /[a-zA-Z]{2,}/.test(trimmed);
}

function getJsxTagName(node) {
  if (ts.isJsxElement(node)) {
    return node.openingElement.tagName.getText();
  }
  if (ts.isJsxSelfClosingElement(node)) {
    return node.tagName.getText();
  }
  return "";
}

function isInsideTechnicalTag(node) {
  let curr = node.parent;
  while (curr) {
    if (ts.isJsxElement(curr)) {
      const tag = getJsxTagName(curr);
      if (tag === "code" || tag === "pre") {
        return true;
      }
    }
    curr = curr.parent;
  }
  return false;
}

function hasI18nIgnoreComment(sourceFile, node) {
  const fullText = sourceFile.getFullText();
  const lineStart = fullText.lastIndexOf("\n", node.getStart(sourceFile)) + 1;
  const prevLineStart = fullText.lastIndexOf("\n", Math.max(0, lineStart - 2)) + 1;
  const snippet = fullText.slice(prevLineStart, node.getEnd());
  return snippet.includes("i18n-ignore");
}

function reportHardcoded(sourceFile, filePath, node, kind, value) {
  if (hasI18nIgnoreComment(sourceFile, node)) return;
  const { line, character } = sourceFile.getLineAndCharacterOfPosition(node.getStart(sourceFile));
  errors.push(
    `Hardcoded UI ${kind} in ${relative(ROOT_DIR, filePath)}:${line + 1}:${character + 1} -> ${JSON.stringify(value.trim())}`
  );
}

for (const file of sourceFiles) {
  if (!file.endsWith(".tsx")) continue;
  const rel = relative(WEB_DIR, file).replaceAll("\\", "/");
  if (rel.startsWith("i18n/")) continue;

  const content = readFileSync(file, "utf8");
  const sourceFile = ts.createSourceFile(file, content, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);

  function visit(node) {
    // 3a. Bare JSX text outside <code> / <pre>
    if (ts.isJsxText(node)) {
      const text = node.getText(sourceFile);
      if (!isInsideTechnicalTag(node) && hasNaturalLanguageText(text)) {
        reportHardcoded(sourceFile, file, node, "JSX text", text);
      }
    }

    // 3b. Hardcoded string literals in JSX attributes (title, placeholder, aria-label, alt)
    if (ts.isJsxAttribute(node)) {
      const attrName = node.name.getText(sourceFile);
      if (UI_ATTR_NAMES.has(attrName) && node.initializer) {
        if (ts.isStringLiteral(node.initializer)) {
          if (hasNaturalLanguageText(node.initializer.text)) {
            reportHardcoded(sourceFile, file, node.initializer, `attribute "${attrName}"`, node.initializer.text);
          }
        } else if (ts.isJsxExpression(node.initializer) && node.initializer.expression) {
          const expr = node.initializer.expression;
          if (
            (ts.isStringLiteral(expr) || ts.isNoSubstitutionTemplateLiteral(expr)) &&
            hasNaturalLanguageText(expr.text)
          ) {
            reportHardcoded(sourceFile, file, expr, `attribute "${attrName}"`, expr.text);
          }
        }
      }
    }

    // 3c. Hardcoded string literals in error/toast/feedback calls (including ternary fallbacks)
    if (ts.isCallExpression(node)) {
      const calleeText = node.expression.getText(sourceFile);
      const calleeName = calleeText.split(".").pop() ?? calleeText;
      if (UI_FEEDBACK_CALLEES.has(calleeName)) {
        for (const arg of node.arguments) {
          if (ts.isStringLiteral(arg) || ts.isNoSubstitutionTemplateLiteral(arg)) {
            // Skip toast tone literals ("success" | "error" | "info")
            if (calleeName === "pushToast" && ["success", "error", "info"].includes(arg.text)) {
              continue;
            }
            if (hasNaturalLanguageText(arg.text)) {
              reportHardcoded(sourceFile, file, arg, `${calleeName}() message`, arg.text);
            }
          } else if (ts.isConditionalExpression(arg)) {
            for (const branch of [arg.whenTrue, arg.whenFalse]) {
              if (
                (ts.isStringLiteral(branch) || ts.isNoSubstitutionTemplateLiteral(branch)) &&
                hasNaturalLanguageText(branch.text)
              ) {
                reportHardcoded(sourceFile, file, branch, `${calleeName}() fallback`, branch.text);
              }
            }
          }
        }
      }
    }

    ts.forEachChild(node, visit);
  }

  visit(sourceFile);
}

if (errors.length > 0) {
  console.error("UI Message Check FAILED:");
  for (const err of errors) console.error(" -", err);
  process.exit(1);
}

console.log(
  `UI Message Check PASSED: ${Object.keys(en).length} bilingual keys verified in en.json and zh-CN.json (0 hardcoded UI strings).`
);
