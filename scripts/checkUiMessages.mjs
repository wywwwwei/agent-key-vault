import { readFileSync, readdirSync, statSync } from "node:fs";
import { join, resolve } from "node:path";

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
for (const file of collectSourceFiles(WEB_DIR)) {
  const content = readFileSync(file, "utf8");
  for (const match of content.matchAll(keyCallRe)) {
    const key = match[1];
    if (!(key in en) || !(key in zh)) {
      errors.push(`Missing translation key "${key}" referenced in ${file}`);
    }
  }
}

if (errors.length > 0) {
  console.error("UI Message Check FAILED:");
  for (const err of errors) console.error(" -", err);
  process.exit(1);
}

console.log(
  `UI Message Check PASSED: ${Object.keys(en).length} bilingual keys verified in en.json and zh-CN.json.`
);
