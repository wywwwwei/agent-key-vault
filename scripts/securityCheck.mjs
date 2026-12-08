import { readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative } from "node:path";

const ROOT = process.cwd();
const SCAN_DIRS = ["packages", "contracts", "scripts"];
const SOURCE_EXTS = new Set([".ts", ".tsx", ".js", ".mjs", ".json", ".rs", ".wit", ".html"]);

function walkFiles(dir) {
  const results = [];
  let entries;
  try {
    entries = readdirSync(dir);
  } catch {
    return results;
  }
  for (const entry of entries) {
    if (entry === "node_modules" || entry.startsWith("dist") || entry === ".git" || entry === "target") {
      continue;
    }
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walkFiles(full));
    } else if (SOURCE_EXTS.has(extname(full))) {
      results.push(full);
    }
  }
  return results;
}

function runSecretScan() {
  const secretPatterns = [
    { name: "AWS Access Key", regex: /\bAKIA[0-9A-Z]{16}\b/g },
    { name: "GitHub PAT", regex: /\bgh[pousr]_[A-Za-z0-9_]{20,}\b/g },
    { name: "Private Key PEM", regex: /-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----/g },
    { name: "Live Secret Key", regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g },
  ];

  const findings = [];
  for (const dir of SCAN_DIRS) {
    for (const file of walkFiles(join(ROOT, dir))) {
      const rel = relative(ROOT, file);
      if (rel === "scripts/securityCheck.mjs") continue;
      const content = readFileSync(file, "utf8");
      const lines = content.split("\n");
      lines.forEach((line, idx) => {
        for (const pat of secretPatterns) {
          pat.regex.lastIndex = 0;
          if (pat.regex.test(line)) {
            findings.push(`${rel}:${idx + 1} [${pat.name}]`);
          }
        }
      });
    }
  }

  if (findings.length > 0) {
    console.error("Secret Scan FAILED:\n" + findings.join("\n"));
    process.exit(1);
  }
  console.log("Secret Scan PASSED: 0 hardcoded secrets found across packages/, contracts/, scripts/.");
}

function runSastScan() {
  const sastRules = [
    { name: "NO_EVAL", regex: /\beval\s*\(/g },
    { name: "NO_NEW_FUNCTION", regex: /\bnew\s+Function\s*\(/g },
    { name: "NO_DANGEROUS_HTML", regex: /dangerouslySetInnerHTML/g },
    { name: "NO_CHILD_PROCESS_EXEC", regex: /\bexecSync\s*\(|\bchild_process\b.*\bexec\s*\(/g },
    { name: "NO_AUTO_REDIRECT_FOLLOW", regex: /redirect:\s*["']follow["']/g },
    { name: "NO_LEGACY_MASTER_KEY_STORAGE", regex: /MASTER_KEY_STORAGE_KEY/g },
    { name: "NO_WILDCARD_CORS", regex: /Access-Control-Allow-Origin["']?\s*,\s*["']\*["']/g },
  ];

  const findings = [];
  for (const file of walkFiles(join(ROOT, "packages"))) {
    const rel = relative(ROOT, file);
    const content = readFileSync(file, "utf8");
    const lines = content.split("\n");
    lines.forEach((line, idx) => {
      for (const rule of sastRules) {
        rule.regex.lastIndex = 0;
        if (rule.regex.test(line)) {
          findings.push(`${rel}:${idx + 1} [${rule.name}]`);
        }
      }
    });
  }

  if (findings.length > 0) {
    console.error("SAST Scan FAILED:\n" + findings.join("\n"));
    process.exit(1);
  }
  console.log("SAST Scan PASSED: 0 dangerous patterns found in packages/.");
}

const args = new Set(process.argv.slice(2));
if (args.has("--secrets") || args.size === 0) {
  runSecretScan();
}
if (args.has("--sast") || args.size === 0) {
  runSastScan();
}
