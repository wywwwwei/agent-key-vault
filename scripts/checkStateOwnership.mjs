import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = process.cwd();
const VAULTD_SRC = join(ROOT, "packages/vaultd/src");
const OWNERSHIP_FILE = join(ROOT, "architecture/module-ownership.yaml");

function walkTs(dir) {
  if (!existsSync(dir)) return [];
  const out = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkTs(full));
    else if (entry.endsWith(".ts") || entry.endsWith(".tsx")) out.push(full);
  }
  return out;
}

if (!existsSync(OWNERSHIP_FILE)) {
  console.error("State Ownership Check FAILED: architecture/module-ownership.yaml missing.");
  process.exit(1);
}

const yamlText = readFileSync(OWNERSHIP_FILE, "utf8");
const expectedModules = [
  "identity",
  "lifecycle",
  "credentials",
  "policy",
  "execution",
  "audit",
  "profiles",
  "migration",
];

const violations = [];

for (const mod of expectedModules) {
  if (!yamlText.includes(`  ${mod}:`)) {
    violations.push(`architecture/module-ownership.yaml missing owner entry for "${mod}"`);
  }
  const indexFile = join(VAULTD_SRC, "modules", mod, "index.ts");
  if (!existsSync(indexFile)) {
    violations.push(`Missing vertical module entry packages/vaultd/src/modules/${mod}/index.ts`);
  }
}

// Verify each module's exclusive store key is referenced ONLY in its own module/infra store definition
const EXCLUSIVE_KEYS = [
  { key: "SESSIONS_STORAGE_KEY", ownerModule: "identity" },
  { key: "RATE_LIMIT_STORAGE_KEY", ownerModule: "policy" },
  { key: "VAULT_AUDIT_JOURNAL_STORAGE_KEY", ownerModule: "audit" },
  { key: "MIGRATIONS_STORAGE_KEY", ownerModule: "migration" },
];

for (const file of walkTs(join(VAULTD_SRC, "modules"))) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  const modName = rel.split("/")[4];
  const src = readFileSync(file, "utf8");

  for (const rule of EXCLUSIVE_KEYS) {
    if (src.includes(rule.key) && modName !== rule.ownerModule) {
      violations.push(
        `${rel}: non-owner module "${modName}" references exclusive state key "${rule.key}" (owned by ${rule.ownerModule})`
      );
    }
  }
}

if (violations.length > 0) {
  console.error("State Ownership Check FAILED:");
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log(
  `State Ownership Check PASSED: ${expectedModules.length} modules verified against architecture/module-ownership.yaml.`
);
