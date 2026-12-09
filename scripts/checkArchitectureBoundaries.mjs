import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";

const ROOT = process.cwd();
const PACKAGES_DIR = join(ROOT, "packages");

function walkTsFiles(dir) {
  const results = [];
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) {
      results.push(...walkTsFiles(full));
    } else if (entry.endsWith(".ts") || entry.endsWith(".tsx")) {
      results.push(full);
    }
  }
  return results;
}

function extractImports(source) {
  const specs = [];
  const regex = /(?:import|export)\s+(?:(type)\s+)?(?:[^"']*from\s+)?["']([^"']+)["']/g;
  let match;
  while ((match = regex.exec(source)) !== null) {
    specs.push({ isTypeOnly: Boolean(match[1]), spec: match[2] });
  }
  return specs;
}

const violations = [];

for (const file of walkTsFiles(PACKAGES_DIR)) {
  const rel = relative(ROOT, file).replace(/\\/g, "/");
  const content = readFileSync(file, "utf8");
  const imports = extractImports(content);

  for (const { isTypeOnly, spec } of imports) {
    if (rel.startsWith("packages/client-vaultd-api/")) {
      if (!spec.startsWith("./") && !spec.startsWith("../")) {
        violations.push(`${rel}: contract package client-vaultd-api must not import "${spec}"`);
      }
      if (spec.includes("vaultd") || spec.includes("profile")) {
        violations.push(`${rel}: client-vaultd-api must not depend on "${spec}"`);
      }
    }

    if (rel.startsWith("packages/profile-spi/")) {
      if (!spec.startsWith("./") && !spec.startsWith("../")) {
        violations.push(`${rel}: contract package profile-spi must not import "${spec}"`);
      }
      if (spec.includes("vaultd") || spec.includes("profiles/")) {
        violations.push(`${rel}: profile-spi must not depend on "${spec}"`);
      }
    }

    if (rel.startsWith("packages/clients/web/") || rel.startsWith("packages/clients/shared/")) {
      if (
        !isTypeOnly &&
        (spec.includes("packages/vaultd") ||
          spec.includes("vaultd/src/application") ||
          spec.includes("vaultd/src/infrastructure") ||
          spec.includes("vaultd/src/api") ||
          spec.includes("@agent-key-vault/vaultd") ||
          spec.includes("@agent-key-vault/profile-"))
      ) {
        violations.push(`${rel}: browser/shared client must not runtime-import "${spec}"`);
      }
    }

    if (rel.startsWith("packages/profiles/")) {
      if (
        spec.includes("vaultd/src/") ||
        spec.includes("@agent-key-vault/vaultd")
      ) {
        violations.push(`${rel}: profile implementation must not import vaultd internals "${spec}"`);
      }
    }

    if (spec.includes("profile-remote-vaultd") || spec.includes("profiles/remote-vaultd")) {
      violations.push(`${rel}: retired profile-remote-vaultd must not be imported ("${spec}")`);
    }

    if (rel.startsWith("packages/vaultd/src/modules/")) {
      const modName = rel.split("/")[4];
      const modImport = /modules\/([a-z0-9_-]+)/i.exec(spec);
      if (modImport && modImport[1] !== modName) {
        violations.push(
          `${rel}: capability module "${modName}" must not import sibling module "${modImport[1]}" ("${spec}")`
        );
      }
    }

    if (rel.startsWith("packages/vaultd/src/kernel/")) {
      if (spec.includes("/modules/") || spec.includes("/api/") || spec.includes("/workflows/")) {
        violations.push(`${rel}: AuthorityKernel must stay domain-neutral (forbidden import "${spec}")`);
      }
    }

    if (rel.startsWith("packages/vaultd/") && !rel.startsWith("packages/vaultd/src/bootstrap/")) {
      if (spec.includes("@agent-key-vault/profile-") && !spec.includes("profile-spi")) {
        violations.push(`${rel}: only vaultd/bootstrap may import concrete profile "${spec}"`);
      }
    }
  }
}

if (violations.length > 0) {
  console.error("Architecture Boundary Check FAILED:");
  for (const v of violations) {
    console.error(`  - ${v}`);
  }
  process.exit(1);
}

console.log("Architecture Boundary Check PASSED: 0 dependency violations across packages/.");
