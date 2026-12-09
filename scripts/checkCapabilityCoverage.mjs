import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const CAP_FILE = join(ROOT, "architecture", "capabilities.yaml");

if (!existsSync(CAP_FILE)) {
  console.error("Capability Coverage Check FAILED: architecture/capabilities.yaml not found.");
  process.exit(1);
}

const raw = readFileSync(CAP_FILE, "utf8");
const blocks = raw.split(/\n\s*-\s+id:\s*/).slice(1);
if (blocks.length === 0) {
  console.error("Capability Coverage Check FAILED: no capability entries parsed.");
  process.exit(1);
}

const errors = [];
for (const block of blocks) {
  const idMatch = /^([^\n]+)/.exec(block);
  const id = idMatch ? idMatch[1].trim() : "unknown";
  const ownerMatch = /\n\s+owner:\s*([^\n]+)/.exec(block);
  const invariantsMatch = /\n\s+invariants:\s*\[([^\]]+)\]/.exec(block);
  const testsMatch = /\n\s+tests:\s*\[([^\]]+)\]/.exec(block);

  if (!ownerMatch || !ownerMatch[1].trim()) {
    errors.push(`${id}: missing owner`);
  }
  if (!invariantsMatch || !invariantsMatch[1].trim()) {
    errors.push(`${id}: missing invariants`);
  }
  if (!testsMatch || !testsMatch[1].trim()) {
    errors.push(`${id}: missing tests`);
  } else {
    const testPaths = testsMatch[1]
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const tp of testPaths) {
      if (!existsSync(join(ROOT, tp))) {
        errors.push(`${id}: referenced test file does not exist (${tp})`);
      }
    }
  }
}

if (errors.length > 0) {
  console.error("Capability Coverage Check FAILED:");
  for (const err of errors) {
    console.error(`  - ${err}`);
  }
  process.exit(1);
}

console.log(`Capability Coverage Check PASSED: ${blocks.length} capability groups verified with owners, invariants, and existing tests.`);
