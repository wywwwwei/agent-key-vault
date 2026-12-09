import { existsSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, resolve } from "node:path";
import { createInterface } from "node:readline";
import { ClientVaultError } from "@agent-key-vault/client-vaultd-api";
import { VaultdClientTransport } from "../shared/vaultdClientTransport";

interface VaultdDiscovery {
  pid?: number;
  baseUrl?: string;
  adminToken?: string;
}

function expandTildePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  if (trimmed === "~") return homedir();
  if (trimmed.startsWith("~/") || trimmed.startsWith("~\\")) {
    return join(homedir(), trimmed.slice(2));
  }
  return resolve(trimmed);
}

function getDefaultVaultPath(): string {
  const envPath = process.env.AGENT_VAULT_PATH;
  if (envPath && envPath.trim()) {
    return expandTildePath(envPath);
  }
  return join(homedir(), ".agent-key-vault", "vault.json");
}

function connectLiveVaultd(vaultPath: string): VaultdClientTransport | null {
  if (process.env.AGENT_VAULT_REMOTE_URL && process.env.AGENT_VAULT_ADMIN_TOKEN) {
    return new VaultdClientTransport({
      baseUrl: process.env.AGENT_VAULT_REMOTE_URL,
      token: process.env.AGENT_VAULT_ADMIN_TOKEN,
      label: "vaultd",
    });
  }
  const discoveryPath = `${vaultPath}.vaultd.json`;
  if (!existsSync(discoveryPath)) return null;
  try {
    const parsed = JSON.parse(readFileSync(discoveryPath, "utf8")) as VaultdDiscovery;
    if (!parsed.baseUrl || !parsed.adminToken || !parsed.pid) return null;
    process.kill(parsed.pid, 0);
    return new VaultdClientTransport({
      baseUrl: parsed.baseUrl,
      token: parsed.adminToken,
      label: "vaultd",
    });
  } catch {
    return null;
  }
}

async function promptSecret(label: string): Promise<string> {
  if (!process.stdin.isTTY) {
    const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
    for await (const line of rl) {
      rl.close();
      return line.trim();
    }
    return "";
  }

  return new Promise((resolvePromise) => {
    const stdin = process.stdin;
    const stdout = process.stdout;
    stdout.write(label);
    const wasRaw = stdin.isRaw;
    stdin.setRawMode(true);
    stdin.resume();

    let buf = "";
    const onData = (ch: Buffer) => {
      const s = ch.toString("utf8");
      for (const c of s) {
        if (c === "\r" || c === "\n") {
          stdin.setRawMode(Boolean(wasRaw));
          stdin.pause();
          stdin.removeListener("data", onData);
          stdout.write("\n");
          resolvePromise(buf);
          return;
        }
        if (c === "\u0003") {
          stdin.setRawMode(Boolean(wasRaw));
          process.exit(130);
        }
        if (c === "\u007f" || c === "\b") {
          buf = buf.slice(0, -1);
        } else {
          buf += c;
        }
      }
    };
    stdin.on("data", onData);
  });
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--offline")) {
    throw new ClientVaultError(
      "OFFLINE_MODE_RETIRED",
      "--offline mode is retired; start the authoritative vaultd daemon ('npm run daemon') so single-authority policies and permits remain enforced."
    );
  }

  const vaultPath = getDefaultVaultPath();
  const daemon = connectLiveVaultd(vaultPath);
  if (!daemon) {
    throw new ClientVaultError(
      "AUTHORITY_UNAVAILABLE",
      `No active vaultd authority found (${vaultPath}.vaultd.json). Start vaultd ('npm run daemon') or set AGENT_VAULT_REMOTE_URL + AGENT_VAULT_ADMIN_TOKEN.`
    );
  }

  const cmd = args[0] || "status";

  if (cmd === "status") {
    const status = await daemon.getLockStatus();
    console.log(JSON.stringify({ vaultPath, authority: "vaultd", baseUrl: daemon.baseUrl, ...status }, null, 2));
    return;
  }

  if (cmd === "doctor") {
    const [status, profiles] = await Promise.all([daemon.getLockStatus(), daemon.listProfiles()]);
    console.log(
      JSON.stringify(
        {
          ok: true,
          authority: "vaultd",
          baseUrl: daemon.baseUrl,
          initialized: status.initialized,
          locked: status.locked,
          secretCount: status.secretCount,
          defaultProfileId: profiles.defaultProfileId,
          profiles: profiles.profiles.map((p) => ({
            profileId: p.manifest.profileId,
            lifecycleState: p.health.lifecycleState,
            ready: p.health.ready,
            attested: p.health.attested,
          })),
        },
        null,
        2
      )
    );
    return;
  }

  if (cmd === "profiles") {
    const profiles = await daemon.listProfiles();
    console.log(JSON.stringify(profiles, null, 2));
    return;
  }

  if (cmd === "profile-default") {
    const target = args[1];
    if (!target) {
      throw new ClientVaultError("BAD_ARGS", "Usage: agent-vault profile-default <profileId>");
    }
    const out = await daemon.setDefaultProfile(target);
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === "migrate") {
    const credentialId = args[1];
    const targetProfileId = args[2];
    if (!credentialId || !targetProfileId) {
      throw new ClientVaultError("BAD_ARGS", "Usage: agent-vault migrate <credentialId> <targetProfileId>");
    }
    const out = await daemon.migrateCredentialProfile(credentialId, targetProfileId);
    console.log(JSON.stringify(out, null, 2));
    return;
  }

  if (cmd === "init") {
    const forcePassword = args.includes("--password");
    const forceKeychain = args.includes("--keychain");
    const preStatus = await daemon.getLockStatus();

    if (!forcePassword && (forceKeychain || preStatus.keychainAvailable)) {
      const status = await daemon.initializeVault({ mode: "keychain" });
      console.log(`Initialized vault with ${status.keychainPlatform} at ${vaultPath}`);
      return;
    }

    const pw =
      process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Set Master Password (>=12 chars): "));
    const status = await daemon.initializeVault({ mode: "password", masterPassword: pw });
    console.log(`Initialized password-protected vault (${status.kdfAlgorithm}) at ${vaultPath}`);
    return;
  }

  if (cmd === "lock") {
    const next = await daemon.lockVaultConfirmed();
    if (!next.locked) {
      throw new Error("vaultd did not confirm locked state.");
    }
    console.log("Vault locked cleanly across active vaultd authority.");
    return;
  }

  if (cmd === "unlock") {
    const status = await daemon.getLockStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}. Run 'vault init' first.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    const next = await daemon.unlockVault(pw);
    console.log(
      `Vault unlocked (${next.kdfAlgorithm}, ${next.secretCount} secrets, auto-lock ${Math.round(next.idleTimeoutMs / 1000)}s, authority=vaultd).`
    );
    return;
  }

  if (cmd === "passwd") {
    const status = await daemon.getLockStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}.`);
    }
    const oldPw =
      status.kdfAlgorithm === "os-keychain"
        ? ""
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Current Master Password: "));
    const newPw =
      process.env.AGENT_VAULT_NEW_PASSWORD ||
      (await promptSecret("New Master Password (>=12 chars): "));
    await daemon.changeMasterPassword(oldPw, newPw);
    console.log("Master password updated (DEK re-wrapped without re-encrypting secrets).");
    return;
  }

  if (cmd === "rotate-dek") {
    const status = await daemon.getLockStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    await daemon.unlockVault(pw);
    await daemon.rotateDek(pw);
    console.log("DEK rotated and all secrets re-encrypted with fresh AES-GCM nonces.");
    return;
  }

  console.error(
    "Usage: agent-vault <status | doctor | profiles | profile-default <id> | migrate <credId> <profileId> | init [--keychain|--password] | lock | unlock | passwd | rotate-dek>"
  );
  process.exit(1);
}

main().catch((err) => {
  const code = err instanceof ClientVaultError ? `[${err.code}] ` : "";
  console.error(`${code}${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
