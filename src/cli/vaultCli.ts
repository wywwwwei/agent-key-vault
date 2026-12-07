import { existsSync, readFileSync } from "node:fs";
import { createInterface } from "node:readline";
import { EnclaveVault } from "../core/enclaveVault";
import { FileKeyValueStore, getDefaultVaultFilePath } from "../core/fileStore";
import { createNodeKeychainProvider } from "../core/nodeKeychain";
import { RemoteIsolatedProxyBackend } from "../core/remoteProxyBackend";
import { VaultError } from "../core/types";

interface VaultdDiscovery {
  pid?: number;
  baseUrl?: string;
  adminToken?: string;
}

function tryConnectLiveVaultd(vaultPath: string): RemoteIsolatedProxyBackend | null {
  if (process.env.AGENT_VAULT_REMOTE_URL && process.env.AGENT_VAULT_ADMIN_TOKEN) {
    return new RemoteIsolatedProxyBackend({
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
    return new RemoteIsolatedProxyBackend({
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

  return new Promise((resolve) => {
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
          resolve(buf);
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
  const cmd = args[0] || "status";
  const vaultPath = getDefaultVaultFilePath();
  const liveDaemon = tryConnectLiveVaultd(vaultPath);
  const store = new FileKeyValueStore(vaultPath);
  const keychain = createNodeKeychainProvider();
  const vault = new EnclaveVault(store, { keychain });

  if (cmd === "status") {
    const status = liveDaemon ? await liveDaemon.getLockStatus() : await vault.getStatus();
    console.log(
      JSON.stringify(
        { vaultPath, authority: liveDaemon ? "vaultd" : "offline-file", ...status },
        null,
        2
      )
    );
    return;
  }

  if (cmd === "init") {
    const forcePassword = args.includes("--password");
    const forceKeychain = args.includes("--keychain");
    const kcAvail = await keychain.checkAvailability();

    if (!forcePassword && (forceKeychain || kcAvail.available)) {
      const status = liveDaemon
        ? await liveDaemon.initializeVault({ mode: "keychain" })
        : await vault.initialize({ mode: "keychain" });
      console.log(`Initialized vault with ${status.keychainPlatform} at ${vaultPath}`);
      return;
    }

    const pw =
      process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Set Master Password (>=12 chars): "));
    const status = liveDaemon
      ? await liveDaemon.initializeVault({ mode: "password", masterPassword: pw })
      : await vault.initialize({ mode: "password", masterPassword: pw });
    console.log(`Initialized password-protected vault (${status.kdfAlgorithm}) at ${vaultPath}`);
    return;
  }

  if (cmd === "lock") {
    if (liveDaemon) {
      liveDaemon.lockVault();
      // Give the POST /v1/lock request a tick to complete
      await new Promise((r) => setTimeout(r, 50));
      console.log("Vault locked across active vaultd authority.");
      return;
    }
    vault.lock();
    console.log("Vault locked (offline CLI process only; start vaultd for cross-process lock authority).");
    return;
  }

  if (cmd === "unlock") {
    const status = liveDaemon ? await liveDaemon.getLockStatus() : await vault.getStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}. Run 'vault init' first.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    const next = liveDaemon ? await liveDaemon.unlockVault(pw) : await vault.unlock(pw);
    console.log(
      `Vault unlocked (${next.kdfAlgorithm}, ${next.secretCount} secrets, auto-lock ${Math.round(next.idleTimeoutMs / 1000)}s${liveDaemon ? ", authority=vaultd" : ""}).`
    );
    return;
  }

  if (cmd === "passwd") {
    const status = liveDaemon ? await liveDaemon.getLockStatus() : await vault.getStatus();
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
    if (liveDaemon) {
      await liveDaemon.changeMasterPassword(oldPw, newPw);
    } else {
      await vault.changeMasterPassword(oldPw, newPw);
    }
    console.log("Master password updated (DEK re-wrapped without re-encrypting secrets).");
    return;
  }

  if (cmd === "rotate-dek") {
    const status = liveDaemon ? await liveDaemon.getLockStatus() : await vault.getStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    if (liveDaemon) {
      await liveDaemon.unlockVault(pw);
      await liveDaemon.rotateDek(pw);
    } else {
      await vault.unlock(pw);
      await vault.rotateDek(pw);
    }
    console.log("DEK rotated and all secrets re-encrypted with fresh AES-GCM nonces.");
    return;
  }

  console.error(
    "Usage: agent-vault <status | init [--keychain|--password] | lock | unlock | passwd | rotate-dek>"
  );
  process.exit(1);
}

main().catch((err) => {
  const code = err instanceof VaultError ? `[${err.code}] ` : "";
  console.error(`${code}${err instanceof Error ? err.message : String(err)}`);
  process.exit(1);
});
