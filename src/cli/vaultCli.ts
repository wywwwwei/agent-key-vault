import { createInterface } from "node:readline";
import { EnclaveVault } from "../core/enclaveVault";
import { FileKeyValueStore, getDefaultVaultFilePath } from "../core/fileStore";
import { createNodeKeychainProvider } from "../core/nodeKeychain";
import { VaultError } from "../core/types";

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
  const store = new FileKeyValueStore(vaultPath);
  const keychain = createNodeKeychainProvider();
  const vault = new EnclaveVault(store, { keychain });

  if (cmd === "status") {
    const status = await vault.getStatus();
    console.log(JSON.stringify({ vaultPath, ...status }, null, 2));
    return;
  }

  if (cmd === "init") {
    const forcePassword = args.includes("--password");
    const forceKeychain = args.includes("--keychain");
    const kcAvail = await keychain.checkAvailability();

    if (!forcePassword && (forceKeychain || kcAvail.available)) {
      const status = await vault.initialize({ mode: "keychain" });
      console.log(`Initialized vault with ${status.keychainPlatform} at ${vaultPath}`);
      return;
    }

    const pw =
      process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Set Master Password (>=6 chars): "));
    const status = await vault.initialize({ mode: "password", masterPassword: pw });
    console.log(`Initialized password-protected vault (${status.kdfAlgorithm}) at ${vaultPath}`);
    return;
  }

  if (cmd === "lock") {
    vault.lock();
    console.log("Vault locked (in-memory DEK zeroed).");
    return;
  }

  if (cmd === "unlock") {
    const status = await vault.getStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}. Run 'vault init' first.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    const next = await vault.unlock(pw);
    console.log(
      `Vault unlocked (${next.kdfAlgorithm}, ${next.secretCount} secrets, auto-lock ${Math.round(next.idleTimeoutMs / 1000)}s).`
    );
    return;
  }

  if (cmd === "passwd") {
    const status = await vault.getStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}.`);
    }
    const oldPw =
      status.kdfAlgorithm === "os-keychain"
        ? ""
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Current Master Password: "));
    const newPw =
      process.env.AGENT_VAULT_NEW_PASSWORD ||
      (await promptSecret("New Master Password (>=6 chars): "));
    await vault.changeMasterPassword(oldPw, newPw);
    console.log("Master password updated (DEK re-wrapped without re-encrypting secrets).");
    return;
  }

  if (cmd === "rotate-dek") {
    const status = await vault.getStatus();
    if (!status.initialized) {
      throw new Error(`Vault not initialized at ${vaultPath}.`);
    }
    const pw =
      status.kdfAlgorithm === "os-keychain"
        ? undefined
        : process.env.AGENT_VAULT_PASSWORD || (await promptSecret("Master Password: "));
    await vault.unlock(pw);
    await vault.rotateDek(pw);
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
