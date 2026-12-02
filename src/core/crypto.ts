function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this environment");
  }
  return globalThis.crypto.subtle;
}

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  return copy.buffer;
}

export function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Deterministic JSON canonicalization so SHA-256 hashes over audit entries
 * remain identical regardless of property insertion order.
 */
export function canonicalStringify(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  const keys = Object.keys(record)
    .filter((k) => record[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalStringify(record[k])}`).join(",")}}`;
}

export async function sha256Hex(input: string): Promise<string> {
  const encoded = new TextEncoder().encode(input);
  const digest = await getSubtle().digest("SHA-256", toArrayBuffer(encoded));
  return bytesToHex(new Uint8Array(digest));
}

export async function generateAesMasterKey(): Promise<CryptoKey> {
  return getSubtle().generateKey(
    { name: "AES-GCM", length: 256 },
    true,
    ["encrypt", "decrypt"]
  );
}

export async function exportAesKeyJwk(key: CryptoKey): Promise<JsonWebKey> {
  return getSubtle().exportKey("jwk", key);
}

export async function importAesKeyJwk(jwk: JsonWebKey): Promise<CryptoKey> {
  return getSubtle().importKey("jwk", jwk, { name: "AES-GCM", length: 256 }, true, [
    "encrypt",
    "decrypt",
  ]);
}

export async function sealWithAesGcm(
  key: CryptoKey,
  plaintext: string
): Promise<{ ciphertextB64: string; ivB64: string }> {
  const iv = globalThis.crypto.getRandomValues(new Uint8Array(12));
  const encoded = new TextEncoder().encode(plaintext);
  const cipherBuffer = await getSubtle().encrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(encoded)
  );
  return {
    ciphertextB64: bytesToBase64(new Uint8Array(cipherBuffer)),
    ivB64: bytesToBase64(iv),
  };
}

export async function unsealWithAesGcm(
  key: CryptoKey,
  ciphertextB64: string,
  ivB64: string
): Promise<string> {
  const iv = base64ToBytes(ivB64);
  const cipherBytes = base64ToBytes(ciphertextB64);
  const plainBuffer = await getSubtle().decrypt(
    { name: "AES-GCM", iv: toArrayBuffer(iv) },
    key,
    toArrayBuffer(cipherBytes)
  );
  return new TextDecoder().decode(plainBuffer);
}

export interface EnclaveSigningIdentity {
  privateKey: CryptoKey;
  publicKey: CryptoKey;
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
}

export async function generateEnclaveSigningIdentity(): Promise<EnclaveSigningIdentity> {
  const pair = await getSubtle().generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"]
  );
  const publicKeyJwk = await getSubtle().exportKey("jwk", pair.publicKey);
  const privateKeyJwk = await getSubtle().exportKey("jwk", pair.privateKey);
  return {
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    publicKeyJwk,
    privateKeyJwk,
  };
}

export async function importSigningIdentity(
  privateKeyJwk: JsonWebKey,
  publicKeyJwk: JsonWebKey
): Promise<EnclaveSigningIdentity> {
  const privateKey = await getSubtle().importKey(
    "jwk",
    privateKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign"]
  );
  const publicKey = await getSubtle().importKey(
    "jwk",
    publicKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["verify"]
  );
  return { privateKey, publicKey, publicKeyJwk, privateKeyJwk };
}

export async function signHexDigest(
  privateKey: CryptoKey,
  digestHex: string
): Promise<string> {
  const bytes = new TextEncoder().encode(digestHex);
  const sig = await getSubtle().sign(
    { name: "ECDSA", hash: "SHA-256" },
    privateKey,
    toArrayBuffer(bytes)
  );
  return bytesToBase64(new Uint8Array(sig));
}

export async function verifyHexDigestSignature(
  publicKeyJwk: JsonWebKey,
  digestHex: string,
  signatureB64: string
): Promise<boolean> {
  try {
    const pubKey = await getSubtle().importKey(
      "jwk",
      publicKeyJwk,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["verify"]
    );
    const bytes = new TextEncoder().encode(digestHex);
    const sigBytes = base64ToBytes(signatureB64);
    return await getSubtle().verify(
      { name: "ECDSA", hash: "SHA-256" },
      pubKey,
      toArrayBuffer(sigBytes),
      toArrayBuffer(bytes)
    );
  } catch {
    return false;
  }
}
