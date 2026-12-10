import { argon2idAsync } from "@noble/hashes/argon2.js";
import { scryptAsync } from "@noble/hashes/scrypt.js";

function getSubtle(): SubtleCrypto {
  if (!globalThis.crypto?.subtle) {
    throw new Error("WebCrypto SubtleCrypto is unavailable in this environment");
  }
  return globalThis.crypto.subtle;
}

export function randomBytes(length: number): Uint8Array {
  return globalThis.crypto.getRandomValues(new Uint8Array(length));
}

export function zeroizeBytes(bytes: Uint8Array | null | undefined): void {
  if (bytes) {
    bytes.fill(0);
  }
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

export interface Argon2idParams {
  t: number;
  m: number;
  p: number;
  dkLen: number;
}

export interface ScryptParams {
  N: number;
  r: number;
  p: number;
  dkLen: number;
}

export const DEFAULT_ARGON2ID_PARAMS: Argon2idParams = {
  t: 3,
  m: 32768,
  p: 1,
  dkLen: 32,
};

export const DEFAULT_SCRYPT_PARAMS: ScryptParams = {
  N: 16384,
  r: 8,
  p: 1,
  dkLen: 32,
};

export async function deriveKekArgon2id(
  password: string,
  salt: Uint8Array,
  params: Argon2idParams = DEFAULT_ARGON2ID_PARAMS
): Promise<Uint8Array> {
  return argon2idAsync(password, salt, {
    t: params.t,
    m: params.m,
    p: params.p,
    dkLen: params.dkLen,
  });
}

export async function deriveKekScrypt(
  password: string,
  salt: Uint8Array,
  params: ScryptParams = DEFAULT_SCRYPT_PARAMS
): Promise<Uint8Array> {
  return scryptAsync(password, salt, {
    N: params.N,
    r: params.r,
    p: params.p,
    dkLen: params.dkLen,
  });
}

export async function importAesKeyFromRawBytes(rawKey: Uint8Array): Promise<CryptoKey> {
  if (rawKey.byteLength !== 32) {
    throw new Error(`Invalid AES-256 key length: expected 32 bytes, got ${rawKey.byteLength}`);
  }
  return getSubtle().importKey(
    "raw",
    toArrayBuffer(rawKey),
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"]
  );
}

export async function sealBytesWithAesGcm(
  key: CryptoKey,
  plaintextBytes: Uint8Array,
  aad?: Uint8Array
): Promise<{ ciphertextB64: string; nonceB64: string }> {
  const nonce = randomBytes(12);
  const cipherBuffer = await getSubtle().encrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      ...(aad ? { additionalData: toArrayBuffer(aad) } : {}),
    },
    key,
    toArrayBuffer(plaintextBytes)
  );
  return {
    ciphertextB64: bytesToBase64(new Uint8Array(cipherBuffer)),
    nonceB64: bytesToBase64(nonce),
  };
}

export async function unsealBytesWithAesGcm(
  key: CryptoKey,
  ciphertextB64: string,
  nonceB64: string,
  aad?: Uint8Array
): Promise<Uint8Array> {
  const nonce = base64ToBytes(nonceB64);
  if (nonce.byteLength !== 12) {
    throw new Error(`Invalid AES-GCM nonce length: expected 12 bytes, got ${nonce.byteLength}`);
  }
  const cipherBytes = base64ToBytes(ciphertextB64);
  const plainBuffer = await getSubtle().decrypt(
    {
      name: "AES-GCM",
      iv: toArrayBuffer(nonce),
      ...(aad ? { additionalData: toArrayBuffer(aad) } : {}),
    },
    key,
    toArrayBuffer(cipherBytes)
  );
  return new Uint8Array(plainBuffer);
}

export async function sealWithAesGcm(
  key: CryptoKey,
  plaintext: string,
  aad?: Uint8Array
): Promise<{ ciphertextB64: string; nonceB64: string }> {
  const encoded = new TextEncoder().encode(plaintext);
  return sealBytesWithAesGcm(key, encoded, aad);
}

export async function unsealWithAesGcm(
  key: CryptoKey,
  ciphertextB64: string,
  nonceB64: string,
  aad?: Uint8Array
): Promise<string> {
  const plainBytes = await unsealBytesWithAesGcm(key, ciphertextB64, nonceB64, aad);
  return new TextDecoder().decode(plainBytes);
}

export function buildRemoteEnvelopeAadBytes(params: {
  credentialId: string;
  version: number;
  storeId: string;
  objectId: string;
}): Uint8Array {
  return new TextEncoder().encode(
    canonicalStringify({
      credentialId: params.credentialId,
      version: params.version,
      storeId: params.storeId,
      objectId: params.objectId,
    })
  );
}

export async function computeRemoteEnvelopeAadDigest(params: {
  credentialId: string;
  version: number;
  storeId: string;
  objectId: string;
}): Promise<string> {
  return sha256Hex(
    canonicalStringify({
      credentialId: params.credentialId,
      version: params.version,
      storeId: params.storeId,
      objectId: params.objectId,
    })
  );
}

export async function wrapDekWithKek(
  kekBytes: Uint8Array,
  dekBytes: Uint8Array
): Promise<{ ciphertextB64: string; nonceB64: string }> {
  const kek = await importAesKeyFromRawBytes(kekBytes);
  return sealBytesWithAesGcm(kek, dekBytes);
}

export async function unwrapDekWithKek(
  kekBytes: Uint8Array,
  wrapped: { ciphertextB64: string; nonceB64: string }
): Promise<Uint8Array> {
  const kek = await importAesKeyFromRawBytes(kekBytes);
  return unsealBytesWithAesGcm(kek, wrapped.ciphertextB64, wrapped.nonceB64);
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

export async function signHexDigest(privateKey: CryptoKey, digestHex: string): Promise<string> {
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
