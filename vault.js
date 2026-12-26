// Backup file and the vault commands of the key. No page code, so the tests can run it.
import { base64ToBytes, bytesToBase64, concatBytes, randomBytes, sha256, toHex } from "./crypto.js?v=9ce23988e7";

const FORMAT = "nzkey-vault-backup-v1";
const AAD = new TextEncoder().encode(FORMAT);
const ID_DOMAIN = new TextEncoder().encode("nzPkey Vault ID v1"); // also in firmware/core/src/vault.c
export const MIN_PASSWORD = 12;
// shortcut: PBKDF2 because every browser has it, use Argon2id when WebCrypto does
const ITERATIONS = 1_000_000;

async function fileKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey("raw", new TextEncoder().encode(password.normalize("NFC")), "PBKDF2", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-512", salt, iterations }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
}

export async function makeFile(password, vaultKey, passkeys) {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: AAD }, await fileKey(password, salt, ITERATIONS), vaultKey);
  return JSON.stringify({
    format: FORMAT,
    created_at: new Date().toISOString(),
    iterations: ITERATIONS,
    salt: bytesToBase64(salt),
    iv: bytesToBase64(iv),
    vault_key: bytesToBase64(new Uint8Array(sealed)),
    passkeys: passkeys.map(bytesToBase64),
  }, null, 2);
}

export async function openFile(text, password) {
  let file;
  let salt;
  let iv;
  let sealed;
  let passkeys;
  try {
    file = JSON.parse(text);
    [salt, iv, sealed] = [file.salt, file.iv, file.vault_key].map(base64ToBytes);
    passkeys = file.passkeys.map(base64ToBytes);
  } catch {
    file = null;
  }
  const ok = file?.format === FORMAT && Number.isInteger(file.iterations) && file.iterations >= 100_000 && file.iterations <= 10_000_000;
  if (!ok) throw new Error("This is not a NzKey Vault backup file, or it is damaged.");
  let vaultKey;
  try {
    vaultKey = new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv, additionalData: AAD }, await fileKey(password, salt, file.iterations), sealed));
  } catch {
    throw new Error("Wrong file password, or the file is damaged.");
  }
  return { vaultKey, passkeys };
}

// Gives the key a vault key for the time that fn runs. The owner must have held the button.
async function withVault(key, pin, vaultKey, fn) {
  const call = key.vaultSession(pin);
  const id = (await call(0x07, new Map([[1, await key.mseEncrypt(vaultKey)]]))).get(1);
  try {
    if (toHex(id) !== toHex(await sha256(concatBytes(ID_DOMAIN, vaultKey)))) throw new Error("The key answered with another vault. Try again.");
    return await fn(call);
  } finally {
    // If the key was unplugged this fails too, and the next backup or restore replaces the vault key.
    await call(0x06).catch(() => {});
  }
}

export async function listPasskeys(key, pin) {
  const { remaining, rps } = await key.listCredentials(pin);
  return { remaining, passkeys: rps.flatMap((rp) => rp.credentials.map((c) => ({ site: rp.id, user: c.userName || c.userDisplayName, id: c.credIdBytes }))) };
}

export async function backUp(key, pin, password, passkeys) {
  const vaultKey = randomBytes(32);
  const blobs = await withVault(key, pin, vaultKey, async (call) => {
    const out = [];
    const start = Date.now();
    for (const p of passkeys) {
      try {
        out.push((await call(0x04, new Map([[1, p.id]]))).get(1));
      } catch (err) {
        throw new Error(`Could not save the passkey for ${p.site} (${out.length + 1} of ${passkeys.length}, after ${Math.round((Date.now() - start) / 1000)} seconds), so no file was made: ${err.message}`);
      }
    }
    return out;
  });
  return makeFile(password, vaultKey, blobs);
}

// Passkeys of the file that are not on the key yet. Bytes 36 to 68 of a saved passkey are the SHA-256 of its ID.
export async function missingPasskeys(file, onKey) {
  const present = new Set();
  for (const p of onKey) present.add(toHex(await sha256(p.id)));
  return file.passkeys.filter((blob) => !present.has(toHex(blob.slice(36, 68))));
}

export async function restore(key, pin, vaultKey, blobs) {
  await withVault(key, pin, vaultKey, async (call) => {
    for (const [i, blob] of blobs.entries()) {
      try {
        await call(0x05, new Map([[1, blob]]));
      } catch (err) {
        throw new Error(`Restored ${i} of ${blobs.length}, then the key refused one: ${err.message}. You can try again; passkeys already restored are skipped.`);
      }
    }
  });
}
