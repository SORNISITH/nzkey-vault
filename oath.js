// Authenticator codes (TOTP and HOTP) stored on the key by its OATH app.
import { concatBytes } from "./crypto.js?v=5458447ec0";

const TAG = { NAME: 0x71, KEY: 0x73, CHALLENGE: 0x74, CODE: 0x76, HOTP: 0x77, PROPERTY: 0x78, COUNTER: 0x7a, TOUCH: 0x7c };
const TYPE = { totp: 0x20, hotp: 0x10 };
const ALGORITHM = { SHA1: 1, SHA256: 2, SHA512: 3 };
const PROP_TOUCH = 0x02;
const BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
const DEFAULT_PERIOD = 30;

const ERRORS = {
  6982: "The codes on this key are protected with a password, which this page cannot open. Use ykman instead.",
  6985: "Nobody pressed the button on the key in time. Try again.",
  6984: "This account is no longer on the key. Press Read codes.",
  "6a84": "The key is full. Delete an account first.",
  "6a82": "Authenticator codes are turned off on this key.",
  "6d00": "Authenticator codes are turned off on this key.",
};

export function decodeBase32(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, "");
  if (!clean) throw new Error("Enter the secret key from the website.");
  const out = [];
  let bits = 0;
  let value = 0;
  for (const ch of clean) {
    const n = BASE32.indexOf(ch);
    if (n < 0) throw new Error("The secret key is not valid. It only has the letters A-Z and the digits 2-7.");
    value = ((value << 5) | n) & 0xfff;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out.push((value >>> bits) & 0xff);
    }
  }
  if (!out.length) throw new Error("The secret key is too short.");
  return new Uint8Array(out);
}

// Reads the otpauth:// link that is inside a website's QR code.
export function parseOtpauth(link) {
  const m = /^otpauth:\/\/(totp|hotp)\/([^?]*)\?(.*)$/i.exec(String(link).trim());
  if (!m) throw new Error("This is not a valid otpauth:// link.");
  const params = new URLSearchParams(m[3]);
  const label = decodeURIComponent(m[2]);
  const split = label.indexOf(":");
  const secret = params.get("secret");
  if (!secret) throw new Error("The link has no secret key.");
  return {
    type: m[1].toLowerCase(),
    issuer: (params.get("issuer") || (split >= 0 ? label.slice(0, split) : "")).trim(),
    account: label.slice(split + 1).trim(),
    secret,
    algorithm: (params.get("algorithm") || "SHA1").toUpperCase().replace("-", ""),
    digits: Number(params.get("digits") || 6),
    period: Number(params.get("period") || DEFAULT_PERIOD),
    counter: Number(params.get("counter") || 0),
  };
}

// The key stores one name per account: "Service:user", or "60/Service:user" for a 60 second code.
export function accountName({ type, issuer, account, period }) {
  const service = issuer.trim();
  const user = account.trim();
  if (!service && !user) throw new Error("Enter the service or the user name.");
  if (service.includes(":")) throw new Error("The service name cannot contain a colon.");
  const prefix = type === "totp" && period !== DEFAULT_PERIOD ? `${period}/` : "";
  const name = prefix + (service && user ? `${service}:${user}` : service || user);
  if (new TextEncoder().encode(name).length > 64) throw new Error("The service and user name are too long together (64 characters at most).");
  return name;
}

export function parseAccountName(name) {
  const m = /^(?:(\d+)\/)?(?:([^:]+):)?([\s\S]*)$/.exec(name);
  return { period: Number(m[1]) || DEFAULT_PERIOD, issuer: m[2] || "", account: m[3] };
}

const tlv = (tag, value) => concatBytes(new Uint8Array([tag, value.length]), value);

export function command(ins, p1, p2, data = new Uint8Array(0)) {
  if (data.length > 255) throw new Error("The name or secret key is too long.");
  const head = [0x00, ins, p1, p2];
  return data.length ? concatBytes(new Uint8Array([...head, data.length]), data) : new Uint8Array(head);
}

function uint64(value) {
  const out = new Uint8Array(8);
  new DataView(out.buffer).setBigUint64(0, BigInt(value));
  return out;
}

export function timeStep(nowMs, period) {
  return Math.floor(nowMs / 1000 / period);
}

export function buildPut(entry) {
  const { type, algorithm, digits, period, counter = 0, touch = false } = entry;
  if (!TYPE[type]) throw new Error("Choose time or counter.");
  if (!ALGORITHM[algorithm]) throw new Error(`The algorithm ${algorithm} is not supported.`);
  if (![6, 7, 8].includes(digits)) throw new Error("A code must have 6, 7 or 8 digits.");
  if (type === "totp" && !(Number.isInteger(period) && period >= 10 && period <= 300)) {
    throw new Error("The code length in seconds must be between 10 and 300.");
  }
  if (!Number.isSafeInteger(counter) || counter < 0) throw new Error("The counter is not valid.");
  const secret = decodeBase32(entry.secret);
  const parts = [
    tlv(TAG.NAME, new TextEncoder().encode(accountName(entry))),
    tlv(TAG.KEY, concatBytes(new Uint8Array([TYPE[type] | ALGORITHM[algorithm], digits]), secret)),
  ];
  if (touch) parts.push(new Uint8Array([TAG.PROPERTY, PROP_TOUCH]));
  if (type === "hotp") parts.push(tlv(TAG.COUNTER, uint64(counter)));
  return command(0x01, 0, 0, concatBytes(...parts));
}

function formatCode(value) {
  if (value.length !== 5) throw new Error("The key sent an answer that is not a code.");
  const number = new DataView(value.buffer, value.byteOffset + 1, 4).getUint32(0) & 0x7fffffff;
  return String(number % 10 ** value[0]).padStart(value[0], "0");
}

function readTlvs(bytes) {
  const items = [];
  for (let i = 0; i + 2 <= bytes.length; ) {
    const end = i + 2 + bytes[i + 1];
    if (end > bytes.length) throw new Error("The key sent an incomplete answer. Try again.");
    items.push([bytes[i], bytes.slice(i + 2, end)]);
    i = end;
  }
  return items;
}

// Every message to the key opens the OATH app again, so each command stands on its own.
async function send(client, apdu) {
  const { sw, data } = await client.oathCall(apdu);
  if (sw !== "9000" && !sw.startsWith("61")) {
    throw new Error(ERRORS[sw] || `The key refused the request (${sw}).`);
  }
  return { more: sw.startsWith("61"), data };
}

export async function calculate(client, name, period, nowMs = Date.now()) {
  const data = concatBytes(
    tlv(TAG.NAME, new TextEncoder().encode(name)),
    tlv(TAG.CHALLENGE, uint64(timeStep(nowMs, period))),
  );
  const [first] = readTlvs((await send(client, command(0xa2, 0, 1, data))).data);
  if (!first || first[0] !== TAG.CODE) throw new Error("The key sent no code.");
  return formatCode(first[1]);
}

// One entry per account. code is null when the button on the key is needed, or for counter codes.
export async function readAccounts(client, nowMs = Date.now()) {
  let part = await send(client, command(0xa4, 0, 1, tlv(TAG.CHALLENGE, uint64(timeStep(nowMs, DEFAULT_PERIOD)))));
  const chunks = [part.data];
  while (part.more) {
    part = await send(client, command(0xa5, 0, 0));
    if (!part.data.length) throw new Error("The key did not send the whole list. Try again, or update its firmware.");
    chunks.push(part.data);
  }
  const items = readTlvs(concatBytes(...chunks));
  const accounts = [];
  for (let i = 0; i + 1 < items.length; i += 2) {
    const name = new TextDecoder().decode(items[i][1]);
    const [tag, value] = items[i + 1];
    const type = tag === TAG.HOTP ? "hotp" : "totp";
    const parsed = type === "hotp" ? { ...parseAccountName(name), period: 0 } : parseAccountName(name);
    const entry = { name, ...parsed, type, touch: tag === TAG.TOUCH, code: null, step: null };
    if (tag === TAG.CODE) {
      entry.step = timeStep(nowMs, entry.period);
      entry.code = entry.period === DEFAULT_PERIOD ? formatCode(value) : await calculate(client, name, entry.period, nowMs);
    }
    accounts.push(entry);
  }
  return accounts.sort((a, b) => `${a.issuer}:${a.account}`.localeCompare(`${b.issuer}:${b.account}`));
}

export async function addAccount(client, entry) {
  await send(client, buildPut(entry));
}

export async function deleteAccount(client, name) {
  await send(client, command(0x02, 0, 0, tlv(TAG.NAME, new TextEncoder().encode(name))));
}
