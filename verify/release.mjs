// Signs the website, and checks that a website is the signed one.
//   node release.mjs sign <folder> <address> <private key file> <public key file> [address of the source code]
//   node release.mjs verify <folder or address> <public key file>
import { createHash, createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const RELEASE = "release.js"; // the page imports it, so it is JSON behind "export default"
const PREFIX = "export default ";
const hash = (data) => createHash("sha256").update(data).digest("hex");
const spki = (key) => key.export({ type: "spki", format: "der" });
const isAddress = (text) => /^https?:\/\//.test(text);

function siteAddress(text) {
  const url = new URL(text.endsWith("/") ? text : `${text}/`);
  if (url.protocol !== "https:" && url.hostname !== "127.0.0.1") throw new Error("The address must start with https://");
  if (url.search || url.hash) throw new Error("The address must not contain ? or #");
  return url.href;
}

function signingKey(keyFile, publicFile) {
  if (!existsSync(keyFile)) {
    if (existsSync(publicFile)) throw new Error(`${keyFile} is missing. Put it back from your copy. A new key would not match ${publicFile}.`);
    mkdirSync(dirname(keyFile), { recursive: true, mode: 0o700 });
    writeFileSync(keyFile, generateKeyPairSync("ec", { namedCurve: "P-256" }).privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
    console.log(`Created ${keyFile}. Keep a copy in a safe place and never share it.`);
  }
  const key = createPrivateKey(readFileSync(keyFile));
  const pub = createPublicKey(key);
  if (!existsSync(publicFile)) writeFileSync(publicFile, pub.export({ type: "spki", format: "pem" }));
  if (!spki(createPublicKey(readFileSync(publicFile))).equals(spki(pub))) throw new Error(`${keyFile} does not belong to ${publicFile}.`);
  return { key, pub };
}

function signSite(folder, address, keyFile, publicFile, source) {
  if (source && new URL(source).protocol !== "https:") throw new Error("The address of the source code must start with https://");
  const url = siteAddress(address);
  const { key, pub } = signingKey(keyFile, publicFile);
  const files = Object.fromEntries(readdirSync(folder).filter((f) => f !== RELEASE && !f.startsWith(".")).sort().map((f) => [f, hash(readFileSync(join(folder, f)))]));
  const release = JSON.stringify({ url, date: new Date().toISOString().slice(0, 10), source, files });
  const signature = sign("sha256", Buffer.from(release), { key, dsaEncoding: "ieee-p1363" }).toString("base64");
  writeFileSync(join(folder, RELEASE), PREFIX + JSON.stringify({ release, signature, key: spki(pub).toString("base64") }));
  console.log(`Signed for ${url}\nKey fingerprint: ${hash(spki(pub))}`);
}

async function verifySite(source, publicFile) {
  const address = isAddress(source) && siteAddress(source);
  const read = async (name) => {
    if (!address) return readFileSync(join(source, name));
    const res = await fetch(new URL(name, address), { cache: "no-store", redirect: "error" });
    if (!res.ok) throw new Error(`${name}: the site answered ${res.status}`);
    return Buffer.from(await res.arrayBuffer());
  };
  const text = (await read(RELEASE)).toString();
  let data;
  try {
    data = JSON.parse(text.slice(PREFIX.length));
  } catch {
    data = null;
  }
  if (!data) throw new Error("This site is not signed.");
  // The exact text, so that no other code can hide in the file.
  if (text !== PREFIX + JSON.stringify({ release: data.release, signature: data.signature, key: data.key })) throw new Error(`${RELEASE} was changed.`);
  const pub = createPublicKey(readFileSync(publicFile));
  if (data.key !== spki(pub).toString("base64") || !verify("sha256", Buffer.from(data.release), { key: pub, dsaEncoding: "ieee-p1363" }, Buffer.from(data.signature, "base64"))) throw new Error("The signature is wrong. This is not your release.");
  const release = JSON.parse(data.release);
  if (address && release.url !== address) throw new Error(`This release was signed for ${release.url}, not for ${address}.`);
  // The start address is what visitors open, so check it too.
  if (address && hash(await read("")) !== release.files["index.html"]) throw new Error("The start page was changed.");
  for (const [name, expected] of Object.entries(release.files)) {
    if (hash(await read(name)) !== expected) throw new Error(`${name} was changed.`);
  }
  console.log(`OK: ${Object.keys(release.files).length} files match the release signed on ${release.date} for ${release.url}`);
}

const [command, ...args] = process.argv.slice(2);
try {
  if (command === "sign" && (args.length === 4 || args.length === 5)) signSite(...args);
  else if (command === "verify" && args.length === 2) await verifySite(...args);
  else throw new Error("Use: sign <folder> <address> <private key> <public key> [source address], or verify <folder or address> <public key>");
} catch (err) {
  console.error(`FAILED: ${err.message}`);
  process.exitCode = 1;
}
