// The official tag, the same on every NzKey website.
import signed from "./release.js?v=a297ec5601";
import { base64ToBytes, sha256, toHex } from "./crypto.js?v=a297ec5601";

const $ = (id) => document.getElementById(id);

export function fillInfo(id, rows) {
  $(id).replaceChildren(...rows.map(([name, value]) => {
    const row = document.createElement("div");
    row.appendChild(document.createElement("dt")).textContent = name;
    row.appendChild(document.createElement("dd")).textContent = value;
    return row;
  }));
}

// Is this the signed website at its own address? It stops plain copies on another address. A fake with
// changed code can skip this check: only the address bar, or verify/release.mjs, can show that.
export async function checkSite(name) {
  const here = new URL(".", location.href).href;
  const mark = (state, badge, title, text) => {
    $("badge").className = $("about").className = state;
    $("badge").textContent = badge;
    $("siteTitle").textContent = title;
    $("siteText").textContent = text;
    return state !== "bad";
  };
  if (!signed) {
    $("siteNote").hidden = true;
    return mark("test", "Warning: This is a copy site", "Warning: This is a copy site", "This copy is not signed, so it is not the official website. Use it for testing only, and do not connect a key that you use.");
  }
  let release = null;
  try {
    const key = await crypto.subtle.importKey("spki", base64ToBytes(signed.key), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, base64ToBytes(signed.signature), new TextEncoder().encode(signed.release))) release = JSON.parse(signed.release);
  } catch { /* release stays null */ }
  if (!release) return mark("bad", "Not verified", "This website could not be verified", "Its signature is not valid. Do not connect your key.");
  fillInfo("siteInfo", [
    ["Official address", release.url],
    ...(release.url === here ? [] : [["This address", here]]),
    ["Released", release.date],
    ["Signing key (SHA-256)", toHex(await sha256(base64ToBytes(signed.key))).match(/.{8}/g).join(" ")],
  ]);
  if (release.url !== here) return mark("bad", "Not the official website", "This is not the official website", `Do not connect your key. Close this page and open ${release.url}`);
  for (const line of document.querySelectorAll(".site")) {
    const link = document.createElement("a");
    link.href = link.textContent = release.url;
    line.replaceChildren("Official website: ", link, document.createElement("br"), "Before you enter your PIN, check that the address bar shows exactly this address.");
  }
  if (release.source) {
    $("repo").href = release.source;
    $("repo").hidden = false;
  }
  return mark("ok", "Official website", `Official ${name} website`, "The release signature is valid and was made for this address.");
}
