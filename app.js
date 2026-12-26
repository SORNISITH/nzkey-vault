import { accountName, addAccount, calculate, parseOtpauth, readAccounts, timeStep } from "./oath.js?v=a297ec5601";
import { checkSite, fillInfo } from "./site.js?v=a297ec5601";
import { USB_FILTERS, UsbKey } from "./usb.js?v=a297ec5601";
import { MIN_PASSWORD, backUp, listPasskeys, missingPasskeys, openFile, restore } from "./vault.js?v=a297ec5601";

const $ = (id) => document.getElementById(id);
const pause = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
const plural = (n) => `${n} passkey${n === 1 ? "" : "s"}`;
const APPROVE_LIMIT_MS = 60000; // the key accepts the button only in its first minute

let key = null;
let info = null;
let opening = null;
let busy = false;
let unlocked = false;
let page = "listPage";
let codes = null; // the 2-step accounts, null when not read yet
let codeRows = [];
let reading = null; // the codes are being read in the background
let retryAt = 0;
let cancelled = false;

function say(text, kind = "") {
  $("message").textContent = text;
  $("message").className = `msg ${kind}`;
  $("message").hidden = !text;
}

const PIN_ERRORS = {
  0x31: "Wrong PIN.",
  0x32: "The PIN is blocked. The key must be reset, which deletes its passkeys.",
  0x33: "The key did not accept the PIN. Try again.",
  0x34: "Too many wrong PINs. Unplug the key, plug it in again and try once more.",
  0x37: "The key does not accept this PIN. Choose a longer one.",
};

async function explain(err) {
  let text = PIN_ERRORS[err.ctapCode] || err.message || "Something went wrong.";
  if (err.ctapCode === 0x31) {
    const left = await key?.getPinRetries().catch(() => null);
    if (left) text += ` ${left} ${left === 1 ? "try" : "tries"} left.`;
  }
  return text;
}

// One action at a time: the key handles one command at a time.
async function run(text, fn) {
  if (busy) return;
  busy = true;
  document.querySelectorAll("main button").forEach((b) => { b.disabled = true; });
  say(text);
  try {
    await reading;
    say(await fn() || "", "ok");
  } catch (err) {
    say(await explain(err), "bad");
  } finally {
    busy = false;
    document.querySelectorAll("main button").forEach((b) => { b.disabled = false; });
  }
}

function on(form, text, fn) {
  $(form).addEventListener("submit", (e) => {
    e.preventDefault();
    run(text, fn);
  });
}

function forget() {
  for (const input of document.querySelectorAll("input")) input.value = "";
  $("list").replaceChildren();
  $("codes").replaceChildren();
  $("codesCount").textContent = "Reading the codes...";
  codes = null;
  codeRows = [];
  retryAt = 0;
  unlocked = false;
  page = "listPage";
}

function show() {
  $("welcome").hidden = Boolean(key);
  $("app").hidden = !key;
  if (!key) return;
  $("nav").hidden = $("lock").hidden = !unlocked;
  $("pinForm").hidden = unlocked || !info.options.clientPin;
  $("newPinForm").hidden = unlocked || Boolean(info.options.clientPin);
  for (const button of $("nav").children) {
    const current = button.dataset.page === page;
    $(button.dataset.page).hidden = !unlocked || !current;
    button.setAttribute("aria-current", current ? "page" : "false");
  }
  $("keyName").textContent = key.device.productName || "nzPkey";
  const rows = [
    ["Board", key.board],
    ["Firmware", info.firmwareVersion],
    ["Serial number", key.device.serialNumber || "unknown"],
    ["Backup", info.ownerApproves ? "Supported" : "Firmware update needed"],
  ];
  fillInfo("keyInfo", rows);
}

async function openKey(device) {
  if (key || opening) return opening;
  opening = (async () => {
    const next = new UsbKey(device);
    try {
      await next.open();
      const nextInfo = await next.getInfo();
      nextInfo.ownerApproves = (await next.vaultStatus().catch(() => ({}))).ownerApproves;
      info = nextInfo;
      key = next;
    } catch (err) {
      await next.close().catch(() => {});
      if (err.name === "SecurityError" || err.name === "NetworkError") {
        throw new Error("The computer did not allow access to the key. Close other programs that use it. On Linux, add the USB rule from the README.");
      }
      throw err;
    }
  })();
  try {
    await opening;
  } finally {
    opening = null;
  }
  show();
}

function pin() {
  const value = $("pin").value;
  if (!value) throw new Error("Enter the PIN of the key.");
  return value;
}

function checkFirmware() {
  if (!info.ownerApproves) throw new Error("The firmware on this key is too old for this. Flash the newest nzPkey firmware first; your passkeys stay on the key.");
}

function card(site, user) {
  const row = document.createElement("li");
  for (const [tag, text] of [["i", site.replace(/^www\./, "").charAt(0).toUpperCase()], ["strong", site], ["span", user || "No user name"]]) {
    row.appendChild(document.createElement(tag)).textContent = text;
  }
  row.firstChild.ariaHidden = "true";
  return row;
}

function codeCard(a) {
  const row = card(a.issuer || a.account, a.issuer ? a.account : "");
  const line = row.appendChild(document.createElement("div"));
  const code = line.appendChild(document.createElement("b"));
  const left = line.appendChild(document.createElement("small"));
  let ask = null;
  const add = (text, wait, fn) => {
    const button = line.appendChild(document.createElement("button"));
    button.textContent = text;
    button.addEventListener("click", () => run(wait, fn));
    return button;
  };
  // Codes that need the button on the key, or that change with every use, are only read on request.
  if (a.touch || a.type === "hotp") {
    ask = add("Show code", a.touch ? "Press the button on your key..." : "Reading the code...", async () => {
      const now = Date.now();
      a.code = await calculate(key, a.name, a.period || 30, now);
      a.step = a.type === "totp" ? timeStep(now, a.period) : null;
      showCodes();
    });
  }
  const copy = add("Copy", "", async () => {
    await navigator.clipboard.writeText(a.code).catch(() => { throw new Error("The browser did not allow copying. Select the code and copy it yourself."); });
    return `Copied the code for ${a.issuer || a.account}.`;
  });
  codeRows.push({ a, code, left, copy, ask });
  return row;
}

async function readCodes() {
  const from = key;
  const found = await readAccounts(from);
  if (key !== from || !unlocked) return;
  if (codes?.length === found.length && found.every((a, i) => a.name === codes[i].name && a.type === codes[i].type && a.touch === codes[i].touch)) {
    found.forEach((a, i) => { if (a.code) Object.assign(codes[i], { code: a.code, step: a.step }); });
  } else {
    codes = found;
    codeRows = [];
    $("codes").replaceChildren(...found.map(codeCard));
  }
  $("codesCount").textContent = found.length ? `${found.length} account${found.length === 1 ? "" : "s"}` : "No 2-step accounts on this key. Add one below.";
  showCodes();
}

// Shows the codes and the time left. An old code never stays on the page.
function showCodes() {
  const now = Date.now();
  for (const { a, code, left, copy, ask } of codeRows) {
    if (a.type === "totp" && a.step !== timeStep(now, a.period)) a.code = null;
    const half = a.code?.length === 8 ? 4 : 3;
    code.textContent = a.code ? `${a.code.slice(0, half)} ${a.code.slice(half)}` : "••• •••";
    left.textContent = a.code && a.type === "totp" ? `${a.period - (Math.floor(now / 1000) % a.period)} s` : "";
    copy.hidden = !a.code;
    if (ask) ask.hidden = Boolean(a.code) && a.type === "totp"; // a counter code can be used only once
  }
}

// Every second: count down, and read new codes when the old ones end. Never during another action.
function tick() {
  if (!key || !unlocked || page !== "codesPage" || document.hidden) return;
  showCodes();
  const old = !codes || codes.some((a) => a.type === "totp" && !a.touch && !a.code);
  if (!old || busy || reading || Date.now() < retryAt) return;
  reading = readCodes().catch((err) => {
    retryAt = Date.now() + 15000;
    if (key) $("codesCount").textContent = err.message;
  }).finally(() => { reading = null; });
}
setInterval(tick, 1000);

async function refreshList(value) {
  const found = await listPasskeys(key, value);
  $("list").replaceChildren(...found.passkeys.map((p) => card(p.site, p.user)));
  $("count").textContent = `${plural(found.passkeys.length)}, space for ${found.remaining} more`;
  $("listEmpty").hidden = found.passkeys.length > 0;
  unlocked = true;
  show();
  return found;
}

function step(n) {
  $("approve").dataset.step = n;
  for (let i = 1; i <= 4; i++) $(`step${i}`).className = i < n ? "done" : i === n ? "now" : "";
  $("cancel").disabled = n === 4;
}

// Waits for the owner: unplug, plug in, hold the button. Then runs fn on the same key.
async function approved(fn) {
  const serial = key.device.serialNumber;
  if ((await key.vaultStatus()).stored && !window.confirm("This key is in a vault of the nzPkey console. Going on removes it from that vault, so you must add it there again before you can use files saved there. Continue?")) throw new Error("Cancelled. Nothing was changed.");
  const waitFor = async (test) => {
    while (!cancelled) {
      if (await test()) return;
      await pause(300);
    }
    throw new Error("Cancelled. Nothing was changed.");
  };
  cancelled = false;
  $("approve").showModal();
  try {
    step(1);
    await waitFor(() => !key);
    step(2);
    await waitFor(() => key);
    if (key.device.serialNumber !== serial) throw new Error("That is another key. Start again with the same one.");
    step(3);
    await waitFor(async () => {
      if (!key) throw new Error("The key was unplugged. Start again.");
      const status = await key.vaultStatus();
      if (!status.buttonHeld && status.uptimeMs >= APPROVE_LIMIT_MS) throw new Error("That took longer than one minute. Start again.");
      return status.buttonHeld;
    });
    step(4);
    return await fn();
  } finally {
    $("approve").close();
    if (key?.device.serialNumber !== serial) forget(); // the PIN belongs to the other key
    show();
  }
}

function download(text) {
  const url = URL.createObjectURL(new Blob([text], { type: "application/json" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = `passkeys-${new Date().toISOString().slice(0, 10)}.nzkey-backup.json`;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

$("connect").addEventListener("click", () => run("Choose your key in the window of the browser.", async () => {
  let device;
  try {
    device = await navigator.usb.requestDevice({ filters: USB_FILTERS });
  } catch (err) {
    if (err.name === "NotFoundError") throw new Error("No key was chosen.");
    throw err;
  }
  await openKey(device);
}));

on("pinForm", "Reading the key...", async () => { await refreshList(pin()); });

on("newPinForm", "Setting the PIN...", async () => {
  const value = $("newPin").value;
  if (value !== $("newPin2").value) throw new Error("The two PINs are not the same.");
  await key.setPin(value);
  info.options.clientPin = true;
  $("newPin").value = $("newPin2").value = "";
  $("pin").value = value;
  show();
  await refreshList(value);
  return "PIN created.";
});

on("codeForm", "Saving the account...", async () => {
  const text = $("codeSecret").value.trim();
  const entry = /^otpauth:/i.test(text) ? parseOtpauth(text) : { type: "totp", issuer: "", account: "", secret: text, algorithm: "SHA1", digits: 6, period: 30 };
  entry.issuer = $("codeSite").value.trim() || entry.issuer;
  entry.account = $("codeUser").value.trim() || entry.account;
  await readCodes();
  if (codes.some((a) => a.name === accountName(entry))) throw new Error("This account is already on the key. Use another user name.");
  await addAccount(key, entry);
  $("codeForm").reset();
  await readCodes();
  return `Added ${entry.issuer || entry.account}. Enter the code on the website to finish.`;
});

on("backupForm", "Reading the key...", async () => {
  checkFirmware();
  const value = pin();
  const password = $("filePass").value;
  if (password.length < MIN_PASSWORD) throw new Error(`The password for the file must have at least ${MIN_PASSWORD} characters.`);
  if (password !== $("filePass2").value) throw new Error("The two passwords are not the same.");
  const { passkeys } = await refreshList(value);
  if (!passkeys.length) throw new Error("There are no passkeys on this key to back up.");
  const text = await approved(() => backUp(key, value, password, passkeys));
  download(text);
  $("filePass").value = $("filePass2").value = "";
  return `Backup created with ${plural(passkeys.length)}. Find it in your downloads and keep a second copy in a safe place.`;
});

on("restoreForm", "Checking the file...", async () => {
  checkFirmware();
  const value = pin();
  const chosen = $("file").files[0];
  if (!chosen) throw new Error("Choose the backup file first.");
  const file = await openFile(await chosen.text(), $("restorePass").value);
  const { passkeys, remaining } = await refreshList(value);
  const missing = await missingPasskeys(file, passkeys);
  if (!missing.length) return "Every passkey in this file is already on this key.";
  if (missing.length > remaining) throw new Error(`This key has space for ${plural(remaining)}, but ${missing.length} must be restored.`);
  try {
    await approved(() => restore(key, value, file.vaultKey, missing));
  } finally {
    if (key && unlocked) await refreshList(value).catch(() => {});
  }
  $("restorePass").value = $("file").value = "";
  return `Restored ${plural(missing.length)}. Sign in once with this key before you erase the old one.`;
});

$("nav").addEventListener("click", (e) => {
  const chosen = e.target.closest("button");
  if (!chosen) return;
  page = chosen.dataset.page;
  say("");
  show();
  tick();
});

$("lock").addEventListener("click", () => {
  forget();
  say("");
  show();
});

$("cancel").addEventListener("click", () => { cancelled = true; });
$("approve").addEventListener("cancel", (e) => {
  e.preventDefault(); // Escape
  if (!$("cancel").disabled) cancelled = true;
});

const ready = () => { $("main").className = ""; }; // before this the page is hidden, so nothing jumps while it loads

if (!await checkSite("NzKey Vault")) {
  $("welcome").hidden = $("source").hidden = $("sourceLink").hidden = true;
  $("connect").disabled = true;
} else if (!navigator.usb) {
  $("noUsb").hidden = false;
  $("connect").disabled = true;
} else {
  // Only sent for keys the user already chose here.
  const found = (device) => openKey(device).catch((err) => say(err.message, "bad"));
  navigator.usb.addEventListener("connect", (e) => found(e.device));
  navigator.usb.addEventListener("disconnect", (e) => {
    if (key?.device !== e.device) return;
    key = info = null;
    if ($("approve").open) return; // approved() cleans up
    forget();
    show();
  });
  const [known] = await navigator.usb.getDevices();
  if (known) {
    $("welcome").hidden = true;
    say("Connecting to your key...");
    ready();
    if (await openKey(known).then(() => true, (err) => say(err.message, "bad"))) say("");
    show();
  }
}
ready();
