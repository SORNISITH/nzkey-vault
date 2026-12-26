import { concatBytes, fromHex, toHex } from "./crypto.js?v=9ce23988e7";

const RESCUE_AID_HEX = "a0583fc19b7e4f21";
const SELECT_RESCUE_APDU = `00a4040008${RESCUE_AID_HEX}00`;

export const PHY_TAGS = {
  VIDPID: 0x0,
  LED_GPIO: 0x4,
  LED_BRIGHTNESS: 0x5,
  OPTS: 0x6,
  UP_BTN: 0x8,
  USB_PRODUCT: 0x9,
  ENABLED_CURVES: 0xa,
  ENABLED_USB_ITF: 0xb,
  LED_DRIVER: 0xc,
  USB_MANUFACTURER: 0xd,
};

export const PHY_OPT = {
  WCID: 0x1,
  DIMM: 0x2,
  DISABLE_POWER_RESET: 0x4,
  LED_STEADY: 0x8,
  VAULT: 0x10,
};

export const PHY_CURVE = {
  SECP256K1: 0x8,
};

export const PHY_USB = {
  CCID: 0x1,
  WCID: 0x2,
  HID: 0x4,
  KB: 0x8,
  LWIP: 0x10,
  ALL: 0x1f,
};

const MCU_NAMES = {
  0: "RP2040",
  1: "RP2350",
  2: "ESP32-S3",
  3: "Emulation",
  4: "ESP32-S2",
};

function u16be(bytes) {
  return ((bytes[0] << 8) | bytes[1]) >>> 0;
}

function u32be(bytes) {
  return (((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0);
}

function be16(value) {
  return new Uint8Array([(value >>> 8) & 0xff, value & 0xff]);
}

function be32(value) {
  return new Uint8Array([(value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff]);
}

function noDataApdu(cla, ins, p1, p2) {
  return toHex(new Uint8Array([cla, ins, p1, p2, 0x00]));
}

function dataApdu(cla, ins, p1, p2, data) {
  if (data.length > 255) {
    throw new Error(`APDU payload too large (${data.length} bytes)`);
  }
  return toHex(concatBytes(new Uint8Array([cla, ins, p1, p2, data.length]), data));
}

export async function exchangeApdus(reader, apdus) {
  const res = await fetch("/api/smartcard/apdu", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ reader, apdus }),
  });
  const data = await res.json();
  if (!res.ok || !data.ok) {
    throw new Error(data.error || "Smartcard APDU bridge error");
  }
  return data.results.map((r) => ({ data: fromHex(r.data_hex || ""), sw: r.sw || "" }));
}

function requireSw(result, label) {
  if (result.sw === "6985") {
    throw new Error(`${label}: cancelled or button confirmation timed out`);
  }
  if (result.sw !== "9000") {
    throw new Error(`${label} failed (SW ${result.sw || "none"})`);
  }
  return result.data;
}

async function rescueExchange(reader, commands) {
  const results = await exchangeApdus(reader, [SELECT_RESCUE_APDU, ...commands]);
  requireSw(results[0], "Rescue app select");
  return results;
}

export function parseTlv(bytes) {
  const tags = new Map();
  let offset = 0;
  while (offset + 2 <= bytes.length) {
    const tag = bytes[offset++];
    const len = bytes[offset++];
    if (offset + len > bytes.length) break;
    tags.set(tag, bytes.slice(offset, offset + len));
    offset += len;
  }
  return tags;
}

export function serializeTlv(tags) {
  const parts = [];
  const keys = Array.from(tags.keys()).sort((a, b) => a - b);
  for (const tag of keys) {
    const value = tags.get(tag);
    if (!value || value.length === 0 || value.length > 255) continue;
    parts.push(new Uint8Array([tag, value.length]), value);
  }
  return concatBytes(...parts);
}

export function parsePhy(bytes) {
  const tags = parseTlv(bytes);
  const vidpid = tags.get(PHY_TAGS.VIDPID);
  const vidpidPresent = Boolean(vidpid && vidpid.length === 4);
  const productRaw = tags.get(PHY_TAGS.USB_PRODUCT);
  const product = productRaw ? new TextDecoder().decode(productRaw).replace(/\0+$/, "") : "";
  const manufacturerRaw = tags.get(PHY_TAGS.USB_MANUFACTURER);
  const manufacturer = manufacturerRaw ? new TextDecoder().decode(manufacturerRaw).replace(/\0+$/, "") : "";
  const brightnessRaw = tags.get(PHY_TAGS.LED_BRIGHTNESS);
  const upBtnRaw = tags.get(PHY_TAGS.UP_BTN);
  const curvesRaw = tags.get(PHY_TAGS.ENABLED_CURVES);
  const usbRaw = tags.get(PHY_TAGS.ENABLED_USB_ITF);
  const optsRaw = tags.get(PHY_TAGS.OPTS);
  const gpioRaw = tags.get(PHY_TAGS.LED_GPIO);
  const driverRaw = tags.get(PHY_TAGS.LED_DRIVER);
  return {
    tags,
    vidpidPresent,
    vid: vidpidPresent ? ((vidpid[0] << 8) | vidpid[1]).toString(16).padStart(4, "0") : "",
    pid: vidpidPresent ? ((vidpid[2] << 8) | vidpid[3]).toString(16).padStart(4, "0") : "",
    productPresent: Boolean(productRaw),
    product,
    manufacturerPresent: Boolean(manufacturerRaw),
    manufacturer,
    brightnessPresent: Boolean(brightnessRaw),
    brightness: brightnessRaw ? brightnessRaw[0] : 255,
    upBtnPresent: Boolean(upBtnRaw),
    upBtn: upBtnRaw ? upBtnRaw[0] : 0,
    opts: optsRaw && optsRaw.length === 2 ? u16be(optsRaw) : 0,
    enabledCurvesPresent: Boolean(curvesRaw && curvesRaw.length === 4),
    enabledCurves: curvesRaw && curvesRaw.length === 4 ? u32be(curvesRaw) : 0,
    enabledUsbItfPresent: Boolean(usbRaw),
    enabledUsbItf: usbRaw ? usbRaw[0] : PHY_USB.ALL,
    ledGpioPresent: Boolean(gpioRaw),
    ledGpio: gpioRaw ? gpioRaw[0] : 0,
    ledDriverPresent: Boolean(driverRaw),
    ledDriver: driverRaw ? driverRaw[0] : 0xff,
    ledOrder: driverRaw && driverRaw.length >= 2 ? driverRaw[1] : 0,
  };
}

export function phyVidPidBytes(vidHex, pidHex) {
  const vidText = String(vidHex).trim().replace(/^0x/i, "");
  const pidText = String(pidHex).trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{1,4}$/.test(vidText)) throw new Error("VID must be 1-4 hex digits (0000-ffff)");
  if (!/^[0-9a-fA-F]{1,4}$/.test(pidText)) throw new Error("PID must be 1-4 hex digits (0000-ffff)");
  const vid = parseInt(vidText, 16);
  const pid = parseInt(pidText, 16);
  return new Uint8Array([(vid >>> 8) & 0xff, vid & 0xff, (pid >>> 8) & 0xff, pid & 0xff]);
}

export function phyStringBytes(text, label) {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > 31) throw new Error(`${label} must be at most 31 bytes`);
  return concatBytes(bytes, new Uint8Array([0]));
}

export function phyOptionsBytes(opts) {
  return be16(opts);
}

export function phyCurvesBytes(curves) {
  return be32(curves);
}

export function parseSelect(data) {
  if (data.length < 8) throw new Error("Rescue select response too short");
  const serial = data.slice(4, data.length - 4);
  const build = u32be(data.slice(data.length - 4));
  return {
    mcu: data[0],
    mcuName: MCU_NAMES[data[0]] || `MCU ${data[0]}`,
    product: data[1],
    version: `${data[2]}.${data[3]}`,
    serial: toHex(serial).toUpperCase(),
    build,
  };
}

export function parseFlashInfo(data) {
  if (data.length < 20) throw new Error("Rescue flash info response too short");
  const words = [];
  for (let i = 0; i + 4 <= data.length; i += 4) words.push(u32be(data.slice(i, i + 4)));
  return {
    free: words[0],
    used: words[1],
    total: words[2],
    files: words[3],
    size: words[4],
    fwSize: words.length >= 6 ? words[5] : null,
  };
}

export function parseSecureBoot(data) {
  if (data.length < 3) throw new Error("Rescue secure boot response too short");
  return {
    enabled: data[0] !== 0,
    locked: data[1] !== 0,
    bootkey: data[2] === 0xff ? null : data[2],
  };
}

export async function rescueReadAll(reader) {
  const results = await rescueExchange(reader, [
    noDataApdu(0x80, 0x1e, 0x01, 0x00),
    noDataApdu(0x80, 0x1e, 0x02, 0x00),
    noDataApdu(0x80, 0x1e, 0x03, 0x00),
  ]);
  const phyData = requireSw(results[1], "Read PHY config");
  const flashData = requireSw(results[2], "Read flash info");
  const secureData = requireSw(results[3], "Read secure boot status");
  return {
    device: parseSelect(results[0].data),
    phy: parsePhy(phyData),
    flash: parseFlashInfo(flashData),
    secure: parseSecureBoot(secureData),
  };
}

export async function rescueWritePhy(reader, phyBytes) {
  const results = await rescueExchange(reader, [dataApdu(0x80, 0x1c, 0x01, 0x00, phyBytes)]);
  requireSw(results[1], "Write PHY config");
}

export async function rescueSetSecureBoot(reader, bootkey, secureLock) {
  const results = await rescueExchange(reader, [
    noDataApdu(0x80, 0x1d, bootkey & 0xff, secureLock ? 0x01 : 0x00),
  ]);
  requireSw(results[1], "Enable secure boot");
}

export async function rescueReboot(reader, bootsel) {
  const results = await rescueExchange(reader, [noDataApdu(0x80, 0x1f, bootsel ? 0x01 : 0x00, 0x00)]);
  requireSw(results[1], "Reboot");
}
