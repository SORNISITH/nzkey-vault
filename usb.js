// Talks to the key from the browser over WebUSB. Browsers block the normal FIDO (HID) connection
// for websites, so this uses the key's own USB interface, which carries smartcard messages (CCID).
import { concatBytes, toHex } from "./crypto.js?v=5458447ec0";
import { NzPkeyHidClient, formatCtapError } from "./ctap.js?v=5458447ec0";
import { parseSelect } from "./smartcard.js?v=5458447ec0";

const FIDO_AID = [0xa0, 0x00, 0x00, 0x06, 0x47, 0x2f, 0x00, 0x01];
const RESCUE_AID = [0xa0, 0x58, 0x3f, 0xc1, 0x9b, 0x7e, 0x4f, 0x21];
const OATH_AID = [0xa0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01];
const INS_CBOR = 0x10;
const INS_VENDOR = 0x41;
const HID_CBOR = 0x90;
const HID_VENDOR = 0xc1;
const PACKET = 64;

export const USB_FILTERS = [{ vendorId: 0x2e8a, productId: 0x10fe }, { classCode: 0xff }];

function findInterface(device) {
  for (const itf of device.configuration.interfaces) {
    const alt = itf.alternates[0];
    const bulk = (direction) => alt.endpoints.find((e) => e.type === "bulk" && e.direction === direction);
    if (alt.interfaceClass === 0xff && bulk("in") && bulk("out")) {
      return { number: itf.interfaceNumber, in: bulk("in").endpointNumber, out: bulk("out").endpointNumber };
    }
  }
  return null;
}

// The same client as the console, with another way to send a command.
export class UsbKey extends NzPkeyHidClient {
  constructor(device) {
    super(device);
    this.seq = 0;
    this.app = FIDO_AID; // the app on the key that gets the next command
  }

  async open() {
    await this.device.open();
    if (!this.device.configuration) await this.device.selectConfiguration(1);
    this.itf = findInterface(this.device);
    if (!this.itf) throw new Error("This USB device is not an nzPkey key, or its WCID interface is turned off.");
    await this.device.claimInterface(this.itf.number);
    await this.start();
  }

  async start() {
    this.board = parseSelect(await this.select(RESCUE_AID)).mcuName;
    await this.select(FIDO_AID);
  }

  async close() {
    if (this.device.opened) await this.device.close();
  }

  async serialNumber() {
    return this.device.serialNumber;
  }

  // Sends one APDU and returns the answer with its two status bytes.
  async exchange(apdu) {
    const seq = this.seq = (this.seq + 1) & 0xff;
    const n = apdu.length;
    const head = new Uint8Array([0x6f, n & 0xff, (n >> 8) & 0xff, 0, 0, 0, seq, 0, 0, 0]);
    await this.device.transferOut(this.itf.out, concatBytes(head, apdu));
    while (true) {
      let msg = new Uint8Array(0);
      let total = 10;
      while (msg.length < total) {
        const { data, status } = await this.device.transferIn(this.itf.in, PACKET);
        if (status !== "ok") throw new Error("The USB connection failed. Plug the key in again.");
        msg = concatBytes(msg, new Uint8Array(data.buffer, data.byteOffset, data.byteLength));
        if (msg.length >= 10) total = 10 + (msg[1] | (msg[2] << 8));
      }
      // Skip events, "still working" messages (0x80) and answers to an earlier page.
      if (msg[0] === 0x80 && msg[6] === seq && msg[7] !== 0x80) return msg.slice(10, total);
    }
  }

  async apdu(cla, ins, p1, data) {
    let part = await this.exchange(concatBytes(new Uint8Array([cla, ins, p1, 0, 0, data.length >> 8, data.length & 0xff]), data, new Uint8Array(2)));
    let out = part.slice(0, -2);
    while (part[part.length - 2] === 0x61) {
      part = await this.exchange(new Uint8Array([0, 0xc0, 0, 0, part[part.length - 1]]));
      out = concatBytes(out, part.slice(0, -2));
    }
    return { data: out, sw1: part[part.length - 2], sw2: part[part.length - 1] };
  }

  async select(aid) {
    this.app = aid;
    const { data, sw1, sw2 } = await this.apdu(0, 0xa4, 4, new Uint8Array(aid));
    if (sw1 !== 0x90) throw new Error(`This USB device did not answer like an nzPkey key (${toHex([sw1, sw2])}).`);
    return data;
  }

  async callRaw(cmd, payload) {
    const ins = { [HID_CBOR]: INS_CBOR, [HID_VENDOR]: INS_VENDOR }[cmd];
    if (!ins) throw new Error("This command is not available over WebUSB.");
    if (this.app !== FIDO_AID) await this.select(FIDO_AID);
    const { data, sw1, sw2 } = await this.apdu(0x80, ins, 0, payload);
    if (sw1 === 0x90) return { cmd, data };
    if (sw1 === 0x64) return { cmd, data: new Uint8Array([sw2]) }; // a CTAP error code
    throw new Error(`The key answered with an error (${toHex([sw1, sw2])}, ${formatCtapError(sw2)}).`);
  }

  // For oath.js. It reads long lists itself, so an answer of 61xx is passed on.
  async oathCall(command) {
    if (this.app !== OATH_AID) await this.select(OATH_AID);
    const data = command.slice(5);
    const answer = await this.exchange(concatBytes(command.slice(0, 4), new Uint8Array([0, data.length >> 8, data.length]), data, new Uint8Array(data.length ? 2 : 0)));
    return { sw: toHex(answer.slice(-2)), data: answer.slice(0, -2) };
  }
}
