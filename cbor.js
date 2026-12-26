const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: false });

function writeUintHeader(out, majorType, value) {
  const mt = majorType << 5;
  if (typeof value === "bigint") {
    if (value < 0x100000000n) {
      value = Number(value);
    } else {
      out.push(mt | 27);
      for (let shift = 56n; shift >= 0n; shift -= 8n) {
        out.push(Number((value >> shift) & 0xffn));
      }
      return;
    }
  }
  if (value < 24) {
    out.push(mt | value);
  } else if (value < 0x100) {
    out.push(mt | 24, value);
  } else if (value < 0x10000) {
    out.push(mt | 25, (value >> 8) & 0xff, value & 0xff);
  } else if (value < 0x100000000) {
    out.push(mt | 26, (value >>> 24) & 0xff, (value >>> 16) & 0xff, (value >>> 8) & 0xff, value & 0xff);
  } else {
    const big = BigInt(value);
    out.push(mt | 27);
    for (let shift = 56n; shift >= 0n; shift -= 8n) {
      out.push(Number((big >> shift) & 0xffn));
    }
  }
}

function compareBytes(a, b) {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return 0;
}

function encodeInto(value, out) {
  if (value === null || value === undefined) {
    out.push(0xf6);
    return;
  }
  if (value === false) {
    out.push(0xf4);
    return;
  }
  if (value === true) {
    out.push(0xf5);
    return;
  }
  if (typeof value === "number") {
    if (!Number.isInteger(value)) {
      throw new Error(`Unsupported non-integer CBOR number: ${value}`);
    }
    if (value >= 0) {
      writeUintHeader(out, 0, value);
    } else {
      writeUintHeader(out, 1, -1 - value);
    }
    return;
  }
  if (typeof value === "bigint") {
    if (value >= 0n) {
      writeUintHeader(out, 0, value);
    } else {
      writeUintHeader(out, 1, -1n - value);
    }
    return;
  }
  if (value instanceof Uint8Array) {
    writeUintHeader(out, 2, value.length);
    for (let i = 0; i < value.length; i++) out.push(value[i]);
    return;
  }
  if (typeof value === "string") {
    const bytes = textEncoder.encode(value);
    writeUintHeader(out, 3, bytes.length);
    for (let i = 0; i < bytes.length; i++) out.push(bytes[i]);
    return;
  }
  if (Array.isArray(value)) {
    writeUintHeader(out, 4, value.length);
    for (const item of value) encodeInto(item, out);
    return;
  }

  let entries;
  if (value instanceof Map) {
    entries = Array.from(value.entries());
  } else if (typeof value === "object") {
    entries = Object.entries(value).map(([k, v]) => {
      const n = Number(k);
      return [Number.isInteger(n) && String(n) === k ? n : k, v];
    });
  } else {
    throw new Error(`Unsupported CBOR type: ${typeof value}`);
  }

  const encodedPairs = entries.map(([k, v]) => {
    const kBytes = cborEncode(k);
    const vBytes = cborEncode(v);
    return { kBytes, vBytes };
  });
  encodedPairs.sort((a, b) => compareBytes(a.kBytes, b.kBytes));

  writeUintHeader(out, 5, encodedPairs.length);
  for (const { kBytes, vBytes } of encodedPairs) {
    for (let i = 0; i < kBytes.length; i++) out.push(kBytes[i]);
    for (let i = 0; i < vBytes.length; i++) out.push(vBytes[i]);
  }
}

export function cborEncode(value) {
  const out = [];
  encodeInto(value, out);
  return new Uint8Array(out);
}

class CborReader {
  constructor(bytes) {
    this.bytes = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    this.offset = 0;
  }

  readUint(ai) {
    if (ai < 24) return ai;
    if (ai === 24) return this.bytes[this.offset++];
    if (ai === 25) {
      const v = (this.bytes[this.offset] << 8) | this.bytes[this.offset + 1];
      this.offset += 2;
      return v;
    }
    if (ai === 26) {
      const v =
        ((this.bytes[this.offset] << 24) >>> 0) |
        (this.bytes[this.offset + 1] << 16) |
        (this.bytes[this.offset + 2] << 8) |
        this.bytes[this.offset + 3];
      this.offset += 4;
      return v >>> 0;
    }
    if (ai === 27) {
      let big = 0n;
      for (let i = 0; i < 8; i++) {
        big = (big << 8n) | BigInt(this.bytes[this.offset++]);
      }
      return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : big;
    }
    throw new Error(`Unsupported CBOR additional info: ${ai}`);
  }

  readValue() {
    if (this.offset >= this.bytes.length) {
      throw new Error("Unexpected end of CBOR input");
    }
    const initial = this.bytes[this.offset++];
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    switch (major) {
      case 0:
        return this.readUint(ai);
      case 1: {
        const u = this.readUint(ai);
        return typeof u === "bigint" ? -1n - u : -1 - u;
      }
      case 2: {
        const len = this.readUint(ai);
        const slice = this.bytes.slice(this.offset, this.offset + len);
        this.offset += len;
        return slice;
      }
      case 3: {
        const len = this.readUint(ai);
        const slice = this.bytes.slice(this.offset, this.offset + len);
        this.offset += len;
        return textDecoder.decode(slice);
      }
      case 4: {
        const len = this.readUint(ai);
        const arr = [];
        for (let i = 0; i < len; i++) arr.push(this.readValue());
        return arr;
      }
      case 5: {
        const len = this.readUint(ai);
        const map = new Map();
        for (let i = 0; i < len; i++) {
          const k = this.readValue();
          const v = this.readValue();
          map.set(k, v);
        }
        return map;
      }
      case 7: {
        if (ai === 20) return false;
        if (ai === 21) return true;
        if (ai === 22) return null;
        if (ai === 23) return undefined;
        throw new Error(`Unsupported CBOR simple value: ${ai}`);
      }
      default:
        throw new Error(`Unsupported CBOR major type: ${major}`);
    }
  }
}

export function cborDecode(bytes) {
  const reader = new CborReader(bytes);
  return reader.readValue();
}
