import { cborDecode, cborEncode } from "./cbor.js?v=5458447ec0";
import {
  aes256CbcDecrypt,
  aes256CbcEncrypt,
  base64ToBytes,
  bytesToBase64,
  chacha20Poly1305Encrypt,
  concatBytes,
  ecdhP256SharedSecret,
  generateP256Ecdh,
  hkdfSha256,
  hmacSha256,
  randomBytes,
  sha256,
  toHex,
} from "./crypto.js?v=5458447ec0";

const CTAPHID_PING = 0x81;
const CTAPHID_INIT = 0x86;
const CTAPHID_CBOR = 0x90;
const CTAPHID_ERROR = 0xbf;
const CTAPHID_KEEPALIVE = 0xbb;
const CTAPHID_VENDOR_CBOR = 0xc1;
const CTAPHID_OATH = 0xf0;
const CTAPHID_UUID = 0xe2;

const BROADCAST_CID = new Uint8Array([0xff, 0xff, 0xff, 0xff]);

export const CTAP_PERM = {
  MC: 0x01,
  GA: 0x02,
  CM: 0x04,
  BE: 0x08,
  LBW: 0x10,
  ACFG: 0x20,
};

export const VENDOR_CFG_CMD = {
  AUT_DISABLE: 0x0001a40f04a25ed9n,
  EA_UPLOAD: 0x0002a674c29a8dcfn,
  MCUV_NOTRQD: 0x000377913e17951fn,
  AUT_ENABLE: 0x00043f56b34285e2n,
  NORK: 0x00052b41f53590d3n,
  PIN_POLICY: 0x0007d70fe96c3897n,
};

export const CTAP_ERRORS = {
  0x00: "CTAP2_OK",
  0x01: "CTAP1_ERR_INVALID_COMMAND",
  0x02: "CTAP1_ERR_INVALID_PARAMETER",
  0x11: "CTAP2_ERR_CBOR_UNEXPECTED_TYPE",
  0x12: "CTAP2_ERR_INVALID_CBOR",
  0x14: "CTAP2_ERR_MISSING_PARAMETER",
  0x27: "CTAP2_ERR_OPERATION_DENIED (touch/button timeout or denied)",
  0x2e: "CTAP2_ERR_NO_CREDENTIALS",
  0x30: "CTAP2_ERR_NOT_ALLOWED",
  0x31: "CTAP2_ERR_PIN_INVALID",
  0x32: "CTAP2_ERR_PIN_BLOCKED",
  0x33: "CTAP2_ERR_PIN_AUTH_INVALID",
  0x34: "CTAP2_ERR_PIN_AUTH_BLOCKED",
  0x35: "CTAP2_ERR_PIN_NOT_SET",
  0x36: "CTAP2_ERR_PIN_REQUIRED",
  0x37: "CTAP2_ERR_PIN_POLICY_VIOLATION",
  0x40: "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
};

export function formatCtapError(code) {
  return CTAP_ERRORS[code] || `CTAP_ERR_0x${code.toString(16).padStart(2, "0")}`;
}

export class NzPkeyHidClient {
  constructor(target) {
    this.isServerBridge = Boolean(target && target.mode === "server");
    this.serverNode = this.isServerBridge ? target.node : null;
    this.productName = target?.productName || target?.name || "FIDO2 Key";
    this.device = this.isServerBridge ? null : target;
    this.cid = null;
    this.packetQueue = [];
    this.waiters = [];
    this.onKeepalive = null;
    this._onInputReport = this._handleInputReport.bind(this);
  }

  async open() {
    if (!this.isServerBridge) {
      if (!this.device.opened) {
        await this.device.open();
      }
      this.device.addEventListener("inputreport", this._onInputReport);
    }
    await this.initChannel();
  }

  async close() {
    if (!this.isServerBridge && this.device) {
      this.device.removeEventListener("inputreport", this._onInputReport);
      if (this.device.opened) {
        await this.device.close();
      }
    }
  }

  _handleInputReport(event) {
    const data = new Uint8Array(event.data.buffer, event.data.byteOffset, event.data.byteLength);
    if (this.waiters.length > 0) {
      const resolve = this.waiters.shift();
      resolve(data);
    } else {
      this.packetQueue.push(data);
    }
  }

  _nextPacket(timeoutMs = 20000) {
    if (this.packetQueue.length > 0) {
      return Promise.resolve(this.packetQueue.shift());
    }
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        const idx = this.waiters.indexOf(wrapped);
        if (idx >= 0) this.waiters.splice(idx, 1);
        reject(new Error("Timed out waiting for CTAPHID response from key"));
      }, timeoutMs);
      const wrapped = (pkt) => {
        clearTimeout(timer);
        resolve(pkt);
      };
      this.waiters.push(wrapped);
    });
  }

  async _sendRequest(cid, cmdByte, payload) {
    const initCap = 57;
    const contCap = 59;
    let offset = 0;

    const first = new Uint8Array(64);
    first.set(cid, 0);
    first[4] = cmdByte;
    first[5] = (payload.length >> 8) & 0xff;
    first[6] = payload.length & 0xff;
    const firstLen = Math.min(initCap, payload.length);
    first.set(payload.slice(0, firstLen), 7);
    offset += firstLen;
    await this.device.sendReport(0, first);

    let seq = 0;
    while (offset < payload.length) {
      const cont = new Uint8Array(64);
      cont.set(cid, 0);
      cont[4] = seq & 0x7f;
      const chunkLen = Math.min(contCap, payload.length - offset);
      cont.set(payload.slice(offset, offset + chunkLen), 5);
      offset += chunkLen;
      seq++;
      await this.device.sendReport(0, cont);
    }
  }

  async _readResponse(expectedCid, timeoutMs = 25000) {
    while (true) {
      const pkt = await this._nextPacket(timeoutMs);
      if (pkt.length < 7) continue;
      if (
        pkt[0] !== expectedCid[0] ||
        pkt[1] !== expectedCid[1] ||
        pkt[2] !== expectedCid[2] ||
        pkt[3] !== expectedCid[3]
      ) {
        continue;
      }
      const cmd = pkt[4];
      if (cmd === CTAPHID_KEEPALIVE) {
        if (this.onKeepalive) this.onKeepalive(pkt[7]);
        continue;
      }
      const totalLen = (pkt[5] << 8) | pkt[6];
      const buf = new Uint8Array(totalLen);
      let offset = Math.min(57, totalLen);
      buf.set(pkt.slice(7, 7 + offset), 0);
      let expectedSeq = 0;
      while (offset < totalLen) {
        const cont = await this._nextPacket(timeoutMs);
        if (
          cont[0] !== expectedCid[0] ||
          cont[1] !== expectedCid[1] ||
          cont[2] !== expectedCid[2] ||
          cont[3] !== expectedCid[3]
        ) {
          continue;
        }
        if (cont[4] === CTAPHID_KEEPALIVE) {
          if (this.onKeepalive) this.onKeepalive(cont[7]);
          continue;
        }
        if (cont[4] !== (expectedSeq & 0x7f)) {
          throw new Error(`CTAPHID sequence mismatch: expected ${expectedSeq}, got ${cont[4]}`);
        }
        const chunkLen = Math.min(59, totalLen - offset);
        buf.set(cont.slice(5, 5 + chunkLen), offset);
        offset += chunkLen;
        expectedSeq++;
      }
      if (cmd === CTAPHID_ERROR) {
        throw new Error(`CTAPHID transport error 0x${buf[0].toString(16)}`);
      }
      return { cmd, data: buf };
    }
  }

  async callRaw(cmdByte, payload = new Uint8Array(0), cid = this.cid, timeoutMs = 25000) {
    if (this.isServerBridge) {
      const res = await fetch("/api/fido/hid", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          device: this.serverNode,
          cid_hex: toHex(cid),
          cmd: cmdByte,
          payload_b64: bytesToBase64(payload),
          timeout_s: Math.max(5, Math.ceil(timeoutMs / 1000)),
        }),
      });
      const json = await res.json();
      if (!res.ok || !json.ok) {
        throw new Error(json.error || "Local HID bridge error");
      }
      return { cmd: json.cmd, data: base64ToBytes(json.data_b64) };
    }
    await this._sendRequest(cid, cmdByte, payload);
    return this._readResponse(cid, timeoutMs);
  }

  async initChannel() {
    const nonce = randomBytes(8);
    const resp = await this.callRaw(CTAPHID_INIT, nonce, BROADCAST_CID, 5000);
    this.cid = resp.data.slice(8, 12);
    return {
      cid: toHex(this.cid),
      protocolVersion: resp.data[12],
      capabilities: resp.data[16],
    };
  }

  async ping(bytes = randomBytes(8)) {
    const resp = await this.callRaw(CTAPHID_PING, bytes);
    return resp.data;
  }

  async cborCall(ctapCmd, paramsMap = null, timeoutMs = 25000) {
    const payload = paramsMap
      ? concatBytes(new Uint8Array([ctapCmd]), cborEncode(paramsMap))
      : new Uint8Array([ctapCmd]);
    const resp = await this.callRaw(CTAPHID_CBOR, payload, this.cid, timeoutMs);
    const status = resp.data[0];
    if (status !== 0x00) {
      const err = new Error(formatCtapError(status));
      err.ctapCode = status;
      throw err;
    }
    return resp.data.length > 1 ? cborDecode(resp.data.slice(1)) : null;
  }

  async vendorCall(vendorSubCmd, paramsMap = null, timeoutMs = 30000) {
    const payload = paramsMap
      ? concatBytes(new Uint8Array([vendorSubCmd]), cborEncode(paramsMap))
      : new Uint8Array([vendorSubCmd]);
    const resp = await this.callRaw(CTAPHID_VENDOR_CBOR, payload, this.cid, timeoutMs);
    const status = resp.data[0];
    if (status !== 0x00) {
      const err = new Error(formatCtapError(status));
      err.ctapCode = status;
      throw err;
    }
    return resp.data.length > 1 ? cborDecode(resp.data.slice(1)) : null;
  }

  // Sends one command to the OATH app (authenticator codes). The key answers with the status first.
  async oathCall(apdu, timeoutMs = 40000) {
    const { data } = await this.callRaw(CTAPHID_OATH, apdu, this.cid, timeoutMs);
    if (data.length < 2) throw new Error("The key sent an empty answer.");
    return { sw: toHex(data.slice(0, 2)), data: data.slice(2) };
  }

  async serialNumber() {
    const { data } = await this.callRaw(CTAPHID_UUID);
    return toHex(data.slice(0, 8)).toUpperCase();
  }

  async vaultStatus() {
    const m = await this.vendorCall(0x05, new Map([[1, 0x01]]));
    return { vaultId: toHex(m.get(1)), buttonHeld: m.get(2), uptimeMs: Number(m.get(3)), stored: m.get(4), ownerApproves: m.get(7) === true };
  }

  // Vault commands for a longer job. The key drops a PIN token after 30 seconds, or when another
  // program asks for one, so this takes a new token when needed.
  vaultSession(pin) {
    let token = null;
    let since = 0;
    const renew = async () => {
      token = await this.getPinToken(pin, CTAP_PERM.ACFG);
      since = Date.now();
    };
    return async (subCmd, params) => {
      if (!token || Date.now() - since > 15000) await renew();
      try {
        return await this.vaultCall(subCmd, token, params);
      } catch (err) {
        if (err.ctapCode !== 0x33) throw err;
        await renew();
        return this.vaultCall(subCmd, token, params);
      }
    };
  }

  // A vault command that needs the PIN. token comes from getPinToken.
  async vaultCall(subCmd, token, params = null) {
    const parts = [new Uint8Array(32).fill(0xff), new Uint8Array([0x0d, subCmd])];
    if (params) parts.push(cborEncode(params));
    const req = new Map([[1, subCmd]]);
    if (params) req.set(2, params);
    req.set(3, 2);
    req.set(4, await hmacSha256(token, concatBytes(...parts)));
    return this.vendorCall(0x05, req);
  }

  async getInfo() {
    const m = await this.cborCall(0x04);
    const fw = m.get(0x0e);
    const policyRpids = m.get(0x1c);
    return {
      versions: m.get(0x01) || [],
      extensions: m.get(0x02) || [],
      aaguid: m.get(0x03) ? toHex(m.get(0x03)) : "",
      options: m.get(0x04) ? Object.fromEntries(m.get(0x04)) : {},
      maxMsgSize: m.get(0x05),
      pinProtocols: m.get(0x06) || [],
      maxCredsInList: m.get(0x07),
      maxCredIdLen: m.get(0x08),
      transports: m.get(0x09) || [],
      algorithms: m.get(0x0a) || [],
      firmwareVersionRaw: fw,
      firmwareVersion: fw !== undefined ? `${(fw >> 8) & 0xff}.${fw & 0xff}` : "unknown",
      forcePinChange: Boolean(m.get(0x0c)),
      minPinLength: m.get(0x0d),
      maxPinLength: m.get(0x1d),
      maxRpIdsForMinPin: m.get(0x10),
      vendorCommands: m.get(0x15) || [],
      pinComplexityPolicy: Boolean(m.get(0x1b)),
      pinComplexityPolicyRpids: policyRpids || new Uint8Array(0),
    };
  }

  async _pinProtocolV2Session() {
    const ecdh = await generateP256Ecdh();
    const cosePub = new Map([
      [1, 2],
      [3, -25],
      [-1, 1],
      [-2, ecdh.x],
      [-3, ecdh.y],
    ]);
    const resp = await this.cborCall(0x06, new Map([[1, 2], [2, 0x02]]));
    const peerCose = resp.get(1);
    const z = await ecdhP256SharedSecret(ecdh.privateKey, peerCose.get(-2), peerCose.get(-3));
    const salt = new Uint8Array(32);
    const hmacKey = await hkdfSha256(z, salt, new TextEncoder().encode("CTAP2 HMAC key"), 32);
    const aesKey = await hkdfSha256(z, salt, new TextEncoder().encode("CTAP2 AES key"), 32);
    return { cosePub, hmacKey, aesKey };
  }

  async getPinToken(pin, permissions = CTAP_PERM.ACFG | CTAP_PERM.CM) {
    const sess = await this._pinProtocolV2Session();
    const pinHash = (await sha256(new TextEncoder().encode(pin))).slice(0, 16);
    const iv = randomBytes(16);
    const pinHashEnc = concatBytes(iv, aes256CbcEncrypt(sess.aesKey, iv, pinHash));
    const resp = await this.cborCall(
      0x06,
      new Map([
        [1, 2],
        [2, 0x09],
        [3, sess.cosePub],
        [6, pinHashEnc],
        [9, permissions],
      ])
    );
    const encToken = resp.get(2);
    return aes256CbcDecrypt(sess.aesKey, encToken.slice(0, 16), encToken.slice(16));
  }

  async setPin(newPin) {
    const sess = await this._pinProtocolV2Session();
    const padded = new Uint8Array(64);
    const pinBytes = new TextEncoder().encode(newPin);
    if (pinBytes.length < 4 || pinBytes.length > 63) {
      throw new Error("PIN must be between 4 and 63 UTF-8 bytes");
    }
    padded.set(pinBytes, 0);
    const iv = randomBytes(16);
    const newPinEnc = concatBytes(iv, aes256CbcEncrypt(sess.aesKey, iv, padded));
    const pinUvAuthParam = await hmacSha256(sess.hmacKey, newPinEnc);
    await this.cborCall(
      0x06,
      new Map([
        [1, 2],
        [2, 0x03],
        [3, sess.cosePub],
        [4, pinUvAuthParam],
        [5, newPinEnc],
      ])
    );
  }

  async changePin(currentPin, newPin) {
    const sess = await this._pinProtocolV2Session();
    const padded = new Uint8Array(64);
    const newPinBytes = new TextEncoder().encode(newPin);
    if (newPinBytes.length < 4 || newPinBytes.length > 63) {
      throw new Error("New PIN must be between 4 and 63 UTF-8 bytes");
    }
    padded.set(newPinBytes, 0);
    const iv = randomBytes(16);
    const newPinEnc = concatBytes(iv, aes256CbcEncrypt(sess.aesKey, iv, padded));
    const curPinHash = (await sha256(new TextEncoder().encode(currentPin))).slice(0, 16);
    const iv2 = randomBytes(16);
    const curPinHashEnc = concatBytes(iv2, aes256CbcEncrypt(sess.aesKey, iv2, curPinHash));
    const pinUvAuthParam = await hmacSha256(sess.hmacKey, concatBytes(newPinEnc, curPinHashEnc));
    await this.cborCall(
      0x06,
      new Map([
        [1, 2],
        [2, 0x04],
        [3, sess.cosePub],
        [4, pinUvAuthParam],
        [5, newPinEnc],
        [6, curPinHashEnc],
      ])
    );
  }

  async getPinRetries() {
    const resp = await this.cborCall(0x06, new Map([[1, 2], [2, 0x01]]));
    return resp.get(3);
  }

  async mseEncrypt(plaintext) {
    for (let attempt = 0; attempt < 2; attempt++) {
      const ecdh = await generateP256Ecdh();
      const cosePub = new Map([
        [1, 2],
        [3, -25],
        [-1, 1],
        [-2, ecdh.x],
        [-3, ecdh.y],
      ]);
      try {
        const resp = await this.vendorCall(
          0x02,
          new Map([
            [1, 1],
            [2, new Map([[2, cosePub]])],
          ])
        );
        const sharedKey = resp.get(1);
        const secret = await ecdhP256SharedSecret(ecdh.privateKey, sharedKey.get(-2), sharedKey.get(-3));
        const keyEnc = await hkdfSha256(secret, new Uint8Array(0), ecdh.uncompressed, 44);
        return chacha20Poly1305Encrypt(keyEnc.slice(12, 44), keyEnc.slice(0, 12), plaintext, ecdh.uncompressed);
      } catch (err) {
        if (err.ctapCode === 0x30 && attempt === 0) continue;
        throw err;
      }
    }
    throw new Error("MSE key agreement failed");
  }

  async exportKeydevBackup() {
    const resp = await this.vendorCall(0x01, new Map([[1, 0x01]]));
    return resp.get(1);
  }

  async restoreKeydevBackup(encryptedKey60, pin = null) {
    const params = new Map([[1, encryptedKey60]]);
    const req = new Map([
      [1, 0x02],
      [2, params],
    ]);
    if (pin) {
      const token = await this.getPinToken(pin, CTAP_PERM.ACFG);
      const authMsg = concatBytes(
        new Uint8Array(32).fill(0xff),
        new Uint8Array([0x0d, 0x02]),
        cborEncode(params)
      );
      req.set(3, 2);
      req.set(4, await hmacSha256(token, authMsg));
    }
    await this.vendorCall(0x01, req, 30000);
  }

  async vendorConfig(commandId, vendorParamBytes = null, pin, extraParams = null) {
    const token = await this.getPinToken(pin, CTAP_PERM.ACFG);
    const params = new Map([[1, commandId]]);
    if (vendorParamBytes) params.set(2, vendorParamBytes);
    if (extraParams?.intParam !== undefined) params.set(3, extraParams.intParam);
    if (extraParams?.textParam !== undefined) params.set(4, extraParams.textParam);
    if (extraParams?.boolParam !== undefined) params.set(5, extraParams.boolParam);
    const authMsg = concatBytes(
      new Uint8Array(32).fill(0xff),
      new Uint8Array([0x0d, 0xff]),
      cborEncode(params)
    );
    const req = new Map([
      [1, 0xff],
      [2, params],
      [3, 2],
      [4, await hmacSha256(token, authMsg)],
    ]);
    await this.cborCall(0x0d, req, 20000);
  }

  async ctapConfig(subcommand, subParams = null, pin) {
    const token = await this.getPinToken(pin, CTAP_PERM.ACFG);
    const authParts = [new Uint8Array(32).fill(0xff), new Uint8Array([0x0d, subcommand])];
    if (subParams) authParts.push(cborEncode(subParams));
    const req = new Map([[1, subcommand]]);
    if (subParams) req.set(2, subParams);
    req.set(3, 2);
    req.set(4, await hmacSha256(token, concatBytes(...authParts)));
    await this.cborCall(0x0d, req, 20000);
  }

  async setMinPinLength(minPinLength, rpIds, pin, options = {}) {
    const params = new Map();
    if (minPinLength !== null && minPinLength !== undefined) params.set(1, minPinLength);
    if (rpIds?.length) params.set(2, rpIds);
    if (options.forceChangePin) params.set(3, true);
    if (options.resetPinPolicy) params.set(4, true);
    await this.ctapConfig(0x03, params.size ? params : null, pin);
  }

  async setPinPolicy(policy, rpIds, pin) {
    const chunks = [];
    for (const rpId of rpIds || []) {
      chunks.push(await sha256(new TextEncoder().encode(rpId)));
    }
    const rpBytes = chunks.length ? concatBytes(...chunks) : null;
    await this.vendorConfig(VENDOR_CFG_CMD.PIN_POLICY, rpBytes, pin, { intParam: policy });
  }

  async enableEnterpriseAttestation(pin) {
    await this.ctapConfig(0x01, null, pin);
  }

  async uploadEaCertificate(certBytes, pin) {
    await this.vendorConfig(VENDOR_CFG_CMD.EA_UPLOAD, certBytes, pin);
  }

  async toggleAlwaysUv(pin) {
    await this.ctapConfig(0x02, null, pin);
  }

  async enableAut(dataKey32, pin) {
    const enc = await this.mseEncrypt(dataKey32);
    await this.vendorConfig(VENDOR_CFG_CMD.AUT_ENABLE, enc, pin);
  }

  async disableAut(pin) {
    await this.vendorConfig(VENDOR_CFG_CMD.AUT_DISABLE, null, pin);
  }

  async unlockAut(dataKey32) {
    const enc = await this.mseEncrypt(dataKey32);
    await this.vendorCall(0x03, new Map([[1, 1], [2, new Map([[1, enc]])]]));
  }

  async toggleOption(optionCmdId, pin) {
    await this.vendorConfig(optionCmdId, null, pin);
  }

  async resetAuthenticator() {
    await this.cborCall(0x07, null, 30000);
  }

  async listCredentials(pin) {
    const token = await this.getPinToken(pin, CTAP_PERM.CM);
    const cmCall = async (subCmd, subParams = null) => {
      const msg = subParams
        ? concatBytes(new Uint8Array([subCmd]), cborEncode(subParams))
        : new Uint8Array([subCmd]);
      const req = new Map([[1, subCmd]]);
      if (subParams) req.set(2, subParams);
      req.set(3, 2);
      req.set(4, await hmacSha256(token, msg));
      return this.cborCall(0x0a, req);
    };

    const meta = await cmCall(0x01);
    const existing = meta ? meta.get(1) || 0 : 0;
    const remaining = meta ? meta.get(2) || 0 : 0;
    let rpResp;
    try {
      rpResp = await cmCall(0x02);
    } catch (err) {
      if (err.ctapCode === 0x2e) return { existing, remaining, rps: [] };
      throw err;
    }
    const rpTotal = rpResp.get(5) || 1;
    const rps = [];
    const collectRp = async (first) => {
      const rp = first.get(3);
      const rpIdHash = first.get(4);
      const creds = [];
      try {
        const firstCred = await cmCall(0x04, new Map([[1, rpIdHash]]));
        const credTotal = firstCred.get(9) || 1;
        creds.push(parseCred(firstCred));
        for (let i = 1; i < credTotal; i++) {
          creds.push(parseCred(await cmCall(0x05)));
        }
      } catch (err) {
        if (err.ctapCode !== 0x2e) throw err;
      }
      rps.push({
        id: rp?.get("id") || "",
        name: rp?.get("name") || "",
        rpIdHashHex: toHex(rpIdHash),
        credentials: creds,
      });
    };

    await collectRp(rpResp);
    for (let i = 1; i < rpTotal; i++) {
      await collectRp(await cmCall(0x03));
    }
    return { existing, remaining, rps };
  }

  async deleteCredential(credIdBytes, pin) {
    const token = await this.getPinToken(pin, CTAP_PERM.CM);
    const subParams = new Map([[2, new Map([["id", credIdBytes], ["type", "public-key"]])]]);
    const msg = concatBytes(new Uint8Array([0x06]), cborEncode(subParams));
    const req = new Map([
      [1, 0x06],
      [2, subParams],
      [3, 2],
      [4, await hmacSha256(token, msg)],
    ]);
    await this.cborCall(0x0a, req);
  }

  async updateCredentialUser(credIdBytes, userIdBytes, name, displayName, pin) {
    const token = await this.getPinToken(pin, CTAP_PERM.CM);
    const userMap = new Map([["id", userIdBytes]]);
    if (name !== undefined && name !== null && name !== "") {
      userMap.set("name", name);
    }
    if (displayName !== undefined && displayName !== null && displayName !== "") {
      userMap.set("displayName", displayName);
    }
    const subParams = new Map([
      [2, new Map([["id", credIdBytes], ["type", "public-key"]])],
      [3, userMap],
    ]);
    const msg = concatBytes(new Uint8Array([0x07]), cborEncode(subParams));
    const req = new Map([
      [1, 0x07],
      [2, subParams],
      [3, 2],
      [4, await hmacSha256(token, msg)],
    ]);
    await this.cborCall(0x0a, req);
  }
}

function parseCred(resp) {
  const user = resp.get(6);
  const credIdObj = resp.get(7);
  const credIdBytes = credIdObj ? credIdObj.get("id") : new Uint8Array(0);
  const userIdBytes = user?.get("id") || new Uint8Array(0);
  return {
    userIdBytes,
    userIdHex: toHex(userIdBytes),
    userName: user?.get("name") || "",
    userDisplayName: user?.get("displayName") || "",
    credIdHex: toHex(credIdBytes),
    credIdBytes,
    credProtect: resp.get(10) || 1,
  };
}
