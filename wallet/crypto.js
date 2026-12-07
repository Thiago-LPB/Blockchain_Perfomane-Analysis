// Pure JavaScript Keccak-256 + Web3 Synthetic Wallet & JSON-RPC Provider
// Zero external dependencies — runs directly in any modern browser.

const KECCAK_ROUNDS = 24;
const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTC = [
  1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];
const KECCAK_PILN = [
  10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];
const MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  const s = BigInt(n);
  return ((x << s) | (x >> (64n - s))) & MASK64;
}

function keccakF1600(st) {
  const bc = new Array(5).fill(0n);
  for (let r = 0; r < KECCAK_ROUNDS; r++) {
    // Theta
    for (let i = 0; i < 5; i++) {
      bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
    }
    for (let i = 0; i < 5; i++) {
      const t = bc[(i + 4) % 5] ^ rotl64(bc[(i + 1) % 5], 1);
      for (let j = 0; j < 25; j += 5) st[j + i] ^= t;
    }
    // Rho Pi
    let t = st[1];
    for (let i = 0; i < 24; i++) {
      const j = KECCAK_PILN[i];
      bc[0] = st[j];
      st[j] = rotl64(t, KECCAK_ROTC[i]);
      t = bc[0];
    }
    // Chi
    for (let j = 0; j < 25; j += 5) {
      for (let i = 0; i < 5; i++) bc[i] = st[j + i];
      for (let i = 0; i < 5; i++) {
        st[j + i] ^= (~bc[(i + 1) % 5] & MASK64) & bc[(i + 2) % 5];
      }
    }
    // Iota
    st[0] ^= KECCAK_RC[r];
  }
}

export function keccak256Bytes(inputBytes) {
  const rate = 136; // 1088 bits for Keccak-256
  const st = new Array(25).fill(0n);

  // Pad with 0x01 ... 0x80
  const padLen = rate - (inputBytes.length % rate);
  const padded = new Uint8Array(inputBytes.length + padLen);
  padded.set(inputBytes);
  padded[inputBytes.length] ^= 0x01;
  padded[padded.length - 1] ^= 0x80;

  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < rate / 8; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[off + i * 8 + b]) << BigInt(b * 8);
      }
      st[i] ^= lane;
    }
    keccakF1600(st);
  }

  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    let lane = st[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(b * 8)) & 0xffn);
    }
  }
  return out;
}

export function bytesToHex(bytes) {
  return '0x' + Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
}

export function hexToBytes(hex) {
  const s = hex.startsWith('0x') ? hex.slice(2) : hex;
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function addressFromIndex(idx) {
  const buf = new Uint8Array(8);
  let v = BigInt(idx);
  for (let i = 7; i >= 0; i--) {
    buf[i] = Number(v & 0xffn);
    v >>= 8n;
  }
  const h = keccak256Bytes(buf);
  return bytesToHex(h.slice(12, 32));
}

export function createRandomWallet() {
  const privKey = new Uint8Array(32);
  crypto.getRandomValues(privKey);
  const pubHash = keccak256Bytes(privKey);
  const address = bytesToHex(pubHash.slice(12, 32));
  return {
    privateKey: bytesToHex(privKey),
    address,
    label: `Wallet ${address.slice(2, 6).toUpperCase()}`,
  };
}

export function importWalletFromPrivateKey(privHex) {
  const privBytes = hexToBytes(privHex.trim());
  if (privBytes.length !== 32) {
    throw new Error('Private key must be 32 bytes (64 hex chars)');
  }
  const pubHash = keccak256Bytes(privBytes);
  const address = bytesToHex(pubHash.slice(12, 32));
  return {
    privateKey: bytesToHex(privBytes),
    address,
    label: `Imported ${address.slice(2, 6).toUpperCase()}`,
  };
}

export function signTransaction(wallet, tx) {
  const encoder = new TextEncoder();
  const payload = JSON.stringify({
    from: tx.from,
    to: tx.to,
    amount: tx.amount,
    nonce: tx.nonce,
    storageSlot: tx.storageSlot ?? null,
    transientSlot: tx.transientSlot ?? null,
  });
  const msgHash = keccak256Bytes(encoder.encode(payload));
  const privBytes = hexToBytes(wallet.privateKey);
  const combined = new Uint8Array(64);
  combined.set(privBytes, 0);
  combined.set(msgHash, 32);
  const sig = keccak256Bytes(combined);
  return {
    ...tx,
    txHash: bytesToHex(msgHash),
    signature: bytesToHex(sig),
  };
}

export class Web3SyntheticProvider {
  constructor(rpcUrl = '/rpc') {
    this.rpcUrl = rpcUrl;
    this.nextId = 1;
  }

  async call(method, params = []) {
    const id = this.nextId++;
    const res = await fetch(this.rpcUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ jsonrpc: '2.0', id, method, params }),
    });
    const json = await res.json();
    if (json.error) {
      throw new Error(json.error.message || 'RPC Error');
    }
    return json.result;
  }
}
