// SWARMQwallet — protocol layer and app logic.
//
// Everything that touches consensus here mirrors the Rust reference byte for
// byte: the address derivation, the signing message, and the wire encoding of a
// transaction. A signature made in this page verifies on a SWARMQuantum node,
// because both sides implement ML-DSA-44 from FIPS 204.

// Vendored rather than loaded from a CDN: a wallet should not put a third
// party in the path of its own signing code, and this way it works offline.
// Rebuild with tools/build-vendor.sh after changing versions.
import { ml_dsa44, blake3, bech32m } from './vendor/crypto.js';

const COIN = 100000000n;
const CHAIN_ID_MAINNET = 0x5351314d;
const CHAIN_ID_TESTNET = 0x53513154;
const PROB_SCALE = 1n << 30n;
const ENERGY_GATE = -18000;
// Approximate ground state of the 64-spin lattice, for the quality gauge.
const GROUND_STATE = -28916;

const te = new TextEncoder();
const S = (s) => te.encode(s);

function cat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
}
const u16le = (n) => { const b = new Uint8Array(2); new DataView(b.buffer).setUint16(0, n, true); return b; };
const u32le = (n) => { const b = new Uint8Array(4); new DataView(b.buffer).setUint32(0, n >>> 0, true); return b; };
const u64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigUint64(0, BigInt(n), true); return b; };
const i64le = (n) => { const b = new Uint8Array(8); new DataView(b.buffer).setBigInt64(0, BigInt(n), true); return b; };

export const toHex = (b) => Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
export const fromHex = (h) => Uint8Array.from((h.match(/.{1,2}/g) || []).map((x) => parseInt(x, 16)));

/** Born-rule probabilities of the state a seed defines. */
function quantumState(seed) {
  const DIM = 16;
  const xof = blake3(cat(S('SWQ-QSTATE-v1'), seed), { dkLen: DIM * 4 });
  const dv = new DataView(xof.buffer, xof.byteOffset, xof.byteLength);
  const sq = new Array(DIM);
  let total = 0n;
  for (let k = 0; k < DIM; k++) {
    const re = BigInt(dv.getInt16(k * 4, true));
    const im = BigInt(dv.getInt16(k * 4 + 2, true));
    sq[k] = re * re + im * im;
    total += sq[k];
  }
  const probs = new Array(DIM).fill(0n);
  if (total === 0n) return probs.fill(PROB_SCALE / BigInt(DIM));
  let assigned = 0n;
  let largest = 0;
  for (let k = 0; k < DIM; k++) {
    probs[k] = (sq[k] * PROB_SCALE) / total;
    assigned += probs[k];
    if (sq[k] > sq[largest]) largest = k;
  }
  probs[largest] += PROB_SCALE - assigned;
  return probs;
}

const stateCommitment = (probs) => blake3(cat(S('SWQ-QCOMMIT-v1'), ...probs.map(i64le)));

/** The sqt1 address a public key controls. */
export function addressFromPubkey(pk) {
  const seed = blake3(cat(S('SWQ-SEED-FROM-PK-v1'), pk));
  const commitment = stateCommitment(quantumState(seed));
  const full = blake3(cat(S('SWQ-ADDRESS-v1'), commitment, blake3(pk)));
  return bech32m.encode('sqt', bech32m.toWords(full.slice(0, 20)));
}

export function addressToBytes(addr) {
  const { prefix, words } = bech32m.decode(addr.trim());
  if (prefix !== 'sqt') throw new Error('That is not a sqt address.');
  const b = bech32m.fromWords(words);
  if (b.length !== 20) throw new Error('That address is the wrong length.');
  return Uint8Array.from(b);
}

export const isAddress = (a) => { try { addressToBytes(a); return true; } catch { return false; } };

function signingMessage(chainId, pubkey, toBytes, amount, fee, nonce) {
  return blake3(cat(
    S('SWQ-TXSIG-v1'), u32le(chainId), blake3(pubkey), toBytes,
    u64le(amount), u64le(fee), u64le(nonce),
  ));
}

function encodeTransfer(pubkey, toBytes, amount, fee, nonce, signature) {
  return cat(
    Uint8Array.of(1),
    u16le(pubkey.length), pubkey,
    toBytes,
    u64le(amount), u64le(fee), u64le(nonce),
    u16le(signature.length), signature,
  );
}

/** Build and sign a transfer. Returns the raw hex a node accepts. */
export function buildSignedTransfer(keys, to, amountUnits, feeUnits, nonce, testnet) {
  const toBytes = addressToBytes(to);
  const chainId = testnet ? CHAIN_ID_TESTNET : CHAIN_ID_MAINNET;
  const msg = signingMessage(chainId, keys.publicKey, toBytes, amountUnits, feeUnits, nonce);
  const sig = ml_dsa44.sign(msg, keys.secretKey);
  if (!ml_dsa44.verify(sig, msg, keys.publicKey)) {
    throw new Error('The signature failed its own check. Nothing was sent.');
  }
  return toHex(encodeTransfer(keys.publicKey, toBytes, amountUnits, feeUnits, nonce, sig));
}

export function newKeypair() {
  const seed = crypto.getRandomValues(new Uint8Array(32));
  const keys = ml_dsa44.keygen(seed);
  seed.fill(0);
  return keys;
}

/** The on-disk format swarmqwallet-cli writes, so keys move between them. */
export function serializeKey(keys) {
  return [
    'swq-key-v1',
    `address ${addressFromPubkey(keys.publicKey)}`,
    `public ${toHex(keys.publicKey)}`,
    `secret ${toHex(keys.secretKey)}`,
    '',
  ].join('\n');
}

export function parseKeyFile(text) {
  let pk = null;
  let sk = null;
  for (const line of text.split('\n')) {
    if (line.startsWith('public ')) pk = fromHex(line.slice(7).trim());
    else if (line.startsWith('secret ')) sk = fromHex(line.slice(7).trim());
  }
  if (!pk || !sk) throw new Error('That file has no key in it.');
  if (pk.length !== 1312 || sk.length !== 2560) throw new Error('That key is not ML-DSA-44.');
  return { publicKey: pk, secretKey: sk };
}

// --- talking to a node -------------------------------------------------------

export async function rpc(nodeUrl, method, params = {}) {
  const res = await fetch(nodeUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ jsonrpc: '2.0', id: 1, method, params }),
  });
  if (!res.ok) throw new Error(`The node answered ${res.status}.`);
  const body = await res.json();
  if (body.error) throw new Error(body.error.message || 'The node refused that.');
  return body.result;
}

export const formatSqt = (units) => {
  const n = BigInt(units);
  const whole = (n / COIN).toString().replace(/\B(?=(\d{3})+(?!\d))/g, ' ');
  return `${whole}.${(n % COIN).toString().padStart(8, '0')}`;
};

export function parseSqt(text) {
  const t = String(text).trim().replace(/\s/g, '');
  if (!/^\d+(\.\d{1,8})?$/.test(t)) throw new Error('Enter an amount like 12.5');
  const [w, f = ''] = t.split('.');
  return BigInt(w) * COIN + BigInt(f.padEnd(8, '0'));
}

export { COIN, ENERGY_GATE, GROUND_STATE };
