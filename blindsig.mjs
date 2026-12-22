// RSA blind signatures (Chaum), the credential primitive that makes a CoinJoin round unlinkable.
//
// WHY THIS EXISTS. In a round the coordinator must be convinced of two things that, taken together,
// it must NOT be able to connect:
//
//   1. "this participant registered inputs worth k denominations"      (input registration)
//   2. "this output is owed one denomination"                          (output registration)
//
// If the same identity asserted both, the coordinator would know which output belongs to which input
// and the mix would buy nothing. So (1) is paid for in blind signatures: the participant sends a
// BLINDED random nonce, the coordinator signs it without seeing it, and later — on a separate
// connection, in a separate phase — presents the UNBLINDED (nonce, signature) pair as an anonymous
// bearer credential. The coordinator can verify the credential is one it issued, and cannot tell
// WHICH issuance it came from. This is Wasabi 1.0 / ZeroLink's scheme, unchanged; the interesting
// part on Sequentia is what the transaction then looks like (see coordinator.mjs).
//
// SCHEME. Textbook RSA-FDH blind signatures:
//   client       m = FDH(nonce);  r <- random, gcd(r,n)=1;  blinded = m * r^e mod n
//   coordinator  s_blinded = blinded^d mod n                (it learns nothing: r masks m perfectly)
//   client       s = s_blinded * r^-1 mod n                 (a valid signature on m)
//   verifier     s^e == FDH(nonce) mod n
//
// One RSA keypair per (round, lane) means a credential cannot be replayed into another round or
// moved to a lane with a larger denomination — the binding is the key itself, not a field anyone
// could forge. Each nonce is single-use; the coordinator keeps the spent set for the round's life.
//
// FDH = MGF1-SHA256 truncated to (keylen - 1) bytes, so the image is uniform in [0, 2^(8(k-1))) and
// therefore always < n. A plain "hash into the low 32 bytes" would be forgeable (small-exponent /
// multiplicative attacks); full-domain hashing is what the security proof needs.
//
// THIS FILE IS ISOMORPHIC. Its only dependency is WebCrypto — SHA-256 and randomness — reached
// through the shim below, which is the single place that knows a runtime difference exists. The
// coordinator, the browser wallet and the desktop wallet run the identical code. The coordinator's
// private half (the d exponent) is never here: it uses OpenSSL through node:crypto
// (coordinator.mjs), so no hand-rolled arithmetic ever touches the secret exponent.

const enc = new TextEncoder();

// WebCrypto, wherever this runtime keeps it.
//
// Browsers have `globalThis.crypto`, and so does Node 19 and later. Node 18 does NOT when the
// entrypoint is a file — `node -e` sees the global and `node script.mjs` does not, which is a
// genuinely surprising difference and cost a live round to find. There it lives on
// `require('node:crypto').webcrypto` instead. The import below is dynamic and only ever runs on
// Node, so a browser (which never reaches it) is unaffected; these repositories have no bundler by
// design, so nothing tries to resolve it ahead of time.
let _wc = (typeof globalThis !== 'undefined' && globalThis.crypto && globalThis.crypto.subtle) ? globalThis.crypto : null;
async function webcrypto() {
  if (_wc) return _wc;
  if (typeof process !== 'undefined' && process.versions && process.versions.node) {
    const mod = await import('node:crypto');
    if (mod.webcrypto && mod.webcrypto.subtle) { _wc = mod.webcrypto; return _wc; }
  }
  throw new Error('this runtime provides no WebCrypto; a CoinJoin credential cannot be created safely without it');
}

// Randomness, from the same place. Every value here is security-critical — a nonce an adversary can
// predict is a credential they can recognise — so there is no Math.random fallback anywhere.
export async function randomBytes32() {
  const wc = await webcrypto();
  const n = new Uint8Array(32);
  wc.getRandomValues(n);
  return n;
}
export async function randomU32() {
  const wc = await webcrypto();
  const a = new Uint32Array(1);
  wc.getRandomValues(a);
  return a[0];
}

// ---- small helpers ----------------------------------------------------------
export function bytesToBig(b) {
  let x = 0n;
  for (const v of b) x = (x << 8n) | BigInt(v);
  return x;
}
export function bigToBytes(x, len) {
  const out = new Uint8Array(len);
  for (let i = len - 1; i >= 0; i--) { out[i] = Number(x & 0xffn); x >>= 8n; }
  if (x !== 0n) throw new Error('integer does not fit in ' + len + ' bytes');
  return out;
}
export const toHex = (b) => [...b].map((v) => v.toString(16).padStart(2, '0')).join('');
export function fromHex(h) {
  if (typeof h !== 'string') throw new Error('bad hex');
  const s = h.startsWith('0x') || h.startsWith('0X') ? h.slice(2) : h;
  if (s.length % 2) throw new Error('odd-length hex');
  if (!/^[0-9a-f]*$/i.test(s)) throw new Error('bad hex');
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function parsePublicKey(pub) {
  if (!pub || typeof pub.n !== 'string' || typeof pub.e !== 'string') {
    throw new Error('malformed blind public key');
  }
  if (!pub.n.length || pub.n.length % 2 || !/^[0-9a-f]+$/i.test(pub.n)) {
    throw new Error('malformed blind modulus');
  }
  if (!pub.e.length || pub.e.length % 2 || !/^[0-9a-f]+$/i.test(pub.e)) {
    throw new Error('malformed blind exponent');
  }
  const nBytes = fromHex(pub.n);
  const eBytes = fromHex(pub.e);
  if (nBytes.length < 2 || nBytes[0] === 0 || (nBytes[nBytes.length - 1] & 1) === 0) {
    throw new Error('invalid blind modulus');
  }
  if (eBytes.length < 1 || eBytes[0] === 0) {
    throw new Error('invalid blind exponent');
  }
  const n = bytesToBig(nBytes);
  const e = bytesToBig(eBytes);
  if (e < 3n || (e & 1n) === 0n || e >= n) {
    throw new Error('invalid blind exponent');
  }
  const leadBits = 32 - Math.clz32(nBytes[0]);
  const bitLength = (nBytes.length - 1) * 8 + leadBits;
  const topMask = (1 << leadBits) - 1;
  return { n, e, klen: nBytes.length, bitLength, topMask };
}

// Validate a coordinator-supplied RSA blind-signing public key against participant policy.
export function validateBlindKey(pub, { minBits = 2048, maxBits = 8192 } = {}) {
  const parsed = parsePublicKey(pub);
  if (parsed.bitLength < minBits) {
    throw new Error(`blind key modulus is ${parsed.bitLength} bits; need at least ${minBits}`);
  }
  if (parsed.bitLength > maxBits) {
    throw new Error(`blind key modulus is ${parsed.bitLength} bits; exceeds ${maxBits}`);
  }
  if (parsed.e < 65537n || (parsed.e & 1n) === 0n || parsed.e > 0xffffffffffffffffn) {
    throw new Error('blind key public exponent is out of range');
  }
  return { n: parsed.n, e: parsed.e, klen: parsed.klen, bitLength: parsed.bitLength };
}

async function sha256(bytes) {
  const wc = await webcrypto();
  return new Uint8Array(await wc.subtle.digest('SHA-256', bytes));
}

// modular exponentiation, square-and-multiply. Only ever called with the PUBLIC exponent (e, and
// e = 65537 in practice), so no secret drives the exponent path. The blinding factor r is secret but
// only enters as a base, where the multiplication sequence is fixed by e.
export function modPow(base, exp, mod) {
  let result = 1n, b = base % mod, e = exp;
  while (e > 0n) {
    if (e & 1n) result = (result * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return result;
}

// modular inverse via the extended Euclidean algorithm; throws when not invertible (which for a
// random r < n of an RSA modulus means we hit a factor — retry with a fresh r).
export function modInv(a, m) {
  let [old_r, r] = [((a % m) + m) % m, m];
  let [old_s, s] = [1n, 0n];
  while (r !== 0n) {
    const q = old_r / r;
    [old_r, r] = [r, old_r - q * r];
    [old_s, s] = [s, old_s - q * s];
  }
  if (old_r !== 1n) throw new Error('not invertible');
  return ((old_s % m) + m) % m;
}

// ---- full-domain hash -------------------------------------------------------
// MGF1-SHA256(seed) truncated to (klen-1) bytes, per PKCS#1's mask generation function. `klen` is
// the modulus length in bytes; the result is strictly below 2^(8*(klen-1)) <= n.
export async function mgf1(seed, outLen) {
  const out = new Uint8Array(outLen);
  let off = 0;
  for (let counter = 0; off < outLen; counter++) {
    const c = new Uint8Array(seed.length + 4);
    c.set(seed, 0);
    c[seed.length] = (counter >>> 24) & 0xff;
    c[seed.length + 1] = (counter >>> 16) & 0xff;
    c[seed.length + 2] = (counter >>> 8) & 0xff;
    c[seed.length + 3] = counter & 0xff;
    const h = await sha256(c);
    const take = Math.min(h.length, outLen - off);
    out.set(h.subarray(0, take), off);
    off += take;
  }
  return out;
}

// The message the signature actually covers. Domain-separated so a signature issued by a seqcj
// coordinator can never be reinterpreted as a signature over something else that happens to share a
// modulus.
export async function fdh(nonce, klen) {
  const seed = new Uint8Array(enc.encode('seqcj-credential-v1|').length + nonce.length);
  seed.set(enc.encode('seqcj-credential-v1|'), 0);
  seed.set(nonce, enc.encode('seqcj-credential-v1|').length);
  return bytesToBig(await mgf1(seed, klen - 1));
}

// ---- the client half --------------------------------------------------------
export const randomNonce = randomBytes32;

// Blind a fresh nonce under the round key. Returns what to send (`blinded`) and what to keep
// (`nonce`, `factor`) — the kept half is what turns the coordinator's answer into a credential, and
// it must never leave the client before the output-registration phase.
export async function blind(pub, nonce = null) {
  const wc = await webcrypto();
  if (!nonce) nonce = await randomBytes32();
  const { n, e, klen, topMask } = parsePublicKey(pub);
  const m = await fdh(nonce, klen);
  for (let attempt = 0; attempt < 128; attempt++) {
    const rb = new Uint8Array(klen);
    wc.getRandomValues(rb);
    rb[0] &= topMask;                      // mask only unused bits above the MSB of n
    const r = bytesToBig(rb);
    if (r < 2n || r >= n) continue;        // uniform rejection sampling over [2, n - 1]
    let rinv;
    try { rinv = modInv(r, n); } catch { continue; }
    const blinded = (m * modPow(r, e, n)) % n;
    if (blinded <= 1n) continue;
    return { nonce, factor: rinv, blinded: toHex(bigToBytes(blinded, klen)), klen };
  }
  throw new Error('could not draw a usable blinding factor');
}

// Turn the coordinator's blinded signature into the real one, and check it before trusting it — a
// coordinator that returns garbage here must be caught NOW, while the failure is still merely a
// failed registration rather than an output we cannot claim later.
export async function unblind(pub, blindedSigHex, kept) {
  const { n, e, klen } = parsePublicKey(pub);
  if (typeof blindedSigHex !== 'string' || blindedSigHex.length !== klen * 2 || !/^[0-9a-f]+$/i.test(blindedSigHex)) {
    throw new Error('coordinator returned an invalid blind signature');
  }
  const sb = bytesToBig(fromHex(blindedSigHex));
  if (sb <= 1n || sb >= n) throw new Error('coordinator returned an invalid blind signature');
  const s = (sb * kept.factor) % n;
  const m = await fdh(kept.nonce, klen);
  if (modPow(s, e, n) !== m) throw new Error('coordinator returned an invalid blind signature');
  return { nonce: toHex(kept.nonce), sig: toHex(bigToBytes(s, klen)) };
}

// ---- verification (both sides) ---------------------------------------------
export async function verify(pub, credential) {
  try {
    if (!credential || typeof credential.sig !== 'string' || typeof credential.nonce !== 'string') return false;
    if (!pub || typeof pub.n !== 'string' || pub.n.length === 0 || pub.n.length % 2) return false;
    if (credential.sig.length !== pub.n.length || !/^[0-9a-f]+$/i.test(credential.sig)) return false;
    if (credential.nonce.length !== 64 || !/^[0-9a-f]+$/i.test(credential.nonce)) return false;
    const { n, e, klen } = parsePublicKey(pub);
    const s = bytesToBig(fromHex(credential.sig));
    if (s <= 1n || s >= n) return false;
    const m = await fdh(fromHex(credential.nonce), klen);
    return modPow(s, e, n) === m;
  } catch { return false; }
}
