// The credential scheme is the whole privacy claim, so it is tested for both halves of what it
// promises: a credential the coordinator issued verifies, and nothing else does.
import test from 'node:test';
import assert from 'node:assert/strict';
import { newRoundKey, signBlinded } from '../rsakey.mjs';
import {
  blind, unblind, verify, validateBlindKey,
  fdh, mgf1, modPow, modInv, fromHex, toHex, bytesToBig,
} from '../blindsig.mjs';

const KEY = newRoundKey(2048);

test('a blinded nonce round-trips into a verifiable credential', async () => {
  const kept = await blind(KEY.pub);
  const blindedSig = signBlinded(KEY, kept.blinded);
  const cred = await unblind(KEY.pub, blindedSig, kept);
  assert.equal(await verify(KEY.pub, cred), true);
  assert.equal(cred.nonce, toHex(kept.nonce));
});

test('the coordinator never sees the nonce it signs', async () => {
  // The blinded message must be independent of the nonce: blinding the SAME nonce twice must produce
  // two unrelated ciphertexts, otherwise the coordinator could recognise a repeat.
  const nonce = new Uint8Array(32).fill(7);
  const a = await blind(KEY.pub, nonce);
  const b = await blind(KEY.pub, nonce);
  assert.notEqual(a.blinded, b.blinded);
  // and neither reveals the nonce
  assert.ok(!a.blinded.includes('0707070707'));
});

test('a forged signature does not verify', async () => {
  const kept = await blind(KEY.pub);
  const cred = await unblind(KEY.pub, signBlinded(KEY, kept.blinded), kept);
  // flip a byte of the signature
  const bad = { ...cred, sig: (cred.sig.slice(0, -2) + (cred.sig.endsWith('00') ? '01' : '00')) };
  assert.equal(await verify(KEY.pub, bad), false);
  // present the signature against a different nonce
  assert.equal(await verify(KEY.pub, { nonce: toHex(new Uint8Array(32).fill(9)), sig: cred.sig }), false);
  // a signature from another round's key is worthless in this one
  const other = newRoundKey(2048);
  const kept2 = await blind(other.pub);
  const cred2 = await unblind(other.pub, signBlinded(other, kept2.blinded), kept2);
  assert.equal(await verify(KEY.pub, cred2), false);
});

test('unblinding rejects a coordinator that answers with garbage', async () => {
  const kept = await blind(KEY.pub);
  const junk = 'ab'.repeat(KEY.klen);
  await assert.rejects(() => unblind(KEY.pub, junk, kept), /invalid blind signature/);
});

test('the full-domain hash fills the modulus and is deterministic', async () => {
  const nonce = new Uint8Array(32).fill(3);
  const a = await fdh(nonce, 256), b = await fdh(nonce, 256);
  assert.equal(a, b);
  // 255 bytes of MGF1 output: below 2^2040, so always below a 2048-bit modulus, and not a short hash
  // sitting in the low bytes (which is what makes textbook RSA forgeable).
  assert.ok(a < (1n << 2040n));
  assert.ok(a > (1n << 2000n), 'the image should occupy the full domain, not the low 32 bytes');
  const m = await mgf1(nonce, 70);
  assert.equal(m.length, 70);
  assert.notDeepEqual(m.slice(0, 32), m.slice(32, 64));   // MGF1 counter actually advances
});

test('arithmetic helpers agree with the reference implementation', () => {
  assert.equal(modPow(4n, 13n, 497n), 445n);              // RFC-style test vector
  assert.equal(modInv(3n, 11n), 4n);
  assert.throws(() => modInv(4n, 8n), /not invertible/);
  assert.equal(bytesToBig(fromHex('0102')), 258n);
  assert.equal(toHex(fromHex('00ff10')), '00ff10');
  assert.throws(() => fromHex('01 2'), /bad hex/);
});

test('blinding factors span the full [2, n - 1] domain without clearing the top bit', async () => {
  // Construct a 2048-bit odd modulus near 2^2048 - 1 so [2^2047, n - 1] has ~50% mass, and check
  // that recovered blinding factors r = factor^-1 mod n land on BOTH sides of 2^2047.
  const fullMod = (1n << 2048n) - 159n;
  const syntheticPub = { n: fullMod.toString(16), e: '010001' };
  const half = 1n << 2047n;
  let belowHalf = 0, atOrAboveHalf = 0;
  for (let i = 0; i < 80; i++) {
    const kept = await blind(syntheticPub);
    const r = modInv(kept.factor, fullMod);
    assert.ok(r >= 2n && r < fullMod, 'r must lie in [2, n - 1]');
    assert.equal((r * kept.factor) % fullMod, 1n);
    if (r < half) belowHalf++;
    else atOrAboveHalf++;
  }
  assert.ok(belowHalf > 10, `expected samples below 2^2047, got ${belowHalf}`);
  assert.ok(atOrAboveHalf > 10, `expected samples >= 2^2047 (no MSB truncation), got ${atOrAboveHalf}`);
});

test('validateBlindKey enforces modulus bit-length and odd RSA public exponent bounds', () => {
  const ok = validateBlindKey(KEY.pub);
  assert.equal(ok.bitLength, 2048);
  assert.equal(ok.e, 65537n);

  const small = newRoundKey(1024);
  assert.throws(() => validateBlindKey(small.pub), /1024 bits; need at least 2048/);
  // Leading zero byte padding cannot spoof a 1024-bit modulus as 2048 bits
  assert.throws(() => validateBlindKey({ n: '00'.repeat(128) + small.pub.n, e: '010001' }), /invalid blind modulus/);
  // Even modulus
  const evenN = KEY.pub.n.slice(0, -1) + '0';
  assert.throws(() => validateBlindKey({ n: evenN, e: '010001' }), /invalid blind modulus/);
  // Low or even public exponent
  assert.throws(() => validateBlindKey({ n: KEY.pub.n, e: '03' }), /public exponent is out of range/);
  assert.throws(() => validateBlindKey({ n: KEY.pub.n, e: '010002' }), /invalid blind exponent/);
  // Oversized exponent (> 64 bits)
  assert.throws(() => validateBlindKey({ n: KEY.pub.n, e: '01' + '00'.repeat(16) + '01' }), /public exponent is out of range/);
});

test('verify rejects oversized and malformed credential signatures before BigInt conversion', async () => {
  const nonceHex = 'aa'.repeat(32);
  // 2 MiB hex string: quadratic bytesToBig would stall for seconds if length were not checked first.
  const hugeSig = 'ff'.repeat(1024 * 1024);
  const t0 = performance.now();
  const ok = await verify(KEY.pub, { nonce: nonceHex, sig: hugeSig });
  const elapsedMs = performance.now() - t0;
  assert.equal(ok, false);
  assert.ok(elapsedMs < 50, `oversized sig took ${elapsedMs.toFixed(1)}ms; expected instant length rejection`);

  // Off-by-one byte lengths, 0x prefix, non-hex characters, and malformed nonces
  assert.equal(await verify(KEY.pub, { nonce: nonceHex, sig: 'ab'.repeat(KEY.klen - 1) }), false);
  assert.equal(await verify(KEY.pub, { nonce: nonceHex, sig: 'ab'.repeat(KEY.klen + 1) }), false);
  assert.equal(await verify(KEY.pub, { nonce: nonceHex, sig: '0x' + 'ab'.repeat(KEY.klen - 1) }), false);
  assert.equal(await verify(KEY.pub, { nonce: nonceHex, sig: 'zz'.repeat(KEY.klen) }), false);
  assert.equal(await verify(KEY.pub, { nonce: 'aa'.repeat(31), sig: 'ab'.repeat(KEY.klen) }), false);

  const kept = await blind(KEY.pub);
  await assert.rejects(() => unblind(KEY.pub, hugeSig, kept), /invalid blind signature/);
  await assert.rejects(() => unblind(KEY.pub, '00'.repeat(KEY.klen), kept), /invalid blind signature/);
});
