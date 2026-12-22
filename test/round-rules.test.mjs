// The coordinator's refusals, tested without a chain. Every one of these is a rule that, if it
// silently stopped working, would still let rounds complete — which is exactly why they are tested
// rather than trusted to the end-to-end run.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as ecSign } from 'node:crypto';
import { PassThrough } from 'node:stream';
import {
  __configureForTest, makeRound, registerInput, registerOutput, buildRoundTx,
  submitSignature, finishRound, failRound, outpointInUse, isBanned,
  readBody, MAX_BODY_BYTES, MAX_SIGN_BODY_BYTES, server,
  registrationBalance, ownershipMessage, verifyOwnership, estimateVsize, networkFeeAtoms,
  fmt8, parse8, advance,
} from '../coordinator.mjs';
import { blind, unblind } from '../blindsig.mjs';

const ASSET = 'aa'.repeat(32);
const FEE_ASSET = 'bb'.repeat(32);
const hash160 = (b) => createHash('ripemd160').update(createHash('sha256').update(b).digest()).digest();

// A throwaway wallet: a key, its P2WPKH script, and the ability to prove it owns a coin.
function newWallet() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url'), y = Buffer.from(jwk.y, 'base64url');
  const pub = Buffer.concat([Buffer.of(y[31] % 2 ? 3 : 2), x]);
  return {
    privateKey,
    pubkey: pub.toString('hex'),
    pkh: hash160(pub),
    script: '0014' + hash160(pub).toString('hex'),
    prove: (msg) => ecSign('sha256', Buffer.from(msg), privateKey).toString('hex'),
  };
}

// A chain that only knows about the coins we put in it.
function mockChain(coins) {
  return async (method, params) => {
    if (method === 'gettxout') {
      const [txid, vout] = params;
      return coins[`${txid}:${vout}`] ?? null;
    }
    if (method === 'validateaddress') {
      const a = String(params[0]);
      if (a.startsWith('conf')) return { isvalid: true, confidential_key: '02' + '11'.repeat(32), scriptPubKey: '0014' + '22'.repeat(20) };
      if (a.startsWith('plain')) return { isvalid: true, confidential_key: '', scriptPubKey: '0014' + '33'.repeat(20) };
      return { isvalid: false };
    }
    if (method === 'listunspent') return [];
    throw new Error('mock chain has no ' + method);
  };
}

function setup(coins, laneOverrides = {}) {
  const cfg = {
    seq: { wallet: 'coord' }, fee_asset: FEE_ASSET, fee_rate_atoms_per_vb: 2,
    lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10', ...laneOverrides }],
    round: { min_participants: 2, max_participants: 5, max_credentials: 4, key_bits: 1024 },
  };
  const ctx = __configureForTest({ cfg, seqrpc: mockChain(coins) });
  const r = makeRound(ctx.cfg);
  ctx.rounds.set(r.id, r);
  return { r, cfg: ctx.cfg, state: ctx.state };
}

const coin = (script, value, extra = {}) => ({ value, asset: ASSET, confirmations: 3, scriptPubKey: { hex: script }, ...extra });

test('registration arithmetic is exact', () => {
  assert.equal(registrationBalance({ inputSum: 2500000000n, k: 2, denom: 1000000000n, coordFee: 1000000n }), 498000000n);
  assert.equal(registrationBalance({ inputSum: 2002000000n, k: 2, denom: 1000000000n, coordFee: 1000000n }), 0n);
  assert.throws(() => registrationBalance({ inputSum: 100n, k: 1, denom: 1000000000n, coordFee: 0n }), /denomination/);
  // atoms survive the RPC boundary as decimal strings, which is where a float would lose them
  assert.equal(fmt8(2500000001n), '25.00000001');
  assert.equal(parse8('25.00000001'), 2500000001n);
  assert.equal(parse8(fmt8(1n)), 1n);
});

test('an ownership proof binds a key, a coin and a round', () => {
  const w = newWallet();
  const utxo = { txid: 'ab'.repeat(32), vout: 1, scriptPubKey: w.script };
  const msg = ownershipMessage('round1', utxo.txid, utxo.vout);
  assert.equal(verifyOwnership('round1', utxo, w.pubkey, w.prove(msg)), true);
  // ...and refuses everything else
  assert.throws(() => verifyOwnership('round2', utxo, w.pubkey, w.prove(msg)), /does not verify/);
  assert.throws(() => verifyOwnership('round1', { ...utxo, vout: 2 }, w.pubkey, w.prove(msg)), /does not verify/);
  const other = newWallet();
  assert.throws(() => verifyOwnership('round1', utxo, other.pubkey, other.prove(msg)), /does not match the input script/);
  assert.throws(() => verifyOwnership('round1', { ...utxo, scriptPubKey: '5120' + '00'.repeat(32) }, w.pubkey, w.prove(msg)), /not P2WPKH/);
});

test('a confidential input is refused', async () => {
  const w = newWallet();
  const key = 'cd'.repeat(32) + ':0';
  // A confidential coin reports commitments, not a value: accepting it would mean asking its owner
  // to hand the coordinator the blinders for its whole history.
  const coins = { [key]: { asset: undefined, value: undefined, valuecommitment: '09'.repeat(33), confirmations: 3, scriptPubKey: { hex: w.script } } };
  const { r, cfg } = setup(coins);
  const kept = await blind(r.lanes[0].key.pub);
  await assert.rejects(() => registerInput(r, cfg, {
    inputs: [{ txid: 'cd'.repeat(32), vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, 'cd'.repeat(32), 0)) }],
    credentials: [kept.blinded],
  }), /confidential/);
});

test('a transparent output address is refused for a mix output', async () => {
  const w = newWallet();
  const txid = 'ef'.repeat(32);
  const { r, cfg } = setup({ [txid + ':0']: coin(w.script, '20.00000000') });
  const kept = [await blind(r.lanes[0].key.pub)];
  const reg = await registerInput(r, cfg, {
    inputs: [{ txid, vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, txid, 0)) }],
    credentials: kept.map((k) => k.blinded),
    change_address: 'conf-change',
  });
  const cred = await unblind(r.lanes[0].key.pub, reg.blind_sigs[0], kept[0]);
  r.phase = 'output';
  await assert.rejects(() => registerOutput(r, cfg, { credential: cred, address: 'plain-address' }), /must be confidential/);
  // the same credential against a proper blinded address is fine
  assert.equal((await registerOutput(r, cfg, { credential: cred, address: 'conf-mix-1' })).registered, 1);
  // ...but only once
  await assert.rejects(() => registerOutput(r, cfg, { credential: cred, address: 'conf-mix-2' }), /already spent/);
});

test('a credential this round did not issue is worthless', async () => {
  const w = newWallet();
  const txid = '11'.repeat(32);
  const { r, cfg } = setup({ [txid + ':0']: coin(w.script, '20.00000000') });
  const other = makeRound(cfg);                       // a different round, so a different key
  const kept = await blind(other.lanes[0].key.pub);
  const cred = await unblind(other.lanes[0].key.pub, (await import('../rsakey.mjs')).signBlinded(other.lanes[0].key, kept.blinded), kept);
  r.phase = 'output';
  await assert.rejects(() => registerOutput(r, cfg, { credential: cred, address: 'conf-mix' }), /not one this round issued/);
});

test('the same coin cannot be registered twice, and a stalled coin is excluded', async () => {
  const w = newWallet();
  const txid = '22'.repeat(32);
  const { r, cfg } = setup({ [txid + ':0']: coin(w.script, '10.01000000') });
  const body = async () => ({
    inputs: [{ txid, vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, txid, 0)) }],
    credentials: [(await blind(r.lanes[0].key.pub)).blinded],
  });
  await registerInput(r, cfg, await body());
  const again = await body();
  await assert.rejects(() => registerInput(r, cfg, again), /already registered in a round/);
});

test('a coin that stalled a previous round is excluded for a while', async () => {
  const w = newWallet();
  const txid = '55'.repeat(32);
  const coins = { [txid + ':0']: coin(w.script, '10.01000000') };
  const cfg = {
    seq: { wallet: 'coord' }, fee_asset: FEE_ASSET,
    lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10' }],
    round: { min_participants: 2, max_participants: 5, max_credentials: 4, key_bits: 1024 },
  };
  const ctx = __configureForTest({
    cfg, seqrpc: mockChain(coins),
    state: { bans: { [txid + ':0']: Date.now() + 60000 }, history: [] },
  });
  const r = makeRound(ctx.cfg); ctx.rounds.set(r.id, r);
  const reg = {
    inputs: [{ txid, vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, txid, 0)) }],
    credentials: [(await blind(r.lanes[0].key.pub)).blinded],
  };
  await assert.rejects(() => registerInput(r, ctx.cfg, reg), /temporarily excluded/);
});

test('a round with an unredeemed credential is aborted, not published', async () => {
  const w = newWallet(), w2 = newWallet();
  const t1 = '33'.repeat(32), t2 = '44'.repeat(32);
  const { r, cfg } = setup({ [t1 + ':0']: coin(w.script, '20.02000000'), [t2 + ':0']: coin(w2.script, '20.02000000') });
  for (const [txid, wal] of [[t1, w], [t2, w2]]) {
    await registerInput(r, cfg, {
      inputs: [{ txid, vout: 0, pubkey: wal.pubkey, sig: wal.prove(ownershipMessage(r.id, txid, 0)) }],
      credentials: [(await blind(r.lanes[0].key.pub)).blinded, (await blind(r.lanes[0].key.pub)).blinded],
    });
  }
  assert.equal(r.credentialsIssued, 4);
  // Nobody redeemed anything: the coordinator cannot know whose output is missing (that is the
  // blinding working), so the only safe answer is to abort — no transaction, no loss.
  r.phase = 'output'; r.deadline = 0;
  await advance(r, cfg);
  assert.equal(r.phase, 'failed');
  assert.match(r.error, /0 of 4 credentials/);
});

test('a round waits for company instead of expiring alone', async () => {
  const w = newWallet(), w2 = newWallet();
  const t1 = '66'.repeat(32), t2 = '77'.repeat(32);
  const { r, cfg } = setup({ [t1 + ':0']: coin(w.script, '10.01000000'), [t2 + ':0']: coin(w2.script, '10.01000000') });
  cfg.round.input_ms = 50;

  // Nobody has registered: the round has no deadline at all, and cannot expire.
  assert.equal(r.deadline, Infinity);
  await advance(r, cfg);
  assert.equal(r.phase, 'input');

  // One participant. Still no clock — a countdown here would mean the first to arrive always loses.
  await registerInput(r, cfg, {
    inputs: [{ txid: t1, vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, t1, 0)) }],
    credentials: [(await blind(r.lanes[0].key.pub)).blinded],
  });
  assert.equal(r.deadline, Infinity);
  await advance(r, cfg);
  assert.equal(r.phase, 'input', 'a round with one participant must keep waiting');

  // The second makes it viable, and only now does registration start closing.
  await registerInput(r, cfg, {
    inputs: [{ txid: t2, vout: 0, pubkey: w2.pubkey, sig: w2.prove(ownershipMessage(r.id, t2, 0)) }],
    credentials: [(await blind(r.lanes[0].key.pub)).blinded],
  });
  assert.ok(Number.isFinite(r.deadline), 'the clock starts when a mix becomes possible');
  await new Promise((res) => setTimeout(res, 60));
  await advance(r, cfg);
  assert.equal(r.phase, 'output');
});

test('a lone registration is eventually released rather than held for ever', async () => {
  const w = newWallet();
  const txid = '88'.repeat(32);
  const { r, cfg } = setup({ [txid + ':0']: coin(w.script, '10.01000000') });
  cfg.round.stale_ms = 10;
  await registerInput(r, cfg, {
    inputs: [{ txid, vout: 0, pubkey: w.pubkey, sig: w.prove(ownershipMessage(r.id, txid, 0)) }],
    credentials: [(await blind(r.lanes[0].key.pub)).blinded],
  });
  r.created = Date.now() - 1000;              // waited long enough
  await advance(r, cfg);
  // Waiting for company is fine; waiting for ever with someone's coins locked out of every other
  // round is not.
  assert.equal(r.phase, 'failed');
  assert.match(r.error, /no second participant/);
});

test('fee sizing tracks the cost of confidentiality', () => {
  // A blinded output is ~1.3 kvB of proofs; that is the whole reason round size is capped.
  assert.ok(estimateVsize(5, 12) > 15000);
  assert.ok(estimateVsize(5, 12) < 25000);
  const cfg = { fee_rate_atoms_per_vb: 2, network_fee_atoms: 0 };
  assert.equal(networkFeeAtoms(cfg, 5, 12), BigInt(estimateVsize(5, 12) * 2));
  assert.equal(networkFeeAtoms({ ...cfg, network_fee_atoms: 10n ** 9n }, 1, 1), 10n ** 9n);   // floor wins
});

// ---- async TOCTOU race guards -----------------------------------------------

test('concurrent registerInput calls cannot double-register one UTXO or exceed max_participants', async () => {
  const w1 = newWallet(), w2 = newWallet(), w3 = newWallet();
  const t1 = '91'.repeat(32), t2 = '92'.repeat(32), t3 = '93'.repeat(32);
  const coins = {
    [t1 + ':0']: coin(w1.script, '10.01000000'),
    [t2 + ':0']: coin(w2.script, '10.01000000'),
    [t3 + ':0']: coin(w3.script, '10.01000000'),
  };
  const baseChain = mockChain(coins);
  const slowChain = async (method, params) => {
    await new Promise((res) => setTimeout(res, 15));
    return baseChain(method, params);
  };
  const cfg = {
    seq: { wallet: 'coord' }, fee_asset: FEE_ASSET, fee_rate_atoms_per_vb: 2,
    lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10' }],
    round: { min_participants: 2, max_participants: 2, max_credentials: 4, key_bits: 1024 },
  };
  const ctx = __configureForTest({ cfg, seqrpc: slowChain });
  const r = makeRound(ctx.cfg);
  ctx.rounds.set(r.id, r);

  // Two concurrent registrations of the SAME coin (one lowercase txid, one uppercase txid):
  const b1 = (await blind(r.lanes[0].key.pub)).blinded;
  const b2 = (await blind(r.lanes[0].key.pub)).blinded;
  const sigLower = w1.prove(ownershipMessage(r.id, t1, 0));
  const sigUpper = w1.prove(ownershipMessage(r.id, t1.toUpperCase(), 0));
  const dupOutcomes = await Promise.allSettled([
    registerInput(r, ctx.cfg, { inputs: [{ txid: t1, vout: 0, pubkey: w1.pubkey, sig: sigLower }], credentials: [b1] }),
    registerInput(r, ctx.cfg, { inputs: [{ txid: t1.toUpperCase(), vout: 0, pubkey: w1.pubkey, sig: sigUpper }], credentials: [b2] }),
  ]);
  assert.equal(dupOutcomes.filter((o) => o.status === 'fulfilled').length, 1);
  const dupRej = dupOutcomes.find((o) => o.status === 'rejected');
  assert.match(dupRej.reason.message, /already registered in a round/);
  assert.equal(r.registrations.size, 1);

  // Failed registration rolls back PENDING_OUTPOINTS cleanly so the coin can register afterwards:
  const badBlind = (await blind(r.lanes[0].key.pub)).blinded;
  await assert.rejects(() => registerInput(r, ctx.cfg, {
    inputs: [{ txid: t2, vout: 0, pubkey: w2.pubkey, sig: '3006020101020101' }], // bad ECDSA sig
    credentials: [badBlind],
  }), /does not verify/);
  assert.equal(outpointInUse(t2 + ':0'), false);

  // Now race w2 and w3 for the single remaining participant slot (max_participants = 2):
  const capOutcomes = await Promise.allSettled([
    registerInput(r, ctx.cfg, {
      inputs: [{ txid: t2, vout: 0, pubkey: w2.pubkey, sig: w2.prove(ownershipMessage(r.id, t2, 0)) }],
      credentials: [(await blind(r.lanes[0].key.pub)).blinded],
    }),
    registerInput(r, ctx.cfg, {
      inputs: [{ txid: t3, vout: 0, pubkey: w3.pubkey, sig: w3.prove(ownershipMessage(r.id, t3, 0)) }],
      credentials: [(await blind(r.lanes[0].key.pub)).blinded],
    }),
  ]);
  assert.equal(capOutcomes.filter((o) => o.status === 'fulfilled').length, 1);
  assert.match(capOutcomes.find((o) => o.status === 'rejected').reason.message, /round is full/);
  assert.equal(r.registrations.size, 2);
});

test('concurrent registerOutput calls cannot double-redeem a credential or duplicate an address', async () => {
  const w1 = newWallet(), w2 = newWallet();
  const t1 = '94'.repeat(32), t2 = '95'.repeat(32);
  const coins = {
    [t1 + ':0']: coin(w1.script, '10.01000000'),
    [t2 + ':0']: coin(w2.script, '10.01000000'),
  };
  const baseChain = mockChain(coins);
  const slowChain = async (method, params) => {
    await new Promise((res) => setTimeout(res, 15));
    return baseChain(method, params);
  };
  const cfg = {
    seq: { wallet: 'coord' }, fee_asset: FEE_ASSET, fee_rate_atoms_per_vb: 2,
    lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10' }],
    round: { min_participants: 2, max_participants: 4, max_credentials: 4, key_bits: 1024 },
  };
  const ctx = __configureForTest({ cfg, seqrpc: slowChain });
  const r = makeRound(ctx.cfg);
  ctx.rounds.set(r.id, r);

  const k1 = await blind(r.lanes[0].key.pub);
  const k2 = await blind(r.lanes[0].key.pub);
  const reg1 = await registerInput(r, ctx.cfg, {
    inputs: [{ txid: t1, vout: 0, pubkey: w1.pubkey, sig: w1.prove(ownershipMessage(r.id, t1, 0)) }],
    credentials: [k1.blinded],
  });
  const reg2 = await registerInput(r, ctx.cfg, {
    inputs: [{ txid: t2, vout: 0, pubkey: w2.pubkey, sig: w2.prove(ownershipMessage(r.id, t2, 0)) }],
    credentials: [k2.blinded],
  });
  const cred1 = await unblind(r.lanes[0].key.pub, reg1.blind_sigs[0], k1);
  const cred2 = await unblind(r.lanes[0].key.pub, reg2.blind_sigs[0], k2);
  r.phase = 'output';

  // Race 3 concurrent redemptions of cred1 across distinct confidential addresses:
  const credRace = await Promise.allSettled([
    registerOutput(r, ctx.cfg, { credential: cred1, address: 'conf-a' }),
    registerOutput(r, ctx.cfg, { credential: { ...cred1, nonce: cred1.nonce.toUpperCase() }, address: 'conf-b' }),
    registerOutput(r, ctx.cfg, { credential: cred1, address: 'conf-c' }),
  ]);
  assert.equal(credRace.filter((o) => o.status === 'fulfilled').length, 1);
  assert.equal(credRace.filter((o) => o.status === 'rejected').length, 2);
  for (const rej of credRace.filter((o) => o.status === 'rejected')) {
    assert.match(rej.reason.message, /already spent/);
  }
  assert.equal(r.spentNonces.size, 1);
  assert.equal(r.outputs.filter((o) => o.kind === 'mix').length, 1);

  // Failed redemption of cred2 (reusing already-registered address) rolls back cred2's pending nonce:
  const takenAddr = r.outputs[0].address;
  await assert.rejects(() => registerOutput(r, ctx.cfg, { credential: cred2, address: takenAddr }), /already an output/);
  const ok2 = await registerOutput(r, ctx.cfg, { credential: cred2, address: 'conf-fresh' });
  assert.equal(ok2.registered, 2);
  assert.equal(r.outputs.filter((o) => o.kind === 'mix').length, 2);
});

// ---- witness signature verification & griefer banning -----------------------

const SECP_N = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141n;
const SECP_HALF_N = 0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0n;
const sha256 = (b) => createHash('sha256').update(b).digest();
const dsha256 = (b) => sha256(sha256(b));

function varInt(n) {
  if (n < 0xfd) return Buffer.of(n);
  const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b;
}
function varBytes(b) { return Buffer.concat([varInt(b.length), b]); }

function buildSigningTestTx(ins) {
  const ver = Buffer.alloc(4); ver.writeUInt32LE(2, 0);
  const flags = Buffer.of(1);
  const vinParts = [varInt(ins.length)];
  const prevouts = [], seqs = [];
  for (const i of ins) {
    const prev = Buffer.alloc(36);
    Buffer.from(i.txid, 'hex').reverse().copy(prev, 0);
    prev.writeUInt32LE(i.vout, 32);
    const seq = Buffer.alloc(4); seq.writeUInt32LE(0xffffffff, 0);
    prevouts.push(prev); seqs.push(seq);
    vinParts.push(prev, Buffer.of(0), seq);
  }
  // 2 confidential outputs + 1 explicit fee output
  const confAsset = Buffer.from('0a' + '11'.repeat(32), 'hex');
  const confVal = Buffer.from('08' + '22'.repeat(32), 'hex');
  const confNonce = Buffer.from('02' + '33'.repeat(32), 'hex');
  const spk1 = varBytes(Buffer.from('0014' + 'aa'.repeat(20), 'hex'));
  const spk2 = varBytes(Buffer.from('0014' + 'bb'.repeat(20), 'hex'));
  const feeAsset = Buffer.concat([Buffer.of(0x01), Buffer.from(FEE_ASSET, 'hex').reverse()]);
  const feeVal = Buffer.alloc(9); feeVal[0] = 0x01; feeVal.writeBigUInt64BE(5000n, 1);
  const voutsBody = Buffer.concat([
    confAsset, confVal, confNonce, spk1,
    confAsset, confVal, confNonce, spk2,
    feeAsset, feeVal, Buffer.of(0x00), Buffer.of(0x00),
  ]);
  const locktime = Buffer.alloc(4);
  const surj = varBytes(Buffer.from('cc'.repeat(8), 'hex'));
  const rp = varBytes(Buffer.from('dd'.repeat(16), 'hex'));
  const witParts = [];
  for (let i = 0; i < ins.length; i++) witParts.push(Buffer.of(0, 0, 0, 0));
  witParts.push(surj, rp, surj, rp, Buffer.of(0, 0));

  const rawBuf = Buffer.concat([ver, flags, ...vinParts, varInt(3), voutsBody, locktime, ...witParts]);

  function signInput(idx, wallet, atoms, { hashType = 0x01, highS = false } = {}) {
    const hashPrevouts = dsha256(Buffer.concat(prevouts));
    const hashSequence = dsha256(Buffer.concat(seqs));
    const hashIssuance = dsha256(Buffer.alloc(ins.length, 0));
    const hashOutputs = dsha256(voutsBody);
    const hashRangeproofs = dsha256(Buffer.concat([rp, surj, rp, surj, Buffer.of(0, 0)]));
    const scriptCode = Buffer.concat([Buffer.from('1976a914', 'hex'), wallet.pkh, Buffer.from('88ac', 'hex')]);
    const amt = Buffer.alloc(9); amt[0] = 0x01; amt.writeBigUInt64BE(BigInt(atoms), 1);
    const ht = Buffer.alloc(4); ht.writeUInt32LE(hashType, 0);
    const pre = [ver, hashPrevouts, hashSequence, hashIssuance, prevouts[idx], scriptCode, amt, seqs[idx], hashOutputs];
    if (hashType & 0x40) pre.push(hashRangeproofs);
    pre.push(locktime, ht);
    const rawDer = ecSign('sha256', sha256(Buffer.concat(pre)), wallet.privateKey);
    const rLen = rawDer[3];
    const rBig = BigInt('0x' + rawDer.subarray(4, 4 + rLen).toString('hex'));
    const sPos = 4 + rLen;
    let sBig = BigInt('0x' + rawDer.subarray(sPos + 2, sPos + 2 + rawDer[sPos + 1]).toString('hex'));
    if (!highS && sBig > SECP_HALF_N) sBig = SECP_N - sBig;
    if (highS && sBig <= SECP_HALF_N) sBig = SECP_N - sBig;
    const encInt = (x) => {
      let h = x.toString(16); if (h.length % 2) h = '0' + h;
      let b = Buffer.from(h, 'hex');
      if (b[0] & 0x80) b = Buffer.concat([Buffer.of(0), b]);
      return Buffer.concat([Buffer.of(0x02, b.length), b]);
    };
    const rb = encInt(rBig), sb = encInt(sBig);
    const der = Buffer.concat([Buffer.of(0x30, rb.length + sb.length), rb, sb, Buffer.of(hashType)]);
    return [der.toString('hex'), wallet.pubkey];
  }

  return { hex: rawBuf.toString('hex'), txid: 'ee'.repeat(32), signInput };
}

test('submitSignature rejects and bans dummy witnesses, high-S, bad sighash, and foreign witness tampering', async () => {
  const honest = newWallet(), griefer = newWallet(), coordWal = newWallet();
  const tHonest = 'a1'.repeat(32), tGriefer = 'b2'.repeat(32), tCoord = 'c3'.repeat(32);
  const atoms = 1001000000n;
  const ins = [
    { txid: tHonest, vout: 0, atoms, script: honest.script },
    { txid: tGriefer, vout: 0, atoms, script: griefer.script },
    { txid: tCoord, vout: 0, atoms: 100000n, script: coordWal.script },
  ];
  const txFixture = buildSigningTestTx(ins);

  function freshSigningRound() {
    const subMap = new Map();
    const coins = {
      [tHonest + ':0']: coin(honest.script, '10.01000000'),
      [tGriefer + ':0']: coin(griefer.script, '10.01000000'),
    };
    const cfg = {
      seq: { wallet: 'coord' }, fee_asset: FEE_ASSET, fee_rate_atoms_per_vb: 2,
      lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10' }],
      round: { min_participants: 2, max_participants: 5, max_credentials: 4, key_bits: 1024, ban_ms: 60000 },
    };
    let gettxoutThrows = false;
    const rpcMock = async (method, params) => {
      if (method === 'decoderawtransaction') {
        const entry = subMap.get(params[0]);
        if (!entry) throw new Error('unknown tx hex');
        return entry;
      }
      if (method === 'gettxout') {
        if (gettxoutThrows) throw new Error('RPC work queue depth exceeded');
        return coins[`${params[0]}:${params[1]}`] ?? null;
      }
      if (method === 'signrawtransactionwithwallet') return { hex: 'coord-signed' };
      if (method === 'combinerawtransaction') return 'combined-hex';
      if (method === 'testmempoolaccept') return [{ allowed: false, 'reject-reason': 'missing-inputs' }];
      throw new Error('unexpected rpc ' + method);
    };
    const ctx = __configureForTest({ cfg, seqrpc: rpcMock });
    const r = makeRound(ctx.cfg);
    ctx.rounds.set(r.id, r);
    r.phase = 'signing';
    r.tx = { hex: txFixture.hex, txid: txFixture.txid, vsize: 4000, inputs: ins, outputs: [] };
    r.registrations.set('reg-honest', {
      lane: 0, inputs: [{ txid: tHonest, vout: 0, atoms, asset: ASSET, script: honest.script }],
      k: 1, change: null, signed: null, signing: false,
    });
    r.registrations.set('reg-griefer', {
      lane: 0, inputs: [{ txid: tGriefer, vout: 0, atoms, asset: ASSET, script: griefer.script }],
      k: 1, change: null, signed: null, signing: false,
    });
    const putDecoded = (label, vinOverrides) => {
      subMap.set(label, {
        txid: txFixture.txid,
        vin: ins.map((inp, idx) => ({
          txid: inp.txid,
          vout: inp.vout,
          scriptSig: { hex: '' },
          txinwitness: [],
          ...(vinOverrides[idx] || {}),
        })),
      });
      return label;
    };
    return { r, cfg: ctx.cfg, state: ctx.state, coins, putDecoded, setGettxoutThrows: (v) => { gettxoutThrows = v; } };
  }

  // 1. Dummy 1-byte witness ["00"] is rejected immediately AND bans the griefer while sparing honest signer
  {
    const { r, cfg, putDecoded } = freshSigningRound();
    const honestHex = putDecoded('honest-ok', { 0: { txinwitness: txFixture.signInput(0, honest, atoms) } });
    const res1 = await submitSignature(r, cfg, { registration_id: 'reg-honest', tx_hex: honestHex });
    assert.equal(res1.signed, 1);
    assert.equal(isBanned(tHonest + ':0'), false);

    const dummyHex = putDecoded('griefer-dummy', { 1: { txinwitness: ['00'] } });
    await assert.rejects(() => submitSignature(r, cfg, { registration_id: 'reg-griefer', tx_hex: dummyHex }),
      /invalid P2WPKH witness stack/);
    assert.equal(r.registrations.get('reg-griefer').signed, null);
    assert.equal(isBanned(tGriefer + ':0'), true, 'dummy-witness submitter must be banned');
    assert.equal(isBanned(tHonest + ':0'), false, 'honest signer must not be banned');

    // When the signing deadline expires, failRound keeps honest signer unbanned and griefer banned
    r.deadline = 0;
    await advance(r, cfg);
    assert.equal(r.phase, 'failed');
    assert.equal(isBanned(tGriefer + ':0'), true);
    assert.equal(isBanned(tHonest + ':0'), false);
  }

  // 2. Valid SIGHASH_ALL | SIGHASH_RANGEPROOF (0x41) signature is accepted; wrong key signature is banned
  {
    const { r, cfg, putDecoded } = freshSigningRound();
    const rpSigHex = putDecoded('honest-rp', { 0: { txinwitness: txFixture.signInput(0, honest, atoms, { hashType: 0x41 }) } });
    assert.equal((await submitSignature(r, cfg, { registration_id: 'reg-honest', tx_hex: rpSigHex })).signed, 1);

    // Signed with wrong key (coordWal instead of griefer's key, paired with griefer's pubkey)
    const wrongSig = [txFixture.signInput(1, coordWal, atoms)[0], griefer.pubkey];
    const badSigHex = putDecoded('griefer-badsig', { 1: { txinwitness: wrongSig } });
    await assert.rejects(() => submitSignature(r, cfg, { registration_id: 'reg-griefer', tx_hex: badSigHex }),
      /failed verification/);
    assert.equal(isBanned(tGriefer + ':0'), true);
  }

  // 3. High-S malleable signature, unsupported sighash flag, non-empty scriptSig, and foreign witness tampering
  for (const [label, override, pattern] of [
    ['high-s', { 1: { txinwitness: txFixture.signInput(1, griefer, atoms, { highS: true }) } }, /high-S/],
    ['bad-hashtype', { 1: { txinwitness: txFixture.signInput(1, griefer, atoms, { hashType: 0x81 }) } }, /sighash flag/],
    ['scriptsig', { 1: { scriptSig: { hex: '00' }, txinwitness: txFixture.signInput(1, griefer, atoms) } }, /unexpected scriptSig/],
    ['foreign-wit', { 0: { txinwitness: ['00'] }, 1: { txinwitness: txFixture.signInput(1, griefer, atoms) } }, /witness data for another input/],
  ]) {
    const { r, cfg, putDecoded } = freshSigningRound();
    const txLabel = putDecoded(label, override);
    await assert.rejects(() => submitSignature(r, cfg, { registration_id: 'reg-griefer', tx_hex: txLabel }), pattern);
    assert.equal(isBanned(tGriefer + ':0'), true, `case ${label} should ban griefer`);
  }

  // 4. Post-sign double-spend causing finishRound rejection attributes and bans only the double-spender
  {
    const { r, cfg, coins, putDecoded } = freshSigningRound();
    const hHex = putDecoded('h-valid', { 0: { txinwitness: txFixture.signInput(0, honest, atoms) } });
    const gHex = putDecoded('g-valid', { 1: { txinwitness: txFixture.signInput(1, griefer, atoms) } });
    r.registrations.get('reg-honest').signed = hHex;
    r.registrations.get('reg-griefer').signed = gHex;
    delete coins[tGriefer + ':0']; // griefer double-spent its coin before broadcast
    await assert.rejects(() => finishRound(r, cfg), /assembled round was rejected/);
    failRound(r, cfg, 'missing-inputs');
    assert.equal(isBanned(tGriefer + ':0'), true);
    assert.equal(isBanned(tHonest + ':0'), false);
  }

  // 5. Transient gettxout RPC failure during finishRound error attribution must NOT ban verified signers
  {
    const { r, cfg, putDecoded, setGettxoutThrows } = freshSigningRound();
    const hHex = putDecoded('h-valid', { 0: { txinwitness: txFixture.signInput(0, honest, atoms) } });
    const gHex = putDecoded('g-valid', { 1: { txinwitness: txFixture.signInput(1, griefer, atoms) } });
    r.registrations.get('reg-honest').signed = hHex;
    r.registrations.get('reg-griefer').signed = gHex;
    setGettxoutThrows(true);
    await assert.rejects(() => finishRound(r, cfg), /assembled round was rejected/);
    failRound(r, cfg, 'rpc-timeout');
    assert.equal(isBanned(tHonest + ':0'), false, 'transient RPC error must not ban honest signer');
    assert.equal(isBanned(tGriefer + ':0'), false, 'transient RPC error must not ban verified signer');
  }

  // 6. Internal coordinator parse failure on r.tx.hex must NOT blame or ban an honest submitter
  {
    const { r, cfg, putDecoded } = freshSigningRound();
    r.tx = { hex: 'deadbeef', txid: txFixture.txid, vsize: 4000, inputs: ins, outputs: [] };
    const hHex = putDecoded('h-valid', { 0: { txinwitness: txFixture.signInput(0, honest, atoms) } });
    await assert.rejects(() => submitSignature(r, cfg, { registration_id: 'reg-honest', tx_hex: hHex }),
      /malformed raw transaction hex/);
    assert.equal(isBanned(tHonest + ':0'), false, 'internal r.tx parse error must not ban submitter');
  }
});

// ---- bounded HTTP body reading without Promise leaks ------------------------

test('readBody enforces 256 KiB default and 1 MiB /sign caps without Promise leaks', async (t) => {
  assert.equal(MAX_BODY_BYTES, 262144);
  assert.equal(MAX_SIGN_BODY_BYTES, 1048576);

  // 1. Valid JSON within cap resolves
  {
    const s = new PassThrough();
    const p = readBody(s);
    s.end(JSON.stringify({ round_id: '0011223344556677' }));
    assert.deepEqual(await p, { round_id: '0011223344556677' });
  }

  // 2. Oversized streamed body rejects immediately with 413 (no leaked unresolved Promise)
  {
    const s = new PassThrough();
    const p = readBody(s, 1024);
    s.write(Buffer.alloc(700, 0x61));
    s.write(Buffer.alloc(700, 0x61));
    await assert.rejects(() => p, (err) => err.statusCode === 413 && /exceeds 1024 bytes/.test(err.message));
  }

  // 3. Oversized Content-Length header rejects immediately before reading
  {
    const s = new PassThrough();
    s.headers = { 'content-length': String(MAX_BODY_BYTES + 1) };
    await assert.rejects(() => readBody(s), (err) => err.statusCode === 413);
  }

  // 4. Prematurely closed stream rejects instead of hanging forever
  {
    const s = new PassThrough();
    const p = readBody(s);
    s.write('{"partial":');
    s.destroy();
    await assert.rejects(() => p, /closed|aborted|premature/i);
  }

  // 5. Live HTTP server enforces 256 KiB on /register-output, accepts >300 KB (200 OK) on /sign, and rejects >1 MiB on /sign
  const wA = newWallet(), wB = newWallet();
  const inA = { txid: 'd1'.repeat(32), vout: 0, atoms: 1001000000n, script: wA.script };
  const inB = { txid: 'd2'.repeat(32), vout: 0, atoms: 1001000000n, script: wB.script };
  const txFix = buildSigningTestTx([inA, inB]);
  const paddedSubHex = 'aa'.repeat(290000); // ~580 KB signed submission hex decoded by mock RPC
  const cfgHttp = {
    seq: { wallet: 'coord' }, fee_asset: FEE_ASSET, fee_rate_atoms_per_vb: 2,
    lanes: [{ asset: ASSET, denom_atoms: '1000000000', coord_fee_atoms: '1000000', label: 'MIX 10' }],
    round: { min_participants: 2, max_participants: 5, max_credentials: 4, key_bits: 1024 },
  };
  const ctxHttp = __configureForTest({
    cfg: cfgHttp,
    seqrpc: async (method, params) => {
      if (method === 'decoderawtransaction' && params[0] === paddedSubHex) {
        return {
          txid: txFix.txid,
          vin: [
            { txid: inA.txid, vout: 0, scriptSig: { hex: '' }, txinwitness: txFix.signInput(0, wA, inA.atoms) },
            { txid: inB.txid, vout: 0, scriptSig: { hex: '' }, txinwitness: [] },
          ],
        };
      }
      throw new Error('unexpected rpc ' + method);
    },
  });
  const rHttp = makeRound(ctxHttp.cfg);
  rHttp.phase = 'signing';
  rHttp.tx = { hex: txFix.hex, txid: txFix.txid, vsize: 92000, inputs: [inA, inB], outputs: [] };
  rHttp.registrations.set('reg-a', { lane: 0, inputs: [inA], k: 1, change: null, signed: null, signing: false });
  rHttp.registrations.set('reg-b', { lane: 0, inputs: [inB], k: 1, change: null, signed: null, signing: false });
  ctxHttp.rounds.set(rHttp.id, rHttp);

  await new Promise((res) => server.listen(0, '127.0.0.1', res));
  t.after(() => { try { server.close(); } catch {} });
  const { port } = server.address();
  const base = `http://127.0.0.1:${port}`;

  const over256k = JSON.stringify({ round_id: rHttp.id, pad: 'x'.repeat(MAX_BODY_BYTES + 4096) });
  const bigRes = await fetch(base + '/register-output', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: over256k,
  });
  assert.equal(bigRes.status, 413);
  const bigJson = await bigRes.json();
  assert.equal(bigJson.ok, false);
  assert.match(bigJson.error, /exceeds 262144 bytes/);

  // Realistic ~580 KB signed confidential round payload on /sign succeeds with HTTP 200:
  const realisticLargeSign = JSON.stringify({
    round_id: rHttp.id,
    registration_id: 'reg-a',
    tx_hex: paddedSubHex,
  });
  assert.ok(Buffer.byteLength(realisticLargeSign) > 550000);
  const largeSignRes = await fetch(base + '/sign', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: realisticLargeSign,
  });
  assert.equal(largeSignRes.status, 200);
  assert.deepEqual(await largeSignRes.json(), { ok: true, signed: 1, of: 2 });

  // > 1 MiB payload on /sign IS rejected with 413:
  const over1mSign = JSON.stringify({
    round_id: rHttp.id,
    registration_id: 'reg-b',
    tx_hex: '00'.repeat(530000), // ~1.06 MB hex body
  });
  const hugeSignRes = await fetch(base + '/sign', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: over1mSign,
  });
  assert.equal(hugeSignRes.status, 413);
  assert.match((await hugeSignRes.json()).error, /exceeds 1048576 bytes/);

  // Server remains healthy immediately afterward
  const statusRes = await fetch(base + '/status');
  assert.equal(statusRes.status, 200);
  assert.equal((await statusRes.json()).ok, true);
});
