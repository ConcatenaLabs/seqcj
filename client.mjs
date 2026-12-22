// The participant half of the seqcj protocol.
//
// This module is deliberately WALLET-AGNOSTIC and ISOMORPHIC: it contains the round protocol and
// nothing else — no key handling, no coin selection, no transaction building. Everything that needs
// a wallet arrives as a hook. That is what lets the browser wallet and the regtest harness run the
// SAME protocol code, so a round proven end-to-end in the test is the round the wallet performs.
//
// The hooks (all may be async):
//
//   fetchJson(path, body?)        -> talk to the coordinator (GET when body is omitted)
//   selectInputs({ asset, denom, coordFee, maxCredentials })
//                                 -> { inputs: [{txid, vout, atoms, ...}], atoms }  transparent coins
//   proveOwnership(message, input)-> { pubkey, sig }   ECDSA/SHA-256, DER hex, over `message`
//   freshAddress()                -> a CONFIDENTIAL (blinded) address, unused
//   verifyAndSign(txHex, context) -> signed tx hex, or throw
//   onStatus(phase, detail)       -> progress, optional
//   sleep(ms)                     -> optional (tests make it instant)
//
// THE RULE THAT MATTERS. `verifyAndSign` is the last gate before a signature exists, and it is the
// participant's ONLY protection against a dishonest coordinator. It must check, against the wallet's
// own view and not against anything this module says, that the transaction pays the participant what
// the round promised. This module cannot check it for you: it never sees a key, a blinding factor or
// a balance. It refuses to proceed if the hook is missing rather than defaulting to "sign it".

import { blind, unblind, randomU32, fromHex, toHex, validateBlindKey } from './blindsig.mjs';

export { validateBlindKey };

const DEFAULT_SLEEP = (ms) => new Promise((r) => setTimeout(r, ms));

// Conservative default ceiling on per-denomination coordination fees: 1% (100 bps) of the lane
// denomination. Callers may pass an explicit `maxCoordFeeAtoms` (including 0n) to tighten or adjust.
export const DEFAULT_MAX_COORD_FEE_BPS = 100n;
export const DEFAULT_MIN_PARTICIPANTS = 2;

export function defaultMaxCoordFeeAtoms(denom) {
  const d = BigInt(denom);
  if (d <= 0n) throw new Error('round denomination must be positive');
  return (d * DEFAULT_MAX_COORD_FEE_BPS) / 10000n;
}

function need(hooks, name) {
  const fn = hooks[name];
  if (typeof fn !== 'function') throw new Error('coinjoin client needs a ' + name + ' hook');
  return fn;
}

// Pick the round and lane to join. `assetId` is required — a mix is per asset, and guessing one for
// the user would be picking which of their holdings to move.
export async function chooseRound(hooks, assetId) {
  const fetchJson = need(hooks, 'fetchJson');
  const { rounds } = await fetchJson('/rounds');
  const open = (rounds || []).filter((r) => r.phase === 'input');
  for (const r of open) {
    const lane = r.lanes.find((l) => l.asset === assetId);
    if (lane) return { round: r, lane };
  }
  return null;
}

function verifyPhaseLane(roundId, lane, snapshot, phaseLabel) {
  if (!snapshot || (snapshot.round_id !== undefined && snapshot.round_id !== roundId)) {
    throw new Error(`${phaseLabel} snapshot is for a different round`);
  }
  const lanes = Array.isArray(snapshot.lanes) ? snapshot.lanes : null;
  const current = lanes ? (lanes.find((l) => l.index === lane.index) ?? lanes[lane.index]) : null;
  if (!current || !current.blind_key) {
    throw new Error(`coordinator omitted lane blind_key in ${phaseLabel} phase`);
  }
  validateBlindKey(current.blind_key);
  if (current.blind_key.n !== lane.blind_key.n || current.blind_key.e !== lane.blind_key.e) {
    throw new Error(`coordinator changed blind_key between input and ${phaseLabel} phase; aborting`);
  }
  if (current.asset !== lane.asset
    || BigInt(current.denom_atoms) !== BigInt(lane.denom_atoms)
    || BigInt(current.coord_fee_atoms ?? '0') !== BigInt(lane.coord_fee_atoms ?? '0')) {
    throw new Error(`coordinator changed lane terms in ${phaseLabel} phase; aborting`);
  }
}

// One full round, from registration to broadcast. Returns { txid, denominations, change }.
export async function runRound({
  hooks,
  assetId,
  maxCredentials,
  maxCoordFeeAtoms,
  minParticipants = DEFAULT_MIN_PARTICIPANTS,
}) {
  if (!Number.isInteger(minParticipants) || minParticipants < 2) {
    throw new Error('minParticipants must be an integer >= 2');
  }
  const fetchJson = need(hooks, 'fetchJson');
  const selectInputs = need(hooks, 'selectInputs');
  const proveOwnership = need(hooks, 'proveOwnership');
  const freshAddress = need(hooks, 'freshAddress');
  const verifyAndSign = need(hooks, 'verifyAndSign');
  const status = hooks.onStatus || (() => {});
  const sleep = hooks.sleep || DEFAULT_SLEEP;

  const found = await chooseRound(hooks, assetId);
  if (!found) throw new Error('no open round is mixing that asset right now');
  const { round, lane } = found;
  validateBlindKey(lane.blind_key);

  const denom = BigInt(lane.denom_atoms);
  if (denom <= 0n) throw new Error('round denomination must be positive');
  const coordFee = BigInt(lane.coord_fee_atoms ?? '0');
  if (coordFee < 0n) throw new Error('round coordination fee cannot be negative');
  const feeCap = (maxCoordFeeAtoms !== undefined && maxCoordFeeAtoms !== null)
    ? BigInt(maxCoordFeeAtoms)
    : defaultMaxCoordFeeAtoms(denom);
  if (feeCap < 0n) throw new Error('maxCoordFeeAtoms cannot be negative');
  if (coordFee > feeCap) {
    throw new Error(`coordination fee ${coordFee} atoms exceeds maximum allowed ${feeCap} atoms`);
  }
  if (!Number.isInteger(round.max_credentials) || round.max_credentials < 1) {
    throw new Error('round max_credentials must be a positive integer');
  }
  const cap = Math.min(maxCredentials || round.max_credentials, round.max_credentials);
  status('selecting', { round: round.round_id, lane: lane.label });

  // ---- 1. coins ------------------------------------------------------------
  const sel = await selectInputs({ asset: assetId, denom, coordFee, maxCredentials: cap });
  const inputs = sel.inputs || [];
  if (!inputs.length) throw new Error('no transparent coins of that asset to mix');
  const total = inputs.reduce((s, i) => s + BigInt(i.atoms), 0n);
  const k = Number(total / (denom + coordFee)) > cap ? cap : Number(total / (denom + coordFee));
  if (k < 1) throw new Error(`need at least ${denom + coordFee} atoms to mix one denomination; have ${total}`);
  const change = total - BigInt(k) * (denom + coordFee);

  // ---- 2. blind k nonces ---------------------------------------------------
  // Kept material (nonce + blinding factor) never leaves this scope until phase two. If the tab dies
  // here the round simply fails: no coins have moved, and none can — nothing has been signed.
  const kept = [];
  for (let i = 0; i < k; i++) kept.push(await blind(lane.blind_key));

  // ---- 3. input registration (identified) ----------------------------------
  const proofs = [];
  for (const i of inputs) {
    const msg = `seqcj-ownership-v1|${round.round_id}|${i.txid}:${i.vout}`;
    const { pubkey, sig } = await proveOwnership(msg, i);
    proofs.push({ txid: i.txid, vout: i.vout, pubkey, sig });
  }
  const changeAddress = change > 0n ? await freshAddress() : undefined;
  status('registering-inputs', { inputs: inputs.length, denominations: k, change: change.toString() });
  const reg = await fetchJson('/register-input', {
    round_id: round.round_id,
    lane: lane.index,
    inputs: proofs,
    credentials: kept.map((x) => x.blinded),
    ...(changeAddress ? { change_address: changeAddress } : {}),
  });
  if (!Array.isArray(reg?.blind_sigs) || reg.blind_sigs.length !== kept.length) {
    throw new Error('coordinator returned an unexpected number of blind signatures');
  }
  const credentials = [];
  for (let i = 0; i < kept.length; i++) {
    credentials.push(await unblind(lane.blind_key, reg.blind_sigs[i], kept[i]));
  }

  // ---- 4. output registration (anonymous) ----------------------------------
  // Wait for the phase to turn over, then present the credentials. Two things are deliberate here:
  // the addresses are drawn ONLY now (so nothing about them existed during input registration), and
  // the registrations are spaced by a random delay, because submitting k outputs back to back in the
  // same instant is itself a correlation the coordinator could read. Network-level unlinkability —
  // making this connection come from somewhere else entirely — is the CLIENT's job, not this
  // module's: Seqognito gives the two phases separate Tor circuits, and the browser wallet says
  // plainly that it cannot.
  const outputRound = await waitForPhase(fetchJson, round.round_id, 'output', sleep, status);
  verifyPhaseLane(round.round_id, lane, outputRound, 'output');
  if (outputRound.participants !== undefined && outputRound.participants < minParticipants) {
    throw new Error(`round entered output phase with ${outputRound.participants} participant(s); need at least ${minParticipants}`);
  }
  const mixAddresses = [];
  for (const cred of await shuffled(credentials)) {
    const address = await freshAddress();
    mixAddresses.push(address);
    await fetchJson('/register-output', { round_id: round.round_id, credential: cred, address });
    status('registering-outputs', { registered: mixAddresses.length, of: k });
    if (mixAddresses.length < credentials.length) await sleep(200 + ((await randomU32()) % 800));
  }

  // ---- 5. verify + sign ----------------------------------------------------
  const signing = await waitForPhase(fetchJson, round.round_id, 'signing', sleep, status);
  verifyPhaseLane(round.round_id, lane, signing, 'signing');
  if (signing.participants !== undefined && signing.participants < minParticipants) {
    throw new Error(`round has only ${signing.participants} participant(s); need at least ${minParticipants}`);
  }
  if (signing.mix_outputs_registered !== undefined && signing.mix_outputs_registered < k + (minParticipants - 1)) {
    throw new Error(`round has too few mixed outputs (${signing.mix_outputs_registered}) for ${minParticipants} participants`);
  }
  verifyRoundTransaction({ txHex: signing.tx_hex, inputs, minParticipants, k, change, coordFee });
  status('verifying', { vsize: signing.vsize });
  const signed = await verifyAndSign(signing.tx_hex, {
    round: signing, lane, inputs, denom, coordFee,
    maxCoordFeeAtoms: feeCap, minParticipants, k,
    mixAddresses, changeAddress, change,
    expectedCredit: BigInt(k) * denom + change,
  });
  await fetchJson('/sign', { round_id: round.round_id, registration_id: reg.registration_id, tx_hex: signed });
  status('signed', {});

  // ---- 6. outcome ----------------------------------------------------------
  const done = await waitForPhase(fetchJson, round.round_id, 'done', sleep, status);
  return {
    txid: done.txid,
    denominations: k,
    denom_atoms: denom.toString(),
    change_atoms: change.toString(),
    mix_addresses: mixAddresses,
    change_address: changeAddress || null,
  };
}

// ---------------------------------------------------------------------------
// THE GATE.
//
// Given the outputs a wallet could unblind of the round transaction, decide whether it pays what the
// round owed. This is the single function whose failure costs real money, so it lives HERE, in the
// module both wallets vendor, rather than being written twice and drifting.
//
// It is pure: it takes what the wallet unblinded and the expectations the protocol recorded, and
// throws on any mismatch. Rules, in the order they matter:
//   1. every mix address registered must be present, for EXACTLY the denomination;
//   2. the change output, if one was registered, must be present for exactly the change;
//   3. nothing else of ours may appear — an extra output of ours is not free money, it is a sign the
//      round is not the one we agreed to (and very likely a de-anonymising marker);
//   4. the totals must agree. Belt and braces over (1)-(3), and the number a user is shown.
// ---------------------------------------------------------------------------
export function verifyRoundOutputs({ mine, mixScripts, changeScript, denom, change, asset }){
  const byScript = new Map();
  for (const o of mine){
    const s = String(o.scriptPubkey || o.script_pubkey || '').toLowerCase();
    if (byScript.has(s)) throw new Error('the round pays the same address of mine twice; refusing to sign');
    byScript.set(s, o);
  }
  let credited = 0n;
  for (const s of mixScripts){
    const o = byScript.get(String(s).toLowerCase());
    if (!o) throw new Error('one of my mixed outputs is missing from the round; refusing to sign');
    if (String(o.asset) !== String(asset)) throw new Error('a mixed output of mine is in the wrong asset; refusing to sign');
    if (BigInt(o.value) !== BigInt(denom)) {
      throw new Error(`a mixed output of mine is ${o.value} atoms, not the ${denom} the round promised; refusing to sign`);
    }
    credited += BigInt(o.value);
    byScript.delete(String(s).toLowerCase());
  }
  if (changeScript){
    const o = byScript.get(String(changeScript).toLowerCase());
    if (!o) throw new Error('my change output is missing from the round; refusing to sign');
    if (String(o.asset) !== String(asset)) throw new Error('my change is in the wrong asset; refusing to sign');
    if (BigInt(o.value) !== BigInt(change)) {
      throw new Error(`my change is ${o.value} atoms, not the ${change} I registered; refusing to sign`);
    }
    credited += BigInt(o.value);
    byScript.delete(String(changeScript).toLowerCase());
  } else if (BigInt(change) !== 0n){
    throw new Error('the round owes me change but no change address was registered; refusing to sign');
  }
  if (byScript.size) throw new Error('the round contains an output of mine I did not register; refusing to sign');
  const owed = BigInt(denom) * BigInt(mixScripts.length) + BigInt(change);
  if (credited !== owed) throw new Error(`the round credits me ${credited} atoms, not the ${owed} it owes; refusing to sign`);
  return credited;
}

// Parse an Elements raw transaction hex directly so clients can verify input membership,
// commitment confidentiality, and anonymity-set bounds without trusting coordinator metadata
// or RPC unblinding (which passes explicit outputs through unchanged).
export function inspectRoundTx(txHex) {
  if (typeof txHex !== 'string' || txHex.length < 20 || txHex.length % 2 || !/^[0-9a-f]+$/i.test(txHex)) {
    throw new Error('malformed raw transaction hex');
  }
  const b = fromHex(txHex);
  let off = 0;
  const needBytes = (n) => {
    if (off + n > b.length) throw new Error('truncated raw transaction');
  };
  const readU8 = () => { needBytes(1); return b[off++]; };
  const readU32LE = () => {
    needBytes(4);
    const v = (b[off] | (b[off + 1] << 8) | (b[off + 2] << 16) | (b[off + 3] << 24)) >>> 0;
    off += 4;
    return v;
  };
  const readVarInt = () => {
    const f = readU8();
    if (f < 0xfd) return f;
    if (f === 0xfd) {
      needBytes(2);
      const v = b[off] | (b[off + 1] << 8);
      if (v < 0xfd) throw new Error('non-canonical varint');
      off += 2;
      return v;
    }
    if (f === 0xfe) {
      const v = readU32LE();
      if (v < 0x10000) throw new Error('non-canonical varint');
      return v;
    }
    throw new Error('oversized varint');
  };
  const readVarBytes = () => {
    const len = readVarInt();
    needBytes(len);
    const slice = b.subarray(off, off + len);
    off += len;
    return slice;
  };

  const version = readU32LE();
  const flags = readU8();
  if (flags !== 0 && flags !== 1) throw new Error('unsupported Elements transaction flags');

  const vinCount = readVarInt();
  if (vinCount < 1) throw new Error('transaction has no inputs');
  const vin = [];
  for (let i = 0; i < vinCount; i++) {
    needBytes(32);
    const rev = new Uint8Array(32);
    for (let j = 0; j < 32; j++) rev[j] = b[off + 31 - j];
    off += 32;
    const rawVout = readU32LE();
    if (rawVout === 0xffffffff) throw new Error('coinbase input is not valid in a CoinJoin round');
    const hasIssuance = (rawVout & 0x80000000) !== 0;
    const isPegin = (rawVout & 0x40000000) !== 0;
    if (hasIssuance || isPegin) throw new Error('round transaction must not carry asset issuances or peg-ins');
    const vout = (rawVout & 0x3fffffff) >>> 0;
    const scriptSig = toHex(readVarBytes());
    const sequence = readU32LE();
    vin.push({ txid: toHex(rev), vout, scriptSig, sequence, witness: [] });
  }

  const voutCount = readVarInt();
  if (voutCount < 1) throw new Error('transaction has no outputs');
  const vout = [];
  for (let i = 0; i < voutCount; i++) {
    const assetPrefix = readU8();
    let confidentialAsset = false;
    if (assetPrefix === 0x01) { needBytes(32); off += 32; }
    else if (assetPrefix === 0x0a || assetPrefix === 0x0b) { needBytes(32); off += 32; confidentialAsset = true; }
    else throw new Error('malformed output asset commitment');

    const valuePrefix = readU8();
    let confidentialValue = false;
    if (valuePrefix === 0x01) { needBytes(8); off += 8; }
    else if (valuePrefix === 0x08 || valuePrefix === 0x09) { needBytes(32); off += 32; confidentialValue = true; }
    else throw new Error('malformed output value commitment');

    const noncePrefix = readU8();
    let confidentialNonce = false;
    if (noncePrefix === 0x00) { /* null nonce */ }
    else if (noncePrefix === 0x02 || noncePrefix === 0x03) { needBytes(32); off += 32; confidentialNonce = true; }
    else if (noncePrefix === 0x01) { needBytes(32); off += 32; }
    else throw new Error('malformed output nonce');

    const scriptPubKey = toHex(readVarBytes());
    const isFee = scriptPubKey === '' && !confidentialAsset && !confidentialValue && noncePrefix === 0x00;
    vout.push({
      index: i,
      scriptPubKey,
      isFee,
      confidentialAsset,
      confidentialValue,
      confidentialNonce,
      hasSurjectionProof: false,
      hasRangeProof: false,
      isConfidential: false,
    });
  }

  const locktime = readU32LE();

  if (flags === 1) {
    for (let i = 0; i < vinCount; i++) {
      const issAmt = readVarBytes();
      const infKey = readVarBytes();
      if (issAmt.length || infKey.length) throw new Error('unexpected issuance rangeproof on input');
      const nStack = readVarInt();
      const stack = [];
      for (let j = 0; j < nStack; j++) stack.push(toHex(readVarBytes()));
      const nPegin = readVarInt();
      if (nPegin !== 0) throw new Error('unexpected peg-in witness on input');
      vin[i].witness = stack;
    }
    for (let i = 0; i < voutCount; i++) {
      const surj = readVarBytes();
      const rp = readVarBytes();
      vout[i].hasSurjectionProof = surj.length > 0;
      vout[i].hasRangeProof = rp.length > 0;
    }
  }

  if (off !== b.length) throw new Error('trailing bytes in raw transaction');
  for (const o of vout) {
    o.isConfidential = !o.isFee && o.confidentialAsset && o.confidentialValue
      && o.confidentialNonce && o.hasSurjectionProof && o.hasRangeProof;
  }
  return { version, flags, locktime, vin, vout };
}

// Structural pre-signing gate over the raw Elements transaction:
//   1. every registered participant input is present, and NO other wallet UTXO appears in vin;
//   2. exactly one explicit fee output exists, and every non-fee output (including all participant
//      mix and change scripts) carries genuine Elements confidential commitments and proofs;
//   3. the assembled transaction meets the minimum participant / mix-output anonymity floor.
export function verifyRoundTransaction({
  txHex,
  inputs,
  walletOutpoints = null,
  mixScripts = null,
  changeScript = null,
  minParticipants = DEFAULT_MIN_PARTICIPANTS,
  k = null,
  change = null,
  coordFee = 0n,
}) {
  if (!Number.isInteger(minParticipants) || minParticipants < 2) {
    throw new Error('minParticipants must be an integer >= 2');
  }
  if (!Array.isArray(inputs) || inputs.length < 1) {
    throw new Error('at least one expected participant input is required');
  }
  const tx = inspectRoundTx(txHex);

  const expected = new Set();
  for (const i of inputs) {
    const txid = String(i.txid || '').toLowerCase(), vout = Number(i.vout);
    if (!/^[0-9a-f]{64}$/.test(txid) || !Number.isInteger(vout) || vout < 0) {
      throw new Error('malformed expected participant outpoint');
    }
    const key = `${txid}:${vout}`;
    if (expected.has(key)) throw new Error('duplicate expected participant input ' + key);
    expected.add(key);
  }
  const owned = new Set();
  if (walletOutpoints) {
    for (const item of walletOutpoints) {
      const key = typeof item === 'string'
        ? item.toLowerCase()
        : `${String(item.txid || '').toLowerCase()}:${Number(item.vout)}`;
      owned.add(key);
    }
  }
  const seenVin = new Set();
  let matchedInputs = 0;
  for (const v of tx.vin) {
    const key = `${v.txid}:${v.vout}`;
    if (seenVin.has(key)) throw new Error('round transaction contains duplicate input ' + key);
    seenVin.add(key);
    if (expected.has(key)) {
      matchedInputs++;
    } else if (owned.has(key)) {
      throw new Error(`round transaction spends an unregistered wallet input (${key}); refusing to sign`);
    }
  }
  if (matchedInputs !== expected.size) {
    throw new Error('round transaction is missing a registered participant input; refusing to sign');
  }

  const feeOuts = tx.vout.filter((o) => o.isFee);
  if (feeOuts.length !== 1) {
    throw new Error(`round transaction must have exactly 1 explicit fee output, found ${feeOuts.length}; refusing to sign`);
  }
  const nonFeeOuts = tx.vout.filter((o) => !o.isFee);
  for (const o of nonFeeOuts) {
    if (!o.isConfidential) {
      throw new Error(`round transaction output ${o.index} is not confidentially blinded; refusing to sign`);
    }
  }

  const normChange = changeScript ? String(changeScript).toLowerCase() : null;
  if (mixScripts) {
    const confByScript = new Map();
    for (const o of nonFeeOuts) {
      confByScript.set(o.scriptPubKey, (confByScript.get(o.scriptPubKey) || 0) + 1);
    }
    const wanted = new Set();
    for (const s of mixScripts) {
      const norm = String(s).toLowerCase();
      if (wanted.has(norm)) throw new Error('duplicate participant mix script');
      wanted.add(norm);
      const count = confByScript.get(norm) || 0;
      if (count !== 1) {
        throw new Error('a participant mix output is missing or duplicated in raw transaction; refusing to sign');
      }
    }
    if (normChange) {
      if (wanted.has(normChange)) throw new Error('change script collides with a mix script; refusing to sign');
      const count = confByScript.get(normChange) || 0;
      if (count !== 1) {
        throw new Error('participant change output is missing or duplicated in raw transaction; refusing to sign');
      }
    }
  }

  const ownMixCount = mixScripts ? mixScripts.length : (Number.isInteger(k) && k >= 1 ? k : 1);
  if (tx.vin.length < expected.size + minParticipants) {
    throw new Error(`round transaction has too few inputs (${tx.vin.length}) for ${minParticipants} participants; refusing to sign`);
  }
  // Account for non-mix confidential outputs that the coordinator always creates:
  //   +1 for the coordinator's fee-asset change output (`feeUtxo.atoms > feeAtoms` always),
  //   +1 for the lane's coordination-fee collection output whenever `coordFee > 0`,
  // plus our own change output when `changeScript` is not yet resolved (`change > 0` in `runRound`).
  const coordOverheadOutputs = 1 + (BigInt(coordFee ?? 0) > 0n ? 1 : 0);
  const unscriptedOwnChange = (!normChange && change !== null && change !== undefined && BigInt(change) > 0n) ? 1 : 0;
  const nonChangeConfidentialScripts = new Set();
  for (const o of nonFeeOuts) {
    if (normChange && o.scriptPubKey === normChange) continue;
    nonChangeConfidentialScripts.add(o.scriptPubKey);
  }
  const minNonChangeConfidentialOutputs = ownMixCount + (minParticipants - 1) + coordOverheadOutputs + unscriptedOwnChange;
  if (nonChangeConfidentialScripts.size < minNonChangeConfidentialOutputs) {
    throw new Error(
      `round transaction has only ${nonChangeConfidentialScripts.size} distinct non-change confidential output(s); `
      + `need at least ${minNonChangeConfidentialOutputs} for ${minParticipants} participants; refusing to sign`,
    );
  }

  return tx;
}

// Order is metadata. Presenting credentials in the order they were issued would tell the
// coordinator which output belongs to which registration, which is the one thing the blinding
// exists to prevent — so the shuffle uses the same cryptographic randomness as everything else.
async function shuffled(a) {
  const out = a.slice();
  for (let i = out.length - 1; i > 0; i--) {
    const j = (await randomU32()) % (i + 1);
    [out[i], out[j]] = [out[j], out[i]];
  }
  return out;
}

// Poll until the round reaches `phase`. A round that fails, or vanishes because the coordinator
// retired it, ends the wait with the coordinator's own reason rather than a timeout the user cannot
// act on.
export async function waitForPhase(fetchJson, roundId, phase, sleep, status = () => {}, timeoutMs = 600000) {
  const order = ['input', 'output', 'signing', 'broadcasting', 'done'];
  const target = order.indexOf(phase);
  const until = Date.now() + timeoutMs;
  let last = null;
  while (Date.now() < until) {
    let r;
    try { r = (await fetchJson('/round/' + roundId)).round; }
    catch (e) { throw new Error('round ' + roundId + ' is no longer available: ' + e.message); }
    if (r.phase === 'failed') throw new Error('round failed: ' + (r.error || 'no reason given'));
    if (r.phase !== last) { status('waiting', { phase: r.phase }); last = r.phase; }
    if (order.indexOf(r.phase) >= target) return r;
    await sleep(1000);
  }
  throw new Error('timed out waiting for the round to reach ' + phase);
}
