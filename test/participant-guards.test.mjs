// Participant-side signing, fee-ceiling, key-pinning, and anonymity-set guards.
//
// Every test here exercises a way a malicious or broken coordinator could try to steal extra wallet
// coins, downgrade confidential outputs to explicit amounts, overcharge coordination fees, isolate
// a participant via per-client blind keys, or run a single-participant fake mix.

import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, sign as ecSign } from 'node:crypto';
import { newRoundKey, signBlinded } from '../rsakey.mjs';
import {
  runRound,
  inspectRoundTx,
  verifyRoundTransaction,
  defaultMaxCoordFeeAtoms,
} from '../client.mjs';
import { makeLiveParticipantHooks, parseAtoms } from '../tools/live-participant.mjs';

const ASSET = 'aa'.repeat(32);
const OTHER_ASSET = 'cc'.repeat(32);
const FEE_ASSET = 'bb'.repeat(32);
const DENOM = 100000000n; // 1.00000000
const KEY_2048 = newRoundKey(2048);
const KEY_2048_ALT = newRoundKey(2048);
const KEY_1024 = newRoundKey(1024);

const hash160 = (b) => createHash('ripemd160').update(createHash('sha256').update(b).digest()).digest();

function makeSecpKey() {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'secp256k1' });
  const jwk = publicKey.export({ format: 'jwk' });
  const x = Buffer.from(jwk.x, 'base64url'), y = Buffer.from(jwk.y, 'base64url');
  const pub = Buffer.concat([Buffer.of(y[31] % 2 ? 3 : 2), x]);
  return {
    pubkey: pub.toString('hex'),
    script: '0014' + hash160(pub).toString('hex'),
    sign: (msg) => ecSign('sha256', Buffer.from(msg), privateKey).toString('hex'),
  };
}

function writeVarInt(n) {
  if (n < 0xfd) return Buffer.of(n);
  if (n <= 0xffff) { const b = Buffer.alloc(3); b[0] = 0xfd; b.writeUInt16LE(n, 1); return b; }
  const b = Buffer.alloc(5); b[0] = 0xfe; b.writeUInt32LE(n, 1); return b;
}

function writeVarBytes(buf) {
  return Buffer.concat([writeVarInt(buf.length), buf]);
}

// Build a synthetic Elements raw transaction with full witness serialization (`flags = 1`) so
// raw wire checks can be tested against exact confidential vs explicit output encodings.
function buildRawElementsTx({ inputs, outputs, locktime = 0 }) {
  const ver = Buffer.alloc(4); ver.writeUInt32LE(2, 0);
  const hasWitness = inputs.some((i) => (i.witness || []).length > 0)
    || outputs.some((o) => (o.surjectionProof?.length || 0) > 0 || (o.rangeProof?.length || 0) > 0);
  const flags = Buffer.of(hasWitness ? 1 : 0);

  const vinChunks = [writeVarInt(inputs.length)];
  for (const inp of inputs) {
    const hash = Buffer.from(inp.txid, 'hex').reverse();
    const vout = Buffer.alloc(4); vout.writeUInt32LE(inp.rawVout ?? inp.vout, 0);
    const scriptSig = Buffer.from(inp.scriptSig || '', 'hex');
    const seq = Buffer.alloc(4); seq.writeUInt32LE(inp.sequence ?? 0xffffffff, 0);
    vinChunks.push(hash, vout, writeVarBytes(scriptSig), seq);
  }

  const voutChunks = [writeVarInt(outputs.length)];
  for (const out of outputs) {
    let assetBuf;
    if (out.explicitAsset) {
      assetBuf = Buffer.concat([Buffer.of(0x01), Buffer.from(out.explicitAsset, 'hex').reverse()]);
    } else {
      assetBuf = Buffer.from(out.assetCommitment || ('0a' + '11'.repeat(32)), 'hex');
    }
    let valBuf;
    if (out.explicitAtoms !== undefined) {
      valBuf = Buffer.alloc(9);
      valBuf[0] = 0x01;
      valBuf.writeBigUInt64BE(BigInt(out.explicitAtoms), 1);
    } else {
      valBuf = Buffer.from(out.valueCommitment || ('08' + '22'.repeat(32)), 'hex');
    }
    let nonceBuf;
    if (out.nullNonce) {
      nonceBuf = Buffer.of(0x00);
    } else {
      nonceBuf = Buffer.from(out.nonceCommitment || ('02' + '33'.repeat(32)), 'hex');
    }
    const spk = Buffer.from(out.scriptPubKey || '', 'hex');
    voutChunks.push(assetBuf, valBuf, nonceBuf, writeVarBytes(spk));
  }

  const lt = Buffer.alloc(4); lt.writeUInt32LE(locktime, 0);
  const parts = [ver, flags, ...vinChunks, ...voutChunks, lt];

  if (hasWitness) {
    for (const inp of inputs) {
      parts.push(Buffer.of(0), Buffer.of(0)); // empty issuance rangeproofs
      const stack = inp.witness || [];
      parts.push(writeVarInt(stack.length));
      for (const item of stack) parts.push(writeVarBytes(Buffer.from(item, 'hex')));
      parts.push(Buffer.of(0)); // empty pegin witness
    }
    for (const out of outputs) {
      const surj = out.surjectionProof ? Buffer.from(out.surjectionProof, 'hex') : Buffer.alloc(0);
      const rp = out.rangeProof ? Buffer.from(out.rangeProof, 'hex') : Buffer.alloc(0);
      parts.push(writeVarBytes(surj), writeVarBytes(rp));
    }
  }
  return Buffer.concat(parts).toString('hex');
}

const confOut = (scriptPubKey) => ({
  scriptPubKey,
  surjectionProof: 'aa'.repeat(16),
  rangeProof: 'bb'.repeat(32),
});

const feeOut = (atoms = 5000n) => ({
  explicitAsset: FEE_ASSET,
  explicitAtoms: atoms,
  nullNonce: true,
  scriptPubKey: '',
});

const SPK_MIX_1 = '0014' + '11'.repeat(20);
const SPK_CHANGE_1 = '0014' + '22'.repeat(20);
const SPK_PEER_MIX = '0014' + '33'.repeat(20);
const SPK_COORD_CHANGE = '0014' + '44'.repeat(20);
const SPK_EXTRA_MINE = '0014' + '55'.repeat(20);
const SPK_COORD_FEE = '0014' + '66'.repeat(20);

const MY_IN = { txid: '10'.repeat(32), vout: 0 };
const PEER_IN = { txid: '20'.repeat(32), vout: 1 };
const COORD_IN = { txid: '30'.repeat(32), vout: 0 };
const EXTRA_WALLET_IN = { txid: '40'.repeat(32), vout: 2 };

function validTwoPartyTxHex({ withCoordFee = false } = {}) {
  return buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [
      confOut(SPK_MIX_1),
      confOut(SPK_CHANGE_1),
      confOut(SPK_PEER_MIX),
      confOut(SPK_COORD_CHANGE),
      ...(withCoordFee ? [confOut(SPK_COORD_FEE)] : []),
      feeOut(),
    ],
  });
}

test('verifyRoundTransaction accepts a well-formed confidential multi-party round', () => {
  const parsed = verifyRoundTransaction({
    txHex: validTwoPartyTxHex(),
    inputs: [MY_IN],
    walletOutpoints: [`${MY_IN.txid}:${MY_IN.vout}`, '99'.repeat(32) + ':0'],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 2,
    k: 1,
  });
  assert.equal(parsed.vin.length, 3);
  assert.equal(parsed.vout.filter((o) => o.isConfidential).length, 4);
  assert.equal(parsed.vout.filter((o) => o.isFee).length, 1);
});

test('verifyRoundTransaction refuses an extra wallet UTXO slipped into vin', () => {
  const txHex = buildRawElementsTx({
    inputs: [MY_IN, EXTRA_WALLET_IN, PEER_IN, COORD_IN],
    outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), confOut(SPK_PEER_MIX), feeOut()],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex,
    inputs: [MY_IN],
    walletOutpoints: [`${MY_IN.txid}:${MY_IN.vout}`, `${EXTRA_WALLET_IN.txid}:${EXTRA_WALLET_IN.vout}`],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
  }), /unregistered wallet input/);
});

test('verifyRoundTransaction refuses explicit (unblinded) mix or change outputs and missing proofs', () => {
  // Explicit value on the participant's mix output
  const explicitMix = buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [
      { scriptPubKey: SPK_MIX_1, explicitAsset: ASSET, explicitAtoms: DENOM, surjectionProof: 'aa', rangeProof: 'bb' },
      confOut(SPK_CHANGE_1),
      confOut(SPK_PEER_MIX),
      feeOut(),
    ],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: explicitMix,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
  }), /not confidentially blinded/);

  // Commitments present, but rangeproof stripped
  const noRangeProof = buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [
      { scriptPubKey: SPK_MIX_1, surjectionProof: 'aa'.repeat(16), rangeProof: '' },
      confOut(SPK_CHANGE_1),
      confOut(SPK_PEER_MIX),
      feeOut(),
    ],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: noRangeProof,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
  }), /not confidentially blinded/);

  // Commitments present, but confidential ECDH nonce missing (null nonce)
  const noNonce = buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [
      { scriptPubKey: SPK_MIX_1, nullNonce: true, surjectionProof: 'aa'.repeat(16), rangeProof: 'bb'.repeat(32) },
      confOut(SPK_CHANGE_1),
      confOut(SPK_PEER_MIX),
      feeOut(),
    ],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: noNonce,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
  }), /not confidentially blinded/);
});

test('verifyRoundTransaction enforces minimum participant and distinct mix-output floors', () => {
  assert.throws(() => verifyRoundTransaction({
    txHex: validTwoPartyTxHex(),
    inputs: [MY_IN],
    minParticipants: 1,
  }), /minParticipants must be an integer >= 2/);

  // Single-participant round (only our input + coordinator fee input)
  const soloTx = buildRawElementsTx({
    inputs: [MY_IN, COORD_IN],
    outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), confOut(SPK_COORD_CHANGE), feeOut()],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: soloTx,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 2,
  }), /too few inputs/);

  // Enough inputs (e.g. coordinator stuffed a second input of its own), and includes our mix +
  // our change + coordinator's fee-change output, but has NO peer mix output (1 real participant):
  const noPeerMixOut = buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), confOut(SPK_COORD_CHANGE), feeOut()],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: noPeerMixOut,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 2,
  }), /non-change confidential output/);

  // Same when coordFee > 0 and coordinator includes BOTH its fee-change AND fee-collection outputs
  // alongside a lone participant (4 confidential outputs instead of the 5 required for 2 participants):
  const noPeerWithCoordFee = buildRawElementsTx({
    inputs: [MY_IN, PEER_IN, COORD_IN],
    outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), confOut(SPK_COORD_CHANGE), confOut(SPK_COORD_FEE), feeOut()],
  });
  assert.throws(() => verifyRoundTransaction({
    txHex: noPeerWithCoordFee,
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 2,
    coordFee: 1000n,
  }), /non-change confidential output/);

  // Adding the genuine peer mix output alongside coord change + coord fee satisfies coordFee > 0:
  assert.ok(verifyRoundTransaction({
    txHex: validTwoPartyTxHex({ withCoordFee: true }),
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 2,
    coordFee: 1000n,
  }));

  // Caller demands minParticipants: 3 on a 2-participant transaction
  assert.throws(() => verifyRoundTransaction({
    txHex: validTwoPartyTxHex(),
    inputs: [MY_IN],
    mixScripts: [SPK_MIX_1],
    changeScript: SPK_CHANGE_1,
    minParticipants: 3,
  }), /too few inputs/);
});

test('parseAtoms preserves exact integer atoms without float rounding drift', () => {
  assert.equal(parseAtoms('0.00000001'), 1n);
  assert.equal(parseAtoms('25.00000001'), 2500000001n);
  // Above IEEE-754 MAX_SAFE_INTEGER atoms (> 90,071,992.54740991 units), string parsing stays exact
  assert.equal(parseAtoms('1000000000.00000001'), 100000000000000001n);
  assert.throws(() => parseAtoms(1e9), /safe integer precision/);
  assert.throws(() => parseAtoms('-1.0'), /bad amount/);
});

test('live-participant verifyAndSign blocks extra wallet UTXOs, explicit outputs, and unsolicited outputs before signing', async () => {
  const baseCtx = () => ({
    inputs: [{ txid: MY_IN.txid, vout: MY_IN.vout, atoms: 150000000n }],
    denom: DENOM,
    change: 49900000n,
    k: 1,
    minParticipants: 2,
    lane: { asset: ASSET },
    mixAddresses: ['blech32-mix-1'],
    changeAddress: 'blech32-change-1',
  });

  function makeMockNode({
    extraUnspent = [],
    lockedUnspent = [],
    foreignIsMine = false,
    explicitMixInRaw = false,
    unsolicitedWalletOutput = false,
    unblindableWalletOutput = false,
    signExtraInput = false,
  } = {}) {
    let signCalled = false;
    const txHex = explicitMixInRaw
      ? buildRawElementsTx({
          inputs: [MY_IN, PEER_IN, COORD_IN],
          outputs: [
            { scriptPubKey: SPK_MIX_1, explicitAsset: ASSET, explicitAtoms: DENOM, surjectionProof: 'aa', rangeProof: 'bb' },
            confOut(SPK_CHANGE_1),
            confOut(SPK_PEER_MIX),
            feeOut(),
          ],
        })
      : buildRawElementsTx({
          inputs: [MY_IN, PEER_IN, COORD_IN, ...(extraUnspent.length || lockedUnspent.length ? [EXTRA_WALLET_IN] : [])],
          outputs: [
            confOut(SPK_MIX_1),
            confOut(SPK_CHANGE_1),
            confOut(SPK_PEER_MIX),
            confOut(SPK_COORD_CHANGE),
            ...(unsolicitedWalletOutput || unblindableWalletOutput ? [confOut(SPK_EXTRA_MINE)] : []),
            feeOut(),
          ],
        });
    const parsed = inspectRoundTx(txHex);

    const addrMap = {
      'blech32-mix-1': { isvalid: true, confidential_key: '02' + 'aa'.repeat(32), scriptPubKey: SPK_MIX_1 },
      'blech32-change-1': { isvalid: true, confidential_key: '02' + 'bb'.repeat(32), scriptPubKey: SPK_CHANGE_1 },
    };

    const rpc = async (method, params = []) => {
      if (method === 'validateaddress') return addrMap[params[0]] || { isvalid: false };
      if (method === 'listunspent') {
        return [
          { txid: MY_IN.txid, vout: MY_IN.vout, asset: ASSET, amount: '1.50000000', amountblinder: '0'.repeat(64) },
          ...extraUnspent,
        ];
      }
      if (method === 'listlockunspent') return lockedUnspent;
      if (method === 'decoderawtransaction') {
        const isUnblinded = params[0] === 'UNBLINDED_HEX';
        return {
          txid: 'dd'.repeat(32),
          vin: parsed.vin.map((v) => ({ txid: v.txid, vout: v.vout })),
          vout: parsed.vout.map((o) => {
            if (o.isFee) return { value: 0.00005, asset: FEE_ASSET, scriptPubKey: { hex: '', type: 'fee' } };
            if (!isUnblinded) {
              if (!o.confidentialValue) {
                return { value: 1.0, asset: ASSET, scriptPubKey: { hex: o.scriptPubKey, address: 'addr-' + o.scriptPubKey } };
              }
              return {
                valuecommitment: '08' + '22'.repeat(32),
                assetcommitment: '0a' + '11'.repeat(32),
                scriptPubKey: { hex: o.scriptPubKey, address: 'addr-' + o.scriptPubKey },
              };
            }
            if (o.scriptPubKey === SPK_MIX_1) {
              return { value: '1.00000000', asset: ASSET, scriptPubKey: { hex: o.scriptPubKey, address: 'addr-' + o.scriptPubKey } };
            }
            if (o.scriptPubKey === SPK_CHANGE_1) {
              return { value: '0.49900000', asset: ASSET, scriptPubKey: { hex: o.scriptPubKey, address: 'addr-' + o.scriptPubKey } };
            }
            if (o.scriptPubKey === SPK_EXTRA_MINE) {
              if (unblindableWalletOutput) {
                return {
                  valuecommitment: '08' + '22'.repeat(32),
                  assetcommitment: '0a' + '11'.repeat(32),
                  scriptPubKey: { hex: o.scriptPubKey, address: 'addr-mine-extra' },
                };
              }
              return { value: '0.00000005', asset: ASSET, scriptPubKey: { hex: o.scriptPubKey, address: 'addr-mine-extra' } };
            }
            return {
              valuecommitment: '08' + '22'.repeat(32),
              assetcommitment: '0a' + '11'.repeat(32),
              scriptPubKey: { hex: o.scriptPubKey, address: 'addr-peer' },
            };
          }),
        };
      }
      if (method === 'gettxout') {
        const [txid, vout] = params;
        const addr = (foreignIsMine && txid === PEER_IN.txid && vout === PEER_IN.vout) ? 'addr-hidden-mine' : 'addr-external';
        return { value: '2.00000000', asset: ASSET, scriptPubKey: { hex: '0014' + '77'.repeat(20), address: addr } };
      }
      if (method === 'getaddressinfo') {
        const a = params[0];
        const ismine = a === 'addr-hidden-mine'
          || a === 'addr-mine-extra'
          || a === 'addr-' + SPK_MIX_1
          || a === 'addr-' + SPK_CHANGE_1;
        return { ismine };
      }
      if (method === 'unblindrawtransaction') return { hex: 'UNBLINDED_HEX' };
      if (method === 'signrawtransactionwithwallet') {
        signCalled = true;
        const signedHex = buildRawElementsTx({
          inputs: parsed.vin.map((v) => ({
            txid: v.txid,
            vout: v.vout,
            witness: (v.txid === MY_IN.txid && v.vout === MY_IN.vout) || (signExtraInput && v.txid === PEER_IN.txid)
              ? ['30440220' + '11'.repeat(32) + '0220' + '22'.repeat(32) + '01', '02' + '33'.repeat(32)]
              : [],
          })),
          outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), confOut(SPK_PEER_MIX), confOut(SPK_COORD_CHANGE), feeOut()],
        });
        return { hex: signedHex };
      }
      throw new Error('unexpected rpc ' + method);
    };
    const hooks = makeLiveParticipantHooks({ rpc, fetchJson: async () => ({}), log: null });
    return { hooks, txHex, wasSigned: () => signCalled };
  }

  // 1. Valid round signs cleanly
  {
    const m = makeMockNode();
    const signedHex = await m.hooks.verifyAndSign(m.txHex, baseCtx());
    assert.equal(m.wasSigned(), true);
    assert.ok(signedHex.length > 100);
  }

  // 2. Extra wallet UTXO (different asset / confidential coin in listunspent) -> blocked before signing
  {
    const m = makeMockNode({
      extraUnspent: [{ txid: EXTRA_WALLET_IN.txid, vout: EXTRA_WALLET_IN.vout, asset: OTHER_ASSET, amount: '50.00000000', amountblinder: '99'.repeat(32) }],
    });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /unregistered wallet input/);
    assert.equal(m.wasSigned(), false);
  }

  // 3. Locked wallet UTXO in vin -> blocked before signing
  {
    const m = makeMockNode({ lockedUnspent: [{ txid: EXTRA_WALLET_IN.txid, vout: EXTRA_WALLET_IN.vout }] });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /unregistered wallet input/);
    assert.equal(m.wasSigned(), false);
  }

  // 4. Unlisted wallet-owned (`ismine`) address in vin -> blocked before signing
  {
    const m = makeMockNode({ foreignIsMine: true });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /unregistered wallet input/);
    assert.equal(m.wasSigned(), false);
  }

  // 5. Explicit (unblinded) mix output in raw txHex -> blocked before signing
  {
    const m = makeMockNode({ explicitMixInRaw: true });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /not confidentially blinded/);
    assert.equal(m.wasSigned(), false);
  }

  // 6. Unsolicited tagging output to another wallet address -> blocked before signing
  {
    const m = makeMockNode({ unsolicitedWalletOutput: true });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /output of mine I did not register/);
    assert.equal(m.wasSigned(), false);
  }

  // 7. Output paying a wallet address with an unblindable commitment -> blocked before signing
  {
    const m = makeMockNode({ unblindableWalletOutput: true });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /without a valid blinding commitment/);
    assert.equal(m.wasSigned(), false);
  }

  // 8. Defense-in-depth: wallet unexpectedly signs a second input -> signature is never released
  {
    const m = makeMockNode({ signExtraInput: true });
    await assert.rejects(() => m.hooks.verifyAndSign(m.txHex, baseCtx()), /wallet signed an unregistered input/);
  }
});

test('runRound enforces maxCoordFeeAtoms ceiling, weak-key rejection, blind_key pinning, and minParticipants', async () => {
  const w = makeSecpKey();

  function buildClientHarness({
    denomAtoms = '1000000',
    coordFeeAtoms = '1000',
    phase1Key = KEY_2048,
    phase2Key = KEY_2048,
    phase2DenomAtoms = denomAtoms,
    outputParticipants = 2,
    signingParticipants = 2,
    signingMixOutputs = 2,
    signingTxHex = validTwoPartyTxHex({ withCoordFee: true }),
  } = {}) {
    let phase = 'input';
    let selectCalled = 0;
    let registerOutputCalls = 0;
    let verifyAndSignCalls = 0;

    const laneObj = (key, dAtoms = denomAtoms) => ({
      index: 0,
      asset: ASSET,
      label: 'SBTC 0.01',
      denom_atoms: dAtoms,
      coord_fee_atoms: coordFeeAtoms,
      btc_backed: true,
      blind_key: key.pub,
    });

    const hooks = {
      sleep: async () => {},
      fetchJson: async (path, body) => {
        if (path === '/rounds') {
          return {
            ok: true,
            rounds: [{
              round_id: 'a1b2c3d4e5f60718',
              phase: 'input',
              max_credentials: 4,
              participants: 1,
              lanes: [laneObj(phase1Key)],
            }],
          };
        }
        if (path === '/register-input') {
          phase = 'output';
          return {
            ok: true,
            registration_id: 'reg1',
            blind_sigs: body.credentials.map((b) => signBlinded(phase1Key, b)),
          };
        }
        if (path === '/round/a1b2c3d4e5f60718') {
          if (phase === 'output') {
            return {
              ok: true,
              round: {
                round_id: 'a1b2c3d4e5f60718',
                phase: 'output',
                participants: outputParticipants,
                lanes: [laneObj(phase2Key, phase2DenomAtoms)],
              },
            };
          }
          if (phase === 'signing') {
            return {
              ok: true,
              round: {
                round_id: 'a1b2c3d4e5f60718',
                phase: 'signing',
                participants: signingParticipants,
                mix_outputs_registered: signingMixOutputs,
                tx_hex: signingTxHex,
                vsize: 4000,
                lanes: [laneObj(phase2Key, phase2DenomAtoms)],
              },
            };
          }
          return {
            ok: true,
            round: {
              round_id: 'a1b2c3d4e5f60718',
              phase: 'done',
              txid: 'ff'.repeat(32),
              lanes: [laneObj(phase2Key, phase2DenomAtoms)],
            },
          };
        }
        if (path === '/register-output') {
          registerOutputCalls++;
          phase = 'signing';
          return { ok: true, registered: 2, expected: 2 };
        }
        if (path === '/sign') {
          phase = 'done';
          return { ok: true };
        }
        throw new Error('unexpected path ' + path);
      },
      selectInputs: async () => {
        selectCalled++;
        return { inputs: [{ txid: MY_IN.txid, vout: MY_IN.vout, atoms: 1000000000n }] };
      },
      proveOwnership: async (msg) => ({ pubkey: w.pubkey, sig: w.sign(msg) }),
      freshAddress: async () => 'conf-addr-' + Math.random(),
      verifyAndSign: async () => {
        verifyAndSignCalls++;
        return 'signed-hex';
      },
    };
    return {
      hooks,
      stats: () => ({ selectCalled, registerOutputCalls, verifyAndSignCalls }),
    };
  }

  // 1. Default fee cap (1% of 1,000,000 = 10,000 atoms) blocks a 999,000,000-atom fee-drain round
  assert.equal(defaultMaxCoordFeeAtoms(1000000n), 10000n);
  {
    const h = buildClientHarness({ denomAtoms: '1000000', coordFeeAtoms: '999000000' });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1 }),
      /coordination fee 999000000 atoms exceeds maximum allowed 10000 atoms/);
    assert.equal(h.stats().selectCalled, 0);
  }

  // 2. Caller-configured maxCoordFeeAtoms enforces exact ceiling (including 0n)
  {
    const h = buildClientHarness({ denomAtoms: '1000000', coordFeeAtoms: '1' });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1, maxCoordFeeAtoms: 0n }),
      /exceeds maximum allowed 0 atoms/);
  }
  {
    const h = buildClientHarness({ denomAtoms: '1000000', coordFeeAtoms: '25000' });
    const res = await runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1, maxCoordFeeAtoms: 25000n });
    assert.equal(res.txid, 'ff'.repeat(32));
  }

  // 3. Weak (< 2048-bit) blind_key in /rounds is refused before selecting inputs
  {
    const h = buildClientHarness({ phase1Key: KEY_1024, phase2Key: KEY_1024 });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1 }),
      /blind key modulus is 1024 bits; need at least 2048/);
    assert.equal(h.stats().selectCalled, 0);
  }

  // 4. Phase-1 vs Phase-2 blind_key mismatch aborts BEFORE revealing any credential or output address
  {
    const h = buildClientHarness({ phase1Key: KEY_2048, phase2Key: KEY_2048_ALT });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1 }),
      /changed blind_key between input and output phase/);
    assert.equal(h.stats().registerOutputCalls, 0);
  }

  // 5. Phase-2 lane-terms tamper aborts before output registration
  {
    const h = buildClientHarness({ denomAtoms: '1000000', phase2DenomAtoms: '500000' });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1 }),
      /changed lane terms in output phase/);
    assert.equal(h.stats().registerOutputCalls, 0);
  }

  // 6. Single-participant round transaction in signing phase aborts before verifyAndSign
  {
    const soloTx = buildRawElementsTx({
      inputs: [MY_IN, COORD_IN],
      outputs: [confOut(SPK_MIX_1), confOut(SPK_CHANGE_1), feeOut()],
    });
    const h = buildClientHarness({ signingTxHex: soloTx, signingParticipants: 2, signingMixOutputs: 2 });
    await assert.rejects(() => runRound({ hooks: h.hooks, assetId: ASSET, maxCredentials: 1 }),
      /too few inputs/);
    assert.equal(h.stats().verifyAndSignCalls, 0);
  }
});
