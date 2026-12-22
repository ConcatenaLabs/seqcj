// A headless participant: joins a round using a Sequentia node wallet.
//
// Two uses, both real. It is how a live coordinator is proven to work end to end against the actual
// testnet rather than a regtest, and it is what a round needs when only one human is awake — an
// anonymity set of one is not a mix, so somebody has to be the second participant.
//
// It performs exactly the same protocol as the wallets (client.mjs, unchanged), with the node wallet
// standing in for the browser's key handling: `dumpprivkey` for the ownership proof,
// `unblindrawtransaction` to check what the round pays it, `signrawtransactionwithwallet` to sign.
// The verification is not skipped because this is a script — a participant that signs without
// checking is the one failure mode that costs money.
//
//   node tools/live-participant.mjs \
//     --rpc http://user:pass@127.0.0.1:18200 --wallet alice \
//     --coordinator https://example/coinjoin --asset <hex> [--denominations 1] \
//     [--max-coord-fee-atoms <atoms>] [--min-participants 2]

import { createPrivateKey, sign as ecSign } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import {
  runRound,
  verifyRoundOutputs,
  verifyRoundTransaction,
  inspectRoundTx,
  DEFAULT_MIN_PARTICIPANTS,
} from '../client.mjs';

export function parseAtoms(val) {
  if (typeof val === 'bigint') {
    if (val < 0n) throw new Error('negative amount');
    return val;
  }
  let s;
  if (typeof val === 'number') {
    if (!Number.isFinite(val) || val < 0) throw new Error('bad amount: ' + val);
    s = val.toFixed(8);
    if (!Number.isSafeInteger(Number(s.replace('.', '')))) {
      throw new Error('numeric amount exceeds safe integer precision; pass decimal string');
    }
  } else {
    s = String(val ?? '').trim();
  }
  const m = /^(\d+)(?:\.(\d{0,8}))?$/.exec(s);
  if (!m) throw new Error('bad amount: ' + val);
  return BigInt(m[1]) * 100000000n + BigInt((m[2] || '').padEnd(8, '0') || '0');
}

// WIF -> a signing key. The ownership proof is an ECDSA signature with the coin's own key, and the
// node hands it over as base58check, so it has to be decoded rather than used as-is.
const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
export function keyFromWif(wif) {
  let x = 0n;
  for (const ch of String(wif)) { const v = B58.indexOf(ch); if (v < 0) throw new Error('bad WIF'); x = x * 58n + BigInt(v); }
  const bytes = [];
  while (x > 0n) { bytes.unshift(Number(x & 0xffn)); x >>= 8n; }
  for (const ch of String(wif)) { if (ch === '1') bytes.unshift(0); else break; }
  const d = Buffer.from(bytes);
  let key = d.subarray(1, d.length - 4);
  if (key.length === 33 && key[32] === 0x01) key = key.subarray(0, 32);
  const der = Buffer.concat([Buffer.from('302e0201010420', 'hex'), key, Buffer.from('a00706052b8104000a', 'hex')]);
  return createPrivateKey({ key: der, format: 'der', type: 'sec1' });
}

export function makeNodeRpc(rpcUrl, defaultWallet) {
  return async function rpc(method, params = [], wallet = defaultWallet) {
    const u = new URL(rpcUrl);
    const auth = 'Basic ' + Buffer.from(decodeURIComponent(u.username) + ':' + decodeURIComponent(u.password)).toString('base64');
    u.username = ''; u.password = '';
    const base = u.toString().replace(/\/$/, '') + (wallet ? '/wallet/' + encodeURIComponent(wallet) : '');
    const res = await fetch(base, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: auth },
      body: JSON.stringify({ jsonrpc: '1.0', id: 'seqcj-live', method, params }),
      signal: AbortSignal.timeout(120000),
    });
    const j = await res.json().catch(() => ({ error: { message: 'bad json (HTTP ' + res.status + ')' } }));
    if (j.error) throw new Error(`${method}: ${j.error.message || JSON.stringify(j.error)}`);
    return j.result;
  };
}

export function makeCoordinatorApi(coordinatorUrl) {
  const root = coordinatorUrl.replace(/\/$/, '');
  return async (path, body) => {
    const res = await fetch(root + path, body
      ? { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) }
      : { method: 'GET' });
    const j = await res.json().catch(() => ({ ok: false, error: 'bad json (HTTP ' + res.status + ')' }));
    if (!res.ok || j.ok === false) throw new Error(j.error || ('coordinator HTTP ' + res.status));
    return j;
  };
}

export function makeLiveParticipantHooks({
  rpc,
  fetchJson,
  onStatus = (phase, d) => console.log(new Date().toISOString(), phase, JSON.stringify(d)),
  log = console.log,
}) {
  return {
    fetchJson,
    onStatus,

    // Transparent coins only: the coordinator refuses confidential ones, because blinding the round
    // would need their blinders.
    selectInputs: async ({ asset }) => {
      const utxos = await rpc('listunspent', [1, 9999999]);
      const mine = (utxos || []).filter((u) => u.asset === asset && u.amountblinder === '0'.repeat(64));
      if (!mine.length) throw new Error('this wallet holds no transparent coins of that asset');
      return {
        inputs: mine.map((u) => ({
          txid: String(u.txid).toLowerCase(),
          vout: Number(u.vout),
          atoms: parseAtoms(u.amount),
          address: u.address,
        })),
      };
    },

    proveOwnership: async (message, input) => {
      const info = await rpc('getaddressinfo', [input.address]);
      const wif = await rpc('dumpprivkey', [input.address]);
      return { pubkey: info.pubkey, sig: ecSign('sha256', Buffer.from(message), keyFromWif(wif)).toString('hex') };
    },

    freshAddress: () => rpc('getnewaddress', ['', 'blech32']),

    // The gate, in full. Verify the raw input set (no unexpected wallet UTXOs) and raw confidential
    // commitments BEFORE unblinding or calling `signrawtransactionwithwallet` (which signs every
    // wallet-owned input in the transaction across all assets).
    verifyAndSign: async (txHex, ctx) => {
      const scriptOf = async (a) => {
        const v = await rpc('validateaddress', [a], null);
        if (!v || !v.isvalid || !v.scriptPubKey) throw new Error('invalid round output address: ' + a);
        if (!v.confidential_key && !v.confidential) {
          throw new Error('round output address is not confidential: ' + a);
        }
        return String(v.scriptPubKey).toLowerCase();
      };
      const mixScripts = [];
      for (const a of ctx.mixAddresses) mixScripts.push(await scriptOf(a));
      const changeScript = ctx.changeAddress ? await scriptOf(ctx.changeAddress) : null;

      // 1. Gather every UTXO belonging to this wallet (0-conf, confirmed, transparent, confidential,
      //    all assets, plus locked coins) so an unregistered wallet coin in `vin` fails closed.
      const allUnspent = (await rpc('listunspent', [0, 9999999, [], true])) || [];
      const lockedUnspent = (await rpc('listlockunspent').catch(() => [])) || [];
      const walletOutpoints = new Set([
        ...allUnspent.map((u) => `${String(u.txid).toLowerCase()}:${Number(u.vout)}`),
        ...lockedUnspent.map((u) => `${String(u.txid).toLowerCase()}:${Number(u.vout)}`),
      ]);

      // 2. Inspect raw wire bytes of `txHex` directly for input set, genuine Elements confidential
      //    commitments + proofs on every non-fee output, and minimum anonymity set.
      verifyRoundTransaction({
        txHex,
        inputs: ctx.inputs,
        walletOutpoints,
        mixScripts,
        changeScript,
        minParticipants: ctx.minParticipants ?? DEFAULT_MIN_PARTICIPANTS,
        k: ctx.k ?? mixScripts.length,
        change: ctx.change,
        coordFee: ctx.coordFee ?? ctx.lane?.coord_fee_atoms ?? 0n,
      });

      // 3. Decode pre-unblinded `txHex` via node RPC: verify no non-registered input resolves to a
      //    wallet-owned (`ismine`) script, and every non-fee output is committed (never explicit).
      const expectedInputs = new Set(
        ctx.inputs.map((i) => `${String(i.txid).toLowerCase()}:${Number(i.vout)}`),
      );
      const rawDec = await rpc('decoderawtransaction', [txHex], null);
      for (const vin of rawDec.vin || []) {
        const key = `${String(vin.txid).toLowerCase()}:${Number(vin.vout)}`;
        if (expectedInputs.has(key)) continue;
        if (walletOutpoints.has(key)) {
          throw new Error(`round transaction spends an unregistered wallet input (${key}); refusing to sign`);
        }
        const prev = await rpc('gettxout', [vin.txid, vin.vout, true], null);
        if (!prev) {
          throw new Error(`round transaction spends unknown or already-spent input (${key}); refusing to sign`);
        }
        const prevAddr = prev.scriptPubKey?.address || prev.scriptPubKey?.addresses?.[0];
        if (prevAddr) {
          const info = await rpc('getaddressinfo', [prevAddr]);
          if (info && info.ismine) {
            throw new Error(`round transaction spends an unregistered wallet input (${key}); refusing to sign`);
          }
        }
      }
      for (const [idx, rawOut] of (rawDec.vout || []).entries()) {
        const spkHex = String(rawOut?.scriptPubKey?.hex || '');
        const isFee = !spkHex && rawOut?.scriptPubKey?.type === 'fee';
        if (isFee) continue;
        if (rawOut.value !== undefined || rawOut.asset !== undefined
          || !rawOut.valuecommitment || !rawOut.assetcommitment) {
          throw new Error(`round transaction output ${idx} is explicit rather than confidential; refusing to sign`);
        }
      }

      // 4. Unblind with this wallet's blinding key and pass EVERY wallet-unblinded / wallet-owned
      //    output into `verifyRoundOutputs` (without pre-filtering to `wanted`, so unsolicited
      //    tagging outputs to other wallet addresses are caught and refused).
      const un = await rpc('unblindrawtransaction', [txHex]);
      const dec = await rpc('decoderawtransaction', [un.hex], null);
      if (!Array.isArray(dec?.vout) || dec.vout.length !== rawDec.vout.length) {
        throw new Error('unblinded transaction output count mismatch; refusing to sign');
      }
      const mine = [];
      for (let idx = 0; idx < dec.vout.length; idx++) {
        const rawOut = rawDec.vout[idx];
        const unOut = dec.vout[idx];
        const spkHex = String(rawOut?.scriptPubKey?.hex || '');
        if (!spkHex && rawOut?.scriptPubKey?.type === 'fee') continue;
        const unblindedByWallet = rawOut.value === undefined && unOut.value !== undefined;
        const outAddr = unOut?.scriptPubKey?.address || unOut?.scriptPubKey?.addresses?.[0]
          || rawOut?.scriptPubKey?.address || rawOut?.scriptPubKey?.addresses?.[0];
        let addrIsMine = false;
        if (outAddr) {
          const info = await rpc('getaddressinfo', [outAddr]);
          addrIsMine = Boolean(info && info.ismine);
        }
        if (addrIsMine && !unblindedByWallet) {
          throw new Error(`round transaction pays wallet output ${idx} without a valid blinding commitment; refusing to sign`);
        }
        if (unblindedByWallet || addrIsMine) {
          mine.push({
            scriptPubkey: spkHex,
            asset: unOut.asset,
            value: parseAtoms(unOut.value).toString(),
          });
        }
      }
      const credited = verifyRoundOutputs({
        mine,
        mixScripts,
        changeScript,
        denom: ctx.denom,
        change: ctx.change,
        asset: ctx.lane.asset,
      });
      if (log) log(`verified: the round credits me ${credited} atoms across ${mine.length} outputs`);

      // 5. Sign and confirm before returning that the wallet signed ONLY our registered inputs.
      const signed = await rpc('signrawtransactionwithwallet', [txHex]);
      if (!signed || !signed.hex) throw new Error('the wallet did not sign');
      const signedParsed = inspectRoundTx(signed.hex);
      let signedMine = 0;
      for (const v of signedParsed.vin) {
        const key = `${v.txid}:${v.vout}`;
        const hasSig = Boolean(v.scriptSig) || (Array.isArray(v.witness) && v.witness.length > 0);
        if (expectedInputs.has(key)) {
          if (!hasSig) throw new Error(`wallet failed to sign registered input ${key}`);
          signedMine++;
        } else if (hasSig) {
          throw new Error(`wallet signed an unregistered input (${key}); refusing to release signature`);
        }
      }
      if (signedMine !== expectedInputs.size) {
        throw new Error(`expected ${expectedInputs.size} signed input(s), got ${signedMine}`);
      }
      return signed.hex;
    },
  };
}

async function main() {
  const args = Object.fromEntries(process.argv.slice(2).reduce((acc, a, i, arr) => {
    if (a.startsWith('--')) acc.push([a.slice(2), arr[i + 1] && !arr[i + 1].startsWith('--') ? arr[i + 1] : 'true']);
    return acc;
  }, []));
  for (const need of ['rpc', 'wallet', 'coordinator', 'asset']) {
    if (!args[need]) { console.error('missing --' + need); process.exit(2); }
  }
  const rpc = makeNodeRpc(args.rpc, args.wallet);
  const fetchJson = makeCoordinatorApi(args.coordinator);
  const hooks = makeLiveParticipantHooks({ rpc, fetchJson });
  const maxCoordFeeAtoms = args['max-coord-fee-atoms'] !== undefined
    ? BigInt(args['max-coord-fee-atoms'])
    : undefined;
  const minParticipants = args['min-participants'] !== undefined
    ? Number(args['min-participants'])
    : DEFAULT_MIN_PARTICIPANTS;
  const res = await runRound({
    hooks,
    assetId: args.asset,
    maxCredentials: Number(args.denominations || 1),
    maxCoordFeeAtoms,
    minParticipants,
  });
  console.log(JSON.stringify(res, null, 2));
}

if (import.meta.url === pathToFileURL(process.argv[1] || '').href) {
  await main();
}
