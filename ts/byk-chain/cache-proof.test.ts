/* The rc6 13.7 cache proof against a fake signature source (2026-10-18): unchanged keys prove in one call each, new failed
 * or inadmissible transactions keep the proof and move the stored signature forward, a new admissible anchor breaks it at
 * its sequence, a missing record, an empty listing (pruned endpoint) and an unbounded key cannot be proven. */
import assert from "node:assert/strict";
import { test } from "node:test";

import type { PublicKey } from "@solana/web3.js";

import { fromHex, WITNESS_KIND, witnessKey } from "../index";
import { base58Encode } from "../index";
import { assembleNewestList, CACHE_PROOF_MAX_NEW, proveCachedSequences, type SignatureInfo, type SignatureSource, type TransactionLike } from "./cache-proof";

const STREAM = fromHex("46b69e107bc75175e86a336662311c6e198bbf0dab271c06bc5248888238f66d");
const addressOf = (s: number) => base58Encode(witnessKey(STREAM, WITNESS_KIND.DATA, BigInt(s)));
const tx = (sig: string, slot: number, err: unknown = null): SignatureInfo => ({ signature: sig, slot, err });

/** A key's history, newest first; the fake honours limit, before and until like the RPC does. */
function fakeSource(histories: Record<string, SignatureInfo[]>, retrievable = (sig: string) => sig !== "lost", inclusiveUntil = false): SignatureSource & { calls: string[] } {
  const calls: string[] = [];
  return {
    calls,
    async getSignaturesForAddress(address: PublicKey, options: { before?: string; until?: string; limit?: number }) {
      const list = histories[address.toBase58()] ?? [];
      calls.push(`list ${options.limit ?? "all"}${options.before ? " before" : ""}${options.until ? " until" : ""}`);
      let start = 0;
      if (options.before) start = list.findIndex((x) => x.signature === options.before) + 1;
      const out: SignatureInfo[] = [];
      for (let i = start; i < list.length && out.length < (options.limit ?? 1000); i++) {
        /* the RPC excludes the until signature; an endpoint that includes it must not make the proof page past it */
        if (options.until && list[i]!.signature === options.until && !inclusiveUntil) break;
        out.push(list[i]!);
        if (options.until && list[i]!.signature === options.until) break;
      }
      return out;
    },
    async getTransaction(signature: string, options: { maxSupportedTransactionVersion: number }) {
      calls.push(`tx ${signature}`);
      /* a name that carries "v1-" is a version 1 transaction: a node does not serve it to a request that names an older
       * version (JSON-RPC -32015, which the client throws) */
      if (signature.includes("v1-") && options.maxSupportedTransactionVersion < 1) throw new Error('failed to get transaction: Transaction version (1) is not supported by the requesting client. Please try the request again with the following configuration parameter: "maxSupportedTransactionVersion": 1');
      return retrievable(signature) ? ({ meta: { err: null }, transaction: { message: { staticAccountKeys: [], compiledInstructions: [] } }, signature } as unknown as TransactionLike) : null;
    },
  };
}
/** The fake judge reads the admissibility off the signature name: "anchor-..." is an admissible anchor, anything else is not. */
const judge = (t: TransactionLike) => ((t as unknown as { signature: string }).signature.startsWith("anchor-") ? ({ kind: "data" } as never) : null);

test("cache proof: unchanged keys prove in one call each and the stored list is carried as it was", async () => {
  const src = fakeSource({ [addressOf(0)]: [tx("g0", 10)], [addressOf(1)]: [tx("a1", 20), tx("old1", 15)], [addressOf(2)]: [tx("a2", 30)] });
  const seen: bigint[] = [];
  const p = await proveCachedSequences(src, STREAM, ["g0", "a1", "a2", "seed"], BigInt(3), { judge, onKey: (s) => { seen.push(s); } });
  assert.equal(p.proven, true);
  assert.deepEqual({ checked: p.checked, changed: p.changed, inadmissible: p.inadmissible, calls: p.calls }, { checked: 3, changed: 0, inadmissible: 0, calls: 3 });
  assert.deepEqual(p.newest, ["g0", "a1", "a2", "seed"]);
  assert.deepEqual(src.calls, ["list 1", "list 1", "list 1"]);
  assert.deepEqual(seen, [BigInt(0), BigInt(1), BigInt(2)]);
  assert.equal((await proveCachedSequences(src, STREAM, [], BigInt(0), { judge })).proven, true, "nothing cached: trivially proven");
});

test("cache proof: new failed and inadmissible transactions keep the proof and move the record to the newest signature", async () => {
  const src = fakeSource({ [addressOf(0)]: [tx("spam-new", 40), tx("failed-new", 35, { InstructionError: 1 }), tx("a0", 10)], [addressOf(1)]: [tx("a1", 20)] });
  const p = await proveCachedSequences(src, STREAM, ["a0", "a1", "seed"], BigInt(2), { judge });
  assert.equal(p.proven, true, p.reason ?? "");
  assert.deepEqual({ changed: p.changed, inadmissible: p.inadmissible }, { changed: 1, inadmissible: 2 });
  assert.deepEqual(p.newest, ["spam-new", "a1", "seed"]);
  assert.deepEqual(src.calls, ["list 1", "tx a0", "list 100 until", "tx spam-new", "list 1"], "the stored transaction is checked first, the failed one is never fetched, the until listing stops at the stored signature");
});

test("cache proof: an endpoint that lists the until signature itself ends the walk there, never paging into the sequence's own anchor", async () => {
  const flood = Array.from({ length: 150 }, (_, i) => tx(`spam-${i}`, 2000 - i, { err: true }));
  const src = fakeSource({ [addressOf(0)]: [...flood, tx("a0", 10), tx("anchor-original", 5)] }, () => true, true);
  const p = await proveCachedSequences(src, STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(p.proven, true, p.reason ?? "");
  assert.equal(p.inadmissible, 150);
  assert.deepEqual(p.newest, ["spam-0", "seed"]);
  assert.ok(!src.calls.includes("tx anchor-original"), "the anchor older than the stored signature was never judged");
});

test("cache proof: a version 1 transaction under a cached key is fetched and judged like any other, as the checkpoint's record and after it", async () => {
  /* key 0: a stranger's version 1 transaction arrived after the checkpoint. Key 1: the checkpoint's own record is one (the
   * newest transaction of a key is recorded whoever sent it), and another transaction followed. */
  const src = fakeSource({ [addressOf(0)]: [tx("v1-dust", 40), tx("a0", 10)], [addressOf(1)]: [tx("spam-new", 60), tx("v1-newest", 50), tx("a1", 20)] });
  const p = await proveCachedSequences(src, STREAM, ["a0", "v1-newest", "seed"], BigInt(2), { judge });
  assert.equal(p.proven, true, p.reason ?? "");
  assert.deepEqual({ changed: p.changed, inadmissible: p.inadmissible }, { changed: 2, inadmissible: 2 });
  assert.deepEqual(p.newest, ["v1-dust", "spam-new", "seed"]);
  assert.deepEqual(src.calls, ["list 1", "tx a0", "list 100 until", "tx v1-dust", "list 1", "tx v1-newest", "list 100 until", "tx spam-new"]);
  /* an anchor sent as a version 1 transaction is a new admissible anchor like any other: the proof breaks, it is not skipped */
  const rival = await proveCachedSequences(fakeSource({ [addressOf(0)]: [tx("anchor-v1-rival", 40), tx("a0", 10)] }), STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(rival.proven, false);
  assert.match(rival.reason ?? "", /new admissible anchor .*anchor-v1-rival/);
});

test("cache proof: a new admissible anchor under a cached key breaks the proof at that sequence", async () => {
  const src = fakeSource({ [addressOf(0)]: [tx("a0", 10)], [addressOf(1)]: [tx("anchor-rival", 50), tx("a1", 20)], [addressOf(2)]: [tx("a2", 30)] });
  const p = await proveCachedSequences(src, STREAM, ["a0", "a1", "a2", "seed"], BigInt(3), { judge });
  assert.equal(p.proven, false);
  assert.equal(p.sequence, "1");
  assert.match(p.reason ?? "", /new admissible anchor .*anchor-rival/);
  assert.deepEqual(p.newest, ["a0", "a1", "a2", "seed"], "the record of the broken key is not moved");
  assert.equal(p.checked, 2, "the proof stops at the broken key");
});

test("cache proof: a missing record, an empty listing and an unbounded key cannot be proven", async () => {
  const none = await proveCachedSequences(fakeSource({ [addressOf(0)]: [tx("a0", 10)] }), STREAM, ["a0", null, "seed"], BigInt(2), { judge });
  assert.equal(none.proven, false);
  assert.match(none.reason ?? "", /no newest transaction for sequence 1/);
  const pruned = await proveCachedSequences(fakeSource({ [addressOf(0)]: [] }), STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(pruned.proven, false);
  assert.match(pruned.reason ?? "", /lists no transaction .*history is missing/);
  const lost = await proveCachedSequences(fakeSource({ [addressOf(0)]: [tx("lost", 12), tx("a0", 10)] }), STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(lost.proven, false);
  assert.match(lost.reason ?? "", /transaction lost under sequence 0 is listed but not retrievable/);
  /* a partial archive that dropped the stored transaction: until is ignored by the RPC and the whole history would come back */
  const partial = await proveCachedSequences(fakeSource({ [addressOf(0)]: [tx("spam-new", 12), tx("anchor-original", 5)] }, (sig) => sig !== "a0"), STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(partial.proven, false);
  assert.match(partial.reason ?? "", /recorded for sequence 0 .* not retrievable .* archive endpoint/);
  assert.ok(!partial.newest.includes("spam-new"), "the record is not moved");
  const flood = Array.from({ length: 250 }, (_, i) => tx(`spam-${i}`, 1000 - i, { err: true }));
  const unbounded = await proveCachedSequences(fakeSource({ [addressOf(0)]: [...flood, tx("a0", 10)] }), STREAM, ["a0", "seed"], BigInt(1), { judge, maxNew: 200 });
  assert.equal(unbounded.proven, false);
  assert.match(unbounded.reason ?? "", /more than 200 new transactions/);
  const bounded = await proveCachedSequences(fakeSource({ [addressOf(0)]: [...flood, tx("a0", 10)] }), STREAM, ["a0", "seed"], BigInt(1), { judge });
  assert.equal(bounded.proven, true, "250 failed transactions sit inside the default bound");
  assert.equal(bounded.inadmissible, 250);
  assert.ok(CACHE_PROOF_MAX_NEW >= 250);
  const exact = await proveCachedSequences(fakeSource({ [addressOf(0)]: [...flood.slice(0, 200), tx("a0", 10)] }), STREAM, ["a0", "seed"], BigInt(1), { judge, maxNew: 200 });
  assert.equal(exact.proven, true, "exactly the bound is not more than the bound");
  assert.equal(exact.inadmissible, 200);
});

test("the next checkpoint's newest-signature list: the cached part then the keys read, null when anything is missing", () => {
  const read = new Map<bigint, string | null>([[BigInt(0), "r0"], [BigInt(1), "r1"], [BigInt(2), null], [BigInt(3), "r3"]]);
  assert.deepEqual(assembleNewestList([], BigInt(0), BigInt(3), read), ["r0", "r1", null, "r3"], "a full run records every key it read");
  assert.deepEqual(assembleNewestList(["c0", "c1", "c2-old"], BigInt(2), BigInt(3), read), ["c0", "c1", null, "r3"], "a resumed run keeps the cached part and re-reads its seed");
  assert.equal(assembleNewestList(null, BigInt(2), BigInt(3), read), null, "no cached list: nothing is written");
  assert.equal(assembleNewestList(["c0"], BigInt(2), BigInt(3), read), null, "a cached part shorter than the seed");
  assert.equal(assembleNewestList([], BigInt(0), BigInt(5), read), null, "a sequence in the range was not read");
  assert.deepEqual(assembleNewestList(["c0", "c1"], BigInt(1), BigInt(1), read), ["c0", "r1"], "nothing after the seed: the seed's own fresh record");
});

/* Several keys at a time (2026-12-11). The fake answers after a turn of the event loop (`slowOn` keys after several), so
 * the askers really overlap, and counts how many calls are in flight. */
function overlappingSource(histories: Record<string, SignatureInfo[]>, opts: { slowOn?: Set<string>; throwOn?: string } = {}): SignatureSource & { started: number; inFlight: number; maxInFlight: number } {
  const inner = fakeSource(histories);
  const turn = () => new Promise<void>((r) => setImmediate(r));
  const state = { started: 0, inFlight: 0, maxInFlight: 0 };
  const held = async <T>(address: string | null, run: () => Promise<T>): Promise<T> => {
    state.started++;
    state.inFlight++;
    state.maxInFlight = Math.max(state.maxInFlight, state.inFlight);
    try {
      for (let i = 0; i < (address !== null && opts.slowOn?.has(address) ? 12 : 1); i++) await turn();
      if (address !== null && address === opts.throwOn) throw new Error("the endpoint answered 502");
      return await run();
    } finally {
      state.inFlight--;
    }
  };
  return Object.assign(state, {
    getSignaturesForAddress: (address: PublicKey, options: { before?: string; until?: string; limit?: number }, commitment: "finalized") => held(address.toBase58(), () => inner.getSignaturesForAddress(address, options, commitment)),
    getTransaction: (signature: string, options: { commitment: "finalized"; maxSupportedTransactionVersion: number }) => held(null, () => inner.getTransaction(signature, options)),
  });
}

test("cache proof, several keys at a time: the verdict and the counts of one at a time, never more in flight than asked for", async () => {
  const histories: Record<string, SignatureInfo[]> = {};
  const stored: Array<string | null> = [];
  for (let s = 0; s < 40; s++) {
    histories[addressOf(s)] = [tx(`a${s}`, 10 + s)];
    stored.push(`a${s}`);
  }
  /* three keys with something new that is not an anchor: their records move, whatever order the answers come in */
  histories[addressOf(7)] = [tx("spam-7", 900), tx("a7", 17)];
  histories[addressOf(8)] = [tx("spam-8b", 902, { err: true }), tx("spam-8a", 901), tx("a8", 18)];
  histories[addressOf(31)] = [tx("spam-31", 903), tx("a31", 41)];
  const one = await proveCachedSequences(fakeSource(histories), STREAM, [...stored, "seed"], BigInt(40), { judge });
  const src = overlappingSource(histories, { slowOn: new Set([addressOf(7), addressOf(20)]) });
  const seen: bigint[] = [];
  const four = await proveCachedSequences(src, STREAM, [...stored, "seed"], BigInt(40), { judge, concurrency: 4, onKey: (s) => { seen.push(s); } });
  assert.equal(one.proven, true);
  assert.deepEqual(four, one, "the same proof, counts and moved records as the walk one key at a time");
  assert.deepEqual(four.newest.slice(6, 9), ["a6", "spam-7", "spam-8b"]);
  assert.equal(four.newest[31], "spam-31");
  assert.ok(src.maxInFlight >= 2 && src.maxInFlight <= 4, `calls in flight: ${src.maxInFlight}`);
  assert.equal(src.inFlight, 0);
  assert.deepEqual([...seen].sort((a, b) => Number(a - b)), Array.from({ length: 40 }, (_, i) => BigInt(i)), "every key once");
  assert.notDeepEqual(seen, Array.from({ length: 40 }, (_, i) => BigInt(i)), "the slow keys really ended out of order");
});

test("cache proof, several keys at a time: when two keys break the proof the lowest sequence is reported, whichever answered first", async () => {
  const histories: Record<string, SignatureInfo[]> = {};
  const stored: Array<string | null> = [];
  for (let s = 0; s < 200; s++) {
    histories[addressOf(s)] = [tx(`a${s}`, 10 + s)];
    stored.push(`a${s}`);
  }
  histories[addressOf(5)] = [tx("anchor-rival-5", 500), tx("a5", 15)];
  histories[addressOf(6)] = [tx("anchor-rival-6", 501), tx("a6", 16)];
  /* keys 2 and 9 carry something new that is no anchor: 2 is below the break and its record moves, 9 is beyond it */
  histories[addressOf(2)] = [tx("spam-2", 502), tx("a2", 12)];
  histories[addressOf(9)] = [tx("spam-9", 503), tx("a9", 19)];
  const one = await proveCachedSequences(fakeSource(histories), STREAM, [...stored, "seed"], BigInt(200), { judge });
  assert.deepEqual({ proven: one.proven, sequence: one.sequence, checked: one.checked, changed: one.changed, inadmissible: one.inadmissible, calls: one.calls }, { proven: false, sequence: "5", checked: 6, changed: 2, inadmissible: 1, calls: 12 });
  /* key 5 answers late: key 6's break is known first */
  const src = overlappingSource(histories, { slowOn: new Set([addressOf(5)]) });
  const p = await proveCachedSequences(src, STREAM, [...stored, "seed"], BigInt(200), { judge, concurrency: 4 });
  assert.deepEqual(p, one, "the answer of the walk one key after the other: counts and moved records end at the key the proof stops at");
  assert.match(p.reason ?? "", /sequence 5 has a new admissible anchor .*anchor-rival-5/);
  assert.equal(p.newest[2], "spam-2", "a record below the break moved");
  assert.equal(p.newest[5], "a5", "the record of a broken key is not moved");
  assert.equal(p.newest[6], "a6");
  assert.equal(p.newest[9], "a9", "a key beyond the break was asked, and moves nothing");
  /* a broken key takes four calls to know (the listing, the stored transaction, the new listing, the rival); the other
   * askers go on meanwhile, and stop the moment the first break is known: a few dozen calls of the two hundred keys */
  assert.ok(src.started > one.calls && src.started <= 60, `no key is handed out once one broke the proof: ${src.started} calls went out`);
  assert.equal(src.inFlight, 0, "every key in hand was asked to its end before the answer");
});

test("cache proof, several keys at a time: a break below an endpoint error is the answer, an error below a break is thrown", async () => {
  const histories: Record<string, SignatureInfo[]> = {};
  const stored: Array<string | null> = [];
  for (let s = 0; s < 60; s++) {
    histories[addressOf(s)] = [tx(`a${s}`, 10 + s)];
    stored.push(`a${s}`);
  }
  histories[addressOf(5)] = [tx("anchor-rival-5", 500), tx("a5", 15)];
  const one = await proveCachedSequences(fakeSource(histories), STREAM, [...stored, "seed"], BigInt(60), { judge });
  assert.equal(one.sequence, "5");
  /* key 7 fails on the endpoint, and its failure is known before key 5's break (key 5 answers late): the walk one by one
   * never asked key 7, so the proof answers with the break */
  const above = overlappingSource(histories, { throwOn: addressOf(7), slowOn: new Set([addressOf(5)]) });
  assert.deepEqual(await proveCachedSequences(above, STREAM, [...stored, "seed"], BigInt(60), { judge, concurrency: 4 }), one);
  assert.equal(above.inFlight, 0);
  /* key 3 fails on the endpoint: the walk one by one meets the error before the break, whichever is known first */
  for (const slowOn of [new Set([addressOf(3)]), new Set([addressOf(5)])]) {
    const below = overlappingSource(histories, { throwOn: addressOf(3), slowOn });
    await assert.rejects(proveCachedSequences(below, STREAM, [...stored, "seed"], BigInt(60), { judge, concurrency: 4 }), /the endpoint answered 502/);
    assert.equal(below.inFlight, 0);
  }
  /* two keys fail: the error of the lowest one is the one thrown */
  const two: SignatureSource = {
    getSignaturesForAddress: async (address: PublicKey) => {
      await new Promise<void>((r) => setImmediate(r));
      if (address.toBase58() === addressOf(1)) {
        for (let i = 0; i < 10; i++) await new Promise<void>((r) => setImmediate(r));
        throw new Error("key 1 failed");
      }
      if (address.toBase58() === addressOf(2)) throw new Error("key 2 failed");
      return histories[address.toBase58()] ?? [];
    },
    getTransaction: async () => null,
  };
  await assert.rejects(proveCachedSequences(two, STREAM, [...stored, "seed"], BigInt(60), { judge, concurrency: 4 }), /key 1 failed/);
});

test("cache proof, several keys at a time: an endpoint error is thrown once every call in flight has ended, and no further key is asked", async () => {
  const histories: Record<string, SignatureInfo[]> = {};
  const stored: Array<string | null> = [];
  for (let s = 0; s < 200; s++) {
    histories[addressOf(s)] = [tx(`a${s}`, 10 + s)];
    stored.push(`a${s}`);
  }
  const src = overlappingSource(histories, { throwOn: addressOf(9), slowOn: new Set([addressOf(10)]) });
  await assert.rejects(proveCachedSequences(src, STREAM, [...stored, "seed"], BigInt(200), { judge, concurrency: 4 }), /the endpoint answered 502/);
  assert.equal(src.inFlight, 0, "nothing is still in flight when the error reaches the caller");
  assert.ok(src.started >= 10 && src.started <= 16, `keys asked: ${src.started}`);
});

test("cache proof: a concurrency that is no whole number of at least one means one key at a time", async () => {
  const histories = { [addressOf(0)]: [tx("a0", 10)], [addressOf(1)]: [tx("a1", 20)], [addressOf(2)]: [tx("a2", 30)] };
  for (const concurrency of [0, -3, 2.5, Number.NaN]) {
    const src = overlappingSource(histories);
    const p = await proveCachedSequences(src, STREAM, ["a0", "a1", "a2", "seed"], BigInt(3), { judge, concurrency });
    assert.equal(p.proven, true);
    assert.equal(src.maxInFlight, 1, `concurrency ${concurrency}`);
  }
  const wide = overlappingSource(histories);
  assert.equal((await proveCachedSequences(wide, STREAM, ["a0", "a1", "a2", "seed"], BigInt(3), { judge, concurrency: 64 })).proven, true, "more askers than keys");
  assert.equal(wide.started, 3);
});
