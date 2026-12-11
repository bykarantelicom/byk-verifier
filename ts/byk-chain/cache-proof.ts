/* BYK Data Layer · the rc6 13.7 cache proof of a resumed verification (2026-10-18).
 *
 * 13.7 lets a verifier reuse cached results only when they are provably identical to a full evaluation at the new as-of
 * heights, which needs at least: no new authorization-log entry (byk-verify compares the log head and refuses a changed
 * one) and no new admissible anchor under any witness key of a cached sequence. The reader checkpoint carries the newest
 * transaction signature the reader listed under each data witness key up to its sequence (newest_signatures, index =
 * sequence). This module asks each of those keys for its newest signature now (one getSignaturesForAddress with limit 1)
 * and, where it moved, lists every transaction after the stored one (until) and judges each by 12.6. A new admissible
 * anchor breaks the proof for its sequence: the cached verdict may then differ from a full evaluation (a late or a rival
 * manifest), so the run stays RESUMED and a full run decides. New inadmissible transactions (failed, or spam sent to the
 * key) do not break it: the stored signature moves to the newest one so the next run does not list them again. A key
 * that lists nothing, a transaction that cannot be fetched or more new transactions than the bound cannot be proven
 * either way. The stored signature is the newest transaction of its key whoever sent it, and the new ones are anybody's:
 * both fetches name the newest transaction version the reader reads, as readAnchors does (solana.ts). The genesis and log keys are enumerated in full by every run and need no proof. The proof covers the
 * Solana witness, on which the verdict rests under the beta profile; the Base copies of cached sequences are not read
 * again (the Sunday full run looks for every expected copy once more).
 * The keys are independent questions, and since 2026-12-11 several may be asked at a time (`concurrency`; one by
 * default): the proof is one call a sequence since genesis, and on an endpoint that answers slowly and allows the pace
 * the answers would otherwise set the length of the whole run. (An endpoint that limits the call itself sets it
 * whatever is done here: the public archive endpoint allows ten getSignaturesForAddress per ten seconds for an
 * address, see polite-fetch.ts.) The answer is the one the walk one key after the other gives, whatever
 * order the answers arrive in: every key handed out is asked to its end and keeps its own tally, and the tallies are put
 * together in sequence order up to the key the proof stops at. What was asked beyond that key is not counted and moves
 * no record, and an endpoint error beyond it is not an error of the proof (the walk one by one would not have asked). */
import { PublicKey } from "@solana/web3.js";

import { type Bytes, SOLANA_MAX_TRANSACTION_VERSION, WITNESS_KIND, witnessKey, type WitnessPayload } from "../index";
import { admissiblePayload } from "./solana";

export type SignatureInfo = { signature: string; slot: number; err: unknown };
export type TransactionLike = Parameters<typeof admissiblePayload>[0];
/** The slice of @solana/web3.js Connection the proof uses; a test passes a fake. */
export type SignatureSource = {
  getSignaturesForAddress(address: PublicKey, options: { before?: string; until?: string; limit?: number }, commitment: "finalized"): Promise<SignatureInfo[]>;
  getTransaction(signature: string, options: { commitment: "finalized"; maxSupportedTransactionVersion: number }): Promise<TransactionLike | null>;
};

export type CacheProof = {
  proven: boolean;
  /** cached sequences asked, 0 upward */
  checked: number;
  /** keys whose newest signature moved since the checkpoint (every new transaction inadmissible when proven) */
  changed: number;
  /** new transactions seen that are not admissible anchors (failed, or not an anchor of this stream) */
  inadmissible: number;
  calls: number;
  reason: string | null;
  /** the cached sequence the proof stopped at, when not proven */
  sequence: string | null;
  /** the list to carry into the next checkpoint for the cached sequences: the stored one, moved forward on the keys whose
   *  new transactions were all inadmissible (up to the sequence the proof stopped at, when it did) */
  newest: Array<string | null>;
};

/** How many new transactions under one cached key are examined before the proof gives up on that key. */
export const CACHE_PROOF_MAX_NEW = 1000;
const PAGE = 100;

/** A proof that could not be attempted (no list in the checkpoint, a pruned endpoint), in the shape of a failed one. */
export function unprovable(reason: string, newest: ReadonlyArray<string | null>): CacheProof {
  return { proven: false, checked: 0, changed: 0, inadmissible: 0, calls: 0, reason, sequence: null, newest: [...newest] };
}

/** The next checkpoint's newest_signatures list: the cached part (0 to `from` - 1, from the list the run continued from or the
 *  proof's moved copy of it; [] for a full run) followed by the keys this run read itself (`from` to `through`). null when the
 *  cached part is missing or short, or a sequence in the run's range was not read: then no list is written and the next full
 *  run records one. */
export function assembleNewestList(cachedPart: ReadonlyArray<string | null> | null, from: bigint, through: bigint, read: ReadonlyMap<bigint, string | null>): Array<string | null> | null {
  if (cachedPart === null || cachedPart.length < Number(from) || through < from) return null;
  const list = cachedPart.slice(0, Number(from));
  for (let s = from; s <= through; s += BigInt(1)) {
    if (!read.has(s)) return null;
    list.push(read.get(s) ?? null);
  }
  return list;
}

/** What asking one cached key came to. */
type KeyProof = {
  calls: number;
  /** the key was listed (a key the checkpoint holds no record for is not) */
  asked: boolean;
  /** its newest signature is not the recorded one */
  changed: boolean;
  /** new transactions under it that are no admissible anchor */
  inadmissible: number;
  /** the newest signature to record instead, when everything new was inadmissible */
  moved: string | null;
  /** why the proof stops at this key; null when nothing new and admissible is under it */
  reason: string | null;
};

/** Proves, or fails to prove, that no data witness key of the sequences 0 to `through` - 1 carries a new admissible anchor
 *  since the run that recorded `stored` (index = sequence). `through` is the checkpoint sequence, which the resumed run
 *  reads again itself. `concurrency` is how many keys are asked at a time (1: one after the other, the order of every
 *  call as it was before 2026-12-11); the pace of the calls is the endpoint wrapper's business (polite-fetch.ts).
 *  `onKey` is told every key that was asked and found unchanged or moved, when its answer is in: with several keys at a
 *  time that is not sequence order, and may include keys beyond the one the proof stops at. */
export async function proveCachedSequences(conn: SignatureSource, streamId: Bytes, stored: ReadonlyArray<string | null>, through: bigint, opts: { maxNew?: number; judge?: (tx: TransactionLike, key: Bytes) => WitnessPayload | null; onKey?: (sequence: bigint) => Promise<void> | void; concurrency?: number } = {}): Promise<CacheProof> {
  const maxNew = opts.maxNew ?? CACHE_PROOF_MAX_NEW;
  const judge = opts.judge ?? ((tx: TransactionLike, key: Bytes) => admissiblePayload(tx, key, streamId));
  const concurrency = Number.isInteger(opts.concurrency) && opts.concurrency! >= 1 ? opts.concurrency! : 1;
  /** One cached key, asked to its end. The tally is the key's own: nothing shared is touched while other keys are asked. */
  const proveKey = async (s: bigint): Promise<KeyProof> => {
    const k: KeyProof = { calls: 0, asked: false, changed: false, inadmissible: 0, moved: null, reason: null };
    const stop = (reason: string): KeyProof => ({ ...k, moved: null, reason });
    const sig = stored[Number(s)];
    if (typeof sig !== "string" || sig.length === 0) return stop(`the checkpoint records no newest transaction for sequence ${s}; a full run with --checkpoint-out records every key`);
    const key = witnessKey(streamId, WITNESS_KIND.DATA, s);
    const address = new PublicKey(key);
    const head = await conn.getSignaturesForAddress(address, { limit: 1 }, "finalized");
    k.calls++;
    k.asked = true;
    if (head.length === 0) return stop(`sequence ${s} lists no transaction on this endpoint although the checkpoint saw one: the history is missing here, use an archive endpoint`);
    const top = head[0]!.signature;
    if (top !== sig) {
      k.changed = true;
      /* A listing with `until` runs to the beginning of the key's history when the endpoint no longer holds the stored
       * transaction (a partial archive whose first block is still before genesis), and would then present the sequence's
       * own anchor as new: the stored transaction must be retrievable here before anything newer is judged. */
      const storedTx = await conn.getTransaction(sig, { commitment: "finalized", maxSupportedTransactionVersion: SOLANA_MAX_TRANSACTION_VERSION });
      k.calls++;
      if (!storedTx) return stop(`the transaction the checkpoint recorded for sequence ${s} (${sig}) is not retrievable on this endpoint: the history is missing here, use an archive endpoint`);
      let before: string | undefined;
      let examined = 0;
      let done = false;
      while (!done) {
        /* until: the listing stops at the stored signature (excluded), newest first; a page shorter than PAGE is the end */
        const page = await conn.getSignaturesForAddress(address, { until: sig, before, limit: PAGE }, "finalized");
        k.calls++;
        for (const x of page) {
          if (x.signature === sig) {
            done = true; // an endpoint that includes the until signature itself: nothing older is new
            break;
          }
          examined++;
          if (x.err !== null) {
            k.inadmissible++;
            continue;
          }
          const tx = await conn.getTransaction(x.signature, { commitment: "finalized", maxSupportedTransactionVersion: SOLANA_MAX_TRANSACTION_VERSION });
          k.calls++;
          if (!tx) return stop(`transaction ${x.signature} under sequence ${s} is listed but not retrievable on this endpoint`);
          if (judge(tx, key)) return stop(`sequence ${s} has a new admissible anchor since the run that wrote the checkpoint (${x.signature}): the cached verdict may differ from a full evaluation, run without --checkpoint`);
          k.inadmissible++;
        }
        if (examined > maxNew) return stop(`more than ${maxNew} new transactions under sequence ${s} since the checkpoint: not bounded, run without --checkpoint`);
        if (page.length < PAGE) done = true;
        if (!done) before = page[page.length - 1]!.signature;
      }
      k.moved = top;
    }
    if (opts.onKey) await opts.onKey(s);
    return k;
  };
  /* The keys are handed out in sequence order to `concurrency` askers. A key that stops the proof, or an endpoint error,
   * ends the handing out; the keys already in hand are asked to their end. So every key below the lowest one that stopped
   * or failed has its whole tally. */
  const tallies: Array<KeyProof | undefined> = [];
  const failures: Array<{ sequence: bigint; error: unknown }> = [];
  const round = { next: BigInt(0), ended: false };
  const asker = async (): Promise<void> => {
    while (!round.ended && round.next < through) {
      const s = round.next;
      round.next += BigInt(1);
      try {
        const k = await proveKey(s);
        tallies[Number(s)] = k;
        if (k.reason !== null) round.ended = true;
      } catch (error) {
        failures.push({ sequence: s, error });
        round.ended = true;
      }
    }
  };
  /* Every asker is waited for (none of them throws): no call is still in flight when the proof answers or throws, so
   * nothing of it runs into the reads that follow. */
  await Promise.all(Array.from({ length: concurrency }, () => asker()));
  /* The answer of the walk one key after the other: it ends at the lowest key that stopped the proof or failed, whichever
   * of the two comes first in sequence order, and knows nothing of the keys after it. */
  let stopAt: bigint | null = null;
  for (let s = BigInt(0); s < round.next; s += BigInt(1)) {
    if (tallies[Number(s)]?.reason != null) {
      stopAt = s;
      break;
    }
  }
  let failedAt: { sequence: bigint; error: unknown } | null = null;
  for (const f of failures) if (failedAt === null || f.sequence < failedAt.sequence) failedAt = f;
  if (failedAt !== null && (stopAt === null || failedAt.sequence < stopAt)) throw failedAt.error;
  const newest: Array<string | null> = [...stored];
  let calls = 0;
  let changed = 0;
  let inadmissible = 0;
  let checked = 0;
  const last = stopAt !== null ? stopAt : through - BigInt(1);
  for (let s = BigInt(0); s <= last; s += BigInt(1)) {
    const k = tallies[Number(s)]!;
    calls += k.calls;
    if (k.asked) checked++;
    if (k.changed) changed++;
    inadmissible += k.inadmissible;
    if (k.moved !== null) newest[Number(s)] = k.moved;
  }
  if (stopAt !== null) return { proven: false, checked, changed, inadmissible, calls, reason: tallies[Number(stopAt)]!.reason, sequence: stopAt.toString(), newest };
  return { proven: true, checked, changed, inadmissible, calls, reason: null, sequence: null, newest };
}
