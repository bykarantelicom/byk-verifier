/* BYK Data Layer · a walk over sequences that asks several at a time and takes the answers one by one (2026-12-11).
 *
 * The reader's walk over the data witness keys of a run is one question after the other by default: read sequence s,
 * judge it, read s + 1. On an endpoint that answers slowly and allows the pace, the answers then set the length of the
 * whole run. The sequences are independent questions, so a round of them may be asked at once (--solana-concurrency);
 * what must not change is everything that is done with the answers. They are therefore handed to `take` strictly in sequence order, and
 * `take` ends the walk by returning false (the reader's "three empty sequences in a row: the newest windows may simply
 * not be anchored yet").
 *
 * What a round reads beyond the point where the walk ends was never asked for by the walk one by one, so none of it is
 * seen: not its answer, and not its ERROR either (code review 2026-12-11: with a plain Promise.all an endpoint error on
 * a key past the stream's head would have ended a run whose every needed sequence had answered). An error is thrown
 * when the walk reaches the sequence it belongs to, which is where the walk one by one would have met it: the lowest
 * failed sequence of the round, never whichever happened to fail first. Every read of a round has ended before the
 * next one starts and before this function returns or throws: no call is left in flight. */

/** Walks `from` to `to` (both included) in rounds of `concurrency` reads. `take` gets each result in sequence order and
 *  returns false to end the walk; the rest of that round is dropped unseen, errors included. */
export async function walkInRounds<T>(from: bigint, to: bigint, concurrency: number, read: (sequence: bigint) => Promise<T>, take: (sequence: bigint, result: T) => boolean): Promise<void> {
  const width = Number.isInteger(concurrency) && concurrency >= 1 ? concurrency : 1;
  for (let first = from; first <= to; first += BigInt(width)) {
    const round: bigint[] = [];
    for (let s = first; s <= to && round.length < width; s += BigInt(1)) round.push(s);
    const settled = await Promise.allSettled(round.map((s) => read(s)));
    for (let i = 0; i < round.length; i++) {
      const outcome = settled[i]!;
      if (outcome.status === "rejected") throw outcome.reason;
      if (!take(round[i]!, outcome.value)) return;
    }
  }
}
