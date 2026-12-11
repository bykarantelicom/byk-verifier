/* The walk in rounds (2026-12-11): several sequences are read at a time, the answers are taken one by one in sequence
 * order, the walk ends where `take` says so, and nothing read beyond that point is seen, an error included. */
import assert from "node:assert/strict";
import { test } from "node:test";

import { walkInRounds } from "./rounds";

const turn = () => new Promise<void>((r) => setImmediate(r));

/** A reader that answers after `delayOf(s)` turns of the event loop, fails on `failOn`, and counts what is in flight. */
function reader(opts: { delayOf?: (s: number) => number; failOn?: Map<number, string> } = {}) {
  const state = { asked: [] as number[], inFlight: 0, maxInFlight: 0 };
  const read = async (sequence: bigint): Promise<string> => {
    const s = Number(sequence);
    state.asked.push(s);
    state.inFlight++;
    state.maxInFlight = Math.max(state.maxInFlight, state.inFlight);
    try {
      for (let i = 0; i < (opts.delayOf?.(s) ?? 1); i++) await turn();
      const failure = opts.failOn?.get(s);
      if (failure !== undefined) throw new Error(failure);
      return `r${s}`;
    } finally {
      state.inFlight--;
    }
  };
  return Object.assign(state, { read });
}

test("walk in rounds: every sequence of the range is read, a round at a time, and taken in sequence order", async () => {
  /* later sequences of a round answer first */
  const r = reader({ delayOf: (s) => 8 - (s % 4) * 2 });
  const taken: Array<[number, string]> = [];
  await walkInRounds(BigInt(10), BigInt(20), 4, r.read, (s, result) => {
    assert.equal(r.inFlight, 0, "a round has ended before its answers are taken");
    taken.push([Number(s), result]);
    return true;
  });
  assert.deepEqual(taken.map(([s]) => s), [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20]);
  assert.deepEqual(taken.map(([, v]) => v), taken.map(([s]) => `r${s}`), "each answer with its own sequence");
  assert.deepEqual([...r.asked].sort((a, b) => a - b), [10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20], "the last round is short: nothing beyond the range is asked");
  assert.equal(r.maxInFlight, 4);
});

test("walk in rounds: the walk ends where take says so, and the rest of that round is dropped unseen, an error included", async () => {
  /* sequences 6 and 7 are read in the round of 4 to 7 and never taken: 6 fails on the endpoint */
  const r = reader({ failOn: new Map([[6, "the endpoint answered 502 for a key past the head"]]) });
  const taken: number[] = [];
  await walkInRounds(BigInt(0), BigInt(1000), 4, r.read, (s) => {
    taken.push(Number(s));
    return Number(s) < 5;
  });
  assert.deepEqual(taken, [0, 1, 2, 3, 4, 5]);
  assert.deepEqual([...r.asked].sort((a, b) => a - b), [0, 1, 2, 3, 4, 5, 6, 7], "the round that held the end was read whole, the next one not at all");
  assert.equal(r.inFlight, 0);
  /* the end on the last sequence of a round: the next round is not read */
  const edge = reader();
  await walkInRounds(BigInt(0), BigInt(1000), 4, edge.read, (s) => Number(s) < 3);
  assert.deepEqual([...edge.asked].sort((a, b) => a - b), [0, 1, 2, 3]);
});

test("walk in rounds: an error is thrown when the walk reaches its sequence, after everything before it was taken", async () => {
  /* 5 and 6 fail; 6 fails first (5 answers late): the walk one by one would have met 5 */
  const r = reader({ failOn: new Map([[5, "sequence 5 failed"], [6, "sequence 6 failed"]]), delayOf: (s) => (s === 5 ? 9 : 1) });
  const taken: number[] = [];
  await assert.rejects(walkInRounds(BigInt(0), BigInt(100), 4, r.read, (s) => { taken.push(Number(s)); return true; }), /sequence 5 failed/);
  assert.deepEqual(taken, [0, 1, 2, 3, 4], "the round's answers before the failed sequence were taken");
  assert.equal(r.inFlight, 0, "every read of the round had ended when the error was thrown");
  assert.deepEqual([...r.asked].sort((a, b) => a - b), [0, 1, 2, 3, 4, 5, 6, 7], "no round after the failed one");
});

test("walk in rounds: an empty range reads nothing, and a width that is no whole number of at least one is one", async () => {
  const none = reader();
  await walkInRounds(BigInt(5), BigInt(4), 8, none.read, () => true);
  assert.deepEqual(none.asked, []);
  for (const width of [0, -2, 1.5, Number.NaN]) {
    const one = reader();
    const taken: number[] = [];
    await walkInRounds(BigInt(0), BigInt(3), width, one.read, (s) => { taken.push(Number(s)); return true; });
    assert.deepEqual(taken, [0, 1, 2, 3]);
    assert.deepEqual(one.asked, [0, 1, 2, 3], `width ${width}: asked in sequence order`);
    assert.equal(one.maxInFlight, 1, `width ${width}`);
  }
  const single = reader();
  await walkInRounds(BigInt(7), BigInt(7), 8, single.read, () => true);
  assert.deepEqual(single.asked, [7]);
});

test("walk in rounds: with a width of one the walk is the old one: nothing is read past the sequence that ends it", async () => {
  const r = reader({ failOn: new Map([[3, "never asked"]]) });
  const taken: number[] = [];
  await walkInRounds(BigInt(0), BigInt(50), 1, r.read, (s) => { taken.push(Number(s)); return Number(s) < 2; });
  assert.deepEqual(taken, [0, 1, 2]);
  assert.deepEqual(r.asked, [0, 1, 2]);
});
