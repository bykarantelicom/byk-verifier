/* The reader's pace on a Solana endpoint (2026-12-11), on a clock of its own: requests start one gap apart whether they
 * are asked one after the other or together, a 429 is waited out with a growing pause that holds every request back,
 * and after the last try the 429 is handed back. */
import assert from "node:assert/strict";
import { test } from "node:test";

import { politeFetch, refusalPauseMs, SOLANA_REQUEST_GAP_MS, SOLANA_REQUEST_MAX_TRIES } from "./polite-fetch";

/** A clock that moves only when everything is waiting: the sleepers are woken in the order of their times. */
function fakeClock() {
  let t = 0;
  const sleepers: Array<{ at: number; wake: () => void }> = [];
  const settle = async () => {
    for (let i = 0; i < 50; i++) await Promise.resolve();
  };
  return {
    now: () => t,
    sleep: (ms: number) => new Promise<void>((wake) => { sleepers.push({ at: t + ms, wake }); }),
    /** runs until `done` settles */
    async run<T>(done: Promise<T>): Promise<T> {
      let finished = false;
      const watched = done.finally(() => { finished = true; });
      for (;;) {
        await settle();
        if (finished) return watched;
        assert.ok(sleepers.length > 0, "nothing is waiting and the work is not finished");
        sleepers.sort((a, b) => a.at - b.at);
        const s = sleepers.shift()!;
        t = Math.max(t, s.at);
        s.wake();
      }
    },
  };
}

/** A fetch that notes when each request starts and answers by `statusOf(request label, how many times it was asked)`. */
function fakeEndpoint(clock: ReturnType<typeof fakeClock>, statusOf: (label: string, asked: number) => number, latencyMs = 0) {
  const starts: Array<{ label: string; at: number }> = [];
  const asked = new Map<string, number>();
  const fetchImpl = (async (input: RequestInfo | URL) => {
    const label = String(input);
    starts.push({ label, at: clock.now() });
    const n = (asked.get(label) ?? 0) + 1;
    asked.set(label, n);
    if (latencyMs > 0) await clock.sleep(latencyMs);
    return new Response(null, { status: statusOf(label, n) });
  }) as typeof fetch;
  return { starts, fetchImpl };
}

test("polite fetch: requests asked one after the other start one gap apart", async () => {
  const clock = fakeClock();
  const { starts, fetchImpl } = fakeEndpoint(clock, () => 200);
  const f = politeFetch({ fetchImpl, now: clock.now, sleep: clock.sleep });
  await clock.run((async () => {
    for (const label of ["a", "b", "c", "d"]) assert.equal((await f(label)).status, 200);
  })());
  assert.deepEqual(starts.map((s) => s.at), [0, 125, 250, 375]);
  assert.equal(SOLANA_REQUEST_GAP_MS, 125, "about eight requests a second, as the usage text says");
});

test("polite fetch: requests asked together line up one gap apart, and a slow answer holds nobody back", async () => {
  const clock = fakeClock();
  const { starts, fetchImpl } = fakeEndpoint(clock, () => 200, 700);
  const f = politeFetch({ fetchImpl, now: clock.now, sleep: clock.sleep });
  const answers = await clock.run(Promise.all(["a", "b", "c", "d", "e"].map((label) => f(label))));
  assert.deepEqual(answers.map((r) => r.status), [200, 200, 200, 200, 200]);
  assert.deepEqual(starts.map((s) => `${s.label}@${s.at}`), ["a@0", "b@125", "c@250", "d@375", "e@500"]);
  /* five answers of 700 ms each, started 125 ms apart: over at 1200 ms, not at 3500 */
  assert.equal(clock.now(), 1200);
});

test("polite fetch: a slower pace is the caller's to ask for", async () => {
  const clock = fakeClock();
  const { starts, fetchImpl } = fakeEndpoint(clock, () => 200);
  const f = politeFetch({ gapMs: 300, fetchImpl, now: clock.now, sleep: clock.sleep });
  await clock.run(Promise.all(["a", "b", "c"].map((label) => f(label))));
  assert.deepEqual(starts.map((s) => s.at), [0, 300, 600]);
});

test("polite fetch: a refusal is waited out and holds back every request, also the ones that had taken their start", async () => {
  const clock = fakeClock();
  /* "a" is refused once; its answers take 10 ms */
  const { starts, fetchImpl } = fakeEndpoint(clock, (label, asked) => (label === "a" && asked === 1 ? 429 : 200), 10);
  const f = politeFetch({ fetchImpl, now: clock.now, sleep: clock.sleep });
  const work = (async () => {
    const first = Promise.all(["a", "b", "c"].map((label) => f(label)));
    /* "late" is asked at 300 ms, after the refusal of "a" (known at 10 ms) */
    await clock.sleep(300);
    const late = f("late");
    return [...(await first), await late];
  })();
  const answers = await clock.run(work);
  assert.deepEqual(answers.map((r) => r.status), [200, 200, 200, 200], "the caller never sees the refusal that was waited out");
  /* a, b and c took their starts together, at 0, 125 and 250. a's refusal at 10 ms puts the line at 510 (10 + the first
   * pause of 500): a's second attempt starts there; b and c wake at their old starts, see the line and take new ones
   * behind it, one gap apart; "late" follows them. Nothing but a's first attempt started before 510. */
  assert.deepEqual(starts.map((s) => `${s.label}@${s.at}`), ["a@0", "a@510", "b@635", "c@760", "late@885"]);
});

test("polite fetch: a second refusal while the first pause runs moves the line further out for everybody", async () => {
  const clock = fakeClock();
  /* "a" is refused twice, "b" once: b's first attempt is the one already in flight when a is refused */
  const { starts, fetchImpl } = fakeEndpoint(clock, (label, asked) => ((label === "a" && asked <= 2) || (label === "b" && asked === 1) ? 429 : 200), 200);
  const f = politeFetch({ gapMs: 100, fetchImpl, now: clock.now, sleep: clock.sleep });
  const answers = await clock.run(Promise.all(["a", "b", "c"].map((label) => f(label))));
  assert.deepEqual(answers.map((r) => r.status), [200, 200, 200]);
  /* a@0 and b@100 are out when a's refusal arrives at 200: nothing starts before 700. c, due at 200, sees the line and
   * takes a start behind it; b's refusal at 300 moves the line to 800, so a (due at 700) steps back once more and c is
   * the first to go, at 800, then b and a one gap apart. a's second refusal arrives at 1200 and its pause is the second
   * one, 1000 ms: its third attempt starts at 2200. */
  const order = starts.map((s) => `${s.label}@${s.at}`);
  assert.deepEqual(order, ["a@0", "b@100", "c@800", "b@900", "a@1000", "a@2200"]);
  for (let i = 1; i < starts.length; i++) assert.ok(starts[i]!.at - starts[i - 1]!.at >= 100, `starts ${i - 1} and ${i} are closer than the gap`);
  /* the three pauses, from the moment each refusal was known: no start falls inside one */
  for (const [from, until] of [[200, 700], [300, 800], [1200, 2200]] as const) assert.equal(starts.filter((s) => s.at > from && s.at < until).length, 0, `a start inside the pause ${from} to ${until}: ${order.join(" ")}`);
  assert.equal(starts.filter((s) => s.label === "c").length, 1, "c was never sent into a pause, so it was asked once");
});

test("polite fetch: the body of a refusal that is waited out is let go, the last refusal's is the caller's to read", async () => {
  const clock = fakeClock();
  let cancelled = 0;
  let asked = 0;
  const fetchImpl = (async () => {
    asked++;
    return { status: 429, body: { cancel: async () => { cancelled++; } } } as unknown as Response;
  }) as typeof fetch;
  const f = politeFetch({ maxTries: 3, fetchImpl, now: clock.now, sleep: clock.sleep });
  const res = await clock.run(f("a"));
  assert.equal(res.status, 429);
  assert.equal(asked, 3);
  assert.equal(cancelled, 2, "two refusals were waited out; the third one is handed back unread");
  /* a body that cannot be let go (already read, or none) changes nothing */
  const odd = (async () => ({ status: asked++ % 2 === 1 ? 429 : 200, body: { cancel: async () => { throw new Error("locked"); } } }) as unknown as Response) as typeof fetch;
  asked = 1;
  assert.equal((await clock.run(politeFetch({ fetchImpl: odd, now: clock.now, sleep: clock.sleep })("b"))).status, 200);
});

test("polite fetch: the pause grows with every refusal of a request and the last one is handed back", async () => {
  assert.deepEqual([0, 1, 2, 3, 4, 5, 6, 7].map(refusalPauseMs), [500, 1000, 2000, 4000, 8000, 16000, 16000, 16000]);
  const clock = fakeClock();
  const { starts, fetchImpl } = fakeEndpoint(clock, () => 429);
  const f = politeFetch({ fetchImpl, now: clock.now, sleep: clock.sleep });
  const res = await clock.run(f("a"));
  assert.equal(res.status, 429, "after the last try the refusal reaches the caller, which fails loudly");
  assert.equal(starts.length, SOLANA_REQUEST_MAX_TRIES);
  assert.deepEqual(starts.map((s) => s.at), [0, 500, 1500, 3500, 7500, 15500, 31500, 47500]);
  const short = fakeEndpoint(clock, () => 429);
  const two = politeFetch({ maxTries: 2, fetchImpl: short.fetchImpl, now: clock.now, sleep: clock.sleep });
  assert.equal((await clock.run(two("b"))).status, 429);
  assert.equal(short.starts.length, 2);
});

test("polite fetch: an answer that is not a refusal is handed on as it is, whatever its status", async () => {
  const clock = fakeClock();
  const { starts, fetchImpl } = fakeEndpoint(clock, (label) => (label === "gone" ? 403 : label === "down" ? 502 : 200));
  const f = politeFetch({ fetchImpl, now: clock.now, sleep: clock.sleep });
  const answers = await clock.run(Promise.all(["gone", "down", "fine"].map((label) => f(label))));
  assert.deepEqual(answers.map((r) => r.status), [403, 502, 200]);
  assert.equal(starts.length, 3, "nothing but a 429 is asked again here");
});

test("polite fetch: the tally counts every request that went out and every refusal among them", async () => {
  const clock = fakeClock();
  /* "b" is refused twice and answered the third time, "c" is refused to the end, "down" is a 502 (no refusal) */
  const { starts, fetchImpl } = fakeEndpoint(clock, (label, asked) => (label === "c" ? 429 : label === "b" && asked <= 2 ? 429 : label === "down" ? 502 : 200));
  const tally = { sent: 0, refused: 0 };
  const f = politeFetch({ maxTries: 3, tally, fetchImpl, now: clock.now, sleep: clock.sleep });
  const answers = await clock.run(Promise.all(["a", "b", "c", "down"].map((label) => f(label))));
  assert.deepEqual(answers.map((r) => r.status), [200, 200, 429, 502]);
  assert.equal(tally.sent, starts.length, "sent is what the endpoint saw");
  assert.equal(tally.sent, 1 + 3 + 3 + 1);
  assert.equal(tally.refused, 2 + 3, "the refusal that is handed back counts as well");
  /* a request that never got an answer was still sent */
  const broken = { sent: 0, refused: 0 };
  const failing = politeFetch({ tally: broken, fetchImpl: (async () => { throw new Error("socket hang up"); }) as typeof fetch, now: clock.now, sleep: clock.sleep });
  await assert.rejects(clock.run(failing("x")), /socket hang up/);
  assert.deepEqual(broken, { sent: 1, refused: 0 });
  /* without a tally nothing is counted and nothing breaks (the tests above) */
});
