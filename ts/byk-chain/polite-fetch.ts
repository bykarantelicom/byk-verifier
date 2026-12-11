/* BYK Data Layer · the reader's pace on a Solana endpoint (2026-12-11; until then a function inside
 * scripts/byk-verify.ts).
 *
 * Public Solana endpoints rate-limit hard. web3.js retries a 429 on its own but prints a line for every retry, which
 * buried the verdict under dozens of "Server responded with 429" lines. This fetch keeps a steady pace (a request
 * starts no sooner than `gapMs` after the one before it: about eight a second at the default) and waits out a 429
 * quietly with a growing pause; after `maxTries` refusals of one request it hands the 429 back so the run fails loudly
 * instead of hanging.
 *
 * The pace is one for the whole reader, however many requests are in flight (--solana-concurrency lets several wait
 * for their answers at a time; one by default). A refusal therefore holds EVERY request back, not only the one that
 * met it: the others would keep asking at the full pace while that one waits, which is the opposite of slowing down.
 * That includes the requests that had taken their start before the refusal and were waiting for it (code review
 * 2026-12-11: with eight in flight, seven more would have gone out into an endpoint that had just said no, each
 * spending one of its own tries): a request looks at the line again when its start comes, and takes a new one behind
 * the pause.
 *
 * What the default pace meets on the public archive endpoint (api.mainnet-beta.solana.com, measured 2026-12-11 from
 * its own answers): the endpoint counts by method and by the caller's address over a sliding ten seconds, 250 requests
 * in all, 150 of getSlot, and TEN of getSignaturesForAddress and ten of getTransaction (x-ratelimit-method-limit), the
 * two questions a run is made of. A reader at 125 ms therefore runs into refusals there and waits them out (133 of 331
 * requests on a day's sequences), and reads about one sequence a second at best whatever its options; a gap of 550 ms
 * (--solana-gap-ms) asks at the pace the endpoint allows (196 and 664 requests on a day's sequences, none refused).
 * Its answers about history older than some hours are slow as well, 0.7 to 1.2 s each from a hosted runner, and a
 * reader that asks one after the other is bound by them first. (The first reading of that day saw only the slow
 * answers and took several questions at a time for the cure; a daily cache proof of 24,000 questions asked eight at
 * a time, stopped unfinished after 73 minutes, showed the limit behind them.) */

export const SOLANA_REQUEST_GAP_MS = 125;
export const SOLANA_REQUEST_MAX_TRIES = 8;
const PAUSE_FIRST_MS = 500;
const PAUSE_MAX_MS = 16_000;

/** What a run's requests came to, for the reader's closing line: `sent` counts every request that went out (one that was
 *  refused and asked again counts each time), `refused` the answers among them that were a 429. A run that was slow with
 *  few refusals met an endpoint that answers slowly; one with many met its rate limit. */
export type PoliteFetchTally = { sent: number; refused: number };

export type PoliteFetchOptions = {
  /** the least time between the starts of two requests */
  gapMs?: number;
  /** how many times one request is sent before its 429 is handed back */
  maxTries?: number;
  /** counted into as the requests go out and their answers come in; the caller owns the object and reads it */
  tally?: PoliteFetchTally;
  /** stand-ins for the self-test: the fetch underneath, the clock and the wait */
  fetchImpl?: typeof fetch;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
};

/** The pause after the refusal of a request's attempt number `attempt` (0 for its first): 0.5 s, doubling, 16 s at most. */
export function refusalPauseMs(attempt: number): number {
  return Math.min(PAUSE_MAX_MS, PAUSE_FIRST_MS * 2 ** attempt);
}

export function politeFetch(opts: PoliteFetchOptions = {}): typeof fetch {
  const gapMs = opts.gapMs ?? SOLANA_REQUEST_GAP_MS;
  const maxTries = opts.maxTries ?? SOLANA_REQUEST_MAX_TRIES;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? (() => Date.now());
  const sleep = opts.sleep ?? ((ms: number) => new Promise<void>((r) => setTimeout(r, ms)));
  const tally = opts.tally;
  /* The earliest start of the next request, whoever asks. A slot is taken before the wait for it begins, so requests
   * that arrive together line up one gap apart instead of starting together. */
  let next = 0;
  /* No request starts before this: the end of the pause of the latest refusal. */
  let heldUntil = 0;
  return async (input, init) => {
    for (let attempt = 0; ; attempt++) {
      /* A start is taken and waited for; when a refusal moved the line past it meanwhile, another one is taken behind
       * the pause. (A timer that fires a moment early costs one more gap, nothing else.) */
      for (;;) {
        const t = now();
        const at = Math.max(next, t);
        next = at + gapMs;
        if (at > t) await sleep(at - t);
        if (now() >= heldUntil) break;
      }
      if (tally) tally.sent++;
      const res = await fetchImpl(input, init);
      if (res.status === 429 && tally) tally.refused++;
      if (res.status !== 429 || attempt + 1 >= maxTries) return res;
      /* The refused answer is not read. Its body is let go, so the connection is free again: left unread it would
       * stay busy until the garbage collector came by, one for every refusal that is waited out. */
      try {
        await res.body?.cancel();
      } catch {
        /* nothing to let go of */
      }
      /* Nothing starts before the pause is over, this request's next attempt included (it takes its start at the top
       * of the loop like any other). A later refusal can only move the line further out, never pull it in. */
      heldUntil = Math.max(heldUntil, now() + refusalPauseMs(attempt));
      next = Math.max(next, heldUntil);
    }
  };
}
