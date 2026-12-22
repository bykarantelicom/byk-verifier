#!/usr/bin/env bash
# One attempt at a day's run for .github/workflows/verify.yml, on one Solana endpoint.
#
#   public   the public archive endpoint, https://api.mainnet-beta.solana.com: the reader's documented default, no key
#            and no account, the endpoint anybody who repeats this run would use. The first attempt of a daily
#            (incremental) run, asked at the pace that endpoint allows (--solana-gap-ms 550).
#   keyed    the endpoint in SOLANA_RPC_KEYED_URL: the Sunday run from sequence 0, and a daily run once more when the
#            public endpoint's answer was not a clean pass (scripts/judge-result.mjs), in a job of its own, from the
#            same checkpoint. Asked at --solana-gap-ms 250 since 23 Dec 2026; the reader's default pace until then.
#
# What each endpoint carries (measured 2026-12-11). The public endpoint allows an address ten requests per ten seconds
# of each of the two history calls a run is made of (getSignaturesForAddress, getTransaction; its own headers): about
# one sequence a second. A day is 288 sequences: minutes. A run from sequence 0 was 24,300 sequences that day: seven
# hours there, more than a job may take. So was the cache proof of rc6 13.7 (one question for every sequence since
# genesis, 288 more every day), which the daily run carried from 19 Oct to 11 Dec 2026 on the keyed endpoint: a
# provider's free plan whose allowance other readers of ByKaranteli share, and the proof was most of it by the second
# and, within weeks, by the month. So the daily run reads the sequences since its checkpoint on the public endpoint
# and says RESUMED, and the Sunday run reads every sequence since genesis on the keyed one and carries the full
# verdict, as the two did before the proof. The reader still has --cache-proof for an endpoint that carries it.
#
# The keyed endpoint's pace (measured 2026-12-22). That plan's allowance by the second is one total, and other readers
# of ours share it. At the reader's default pace (125 ms between two requests) the Sunday run of 20 Dec 2026 was
# refused 4,177 of its 57,925 requests. Two rehearsals of the same 1,501 sequences from sequence 0: at 150 ms 161 of
# 3,172 requests were refused, at 250 ms none of 3,011. So the keyed endpoint is asked at 250 ms: a sequence is two
# requests, half a second (0.42 s on 20 Dec with the Base pass, the refusals and their waits; the walk alone about
# 0.40), and a run from sequence 0 takes about a quarter longer: about 250 minutes for the 28,850 sequences of
# 27 Dec 2026 (computed), of the 340 a job may take. The stream grows by 2,016 sequences a week, so a run from
# sequence 0 keeps 250 ms only while it fits (the rule is at KEYED_WALK_MINUTES below). KEYED_GAP_MS sets another
# pace, the workflow's keyed_gap input does for one run.
#
# Why a second endpoint may change the day's answer and never weakens it: an anchor an endpoint returns is checked by
# the reader itself (the transaction, the memo, the signatures of the manifest), so "found" does not rest on the
# endpoint's word; "not found", a refused call and a history that stops short do. An endpoint that throttles this
# runner, a node that is behind or a lookup of old history that fails would otherwise put FAIL or NO RESULT into the
# public table for a reason that is not on the chain.
#
# usage:  scripts/run-day.sh <full|incremental> <YYYY-MM-DD> <public|keyed>
# reads:  STREAM (the 64 hex stream id), BASE_RPC_URL (optional, read by the verifier itself),
#         SOLANA_RPC_KEYED_URL (the keyed attempt's endpoint; never printed),
#         FIRST_NOTE (optional, keyed attempt: how the public attempt of the same day ended; written at the top of the
#         .err file. Not set for a run that had no public attempt, the Sunday run),
#         PUBLIC_GAP_MS (optional: the least time between two requests on the public endpoint; default 550),
#         KEYED_GAP_MS (optional: the same on the keyed endpoint, a whole number from 10 to 5000, the range the
#         reader takes; default 250, and for a run from sequence 0 the pace that fits KEYED_WALK_MINUTES when 250
#         does not, the reader's default when the stream's length cannot be read. Empty counts as not set: the
#         workflow hands an empty value to every run that was not dispatched with one),
#         state/checkpoint.json (a keyed run from sequence 0 reads the stream's length from it, for its pace; it does
#         not start from it),
#         PUBLIC_ATTEMPT_MINUTES (optional: the public attempt is stopped after this long, exit 124, so that the job
#         still judges it and hands the day to the keyed endpoint's job; default 60, ten days of sequences),
#         VERIFIER (optional: the command that stands for "node byk-verify.mjs"; the self-test passes a stub)
# writes: results/<day>.json and .err (results/<day>-full.json and .err for a full run), state/checkpoint.json when the
#         run passed (the verifier writes it), and rc= and out= to $GITHUB_OUTPUT when that is set
# exit:   the verifier's exit code (2 for a call this script refuses)
set -u

MODE="${1:-}"
DAY="${2:-}"
ENDPOINT="${3:-}"
usage() { echo "usage: run-day.sh <full|incremental> <YYYY-MM-DD> <public|keyed>" >&2; exit 2; }
case "$MODE" in full|incremental) ;; *) usage ;; esac
case "$DAY" in [0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]) ;; *) usage ;; esac
case "$ENDPOINT" in public|keyed) ;; *) usage ;; esac
[ -n "${STREAM:-}" ] || { echo "STREAM is not set" >&2; exit 2; }
if [ "$ENDPOINT" = "keyed" ] && [ -z "${SOLANA_RPC_KEYED_URL:-}" ]; then
  echo "the keyed attempt needs SOLANA_RPC_KEYED_URL" >&2
  exit 2
fi

PUBLIC_MINUTES="${PUBLIC_ATTEMPT_MINUTES:-60}"
case "$PUBLIC_MINUTES" in ""|*[!0-9.]*) echo "PUBLIC_ATTEMPT_MINUTES takes a number of minutes" >&2; exit 2 ;; esac
PUBLIC_GAP="${PUBLIC_GAP_MS:-550}"
case "$PUBLIC_GAP" in ""|*[!0-9]*) echo "PUBLIC_GAP_MS takes a whole number of milliseconds" >&2; exit 2 ;; esac
KEYED_GAP_GIVEN="${KEYED_GAP_MS:-}"
KEYED_GAP="${KEYED_GAP_GIVEN:-250}"
# refused here, before anything is written: the reader refuses a pace outside its range too, but by then the day's
# result file is there, empty
case "$KEYED_GAP" in *[!0-9]*) echo "KEYED_GAP_MS takes a whole number of milliseconds from 10 to 5000" >&2; exit 2 ;; esac
if [ "${#KEYED_GAP}" -gt 4 ] || [ "$((10#$KEYED_GAP))" -lt 10 ] || [ "$((10#$KEYED_GAP))" -gt 5000 ]; then
  echo "KEYED_GAP_MS takes a whole number of milliseconds from 10 to 5000" >&2
  exit 2
fi
KEYED_GAP="$((10#$KEYED_GAP))"

# A run from sequence 0 has to fit its job (340 minutes, verify.yml), and the stream grows by 2,016 sequences a week.
# The walk is two requests a sequence, about 2 x pace x sequences: at 250 ms it passes KEYED_WALK_MINUTES once the
# stream is about 32,400 sequences long (the Sunday of 10 Jan 2027). From then on the pace asked is the one at which
# the walk takes those minutes, and never under the reader's default: the slow pace is a courtesy to the plan's other
# readers, the week's full verdict is not what pays for it. The 270 minutes leave the job the Base pass (about ten
# minutes), the set-up and a slow day of the endpoint. The length is read from the committed checkpoint of this
# stream: its sequence, and one sequence for every five minutes since it was written (the stream's own step: 288 a
# day). When nothing says how long the stream is (no checkpoint, one of another stream, one that cannot be read), the
# reader's default is asked: a run that keeps the slow pace without knowing that it fits would, once the stream is
# long enough, be cut off by the job's limit, write no checkpoint and meet the same end at every later start. A
# pace given from outside is kept as given.
KEYED_WALK_MINUTES=270
READER_DEFAULT_GAP=125
if [ "$ENDPOINT" = "keyed" ] && [ "$MODE" = "full" ] && [ -z "$KEYED_GAP_GIVEN" ]; then
  # prints the stream's length now, in sequences, or nothing
  SEQUENCES="$(node -e '
    try {
      const c = JSON.parse(require("fs").readFileSync("state/checkpoint.json", "utf8"));
      const written = Date.parse(c.as_of);
      if (c.stream_id === process.env.STREAM && typeof c.sequence === "string" && /^[0-9]{1,9}$/.test(c.sequence) && Number.isFinite(written)) {
        const since = Math.max(0, Math.ceil((Date.now() - written) / 300000));
        const n = Number(c.sequence) + 1 + since;
        if (Number.isSafeInteger(n) && n < 1e9) process.stdout.write(String(n));
      }
    } catch {}' 2>/dev/null)"
  case "$SEQUENCES" in
    ""|*[!0-9]*)
      KEYED_GAP="$READER_DEFAULT_GAP"
      echo "the keyed endpoint's pace: no committed checkpoint of this stream says how long it is, the reader's default is asked ($KEYED_GAP ms)" ;;
    *)
      FIT_GAP="$((KEYED_WALK_MINUTES * 60000 / (2 * SEQUENCES)))"
      if [ "$FIT_GAP" -lt "$READER_DEFAULT_GAP" ]; then FIT_GAP="$READER_DEFAULT_GAP"; fi
      if [ "$FIT_GAP" -lt "$KEYED_GAP" ]; then
        echo "the keyed endpoint's pace: about $SEQUENCES sequences at $KEYED_GAP ms would pass $KEYED_WALK_MINUTES minutes, $FIT_GAP ms is asked"
        KEYED_GAP="$FIT_GAP"
      else
        echo "the keyed endpoint's pace: about $SEQUENCES sequences fit $KEYED_WALK_MINUTES minutes at $KEYED_GAP ms"
      fi ;;
  esac
fi

read -r -a VERIFIER_CMD <<< "${VERIFIER:-node byk-verify.mjs}"
mkdir -p results state
if [ "$MODE" = "full" ]; then
  OUT="results/$DAY-full.json"
  ERR="results/$DAY-full.err"
  ARGS=(--checkpoint-out state/checkpoint.json)
else
  OUT="results/$DAY.json"
  ERR="results/$DAY.err"
  ARGS=(--checkpoint state/checkpoint.json --checkpoint-out state/checkpoint.json)
fi
# written before the run, so a run that is stopped from outside still leaves the file name behind
if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "out=$OUT" >> "$GITHUB_OUTPUT"; fi

if [ "$ENDPOINT" = "public" ]; then
  PACE="$PUBLIC_GAP"
  # SOLANA_RPC_URL is taken out of the verifier's environment, so its default, the public endpoint, is what it reads
  env -u SOLANA_RPC_URL timeout --signal=TERM --kill-after=30 "${PUBLIC_MINUTES}m" "${VERIFIER_CMD[@]}" --stream "$STREAM" --network mainnet "${ARGS[@]}" --solana-gap-ms "$PUBLIC_GAP" --json > "$OUT" 2> "$ERR"
  RC=$?
  if [ "$RC" -eq 124 ] || [ "$RC" -eq 137 ]; then echo "note: the run was stopped after $PUBLIC_MINUTES minutes on the public endpoint" >> "$ERR"; fi
else
  PACE="$KEYED_GAP"
  SOLANA_RPC_URL="$SOLANA_RPC_KEYED_URL" "${VERIFIER_CMD[@]}" --stream "$STREAM" --network mainnet "${ARGS[@]}" --solana-gap-ms "$KEYED_GAP" --json > "$OUT" 2> "$ERR"
  RC=$?
  if [ -n "${FIRST_NOTE:-}" ]; then
    NOTE="note: this day's first attempt read Solana from the public endpoint and was not a clean pass ($FIRST_NOTE). This result is the second attempt's, on the keyed endpoint. Its messages follow."
    { echo "$NOTE"; cat "$ERR"; } > "$ERR.tmp" && mv "$ERR.tmp" "$ERR"
  fi
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "rc=$RC" >> "$GITHUB_OUTPUT"; fi
echo "the $ENDPOINT endpoint's attempt, $PACE ms between two requests: exit $RC"
exit "$RC"
