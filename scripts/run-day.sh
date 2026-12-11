#!/usr/bin/env bash
# One attempt at a day's run for .github/workflows/verify.yml, on one Solana endpoint.
#
#   public   the public archive endpoint, https://api.mainnet-beta.solana.com: the reader's documented default, no key
#            and no account, the endpoint anybody who repeats this run would use. The first attempt of a daily
#            (incremental) run, asked at the pace that endpoint allows (--solana-gap-ms 550).
#   keyed    the endpoint in SOLANA_RPC_KEYED_URL: the Sunday run from sequence 0, and a daily run once more when the
#            public endpoint's answer was not a clean pass (scripts/judge-result.mjs), in a job of its own, from the
#            same checkpoint. The reader's default pace, as on every Sunday before.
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
  # SOLANA_RPC_URL is taken out of the verifier's environment, so its default, the public endpoint, is what it reads
  env -u SOLANA_RPC_URL timeout --signal=TERM --kill-after=30 "${PUBLIC_MINUTES}m" "${VERIFIER_CMD[@]}" --stream "$STREAM" --network mainnet "${ARGS[@]}" --solana-gap-ms "$PUBLIC_GAP" --json > "$OUT" 2> "$ERR"
  RC=$?
  if [ "$RC" -eq 124 ] || [ "$RC" -eq 137 ]; then echo "note: the run was stopped after $PUBLIC_MINUTES minutes on the public endpoint" >> "$ERR"; fi
else
  SOLANA_RPC_URL="$SOLANA_RPC_KEYED_URL" "${VERIFIER_CMD[@]}" --stream "$STREAM" --network mainnet "${ARGS[@]}" --json > "$OUT" 2> "$ERR"
  RC=$?
  if [ -n "${FIRST_NOTE:-}" ]; then
    NOTE="note: this day's first attempt read Solana from the public endpoint and was not a clean pass ($FIRST_NOTE). This result is the second attempt's, on the keyed endpoint. Its messages follow."
    { echo "$NOTE"; cat "$ERR"; } > "$ERR.tmp" && mv "$ERR.tmp" "$ERR"
  fi
fi

if [ -n "${GITHUB_OUTPUT:-}" ]; then echo "rc=$RC" >> "$GITHUB_OUTPUT"; fi
echo "the $ENDPOINT endpoint's attempt: exit $RC"
exit "$RC"
