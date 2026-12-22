#!/usr/bin/env bash
# Self-test of scripts/run-day.sh and scripts/judge-result.mjs with a stub in the verifier's place: no network.
#   bash scripts/run-day.test.sh
# The stub answers by the endpoint it is given (SOLANA_RPC_URL set: the keyed attempt; not set: the public one) and by
# STUB: clean, resumed, fail, die or hang. It writes the checkpoint the way the verifier does (only when it passed) and notes
# whether it was given an endpoint, the checkpoint it was started from, the pace it was asked to keep and whether the
# cache proof was asked for.
set -u
HERE="$(cd "$(dirname "$0")" && pwd)"
FAILED=0
ok() { echo "ok   $1"; }
bad() { echo "FAIL $1"; FAILED=1; }
expect() {  # $1 label, $2 got, $3 want
  if [ "$2" = "$3" ]; then ok "$1"; else bad "$1: got '$2', want '$3'"; fi
}

make_case() {
  WORK="$(mktemp -d)"
  mkdir -p "$WORK/state" "$WORK/results"
  cat > "$WORK/stub.sh" <<'STUB'
#!/usr/bin/env bash
who=public
if [ -n "${SOLANA_RPC_URL:-}" ]; then who=keyed; fi
how="${STUB:-clean}"
cp_in=""; cp_out=""; gap="none"; proof="no"
while [ $# -gt 0 ]; do
  case "$1" in
    --checkpoint) cp_in="$2"; shift ;;
    --checkpoint-out) cp_out="$2"; shift ;;
    --solana-gap-ms) gap="$2"; shift ;;
    --cache-proof) proof="yes" ;;
  esac
  shift
done
echo "$gap" > "gap.$who"; echo "$proof" > "proof.$who"
if [ -n "$cp_in" ] && [ -f "$cp_in" ]; then cat "$cp_in" > "seen.$who"; else echo "none" > "seen.$who"; fi
echo "stderr of the $who attempt" >&2
case "$how" in
  clean)   [ -n "$cp_out" ] && echo "AFTER-$who" > "$cp_out"; echo "{\"who\":\"$who\",\"passed\":true,\"incomplete\":false,\"verdict\":\"full\"}"; exit 0 ;;
  resumed) [ -n "$cp_out" ] && echo "AFTER-$who" > "$cp_out"; echo "{\"who\":\"$who\",\"passed\":true,\"incomplete\":false,\"verdict\":\"resumed\",\"cache_proof\":{\"proven\":false,\"reason\":\"the proof stopped on an endpoint error: 429 | too many\"}}"; exit 0 ;;
  fail)    echo "{\"who\":\"$who\",\"passed\":false,\"incomplete\":true,\"verdict\":\"resumed\"}"; exit 1 ;;
  die)     echo "[byk-verify] the endpoint refused" >&2; exit 1 ;;
  hang)    echo "{\"who\":\"$who\",\"passed\":true,"; sleep 30; exit 0 ;;
esac
STUB
  chmod +x "$WORK/stub.sh"
}
run_case() {  # $1 mode, $2 endpoint; the rest: VAR=value pairs for the environment
  local mode="$1" endpoint="$2"; shift 2
  ( cd "$WORK" && env -u SOLANA_RPC_URL -u SOLANA_RPC_KEYED_URL -u FIRST_NOTE STREAM=00 VERIFIER="$WORK/stub.sh" GITHUB_OUTPUT="$WORK/gh.out" "$@" bash "$HERE/run-day.sh" "$mode" 2026-01-02 "$endpoint" > "$WORK/log" 2>&1 )
  echo $?
}
judge_case() {  # $1 result file, $2 exit code text, $3 keyed configured, $4 mode (a daily run when left out)
  ( cd "$WORK" && GITHUB_OUTPUT="$WORK/judge.out" node "$HERE/judge-result.mjs" "$1" "$2" "$3" ${4:+"$4"} > "$WORK/judge.log" 2>&1 )
  echo $?
}
out_of() { sed -n "s/^$1=//p" "$WORK/${2:-gh.out}" | tail -n 1; }
who_of() { sed -n 's/.*"who":"\([a-z]*\)".*/\1/p' "$1"; }
checkpoint_of() {  # $1 sequence, $2 when it was written (words for date -d; left out: 150 seconds ago), $3 stream id (left out: this case's, 00)
  printf '{"stream_id":"%s","sequence":"%s","as_of":"%s"}' "${3:-00}" "$1" "$(date -u -d "${2:-150 seconds ago}" +%Y-%m-%dT%H:%M:%SZ)"
}

# 1 · a public attempt that is a clean pass
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public SOLANA_RPC_URL=https://leaked.invalid/?k=SECRET)"
expect "1 exit" "$rc" 0
expect "1 rc output" "$(out_of rc)" 0
expect "1 out names the daily file" "$(out_of out)" results/2026-01-02.json
expect "1 the verifier was given no endpoint, though the environment held one" "$(who_of "$WORK/results/2026-01-02.json")" public
expect "1 it started from the checkpoint" "$(cat "$WORK/seen.public")" BEFORE
expect "1 checkpoint" "$(cat "$WORK/state/checkpoint.json")" AFTER-public
expect "1 no note in the messages" "$(grep -c '^note:' "$WORK/results/2026-01-02.err")" 0
expect "1 the public endpoint is asked at its own pace" "$(cat "$WORK/gap.public")" 550
expect "1 the cache proof is not asked for" "$(cat "$WORK/proof.public")" no
j="$(judge_case results/2026-01-02.json 0 true)"
expect "1 judge exit" "$j" 0
expect "1 judge clean" "$(out_of clean judge.out)" true
expect "1 judge again" "$(out_of again judge.out)" false
expect "1 judge rc" "$(out_of rc judge.out)" 0

# 2 · a public attempt that dies: not clean, the keyed endpoint reads once more
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public STUB=die)"
expect "2 exit" "$rc" 1
expect "2 checkpoint untouched" "$(cat "$WORK/state/checkpoint.json")" BEFORE
j="$(judge_case results/2026-01-02.json 1 true)"
expect "2 judge clean" "$(out_of clean judge.out)" false
expect "2 judge again" "$(out_of again judge.out)" true
expect "2 judge why" "$(out_of why judge.out)" "the run wrote no result (exit 1)"
j="$(judge_case results/2026-01-02.json 1 false)"
expect "2 without a keyed endpoint nothing reads again" "$(out_of again judge.out)" false
expect "2 and the line carries the exit code" "$(out_of rc judge.out)" 1

# 3 · a daily run's verdict is "resumed": that is its clean pass. A run from sequence 0 with that verdict is not clean,
#     and the reason is one line without a bar
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public STUB=resumed)"
expect "3 exit" "$rc" 0
j="$(judge_case results/2026-01-02.json 0 true)"
expect "3 judge clean" "$(out_of clean judge.out)" true
expect "3 judge again" "$(out_of again judge.out)" false
j="$(judge_case results/2026-01-02.json 0 true incremental)"
expect "3 judge clean, the mode named" "$(out_of clean judge.out)" true
j="$(judge_case results/2026-01-02.json 0 true full)"
expect "3 a run from sequence 0: judge clean" "$(out_of clean judge.out)" false
expect "3 a run from sequence 0: judge again" "$(out_of again judge.out)" true
expect "3 a run from sequence 0: judge why" "$(out_of why judge.out)" "the verdict was resumed, not full: the proof stopped on an endpoint error: 429 too many"
printf '{"passed":true,"incomplete":false,"verdict":"odd | one"}' > "$WORK/results/odd-verdict.json"
j="$(judge_case results/odd-verdict.json 0 true)"
expect "3 a verdict that is neither is not clean" "$(out_of why judge.out)" "the verdict was odd one, neither resumed nor full"

# 4 · a public attempt that fails with a result
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public STUB=fail)"
expect "4 exit" "$rc" 1
j="$(judge_case results/2026-01-02.json 1 true)"
expect "4 judge why" "$(out_of why judge.out)" "it did not pass, a Solana enumeration was incomplete"
j="$(judge_case results/2026-01-02.json 1 true full)"
expect "4 a run from sequence 0: judge why" "$(out_of why judge.out)" "it did not pass, a Solana enumeration was incomplete, the verdict was resumed, not full"

# 5 · a run that was stopped from outside: no exit code, whatever the file holds
make_case
printf '{"passed":true,"incomplete":false,"verdict":"full"}' > "$WORK/results/2026-01-02.json"
j="$(judge_case results/2026-01-02.json "" true)"
expect "5 judge clean" "$(out_of clean judge.out)" false
expect "5 judge why" "$(out_of why judge.out)" "the run was stopped before it ended"
expect "5 the line's exit code is 1" "$(out_of rc judge.out)" 1
j="$(judge_case results/none.json 0 true)"
expect "5 a missing file is no result" "$(out_of why judge.out)" "the run wrote no result (exit 0)"
printf '{"passed":true,"incomplete":false,"verdict":"full"}' > "$WORK/results/odd.json"
j="$(judge_case results/odd.json 1 true)"
expect "5 a passing file with a failing exit code is not clean" "$(out_of clean judge.out)" false

# 6 · the keyed attempt: the endpoint reaches the verifier, the note is the first line, no key in any file
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET "FIRST_NOTE=the run wrote no result (exit 1)")"
expect "6 exit" "$rc" 0
expect "6 the verifier was given the endpoint" "$(who_of "$WORK/results/2026-01-02.json")" keyed
expect "6 it started from the checkpoint as it stood" "$(cat "$WORK/seen.keyed")" BEFORE
expect "6 checkpoint" "$(cat "$WORK/state/checkpoint.json")" AFTER-keyed
expect "6 the note is the first line" "$(head -n 1 "$WORK/results/2026-01-02.err")" "note: this day's first attempt read Solana from the public endpoint and was not a clean pass (the run wrote no result (exit 1)). This result is the second attempt's, on the keyed endpoint. Its messages follow."
expect "6 the keyed endpoint is asked at its own pace" "$(cat "$WORK/gap.keyed")" 250
expect "6 the cache proof is not asked for" "$(cat "$WORK/proof.keyed")" no
expect "6 the verifier's messages follow" "$(sed -n 2p "$WORK/results/2026-01-02.err")" "stderr of the keyed attempt"
expect "6 no key in the files or the log" "$(grep -r -l SECRET "$WORK/results" "$WORK/log" "$WORK/gh.out" 2>/dev/null | wc -l | tr -d ' ')" 0

# 7 · the keyed attempt without its endpoint is refused before anything is written
make_case
rc="$(run_case incremental keyed)"
expect "7 exit" "$rc" 2
expect "7 no result file" "$([ -e "$WORK/results/2026-01-02.json" ] && echo there || echo none)" none

# 8 · a full run: its own file names, no checkpoint is read; on the keyed endpoint (where the workflow sends it) it had no
#     first attempt, so its messages carry no note
make_case
rc="$(run_case full public)"
expect "8 exit" "$rc" 0
expect "8 out names the full file" "$(out_of out)" results/2026-01-02-full.json
expect "8 no checkpoint was read" "$(cat "$WORK/seen.public")" none
expect "8 checkpoint" "$(cat "$WORK/state/checkpoint.json")" AFTER-public
expect "8 the messages are in the full file" "$(cat "$WORK/results/2026-01-02-full.err")" "stderr of the public attempt"
make_case; checkpoint_of 300 > "$WORK/state/checkpoint.json"
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET)"
expect "8 keyed: exit" "$rc" 0
expect "8 keyed: the verifier was given the endpoint" "$(who_of "$WORK/results/2026-01-02-full.json")" keyed
expect "8 keyed: the verifier was not started from the checkpoint" "$(cat "$WORK/seen.keyed")" none
expect "8 keyed: the run from sequence 0 is asked at the keyed endpoint's pace" "$(cat "$WORK/gap.keyed")" 250
expect "8 keyed: the log says the pace" "$(grep -c "^the keyed endpoint's attempt, 250 ms between two requests: exit 0$" "$WORK/log")" 1
expect "8 keyed: the messages are the verifier's alone, no note" "$(cat "$WORK/results/2026-01-02-full.err")" "stderr of the keyed attempt"
expect "8 keyed: no key in the files or the log" "$(grep -r -l SECRET "$WORK/results" "$WORK/log" "$WORK/gh.out" 2>/dev/null | wc -l | tr -d ' ')" 0
j="$(judge_case results/2026-01-02-full.json 0 true full)"
expect "8 a run from sequence 0 with the full verdict is clean" "$(out_of clean judge.out)" true

# 9 · a public attempt that does not end in its time is stopped, and the day goes to the keyed endpoint
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public STUB=hang PUBLIC_ATTEMPT_MINUTES=0.02)"
expect "9 exit" "$rc" 124
expect "9 rc output" "$(out_of rc)" 124
expect "9 the messages say so" "$(grep -c 'note: the run was stopped after 0.02 minutes on the public endpoint' "$WORK/results/2026-01-02.err")" 1
expect "9 checkpoint untouched" "$(cat "$WORK/state/checkpoint.json")" BEFORE
j="$(judge_case results/2026-01-02.json 124 true)"
expect "9 judge why" "$(out_of why judge.out)" "the run was stopped at its time limit"
expect "9 judge again" "$(out_of again judge.out)" true
expect "9 the line's exit code" "$(out_of rc judge.out)" 124
make_case
expect "9 a time limit that is no number is refused" "$(run_case incremental public PUBLIC_ATTEMPT_MINUTES=soon)" 2
make_case
expect "9 a pace that is no whole number is refused" "$(run_case incremental public PUBLIC_GAP_MS=0.5)" 2
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public PUBLIC_GAP_MS=900)"
expect "9 another pace reaches the verifier" "$(cat "$WORK/gap.public")" 900

# 10 · bad arguments are refused before anything runs
make_case
expect "10 unknown mode" "$(run_case weekly public)" 2
expect "10 unknown endpoint" "$(run_case full somewhere)" 2
expect "10 a day that is no day" "$( ( cd "$WORK" && STREAM=00 VERIFIER="$WORK/stub.sh" bash "$HERE/run-day.sh" full today public > /dev/null 2>&1 ); echo $?)" 2

# 11 · the keyed endpoint's pace: another one reaches the verifier, an empty one is the default (the workflow hands every
#      run that was not dispatched with a pace an empty value), one outside the reader's range is refused before
#      anything is written, and neither endpoint's pace moves the other's
make_case
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET KEYED_GAP_MS=125)"
expect "11 exit" "$rc" 0
expect "11 another pace reaches the verifier" "$(cat "$WORK/gap.keyed")" 125
expect "11 the log says that pace" "$(grep -c "^the keyed endpoint's attempt, 125 ms between two requests: exit 0$" "$WORK/log")" 1
make_case; checkpoint_of 300 > "$WORK/state/checkpoint.json"
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET KEYED_GAP_MS=)"
expect "11 an empty pace: exit" "$rc" 0
expect "11 an empty pace is the default" "$(cat "$WORK/gap.keyed")" 250
for bad_gap in 0.5 fast 9 5001 12345 -250 "25 0"; do
  make_case
  rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET "KEYED_GAP_MS=$bad_gap")"
  expect "11 the pace '$bad_gap' is refused" "$rc" 2
  expect "11 the pace '$bad_gap': no result file" "$([ -e "$WORK/results/2026-01-02-full.json" ] && echo there || echo none)" none
  expect "11 the pace '$bad_gap': the verifier did not start" "$([ -e "$WORK/gap.keyed" ] && echo started || echo not)" not
done
make_case
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET KEYED_GAP_MS=10)"
expect "11 the least pace the reader takes" "$(cat "$WORK/gap.keyed")" 10
make_case
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET KEYED_GAP_MS=5000)"
expect "11 the longest pace the reader takes" "$(cat "$WORK/gap.keyed")" 5000
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental public KEYED_GAP_MS=125)"
expect "11 the keyed pace does not move the public attempt" "$(cat "$WORK/gap.public")" 550
expect "11 and the public attempt's log says its own" "$(grep -c "^the public endpoint's attempt, 550 ms between two requests: exit 0$" "$WORK/log")" 1
make_case; echo BEFORE > "$WORK/state/checkpoint.json"
rc="$(run_case incremental keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET PUBLIC_GAP_MS=900 "FIRST_NOTE=the run wrote no result (exit 1)")"
expect "11 the public pace does not move the keyed attempt" "$(cat "$WORK/gap.keyed")" 250

# 12 · a keyed run from sequence 0 keeps 250 ms only while the walk fits its 270 minutes. The stream's length is the
#      sequence of the committed checkpoint of this stream and one sequence for every five minutes since it was
#      written; the pace that fits is asked instead, never one under the reader's default; when nothing says how long
#      the stream is, the reader's default is asked; a pace given from outside is kept; a second attempt (a day's
#      sequences) is not planned at all. A checkpoint written 150 seconds ago counts one sequence since.
plan_case() {  # $1 the checkpoint's content; the rest: VAR=value pairs. Leaves the case in $WORK and its exit code in $rc
  make_case; printf '%s' "$1" > "$WORK/state/checkpoint.json"; shift
  rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET "$@")"
}
asked() { cat "$WORK/gap.keyed"; }
planned() { grep -c -x -F "the keyed endpoint's pace: $1" "$WORK/log"; }
UNKNOWN="no committed checkpoint of this stream says how long it is, the reader's default is asked (125 ms)"
plan_case "$(checkpoint_of 28856)"
expect "12 28,856 on the checkpoint: exit" "$rc" 0
expect "12 28,856 on the checkpoint: 250 ms fits" "$(asked)" 250
expect "12 and the log says so" "$(planned 'about 28858 sequences fit 270 minutes at 250 ms')" 1
expect "12 the verifier was not started from that checkpoint" "$(cat "$WORK/seen.keyed")" none
plan_case "$(checkpoint_of 32398)"
expect "12 32,400 sequences: the last length at which 250 ms fits" "$(asked)" 250
plan_case "$(checkpoint_of 32399)"
expect "12 32,401 sequences: one millisecond less" "$(asked)" 249
plan_case "$(checkpoint_of 32887)"
expect "12 32,889 sequences (the Sunday of 10 Jan 2027): 246 ms" "$(asked)" 246
expect "12 and the log says why" "$(planned 'about 32889 sequences at 250 ms would pass 270 minutes, 246 ms is asked')" 1
expect "12 and the closing line says the pace that was asked" "$(grep -c "^the keyed endpoint's attempt, 246 ms between two requests: exit 0$" "$WORK/log")" 1
plan_case "$(checkpoint_of 40951)"
expect "12 40,953 sequences: 197 ms" "$(asked)" 197
plan_case "$(checkpoint_of 63900)"
expect "12 63,902 sequences: 126 ms" "$(asked)" 126
plan_case "$(checkpoint_of 99999)"
expect "12 100,001 sequences: never under the reader's default" "$(asked)" 125
expect "12 and the log says the pace asked" "$(planned 'about 100001 sequences at 250 ms would pass 270 minutes, 125 ms is asked')" 1
plan_case "$(checkpoint_of 28856 '14 days ago 150 seconds ago')"
expect "12 a checkpoint two weeks old: the 4,033 sequences since are counted" "$(planned 'about 32890 sequences at 250 ms would pass 270 minutes, 246 ms is asked')" 1
expect "12 and its pace is asked" "$(asked)" 246
plan_case "$(checkpoint_of 32399 '1 hour')"
expect "12 a checkpoint written an hour ahead of this clock counts none since" "$(planned 'about 32400 sequences fit 270 minutes at 250 ms')" 1
plan_case "$(checkpoint_of 99999)" KEYED_GAP_MS=250
expect "12 a long stream and a pace given from outside: the pace is kept" "$(asked)" 250
expect "12 and nothing was planned" "$(grep -c "^the keyed endpoint's pace:" "$WORK/log")" 0
plan_case 'BEFORE'
expect "12 a checkpoint that is no JSON: the reader's default" "$(asked)" 125
expect "12 and the log says there was nothing to read" "$(planned "$UNKNOWN")" 1
expect "12 and the closing line says 125" "$(grep -c "^the keyed endpoint's attempt, 125 ms between two requests: exit 0$" "$WORK/log")" 1
plan_case "$(checkpoint_of 12x)"
expect "12 a sequence that is no number: the reader's default" "$(asked)" 125
plan_case "{\"stream_id\":\"00\",\"sequence\":300,\"as_of\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
expect "12 a sequence that is a number, not a string: the reader's default" "$(asked)" 125
plan_case "{\"stream_id\":\"00\",\"previous\":{\"sequence\":\"300\"},\"as_of\":\"$(date -u +%Y-%m-%dT%H:%M:%SZ)\"}"
expect "12 a nested sequence is not the stream's: the reader's default" "$(asked)" 125
plan_case '{"stream_id":"00","sequence":"300"}'
expect "12 a checkpoint that does not say when it was written: the reader's default" "$(asked)" 125
plan_case '{"stream_id":"00","sequence":"300","as_of":"yesterday"}'
expect "12 a checkpoint whose time is no time: the reader's default" "$(asked)" 125
plan_case "$(checkpoint_of 300 '150 seconds ago' 11)"
expect "12 a checkpoint of another stream: the reader's default" "$(asked)" 125
expect "12 and the log says so" "$(planned "$UNKNOWN")" 1
make_case
rc="$(run_case full keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET)"
expect "12 no checkpoint file: the reader's default" "$(asked)" 125
expect "12 and the run itself is as before" "$rc" 0
make_case; checkpoint_of 99999 > "$WORK/state/checkpoint.json"
rc="$(run_case incremental keyed SOLANA_RPC_KEYED_URL=https://keyed.invalid/?k=SECRET "FIRST_NOTE=the run wrote no result (exit 1)")"
expect "12 a second attempt on a long stream: 250 ms" "$(asked)" 250
expect "12 and nothing was planned for it" "$(grep -c "^the keyed endpoint's pace:" "$WORK/log")" 0
make_case; checkpoint_of 99999 > "$WORK/state/checkpoint.json"
rc="$(run_case full public)"
expect "12 a run from sequence 0 on the public endpoint keeps that endpoint's pace" "$(cat "$WORK/gap.public")" 550
expect "12 and nothing was planned for it either" "$(grep -c "^the keyed endpoint's pace:" "$WORK/log")" 0

if [ "$FAILED" -eq 0 ]; then echo "run-day: every case passed"; else echo "run-day: FAILED"; fi
exit "$FAILED"
