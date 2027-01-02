# Verification runs

One line per run of `byk-verify.mjs` from GitHub Actions (`.github/workflows/verify.yml`): daily RESUMED runs from the committed
checkpoint and, on Sundays, a FULL run from sequence 0. The JSON of each run sits next to this file; `state/checkpoint.json` is the
reader checkpoint the next run continues from. A RESUMED run is not the full rc6 13.7 verdict: sequences before the checkpoint rely
on the run that wrote it. From 19 Oct 2026 the daily run carries the rc6 13.7 cache proof (`--cache-proof`): when every data witness
key before the checkpoint lists the same newest transaction the checkpoint recorded (or only failed and inadmissible ones after
it), the cached sequences are provably unchanged and the line says "full, cache proof held". From 12 Dec 2026 the daily run
no longer carries the proof (it had grown to 23,944 requests a day, see the repository's README): Monday to Saturday the line says
"resumed" and the run reads Solana from the public archive endpoint without a key; when that attempt is not a clean pass, the day is
read once more on a keyed endpoint and the line is that second attempt's (its commit message and the first line of the day's `.err`
file say so). The Sunday run from sequence 0 says "full". Each JSON from that day on carries `solana_requests`: how many Solana
requests the run sent and how many the endpoint refused for pace.

| as of (UTC) | mode | verdict | sequences | head | Base witness | exit |
|---|---|---|---|---|---|---|
| 2026-10-18 14:59 | bootstrap (from the 20 Sep full run's sequence 631, ByKaranteli's server, Solana archive RPC) | PASS (resumed) | 8119 of 8119 CANONICAL | head 8750 | Base throttled | exit 0 |
| 2026-10-18 15:09 | incremental | PASS (resumed) | 18 of 18 CANONICAL | head 8768 | Base incomplete | exit 0 |
| 2026-10-18 15:59 | full (ByKaranteli's server, Solana archive RPC) | PASS (full) | 8751 of 8751 CANONICAL | head 8750 | Base throttled | exit 0 |
| 2026-10-18 20:27 | incremental | PASS (resumed) | 64 of 64 CANONICAL | head 8832 | Base complete, copies 2 of 2 | exit 0 |
| 2026-10-18 22:52 | full | PASS (full) | 8860 of 8860 CANONICAL | head 8859 | Base complete, copies 34 of 34 | exit 0 |
| 2026-10-19 08:05 | incremental | PASS (full, cache proof held) | 112 of 112 CANONICAL | head 8971 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-20 11:19 | incremental | PASS (full, cache proof held) | 327 of 327 CANONICAL | head 9298 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-21 06:57 | incremental | PASS (full, cache proof held) | 236 of 236 CANONICAL | head 9534 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-22 06:59 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 9822 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-22 16:11 | incremental | PASS (full, cache proof held) | 111 of 111 CANONICAL | head 9933 | Base complete, copies 0 of 0 | exit 0 |
| 2026-10-23 06:59 | incremental | PASS (full, cache proof held) | 177 of 177 CANONICAL | head 10110 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-24 07:00 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 10398 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-25 07:46 | full | PASS (full) | 10695 of 10695 CANONICAL | head 10694 | Base complete, copies 41 of 41 | exit 0 |
| 2026-10-26 07:02 | incremental | PASS (full, cache proof held) | 281 of 281 CANONICAL | head 10975 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-27 07:04 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 11263 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-28 07:04 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 11551 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-29 07:05 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 11839 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-30 07:06 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 12128 | Base complete, copies 1 of 1 | exit 0 |
| 2026-10-31 07:07 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 12416 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-01 08:00 | full | PASS (full) | 12713 of 12713 CANONICAL | head 12712 | Base complete, copies 48 of 48 | exit 0 |
| 2026-11-02 07:09 | incremental | PASS (full, cache proof held) | 280 of 280 CANONICAL | head 12992 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-03 07:10 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 13280 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-04 07:11 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 13569 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-05 06:59 | incremental | PASS (resumed, cache proof not held: the proof stopped on an endpoint error: 500 Internal Server Error: Int) | 285 of 285 CANONICAL | head 13854 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-06 07:17 | incremental | PASS (full, cache proof held) | 291 of 291 CANONICAL | head 14145 | Base complete, copies 0 of 1 (1 missing) | exit 0 |
| 2026-11-07 07:17 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 14433 | Base complete, copies 0 of 1 (1 missing) | exit 0 |
| 2026-11-08 08:56 | full | PASS (full) | 14732 of 14732 CANONICAL | head 14731 | Base incomplete, copies 0 of 55 (4 missing) (51 not walked) | exit 0 |
| 2026-11-09 09:04 | incremental | PASS (full, cache proof held) | 14782 of 14782 CANONICAL | head 15019 | Base incomplete, copies 0 of 52 (17 missing) (35 not walked) | exit 0 |
| 2026-11-10 08:48 | incremental | PASS (full, cache proof held) | 10171 of 10171 CANONICAL | head 15304 | Base incomplete, copies 0 of 36 (17 missing) (19 not walked) | exit 0 |
| 2026-11-11 06:40 | full | PASS (full) | 15579 of 15579 CANONICAL | head 15578 | Base complete, copies 58 of 58 | exit 0 |
| 2026-11-12 07:19 | incremental | PASS (full, cache proof held) | 296 of 296 CANONICAL | head 15874 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-13 07:20 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 16162 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-14 07:21 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 16451 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-15 08:21 | full | PASS (full) | 16751 of 16751 CANONICAL | head 16750 | Base complete, copies 62 of 62 | exit 0 |
| 2026-11-16 07:23 | incremental | PASS (full, cache proof held) | 277 of 277 CANONICAL | head 17027 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-17 07:24 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 17315 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-18 07:25 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 17603 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-19 07:26 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 17891 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-20 07:27 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 18180 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-21 07:27 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 18468 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-22 08:35 | full | PASS (full) | 18769 of 18769 CANONICAL | head 18768 | Base complete, copies 69 of 69 | exit 0 |
| 2026-11-23 07:29 | incremental | PASS (full, cache proof held) | 276 of 276 CANONICAL | head 19044 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-24 07:30 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 19332 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-25 07:31 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 19621 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-26 07:32 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 19909 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-27 07:33 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 20197 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-28 07:34 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 20485 | Base complete, copies 1 of 1 | exit 0 |
| 2026-11-29 08:49 | full | PASS (full) | 20788 of 20788 CANONICAL | head 20787 | Base complete, copies 76 of 76 | exit 0 |
| 2026-11-30 07:36 | incremental | PASS (full, cache proof held) | 275 of 275 CANONICAL | head 21062 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-01 07:37 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 21350 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-02 03:55 | incremental | PASS (full, cache proof held) | 243 of 243 CANONICAL | head 21593 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-03 07:40 | incremental | PASS (full, cache proof held) | 333 of 333 CANONICAL | head 21926 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-04 07:40 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 22214 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-05 07:41 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 22503 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-06 09:06 | full | PASS (full) | 22807 of 22807 CANONICAL | head 22806 | Base complete, copies 83 of 83 | exit 0 |
| 2026-12-07 07:43 | incremental | PASS (full, cache proof held) | 273 of 273 CANONICAL | head 23079 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-08 07:44 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 23367 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-09 07:45 | incremental | PASS (full, cache proof held) | 288 of 288 CANONICAL | head 23655 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-10 07:46 | incremental | PASS (full, cache proof held) | 289 of 289 CANONICAL | head 23944 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-11 03:23 | incremental | PASS (full, cache proof held) | 232 of 232 CANONICAL | head 24176 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-12 02:01 | incremental | PASS (resumed) | 272 of 272 CANONICAL | head 24448 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-13 00:40 | incremental | PASS (resumed) | 271 of 271 CANONICAL | head 24719 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-13 09:19 | full | PASS (full) | 24823 of 24823 CANONICAL | head 24822 | Base complete, copies 90 of 90 | exit 0 |
| 2026-12-14 00:14 | incremental | PASS (resumed) | 180 of 180 CANONICAL | head 25002 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-15 02:00 | incremental | PASS (resumed) | 309 of 309 CANONICAL | head 25311 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-16 02:40 | incremental | PASS (resumed) | 296 of 296 CANONICAL | head 25607 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-17 06:31 | incremental | PASS (resumed) | 335 of 335 CANONICAL | head 25942 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-18 06:30 | incremental | PASS (resumed) | 287 of 287 CANONICAL | head 26229 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-19 06:30 | incremental | PASS (resumed) | 288 of 288 CANONICAL | head 26517 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-20 09:33 | full | PASS (full) | 26841 of 26841 CANONICAL | head 26840 | Base complete, copies 97 of 97 | exit 0 |
| 2026-12-21 06:30 | incremental | PASS (resumed) | 253 of 253 CANONICAL | head 27093 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-22 06:30 | incremental | PASS (resumed) | 288 of 288 CANONICAL | head 27381 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-23 06:36 | incremental | PASS (resumed) | 290 of 290 CANONICAL | head 27671 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-24 06:55 | incremental | PASS (resumed) | 291 of 291 CANONICAL | head 27962 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-25 06:31 | incremental | PASS (resumed) | 284 of 284 CANONICAL | head 28246 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-26 06:30 | incremental | PASS (resumed) | 287 of 287 CANONICAL | head 28533 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-27 10:34 | full | PASS (full) | 28870 of 28870 CANONICAL | head 28869 | Base complete, copies 104 of 104 | exit 0 |
| 2026-12-28 06:41 | incremental | PASS (resumed) | 243 of 243 CANONICAL | head 29112 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-29 06:30 | incremental | PASS (resumed) | 285 of 285 CANONICAL | head 29397 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-30 06:39 | incremental | PASS (resumed) | 290 of 290 CANONICAL | head 29687 | Base complete, copies 1 of 1 | exit 0 |
| 2026-12-31 06:31 | incremental | PASS (resumed) | 287 of 287 CANONICAL | head 29974 | Base complete, copies 1 of 1 | exit 0 |
| 2027-01-01 06:31 | incremental | PASS (resumed) | 288 of 288 CANONICAL | head 30262 | Base complete, copies 1 of 1 | exit 0 |
| 2027-01-02 06:53 | incremental | PASS (resumed) | 292 of 292 CANONICAL | head 30554 | Base complete, copies 1 of 1 | exit 0 |
