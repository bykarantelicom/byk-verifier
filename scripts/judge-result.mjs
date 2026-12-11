// Is the public endpoint's attempt the day's result, or does the keyed endpoint read the day once more?
// (.github/workflows/verify.yml, after scripts/run-day.sh <mode> <day> public.)
//
//   node scripts/judge-result.mjs <result file> <exit code, "" when the step was stopped> <keyed endpoint configured: true|false> [incremental|full]
//
// A clean pass: the file holds a result, the run ended with exit 0, it passed and no Solana enumeration was incomplete.
// A daily (incremental) run reads the sequences since its checkpoint and its verdict is "resumed" (the cache proof is
// not asked for since 2026-12-11, scripts/run-day.sh says why); a run from sequence 0 (full) must also say "full".
// Anything else is read once more from the keyed endpoint when one is configured: "found" is checked by the reader
// itself and holds whichever endpoint returned it, while "not found", a refused call and a history that stops short
// are an endpoint's word (scripts/run-day.sh). Without a keyed endpoint the public attempt's outcome is published as
// it stands.
// Prints one line, writes clean=, again=, why= and rc= to $GITHUB_OUTPUT when that is set, and always exits 0.
import { appendFileSync, readFileSync } from "node:fs";

/** The words for a table cell or a log line: one line, no bar, bounded. */
const oneLine = (text, max) => String(text).replace(/[|\r\n]+/g, " ").replace(/\s+/g, " ").trim().slice(0, max);

/** { clean, why } for one attempt. `rc` is the exit code as text; "" means the run did not end by itself. `mode` is
 *  "full" for a run from sequence 0, anything else is a daily run. */
export function judge(text, rc, mode) {
  if (rc === "") return { clean: false, why: "the run was stopped before it ended" };
  // scripts/run-day.sh stops a public attempt at its time limit: timeout's exit codes, whatever the file holds by then
  if (rc === "124" || rc === "137") return { clean: false, why: "the run was stopped at its time limit" };
  let r;
  try {
    r = JSON.parse(text);
  } catch {
    return { clean: false, why: `the run wrote no result (exit ${oneLine(rc, 8)})` };
  }
  if (r === null || typeof r !== "object") return { clean: false, why: `the run wrote no result (exit ${oneLine(rc, 8)})` };
  const why = [];
  if (r.passed !== true) why.push("it did not pass");
  if (r.incomplete !== false) why.push("a Solana enumeration was incomplete");
  if (mode === "full") {
    if (r.verdict !== "full") {
      const reason = r.cache_proof && r.cache_proof.proven === false && r.cache_proof.reason ? `: ${oneLine(r.cache_proof.reason, 120)}` : "";
      why.push(`the verdict was ${oneLine(r.verdict, 12)}, not full${reason}`);
    }
  } else if (r.verdict !== "resumed" && r.verdict !== "full") {
    why.push(`the verdict was ${oneLine(r.verdict, 12)}, neither resumed nor full`);
  }
  if (rc !== "0" && why.length === 0) why.push(`it ended with exit ${oneLine(rc, 8)}`);
  return why.length === 0 ? { clean: true, why: "a clean pass" } : { clean: false, why: oneLine(why.join(", "), 300) };
}

if (process.argv[1] && process.argv[1].endsWith("judge-result.mjs")) {
  const [file, rcArg, keyedArg, modeArg] = process.argv.slice(2);
  const rc = rcArg ?? "";
  let text = "";
  try {
    text = readFileSync(file, "utf8");
  } catch {
    text = "";
  }
  const { clean, why } = judge(text, rc, modeArg === "full" ? "full" : "incremental");
  const again = !clean && keyedArg === "true";
  // the exit code the day's line carries when this attempt is the one published: a run that was stopped has none
  const rcOut = /^\d+$/.test(rc) ? rc : "1";
  console.log(`public endpoint's attempt: ${clean ? "a clean pass, it is the day's result" : `not a clean pass (${why}); ${again ? "the keyed endpoint reads the day once more" : "no keyed endpoint is configured, the outcome is published as it stands"}`}`);
  if (process.env.GITHUB_OUTPUT) appendFileSync(process.env.GITHUB_OUTPUT, `clean=${clean}\nagain=${again}\nwhy=${why}\nrc=${rcOut}\n`);
}
