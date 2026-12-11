import { readFileSync } from "node:fs";
import { replay } from "./replay.mjs";
const [baseline, candidate] = process.argv.slice(2);
if (!baseline || !candidate) throw Error("usage: node replay-cli.mjs BASE_Img.lean CANDIDATE_Img.lean");
const a=replay(readFileSync(baseline,"utf8")), b=replay(readFileSync(candidate,"utf8"));
if (a.bytes!==121 || b.bytes!==120 || b.tokens!==91 || b.prefixReads.join(",")!=="734,735,736") throw Error("unexpected replay");
console.log(JSON.stringify({base:a,candidate:b},null,2));
