"use strict";
function run() {
  const rows = [];
  for (let m = 2; m <= 6; m++) {
    const totals = Array(m + 1).fill(0), ways = m ** m;
    for (let code = 0; code < ways; code++) {
      let v = code; const f = [];
      for (let x = 0; x < m; x++) { f.push(v % m); v = Math.floor(v / m); }
      for (let x = 0; x < m; x++) {
        const y = f[x]; let success = false;
        for (let q = 1; q <= m; q++) { success = success || f[q - 1] === y; if (success) totals[q]++; }
      }
    }
    for (let q = 1; q <= m; q++) {
      const den = BigInt(m) ** BigInt(m + 1);
      const num = BigInt(m) ** BigInt(q + 1) - BigInt(m - q) * BigInt(m - 1) ** BigInt(q);
      const scaled = num * BigInt(m) ** BigInt(m - q);
      if (scaled !== BigInt(totals[q])) throw Error("finite game mismatch");
      rows.push({m, q, actualWinningPairs: totals[q], oracleSecretPairs: Number(den), formulaWinningPairs: Number(scaled)});
    }
  }
  const m = 1024n, q = 16n, den = m ** (q + 1n), num = den - (m - q) * (m - 1n) ** q;
  return {
    kind: "EXACT_ABSTRACT_PLANTED_PREIMAGE_GAME_NOT_CONTEST_ATTACK",
    game: "Uniform hidden x in [M], uniform random f:[M]->[M], public y=f(x); fixed q distinct queries win iff any returned output equals y.",
    formula: "1 - (1-q/M)*(1-1/M)^q", one_query: "2/M - 1/M^2",
    exhaustiveRows: rows, exhaustiveAllPassed: true,
    example: {M: 1024, q: 16, success: Number(num)/Number(den), ratioToQOverM: Number(num)*1024/(Number(den)*16)},
    scope: "Local planted-preimage game only. This is not a whole-game SHRINCS forgery or a proof that the current certificate events are identical; it does not substitute for counting all challenge hash calls."
  };
}
if (typeof module !== "undefined") module.exports = {run};
if (typeof require !== "undefined" && require.main === module) console.log(JSON.stringify(run(), null, 2));
