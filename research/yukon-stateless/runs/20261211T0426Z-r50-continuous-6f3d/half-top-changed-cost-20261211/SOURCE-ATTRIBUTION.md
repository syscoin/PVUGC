# Source attribution

This numerical research is a new R50 JavaScript port and parameter experiment. It uses public accepted shrincs.golf #809 source at commit54398711633e6cc4ed9c821c6c32f5474100f076. The entry is published by GumbiiDigital and inherits earlier upstream construction and proof work; this report does not attribute all inherited mathematics or table generation to the last entry's author.

Exact source paths, sizes and SHA256 values are retained in public-inputs.json. The cost recurrence comes from Match/CostEval.lean, CostRoot.lean, CostSearch.lean, UnsentTab1.lean, UnsentTab60.lean and Unsent60Cost.lean. Accepted finite data comes from Unsent60Tab1.lean, Unsent60Tab2.lean and PairTab.lean, with its interpretation from PairEval.lean and PairUse.lean. Parameters and count formulas come from Next60Num.lean, NumParam.lean and NumSheet.lean.

The earlier U8 six-load floor is our separately published arithmetic result in commit74b6f5002078360b763ba1eb1cbbb43af8116098. It is reused with its original exact rational value, without relabeling it as security verification.

The exact pinned upstream Apache-2.0 license and THIRD_PARTY_NOTICES.md are included. Original upstream files remain available at their immutable URLs; this experiment does not modify them. The new port and report must be read with those notices. No private candidate VM implementation or credential is included.
