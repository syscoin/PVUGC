# Exact local planted-preimage game

This closes a tempting generic argument for replacing a two-event local charge by one. It does not establish a contest forgery or a global signature impossibility.

Let x be uniform in a domain of size M and let f be an independently chosen uniform function from that domain to itself. Publish y=f(x). Query q fixed distinct inputs and win when any output equals y. If x is queried, success is certain. Otherwise its output is independent of all q queried outputs. Therefore the exact success probability is

P = 1 - (1-q/M)(1-1/M)^q.

At one query this is 2/M - 1/M². For q small relative to M the leading term is 2q/M, not q/M. The original-input hit and the collision with another input are disjoint after conditioning on whether x is in the query set. Treating input and output events as merely overlapping does not remove this leading factor.

The exact portable script enumerated every oracle and secret for M=2..6 and q=1..M: 20 profiles over 296,674 distinct oracle/secret pairs, all matching the integer formula. The exact saved script was executed again and matched the first run. At M=1024,q=16 the probability is 0.030893718362339284, or 1.9771979751897142 times q/M.

Scope: a local planted-preimage game. The actual SHRINCS event definitions, adaptive selection, route laws, full-forgery requirement and all honest/verification hash calls must be compared separately. This is no attack on PR820 and no Lean certificate. It rules out using an unproved generic one-event argument as a parameter change. Any global improvement would need a genuinely stronger game-specific reduction or construction.

Reproduce with: node planted_preimage.cjs
