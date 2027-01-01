# Exact matching target with global source consistency — preflight, 2027-01-01 UTC

Research only, nonqualifying. Start syscoin/PVUGC PR #1 open/draft/unmerged, head bb665fb8f3020ac293c519bd9a70cde36b4b9861, branch research/pq-wkem-validation-20260918. Read PR metadata, exact head COUPLED_BACKDOOR_NATIVE_TRACE_PREFLIGHT_20270101_cc13a80.md (blob 178d640922a916d95bc1f35adca7a65860dc69b3), and most recent five ordinary substantive comments through R225. No archive-wide novelty claim.

## Selection before implementation

Missing original operation: generate a common unpredictable native mask from any qualifying original source certificate, with a joint full-public QPT recovery/forgery reduction. Test a different residual combinatorial model from the preceding 2-CNF native-backdoor attempt: exact-weight perfect matching, with exponentially many candidate cost vectors, not a uniquely planted common assignment or an optimum over a union of satisfiable native clauses. The change is to use exact global equality of a weight vector, rather than the common planted native projection or per-occurrence unbound labels. Matching selection is tractable for a given actual trace; matching with a prescribed multidimensional exact cost need not be tractable. This is a candidate for genuinely differing auxiliary states with one payload, not a new independent hardness assumption. Check the full source/capsule composition before implementing.

## Exact source compiler

Let V(x,c,w) be the unchanged deterministic bounded ORIGINAL verifier. Context c binds the entire claim, source commitments/windows, relevance, maturity, slot/capsule, native message and VK. V retains all three independently sufficient OR branches. Compile V to a Boolean circuit with shared wires, constants, and bounded-arity gate truth tables; require accepting output 1. Let I be the set of wire occurrences in gate rows (including any constant/output restrictions represented as unary checks). For each wire j, choose a bit b_j. For each gate g, choose an allowed row r_g, with its bits r_i for i in its occurrence set I_g. Allowed rows enforce the gate locally, not global consistency.

Construct a bipartite multigraph with a separate pair of vertices for each wire j and each gate g. Each wire pair has two alternative parallel edges, one for each bit; each gate pair has one edge per allowed row. A perfect matching chooses exactly one alternative for every component. These constant-sized parallel-edge choices are an abstract matching representation; no graph library or consensus code is being claimed to have run.

Give every edge an integer vector in Z^I. A wire edge for b_j contributes b_j at each occurrence of wire j and zero elsewhere. A gate edge for row r_g contributes 1-r_i at i in I_g and zero elsewhere. For any matching M the total vector a(M) satisfies

    a(M)_i = b_{wire(i)} + 1 - r_i.

Let t0 be the all-ones vector. Then a(M)=t0 iff every occurrence agrees with its shared wire. Since every selected gate row is allowed, induction through the circuit gives V(x,c,w)=1 for the original witness reconstructed from the input wires. Conversely every qualifying original w, including different w with different valid traces, supplies a matching with total exactly t0. The graph and weights have polynomial size; the source selector is the actual trace of V. This gives exact source consistency, not acceptance of a splice of contradictory occurrences. No hash assumption is used here.

The same construction can use a single exact integer cost by choosing base 3 and putting the coordinates in separate base-3 positions: each coordinate is 0, 1 or 2, so no carry. The required integer is sum_i 3^i. Bit length is polynomial. Exact-cost matching, not minimum-cost matching, is the condition. The bare target is public, hence cannot be a mask. The graph reduction does not by itself release anything. Neither making the target one enormous integer nor using more choices addresses that.

## Candidate native composition and screening

Try private randomized occurrence costs, allowing distinct states and a shared target without publishing t0 as the mask. Build independently chooses integers R_{i,0}, R_{i,1}, T_i with polynomial bit lengths and offsets d_j,d_g. Publish only a scalar edge weight for each alternative:

    B_j(b) = d_j + sum_{i:wire(i)=j} R_{i,b}
    B_g(r) = d_g + sum_{i in I_g} (T_i - R_{i,r_i}).

Set t = sum_j d_j + sum_g d_g + sum_i T_i. With the context and canonical encoding in all hash inputs, publish C = (graph, B, E=sigma_cancel XOR ExpandHash(c,t)). Open evaluates V on the actual original w, selects its matching, adds public weights to get t, then unmasks E. Correctness holds identically on every qualifying original w regardless of trace variation. Inconsistent selections generally give other costs. This is the actual proposed Build/Open for this randomized scalar repair. It does not rely on a private evaluator. The original vector graph proves extraction for exact original vector equality; it does NOT prove extraction from equality of randomized scalar cost. For a single independently fixed inconsistent matching and independent uniform field-valued R, a nonzero mismatch gives a uniform error, but this is not an arbitrary adaptive public-view collision/extraction proof. Integer costs do not require any unproved modular carry argument. This candidate is screened before implementation, as follows.

For arbitrary public rational coefficients p_j(b), q_g(r), impose normalization sum_b p_j(b)=1, sum_r q_g(r)=1 and for every occurrence i, value v in {0,1}, impose

    p_{wire(i)}(v) = sum_{r:r_i=v} q_{gate(i)}(r).

These are public linear equations on polynomially many variables; optional nonnegativity gives a local marginal feasibility LP. If any qualifying original witness exists, its indicator coefficients are a feasible solution. Find any rational solution by polynomial linear algebra (or a nonnegative solution by LP); no witness or adversarial internal representation is needed. Compute from the serialized scalar weights

    L = sum_j sum_b p_j(b) B_j(b)
        + sum_g sum_r q_g(r) B_g(r).

Normalization gives every d and T contribution exactly once. For every i and v, the R_{i,v} terms cancel by the matching marginal equation. Thus L=t exactly, even on a hard-TRUE statement, with no actual integral witness found. Rational arithmetic is exact; the result equals the planted integer. The attack is deterministic PPT given a feasible rational system, regardless of hidden R, arbitrary correlations of T with native data, hash placement after t, or auxiliary data. It therefore also defeats a QPT secrecy claim. In particular a reduction that calls the hash on t needs no source evidence. If E masks a real frozen signature, the attacker recovers it and can run the ordinary native check; exact recovery suffices, regardless of whether there are other accepted signatures.

The same public attack can occur on FALSE. A synthetic acyclic circuit has y=NOT x and requires EQ(x,y)=1. Its allowed NOT rows are (0,1),(1,0), and its accepting EQ rows are (0,0),(1,1). Each wire has marginal (1/2,1/2) and each row pair is selected with probabilities (1/2,1/2). The public marginal equations are feasible although the circuit has no satisfying input. This is a counterexample to this source compiler/mask trial, not an instantiated Bitcoin/Syscoin challenge. This is the familiar affine/local-consistency closure manifested in the matching compiler; do not implement, scale, change coefficient bases or sweep parameters. No claim of novelty for that attack.

## Nonadditive residual repair preflight

The actual promising difference in an exact matching direction would be a coupled, globally chosen matching with genuinely incompatible decoys and a non-additive decoder, not hiding the same additive cancellation target under new weights. Test the obvious tractable alternative: let the source select a subgraph G(w) of a public weighted graph G with shared vertices. A valid w selects a minimum-cost perfect matching of G(w) whose value is the same t for every qualifying w. Build may choose vertex potentials u_a,v_b with sum t; publish costs a_ab, hiding the potentials and which edges have equality. If every edge of G has a_ab >= u_a+v_b, and valid source residuals have an equality-only perfect matching, then every perfect matching of G has cost >= t, while one with cost t exists on every TRUE statement. Consequently a single public minimum-cost matching on G recovers t, with no need to identify equality edges, recover potentials, find a trace, or try every source selector. This explicitly covers the planted global dual-certificate variant; choosing hidden potentials does not help. Allowing arbitrary more expensive decoys cannot fix it. A maximization version has the symmetric attack. Avoid treating a minimum/maximum optimum as an automatically protected exact target.

For genuinely two-sided decoys or witness-dependent dual feasibility, the minimum of the public union need not be t. That invalidates this particular optimization attack, but does not yield a Build. A source-selected subgraph obtained merely by first running V and then choosing an explicitly public native subgraph can be forced by invoking the latter path directly. A generator must compute the actual coupling without the independent acceptance bit serving as an authorization token. Nor can the graph simply have public source and native projection coordinates and impose exact feasibility with fixed target edges: if pinning the known native target and solving the remaining graph is tractable and every such solution implies an original witness, Build itself can do this before evidence is provided. On source-search-hard TRUE distributions (with independent native setup), this is incompatible with that exact structural extraction premise. This is a construction-screening condition, not a claim against computational soundness with hidden labels or nonlinear exact targets.

The next equation for this direction is an actual polynomial-size public G, a source-derived selector P(x,c,w), and a nonlinear target map D on coupled residual solutions such that

    D(Solve(G restricted by P(x,c,w))) = t  for EVERY original V-accepting w,

with Build able to determine t without source witnesses; neither a common planted native projection, additive local marginals, nor public one-sided dual optimum recovers it. Supply the serialized generator and jointly simulate the actual public graph, selector, native VK/message, ciphertext, source commitments, auxiliary information, related capsules and selective openings. In particular, merely asserting that a random graph has hard exact-cost matching does not reduce its public release security to a QPT hash/native break or extract original evidence. A nonadditive hash of varying matching descriptions also has no reason to equal the same fixed target; its correction generator is the missing operation, not a valid assumption. No replacement by a different relation or independent subset-sum assumption.

## Scope, provenance, handoff

Symbolic work only: the exact matching source compiler, explicit randomized target Build/Open trial, exact joint-public marginal failure, and the coupled minimum-cost dual-potential repair screening. No implementation, tests, source consensus execution, agents, native signing, measured duration, web or literature search. No QPT proof from a classical extraction premise; no QROM programming claim. No new source consensus fact. Preserve R316 correction, R225 slot-veto scope, all original OR grounds, malicious setup, native endpoint, DA and network constraints. Full ORIGINAL-source-dependent secure release is not demonstrated. Do not report this as a qualifying notification or PR comment.

PR head re-read unchanged before preservation; new path at exact head returned NOT_FOUND (contents API 404). Available single-file create action has no expected-head field; create only this new path on the existing research branch, not overwrite. Verify returned commit and exact readback. No other-repository writes.
