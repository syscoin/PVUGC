# R50 milestone — exact VM2 passes and concrete guest proof repair

Observed 2026-12-11T07:37Z. Work remains active.

The selected VM2 image and first10 isolated proof modules passed105 allowed-axiom audits; its normalization memory-frame repair is queued. The original guest build completed52 modules, then found3 stale peer-to-selected JAL proof offsets (112-byte displacement). Exact native decoding confirms intended targets; source-only fixes5960/6176/8744 preserve every executable byte. The full guest gate is pending, not passed. VM1 complete boot/simulation already passed fresh-kernel replay; finalA19300 certificate remains unqualified. An older R42 job completed: Solution built, but official comparator was OOM-killed at14.9GiB; no accepting score or reusable candidate cache. No rerun or new upload.

## Exact repair evidence

The actual word0x74801eef decodes as JAL x29,+5960. From sourcePC0x1e0c+4 it reaches0x3530+4*10. The failed proof instantiated6072. The same112-byte peer-to-selected displacement affects exactly two other explicit21-bit calls: TreeLeafFieldCoef0x1890→0x1820 and SrFrameSG0x2298→0x2228. Each repair changes one proof-instantiation literal and leaves all theorem statements, safety predicates and native images unchanged. Actual new Lean checks are still required; no failed object is adopted.

## Durable progress

The separate VM2 cache has10 checked components/105 permitted-axiom audits plus14 strictly source/import-identical generic inputs. It is7088096bytes, SHA256 `5cc777e7271656ec726213ba15a66b1ceef5c9ac9e7c747c0c449c87ebe8d083`. VM1 andVM2 objects are namespaced by context, label and source identity.

The genuine partial normal-Lake cache preserves52 completed guest modules and423 checked members,38470121bytes, SHA256 `d28f427c1b1f975a8097fbc78f2a8c59309f0403bacdeeba6292fc73b335d4bb`. Actual completion events, trace/hash pairs and before/after stability checks identify these artifacts. It is not a full guest certificate.

Private milestone6 retains current sources, failed goals, fixes, source-policy integration draft, publication machinery and135 matching development objects:59674409bytes, SHA256 `60463fdf881a675440f27631032f5009736d6e11f956d6786dfb860b832ab777`.

## Older official job

R42 https://github.com/syscoin/PVUGC/actions/runs/48658563887 completed with failure. Its Solution built (9802jobs), but the kernel globally OOM-killed the comparator at07:28:44Z, exit137,14.9GiB peak and15475804kB anonymous RSS. It has no score.json, candidate.olean, trace or proof cache in the17-file evidence artifact. Its pre-execution trusted dependency cache is separate. The source/claim is obsolete and different from VM2; there is no new acceptance and no stale rerun. The successful1.83GiB VM1 component replay does not prove the full current certificate will fit.

## Next

Complete the pending exact source repairs and runtime/boot joins, then build the full candidate once, audit actual exported roots and enforce the unchanged source policy and live record comparison. The protected officialCLI route is already authorized. No additional login or approval is requested.
