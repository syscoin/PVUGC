#!/usr/bin/env python3
"""Read-only exact-source/byte analysis of the accepted #738 keygen composition.

This evaluates only the literal/alias/concatenation forms actually used by the
three image definitions. It is not a Lean check or an official verifier run.
The hypothetical overlay exists only in memory; selected sources are untouched.
"""
from pathlib import Path
import datetime
import hashlib
import json
import re

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
CURRENT = ROOT / "retarget745/submission"
ACCEPTED = HERE / "source"
BASE = "ShrincsGolfCandidate/Match/Machine/"
REPLACEMENTS = [BASE + n + ".lean" for n in
                ["ImgKeygen", "KgDec", "RodInit", "KeygenTop", "TreeAllAt"]]

def sha(data):
    if isinstance(data, str):
        data = data.encode()
    return hashlib.sha256(data).hexdigest()

def sources(root):
    return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}

def tree(files):
    return sha("".join(f"{p}\0{sha(data)}\n" for p, data in sorted(files.items())))

def decls(text):
    matches = list(re.finditer(r"^(?:(?:private|protected|noncomputable) )?(?:def|abbrev|theorem|lemma)\s+(\w+)", text, re.M))
    return {m.group(1): text[m.start():matches[i+1].start() if i+1 < len(matches) else len(text)]
            for i, m in enumerate(matches)}

def literal(text, name, width):
    m = re.search(r"^def " + re.escape(name) + r"\s*:[^\n]*:=\s*\[(.*?)\]", text, re.M | re.S)
    if m is None:
        raise ValueError(f"Missing literal {name}")
    return [int(x, 0) for x in re.findall(r"(0x[0-9a-fA-F]+|[0-9]+)#" + str(width) + r"\b", m[1])]

def words_bytes(xs):
    return b"".join(x.to_bytes(4, "little") for x in xs)

def image_bytes(files, data_kind):
    text = {n: files[BASE + n + ".lean"].decode() for n in ["Img", "ImgKeygen", "ImgSign"]}
    old = files["ShrincsGolfCandidate/S2795/Machine/Img.lean"].decode()
    env = {}
    for source in text.values():
        for name, decl in decls(source).items():
            if name.startswith("CODE_"):
                assert name not in env, name
                env[name] = decl
    old_env = decls(old)

    def code(name):
        decl = old_env[name.rsplit(".", 1)[1]] if name.startswith("S2795.Machine.Img.") else env[name]
        body = decl.split(":=", 1)[1].lstrip()
        if body.startswith("["):
            return [int(x, 0) for x in re.findall(r"(0x[0-9a-fA-F]+|[0-9]+)#32\b", body.split("]", 1)[0])]
        alias = body.splitlines()[0].strip()
        assert re.fullmatch(r"S2795\.Machine\.Img\.CODE_\w+", alias), alias
        return code(alias)

    def full_code(n, source):
        expr = decls(source)[n].split(":=", 1)[1].strip().split("\n\n", 1)[0]
        expr = " ".join(expr.split())
        assert expr.count("(") == expr.count(")"), expr
        names = expr.replace("(", "").replace(")", "").split(" ++ ")
        assert all(re.fullmatch(r"CODE_\w+", n) for n in names), expr
        return [w for n in names for w in code(n)], names

    codes = {p: full_code(p + "Code", text[n]) for p, n in
             [("keygen", "ImgKeygen"), ("sign", "ImgSign"), ("verify", "Img")]}
    kg = literal(text["ImgKeygen"], "kgData", 8)
    mt = literal(text["Img"], "mtPacked", 8)
    ms = literal(text["ImgSign"], "msParams", 8)
    if data_kind == "accepted":
        vf = literal(text["Img"], "vfData", 8)
        assert "def bootData : List Byte := List.replicate 8 0#8 ++ mtPacked ++ vfData" in text["Img"]
        assert "def sgFile : List Byte := (sgData.drop 50).take 504" in text["ImgSign"]
        datas = {"keygen": kg, "verify": [0]*8 + mt + vf, "sign": (ms + mt + vf)[50:554]}
    else:
        vf = literal(text["Img"], "vfDataQ", 8)
        assert "def bootDataQ : List Byte := mtPacked ++ vfDataQ" in text["Img"]
        assert "def sgFile : List Byte := sgData.drop 48" in text["ImgSign"]
        assert "def sgData : List Byte := msParams ++ List.replicate 6 0#8 ++ signPackedData" in text["ImgSign"]
        datas = {"keygen": kg if data_kind == "hybrid" else kg[16:244],
                 "verify": mt + vf, "sign": (ms + [0]*6 + mt + vf)[48:]}
    return {p: {"code": words_bytes(codes[p][0]), "data": bytes(datas[p]), "lists": codes[p][1]}
            for p in codes}, text

def graph(files):
    paths = {p[:-5].replace("/", "."): p for p in files if p.endswith(".lean")}
    edges = {}
    for m, p in paths.items():
        deps = []
        for line in files[p].decode().splitlines():
            if line.startswith("import "):
                deps.extend(x for x in line[7:].split() if x in paths)
        edges[m] = deps
    return paths, edges

def closure(edges, roots):
    seen = set()
    todo = list(roots)
    while todo:
        n = todo.pop()
        if n not in seen:
            seen.add(n)
            todo.extend(edges[n])
    return seen

current, accepted = sources(CURRENT), sources(ACCEPTED)
assert tree(current) == "43c6f73ba75e9da4cb66f6fc46ddaf7bc28e670c900cdb3e83e7ea3ea2cfe4e8"
snapshot = json.loads((HERE / "snapshot.json").read_text())
assert tree(accepted) == snapshot["source_tree_sha256"]
hybrid = dict(current)
for p in REPLACEMENTS:
    hybrid[p] = accepted[p]

ci, ct = image_bytes(current, "current")
ai, at = image_bytes(accepted, "accepted")
hi, ht = image_bytes(hybrid, "hybrid")
for p in ["sign", "verify"]:
    assert hi[p]["code"] == ci[p]["code"] and hi[p]["data"] == ci[p]["data"]
assert hi["keygen"]["code"] == ai["keygen"]["code"]
assert hi["keygen"]["data"] == ai["keygen"]["data"]

stats = {}
for label, images in [("current_r25", ci), ("accepted_738", ai), ("hypothetical_hybrid", hi)]:
    stats[label] = {p: {"code_words": len(v["code"])//4, "code_bytes": len(v["code"]),
                        "data_bytes": len(v["data"]), "total_bytes": len(v["code"])+len(v["data"]),
                        "code_sha256": sha(v["code"]), "data_sha256": sha(v["data"]),
                        "data_base": hex(16*((2**24-len(v["data"]))//16))}
                    for p, v in images.items()}
    stats[label]["total"] = sum(v["total_bytes"] for v in stats[label].values())
assert [stats[n]["total"] for n in stats] == [23418, 23394, 23356]

cd, ad = {n: decls(t) for n, t in ct.items()}, {n: decls(t) for n, t in at.items()}
imported_kg = [n for n in hi["keygen"]["lists"] if n not in ad["ImgKeygen"]]
imported_sign = [n for n in ci["sign"]["lists"] if n in cd["ImgKeygen"]]
assert all(cd["Img"][n] == ad["Img"][n] for n in imported_kg)
assert all(cd["ImgKeygen"][n] == ad["ImgKeygen"][n] for n in imported_sign)
for n in ["roBytes", "roWords", "mtBytes", "mtPacked", "RODATA_LO", "RO_MT", "RO_HMSG", "RO_HEAD", "RO_RND", "RO_SW", "RO_SB"]:
    assert cd["Img"][n] == ad["Img"][n], n
for n in ["kgData", "kroBytes", "kroWords"]:
    assert cd["ImgKeygen"][n] == ad["ImgKeygen"][n], n

paths, old_edges = graph(current)
_, new_edges = graph(hybrid)
full_old, full_new = closure(old_edges, ["Solution"]), closure(new_edges, ["Solution"])
sec_roots = ["ShrincsGolfCandidate.Match.TopP", "ShrincsGolfCandidate.Match.SearchP6"]
sec = closure(new_edges, sec_roots)
assert not set(REPLACEMENTS).intersection(paths[m] for m in sec)
changed_modules = {p[:-5].replace("/", ".") for p in REPLACEMENTS}
affected = {m for m in full_new if closure(new_edges, [m]) & changed_modules}
removed = set(cd["ImgKeygen"]) - set(ad["ImgKeygen"])
remaining_mentions = []
for p, data in hybrid.items():
    if p.startswith(BASE) and p.endswith(".lean"):
        hits = [n for n in removed if re.search(r"\b" + re.escape(n) + r"\b", data.decode())]
        if hits:
            remaining_mentions.append({"path": p, "names": sorted(hits)})
assert not remaining_mentions, remaining_mentions

# Replay the already checked 119-byte prefix-dictionary stream, retaining the
# exact current data and code. This is a bounded Python check, not a new proof.
raw = literal(ct["Img"], "roBytes", 8)
stream = literal(ct["Img"], "vfDataQ", 8)[256:]
out = list(raw[:824])
pos, tokens, steps = 0, [], 1
while pos < len(stream):
    at_pos, dst = pos, len(out)
    b = stream[pos]
    pos += 1
    if b < 128:
        out.append(b)
        steps += 7
        tokens.append({"kind": "literal", "dst": dst, "stream_offset": at_pos})
    else:
        count, dist = 256-b, stream[pos]
        pos += 1
        assert 0 < dist <= len(out)
        for _ in range(count):
            out.append(out[-dist])
        steps += 7 + 6*count
        tokens.append({"kind": "copy", "dst": dst, "stream_offset": at_pos,
                       "count": count, "distance": dist, "source": dst-dist})
assert out == raw and len(stream) == 119 and len(tokens) == 90 and steps == 3865

result = {
    "checked_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    "classification": "Exact static source/image-byte composition; hybrid Lean certificate still unchecked",
    "accepted_pr": "https://github.com/Layr-Labs/shrincs.golf/pull/738",
    "accepted_receipt": "https://github.com/Layr-Labs/shrincs.golf/pull/738#issuecomment-7577835885",
    "accepted_source_commit": snapshot["source_commit"],
    "accepted_submission_git_tree": snapshot["submission_git_tree"],
    "accepted_source_tree_sha256": tree(accepted),
    "preserved_current_source_tree_sha256": tree(current),
    "replacement_sources": [{"path": p, "current_sha256": sha(current[p]),
                              "accepted_sha256": sha(accepted[p])} for p in REPLACEMENTS],
    "image_byte_comparison": stats,
    "keygen_bytes_exactly_accepted_738": True,
    "signer_and_verifier_bytes_exactly_current_r25": True,
    "accepted_keygen_imported_code_lists_identical": imported_kg,
    "signer_imported_keygen_code_lists_identical": imported_sign,
    "raw_tables_and_rodata_addresses_identical": True,
    "accepted_decoder": "RodecNib, with a 400-byte repeat-prefix/inline-nibble stream; no TailLZ/vfDataQ definitions",
    "direct_119_byte_patch_to_accepted_decoder": "Not applicable without a new decoder/code/proof port; the hybrid instead retains the already checked current TailLZ signer and verifier unchanged.",
    "prefix_dictionary": {"stream_bytes": 119, "stream_sha256": sha(bytes(stream)),
                           "tokens": len(tokens), "decoded_bytes": len(out), "decoder_steps": steps,
                           "prefix_copies": [dict(token=i, **t) for i,t in enumerate(tokens)
                                             if t["kind"] == "copy" and t["source"] < 824]},
    "proposed_claim": {"S": 2760, "A": 23356, "C": 552000, "packed_score": (2760 << 26) | 23356},
    "delta": {"versus_current_r25": -62, "versus_accepted_738": -38,
              "own_prefix_dictionary_saving": 2, "inherited_keygen_saving_from_738": 62},
    "proof_budget_accounting": {
        "description": "Existing source theorem bounds, not measured full instruction profiles.",
        "keygen_startup_old_steps": 2026, "keygen_startup_accepted_steps": 2005,
        "keygen_after_decoder_entry_pc": "0x1044", "keygen_startup_delta": -21,
        "keygen_top_initial_block_steps": 6, "keygen_outer_steps_allowance": 2100,
        "keygen_continuation_extra_allowance": 50, "keygen_initial_margin": 2100-2005-6-50,
        "keygen_cost_envelope_unchanged": "Cost c (trCyc 3 + msCyc 3 + 2300) (trBl 3 + 1)",
        "verifier_compressions": 2263, "cycles_per_compression": 130,
        "verifier_own_cycle_bound": 65000+30000+42400+110000+1700+800+7289,
        "verifier_total_cycle_bound": 130*2263+65000+30000+42400+110000+1700+800+7289,
        "verifier_margin": 552000-(130*2263+65000+30000+42400+110000+1700+800+7289),
        "sign_startup_cycle_bound": 12000,
        "sign_and_verify_code_data_bounds_unchanged": True},
    "dependencies": {
        "exact_accepted_common_security_matches_exact_745": snapshot["common_security_closure_count"],
        "selected_security_closure_unchanged_count": len(sec),
        "selected_full_solution_closure_count_before": len(full_old),
        "hybrid_full_solution_closure_count": len(full_new),
        "removed_import_modules": sorted(full_old-full_new),
        "added_import_modules": sorted(full_new-full_old),
        "affected_candidate_modules_requiring_normal_lake_checks_count": len(affected),
        "affected_candidate_modules": sorted(affected),
        "removed_global_image_declarations_no_remaining_match_consumers": sorted(removed),
        "ifaceSign_difference": "Only SG_ONCE 46200 -> 42350; preserve current IfaceSign, because accepted keygen proof uses no SG_ONCE reference.",
        "treeAllAt_difference": "Only five keygen JAL witnesses; signer declarations remain byte-identical.",
        "pending_import_repairs": ["SrBatch", "SrCall", "BudCode", "FoldRun"],
        "bounded_pairEJ2_not_included": True},
    "selected_source_mutations": False,
    "compiler_started": False,
    "helper_source_sha256": sha(Path(__file__).read_bytes())
}
(HERE / "hybrid-comparison.json").write_text(json.dumps(result, indent=2)+"\n")
print(json.dumps({k: v for k,v in result.items() if k in ["classification", "proposed_claim", "delta", "proof_budget_accounting"]}, indent=2))
print("comparison receipt", sha((HERE/"hybrid-comparison.json").read_bytes()))
