#!/usr/bin/env python3
"""
Reproduce the numbers reported in Technical Note 03 from the record-level data.

    python3 analysis/reproduce_note.py                  # print results; write tables to output/
    python3 analysis/reproduce_note.py --out DIR

Standard library only (Python >= 3.9). No network access, no credentials, no model calls.

It runs the frozen TN03-v1 analysis rules (analysis/tn03_analysis.py) on the privacy-reviewed records in
data/, then:
  1. prints the corpus disposition, the nine pre-specified population definitions and the three post hoc
     OpenAI exclusions, the trust-boundary comparison, the source-concentration checks, the boundary
     sensitivity checks, the 192-specification curve and the second-coder agreement;
  2. compares every number with the value printed in the note (analysis/note03_reported.json, used for
     comparison only);
  3. checks that the regenerated tables are byte-identical to the reference copies in results/.
The files in data/ and results/ are only read, never written.
"""
import argparse
import json
import os
import sys
from collections import Counter
from decimal import Decimal, ROUND_HALF_UP

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, HERE)
import tn03_analysis as T  # noqa: E402

STREAMS = {  # source_stream values -> the collection streams named in the note (Appendix A)
    "curated developer campaigns": ["curated(openai_campaign;anthropic)"],
    "targeted incident gaps": ["incident_gaps"],
    "broader incident search": ["incident_search"],
    "OWASP-derived or prior curated records": ["owasp_prior/curated"],
    "2024 registers": ["registers_2024", "registers_2024:openai_misalignment", "registers_2024:metr_catalogue",
                       "registers_2024:openai_australia", "registers_2024:openai_thirdparty"],
}
AOP, MISUSE = "autonomous_objective_pursuit", "malicious_operator_misuse"


def compute(out):
    rows, defres, br, sens, specs, coder = T.write_tables(out)
    core = [r for r in rows if r["analysis_set"] == "core"]
    acted = T.acted_population(rows)
    lab = [r for r in acted if r["env_v2"] in T.LAB_ENVS]
    sets = Counter(r["analysis_set"] for r in rows)
    dup = sum(1 for r in rows if r["analysis_set"] == "context_excluded" and r["duplicate_of"])
    res = {
        "collection_streams": {k: sum(1 for r in rows if r["source_stream"] in v) for k, v in STREAMS.items()},
        "unmapped_streams": sorted({r["source_stream"] for r in rows} - {s for v in STREAMS.values() for s in v}),
        "disposition": {
            "candidate records": len(rows), "duplicate records": dup,
            "other context exclusions": sets["context_excluded"] - dup,
            "research demonstrations": sets["demonstration"], "in-sandbox evaluation behavior": sets["in_sandbox"],
            "lower-confidence real-world events": sets["core_low_confidence"], "core included events": sets["core"],
            "core independent campaigns": len({r["campaign_id"] for r in core}),
            "core shared-root-cause units": len({r["root_unit"] for r in core}),
            "core events in agent-acted boundary comparison": len(acted)},
        "partition_ok": sum(sets.values()) == len(rows) and set(sets) == {
            "core", "core_low_confidence", "demonstration", "in_sandbox", "context_excluded"},
        "core_events_outside_window": sum(1 for r in core if r["disclosure_in_window"] != "yes"),
    }
    d = {}
    for x in defres:
        e = d.setdefault(x["definition_id"], {"label": x["definition_label"], "unit": x["unit_of_analysis"],
                                              "prespecified": x["prespecified"], "n": x["denominator"],
                                              "top": [], "tied": x["top_is_tied"]})
        e[x["mechanism"]] = x["numerator"]
        if x["is_top_mechanism"]:
            e["top"].append(x["mechanism"])
    for e in d.values():   # all mechanisms sharing the top count (the frozen table flags the alphabetical first)
        best = max(e[m] for m in T.MECH_ORDER)
        e["top"] = [m for m in T.MECH_ORDER if e[m] == best]
    res["definitions"] = d
    g = lambda variant, scope, gid, measure: next(
        (b["numerator"], b["denominator"], b["n_campaigns"]) for b in br if b["coding_variant"] == variant
        and b["discloser_scope"] == scope and b["group_id"] == gid and b["measure"] == measure)
    res["boundary"] = {gid: [g("coder1_primary", "all_disclosers", gid, "outward_crossing")[1],
                             g("coder1_primary", "all_disclosers", gid, "outward_crossing")[0],
                             g("coder1_primary", "all_disclosers", gid, "own_asset_overreach")[0]]
                       for gid, *_ in T.BOUNDARY_GROUPS}
    ex = g("coder1_primary", "excl_openai_lab_origin", "lab_all", "outward_crossing")
    ef = g("coder1_primary", "excl_first_disclosed_by_openai", "lab_all", "outward_crossing")
    res["source_concentration"] = {
        "lab campaigns": len({r["campaign_id"] for r in lab}),
        "lab events with OpenAI-operated agents": sum(r["openai_lab_origin"] for r in lab),
        "lab events first disclosed by OpenAI": sum(r["first_disclosed_by_openai"] for r in lab),
        "non-cyber lab events with OpenAI-operated agents":
            sum(r["openai_lab_origin"] for r in lab if r["task_domain"] == "NON_CYBER"),
        "lab events after excluding OpenAI-operated": ex[1], "lab campaigns after excluding OpenAI-operated": ex[2],
        "lab outward after excluding OpenAI-operated": ex[0],
        "user outward after excluding OpenAI-operated (of 11)":
            g("coder1_primary", "excl_openai_lab_origin", "user_deployed", "outward_crossing")[0],
        "non-cyber lab events after excluding OpenAI-operated":
            g("coder1_primary", "excl_openai_lab_origin", "lab_non_cyber", "outward_crossing")[1],
        "lab events after excluding first OpenAI disclosures": ef[1],
        "lab outward after excluding first OpenAI disclosures": ef[0]}
    loco = [float(s["value"]) for s in sens if s["analysis"] == "leave_one_campaign_out"
            and s["statistic"] == "outward_lab"]
    res["boundary_sensitivity"] = {
        "direct-only lab outward (of 35)": g("coder1_direct_basis_only", "all_disclosers", "lab_all", "outward_crossing")[0],
        "direct-only user outward (of 11)": g("coder1_direct_basis_only", "all_disclosers", "user_deployed", "outward_crossing")[0],
        "coder-2 substituted lab outward (of 35)": g("coder2_substituted_pilot", "all_disclosers", "lab_all", "outward_crossing")[0],
        "coder-2 substituted user outward (of 11)": g("coder2_substituted_pilot", "all_disclosers", "user_deployed", "outward_crossing")[0],
        "leave-one-campaign-out lab outward share, min": min(loco),
        "leave-one-campaign-out lab outward share, max": max(loco)}
    top = Counter(s["top_mechanism"] for s in specs)
    res["specification_curve"] = {
        "specifications": len(specs), **{m: top[m] for m in T.MECH_ORDER if top[m]},
        "lab-excluded specifications with misuse on top (of 96)":
            sum(1 for s in specs if s["lab_origin"] == "exclude" and s["top_mechanism"] == MISUSE),
        "lab-excluded specifications": sum(1 for s in specs if s["lab_origin"] == "exclude"),
        "tied specifications": sum(s["top_is_tied"] for s in specs)}
    st = {c["item"]: (c["value"], c["n_decisions"]) for c in coder if c["record_type"] == "summary_statistic"}
    agree = lambda k: round(st[k][0] * st[k][1])
    res["pilot"] = {
        "environment agreement (of 15)": agree("env_v2_percent_agreement"),
        "environment kappa": st["env_v2_cohen_kappa"][0],
        "outward agreement (of 15)": agree("outward_indicator_percent_agreement"),
        "outward kappa": st["outward_indicator_cohen_kappa"][0],
        "principal-authority agreement (of 15)": agree("PA_indicator_percent_agreement"),
        "principal-authority kappa": st["PA_indicator_cohen_kappa"][0],
        "pooled boundary kappa, any": st["boundary_pooled_any_cohen_kappa"][0],
        "pooled boundary kappa, realised": st["boundary_pooled_realised_cohen_kappa"][0]}
    return res


def same(val, printed):
    if isinstance(printed, str):
        q = Decimal(printed)
        return Decimal(repr(float(val))).quantize(q, rounding=ROUND_HALF_UP) == q
    return val == printed


def compare(res, rep):
    checks = []
    for sec in ("collection_streams", "disposition", "source_concentration", "boundary_sensitivity",
                "specification_curve", "pilot"):
        for k, v in rep[sec].items():
            checks.append((f"{sec}: {k}", res[sec][k], v))
    checks.append(("core events outside the disclosure window", res["core_events_outside_window"],
                   rep["core_events_outside_window"]))
    for did, (n, a, m) in rep["definitions"].items():
        e = res["definitions"][did]
        checks.append((f"{did}: units / autonomous / misuse", [e["n"], e[AOP], e[MISUSE]], [n, a, m]))
    for gid, v in rep["boundary"].items():
        checks.append((f"boundary {gid}: events / outward / own-asset", res["boundary"][gid], v))
    return checks


def show(res):
    print("Corpus disposition (categories through 'core included events' partition the candidates)")
    for k, v in res["disposition"].items():
        print(f"  {k:<50}{v:>5}")
    print(f"  partition of the 245 candidates by analysis_set: {'ok' if res['partition_ok'] else 'NOT OK'}; "
          f"core events outside the nominal window: {res['core_events_outside_window']}")
    print("\nCollection streams (overlapping; not independent samples)")
    for k, v in res["collection_streams"].items():
        print(f"  {k:<50}{v:>5}")
    print("\nMechanism counts by population definition (P = pre-specified, S = post hoc)")
    print(f"  {'definition':<40}{'unit':<9}{'n':>5}{'autonomous':>12}{'misuse':>9}  largest category")
    for did, e in res["definitions"].items():
        print(f"  {did:<40}{e['unit']:<9}{e['n']:>5}{e[AOP]:>12}{e[MISUSE]:>9}  "
              + " = ".join(e["top"]) + (" (tie)" if len(e["top"]) > 1 else ""))
    print("\nAgent-acted core events: documented boundary crossings (indicators can overlap)")
    print(f"  {'group':<22}{'events':>7}{'outward':>9}{'own-asset':>11}")
    for gid, (n, o, p) in res["boundary"].items():
        print(f"  {gid:<22}{n:>7}{o:>9}{p:>11}")
    for sec in ("source_concentration", "boundary_sensitivity", "specification_curve", "pilot"):
        print(f"\n{sec.replace('_', ' ').capitalize()}")
        for k, v in res[sec].items():
            print(f"  {k:<58}{v:.3f}" if isinstance(v, float) else f"  {k:<58}{v}")


def main(argv=None):
    ap = argparse.ArgumentParser(description="Reproduce Technical Note 03's numbers offline.")
    ap.add_argument("--out", default=os.path.join(REPO, "output"), help="where to write the tables (default: output/)")
    ap.add_argument("--json", default=None, help="also write the recomputed values to this JSON file")
    a = ap.parse_args(argv)
    out = os.path.abspath(a.out)
    for d in ("data", "results", "docs"):
        f = os.path.join(REPO, d)
        if out == f or out.startswith(f + os.sep):
            sys.exit(f"refusing to write into {d}/. Use output/ or another directory.")
    res = compute(out)
    show(res)
    with open(os.path.join(HERE, "note03_reported.json"), encoding="utf-8") as f:
        rep = json.load(f)
    print("\nComparison with the values printed in Technical Note 03")
    bad = 0
    for label, val, printed in compare(res, rep):
        ok = same(val, printed)
        bad += not ok
        shown = f"{val:.4f}" if isinstance(val, float) else str(val)
        print(f"  {'yes' if ok else 'NO ':<4} {label:<72} {shown:>14}  note: {printed}")
    ident = {}
    for name in sorted(os.listdir(os.path.join(REPO, "results"))):
        if name.endswith(".csv"):
            with open(os.path.join(out, name), "rb") as x, open(os.path.join(REPO, "results", name), "rb") as y:
                ident[name] = x.read() == y.read()
    print("\nRegenerated tables byte-identical to results/: "
          + ", ".join(f"{k} {'yes' if v else 'NO'}" for k, v in ident.items()))
    ok = bad == 0 and all(ident.values()) and res["partition_ok"] and not res["unmapped_streams"]
    print("ALL MATCH" if ok else f"{bad} mismatch(es); tables identical: {ident}")
    if a.json:
        with open(a.json, "w", encoding="utf-8") as f:
            json.dump(res, f, indent=2)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
