#!/usr/bin/env python3
"""Technical Note 03 analysis: the frozen TN03-v1 rules, run on the privacy-reviewed public data.

    python3 analysis/tn03_analysis.py [OUTPUT_DIR]      (default: output/)

Standard library only (Python >= 3.9). Deterministic (seed 20261012). No network access.

Provenance. Everything from the imports down to coder_comparison() is copied verbatim from reproduce.py in
the private frozen evidence package TN03-v1 (2026-10-12; SHA-256 of reproduce.py
792e171fb8b1954300abd68c5af559773569d3aa6f1b6d01e0a409178db8b98c). Only two things differ:
  - read_csv() resolves the frozen package's input names to this repository's public files (PUBLIC_FILES);
  - write_tables() at the end writes the analytical tables. It is the analytical part of the frozen main(),
    without the frozen record tables, the appendix views and the source-evidence copy, which are built from
    private or unreleased inputs and are not reproduced here. It adds one table, specification_curve.csv,
    which holds the same 192 specifications in wide form.
The frozen package's own rules document is reproduced in substance in docs/ and README.md.
"""
import csv, json, math, os, random, sys
from collections import Counter, OrderedDict, defaultdict

PKG = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(PKG)
IN = os.path.join(REPO, "data")
# frozen-package input name -> file in this repository's data/ (the privacy-reviewed public derivative)
PUBLIC_FILES = {
    "stage1_5/agent_security_incidents.csv": "incidents.csv",        # free-text/URL fields selectively redacted
    "stage1_5/evidence_matrix.csv": "sources.csv",                   # free-text/URL fields selectively redacted
    "stage6_annotations/environment_recode.csv": "annotations/environment_recode.csv",   # byte-identical
    "stage6_annotations/task_domain.csv": "annotations/task_domain.csv",                 # byte-identical
    "stage6_annotations/trust_boundaries.csv": "annotations/trust_boundaries.csv",       # byte-identical
    "stage6_annotations/pilot_sample.csv": "annotations/pilot_sample.csv",               # byte-identical
    "stage6_annotations/pilot_coder2.csv": "annotations/pilot_coder2.csv",               # byte-identical
}
SEED = 20261012

LAB_ENVS = ("LAB_EVAL", "LAB_TRAIN", "DEV_INTERNAL")
LEGIT_ENVS = ["LAB_EVAL", "LAB_TRAIN", "DEV_INTERNAL", "USER_DEPLOY"]
CONFIRMED = ("confirmed_by_affected_org", "confirmed_by_responsible_developer", "confirmed_by_independent_researcher")
VERIFIED_EV = ("verified_in_source", "verified_browser_transcription")
MECH_ORDER = ["autonomous_objective_pursuit", "agent_operational_failure", "prompt_injection_or_hijack",
              "attacker_controlled_tool_or_supply_chain", "malicious_operator_misuse",
              "research_demonstration", "in_sandbox_eval"]
MECH_LABEL = {"autonomous_objective_pursuit": "Autonomous pursuit of assigned objective",
              "agent_operational_failure": "Operational failure (no attacker)",
              "prompt_injection_or_hijack": "Prompt injection / hijack",
              "attacker_controlled_tool_or_supply_chain": "Attacker-controlled tool / supply chain",
              "malicious_operator_misuse": "Malicious-operator misuse",
              "research_demonstration": "Research demonstration", "in_sandbox_eval": "In-sandbox evaluation"}
LEGIT_MECHS = MECH_ORDER[:4]
ENV_ORDER = ["LAB_EVAL", "LAB_TRAIN", "DEV_INTERNAL", "USER_DEPLOY", "ATTACKER_OPERATED", "UNRESOLVED"]
BOUND_ORDER = ["AT", "EG", "CR", "UC", "DA", "RT", "TP", "PA", "PB", "XA"]
BOUND_LABEL = {"AT": "Agent -> tool/permission control", "EG": "Contained env -> external network",
               "CR": "-> credential / privileged resource", "UC": "Untrusted content -> trusted action",
               "DA": "Dev artifact -> execution env", "RT": "Intended -> unrelated real target",
               "TP": "-> third-party system", "PA": "Principal-authority overreach",
               "PB": "Private -> public publication", "XA": "Cross-agent / cross-session"}
OUTW = ("CR", "TP", "RT", "EG")
WINDOW_START, WINDOW_END = "2024-01-01", "2026-09-30"


# ----------------------------------------------------------------------------- io
def read_csv(rel):
    with open(os.path.join(IN, PUBLIC_FILES[rel]), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def fmt(x):
    if isinstance(x, float):
        if x != x:
            return ""
        return f"{x:.6f}"
    return x


def write_csv(out_dir, name, rows, cols):
    with open(os.path.join(out_dir, name), "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols, extrasaction="raise", lineterminator="\n")
        w.writeheader()
        for r in rows:
            w.writerow({c: fmt(r.get(c, "")) for c in cols})


# ----------------------------------------------------------------------------- stats (stdlib ports of Stage 6)
def wilson(k, n, z=1.96):
    if n == 0:
        return (float("nan"), float("nan"))
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def table(rows, rkey, ckey, rorder, corder):
    t = [[0.0] * len(corder) for _ in rorder]
    for r in rows:
        if r[rkey] in rorder and r[ckey] in corder:
            t[rorder.index(r[rkey])][corder.index(r[ckey])] += 1
    return t


def cramers_v(t):
    """Bias-corrected Cramer's V after dropping empty rows/cols (Bergsma 2013), as Stage 6 common.cramers_v."""
    t = [row for row in t if sum(row) > 0]
    if not t:
        return float("nan")
    keep = [j for j in range(len(t[0])) if sum(row[j] for row in t) > 0]
    t = [[row[j] for j in keep] for row in t]
    n = sum(map(sum, t))
    r, k = len(t), len(t[0]) if t else 0
    if n == 0 or min(r, k) < 2:
        return float("nan")
    rs = [sum(row) for row in t]
    cs = [sum(row[j] for row in t) for j in range(k)]
    chi2 = 0.0
    for i in range(r):
        for j in range(k):
            e = rs[i] * cs[j] / n
            chi2 += (t[i][j] - e) ** 2 / e
    phi2 = chi2 / n
    phi2c = max(0.0, phi2 - (k - 1) * (r - 1) / (n - 1))
    rc = r - (r - 1) ** 2 / (n - 1)
    kc = k - (k - 1) ** 2 / (n - 1)
    d = min(kc - 1, rc - 1)
    return math.sqrt(phi2c / d) if d > 0 else float("nan")


def cluster_bootstrap(rows, stat, cluster="campaign_id", b=2000, seed=SEED):
    """Identical RNG call sequence to Stage 6 common.cluster_bootstrap."""
    rng = random.Random(seed)
    groups = OrderedDict()
    for r in rows:
        groups.setdefault(r[cluster], []).append(r)
    keys = list(groups)
    pt = stat(rows)
    vals = []
    for _ in range(b):
        sample = [r for k in (rng.choice(keys) for _ in keys) for r in groups[k]]
        v = stat(sample)
        if v == v:
            vals.append(v)
    if not vals:
        return pt, float("nan"), float("nan")
    vals.sort()
    return pt, vals[int(0.025 * len(vals))], vals[int(0.975 * len(vals)) - 1]


def kappa(pairs):
    n = len(pairs)
    if n == 0:
        return float("nan")
    po = sum(a == b for a, b in pairs) / n
    cats = {x for p in pairs for x in p}
    pe = sum((sum(a == c for a, _ in pairs) / n) * (sum(b == c for _, b in pairs) / n) for c in cats)
    return (po - pe) / (1 - pe) if pe < 1 else float("nan")


# ----------------------------------------------------------------------------- discloser rules (frozen)
def stage6_discloser(r):
    """Verbatim port of Stage 6 s05_cross_and_verify.discloser() (heuristic; see freeze_issues FI-01)."""
    i = r["incident_id"]
    if i.startswith(("OAI", "REG-OAI", "REG-AU", "REG-N-")) or "OpenAI" in r["first_disclosed_by"] or i == "GAP-G-05" or i == "REG-INC-020":
        return "OpenAI"
    if i.startswith("ANT") or i in ("REG-INC-015",):
        return "Anthropic"
    if i.startswith("AISI"):
        return "UK AISI"
    if i in ("META26-IRR", "GOOG26-IRR"):
        return "media (Meta/Google)"
    return "other (" + (r["first_disclosed_by"][:24] or "unknown") + ")"


def openai_lab_origin(r):
    """FI-01 corrected rule: Stage 6 heuristic 'OpenAI' AND the agent ran in a lab/developer environment."""
    return int(stage6_discloser(r) == "OpenAI" and r["env_v2"] in LAB_ENVS)


def first_disclosed_by_openai(r):
    s = r["first_disclosed_by"].strip().lower()
    return int(s.startswith("openai") or "and openai" in s)


# ----------------------------------------------------------------------------- load + derive
def load():
    inc = read_csv("stage1_5/agent_security_incidents.csv")
    env = {r["incident_id"]: r for r in read_csv("stage6_annotations/environment_recode.csv")}
    task = {r["incident_id"]: r["task_domain"] for r in read_csv("stage6_annotations/task_domain.csv")}
    bnd = read_csv("stage6_annotations/trust_boundaries.csv")
    ev = read_csv("stage1_5/evidence_matrix.csv")
    verified = Counter(e["incident_id"] for e in ev if e["verification_status"] in VERIFIED_EV)
    bmap = defaultdict(list)
    for b in bnd:
        if b["boundary_code"] != "NONE":
            bmap[b["incident_id"]].append(b)
    for r in inc:
        i = r["incident_id"]
        r["env_v2"] = env.get(i, {}).get("env_v2", "")
        r["task_domain"] = task.get(i, "")
        r["n_verified_claims"] = verified.get(i, 0)
        r["boundaries"] = bmap.get(i, [])
        r["year"] = r["first_public_disclosure"][:4] or "unknown"
        r["root_unit"] = r["shared_root_cause_id"] or r["campaign_id"]
        r["discloser_stage6"] = stage6_discloser(r)
        r["openai_lab_origin"] = openai_lab_origin(r)
        r["first_disclosed_by_openai"] = first_disclosed_by_openai(r)
    return inc, ev, bnd


def realised(r, c):
    return any(b["boundary_code"] == c and b["attempted"] == "0" for b in r["boundaries"])


def collapse(rows, unit):
    """Stage 6 common.collapse: modal value per unit; ties -> earliest-disclosed member; real_world yes if any."""
    if unit == "event":
        return [dict(r, unit_id=r["incident_id"], n_members=1) for r in rows]
    key = "campaign_id" if unit == "campaign" else "root_unit"
    groups = OrderedDict()
    for r in rows:
        groups.setdefault(r[key], []).append(r)
    out = []
    for k, g in groups.items():
        g = sorted(g, key=lambda r: r["first_public_disclosure"] or "9999")

        def modal(field):
            c = Counter(r[field] for r in g)
            top = max(c.values())
            for r in g:
                if c[r[field]] == top:
                    return r[field]
        u = dict(g[0])
        for f in ("incident_type", "env_v2", "setting", "evidence_quality", "confirmation_status"):
            u[f] = modal(f)
        u["first_public_disclosure"] = next((r["first_public_disclosure"] for r in g if r["first_public_disclosure"]), "")
        u["year"] = u["first_public_disclosure"][:4] or "unknown"
        u["real_world_consequence"] = "yes" if any(r["real_world_consequence"] == "yes" for r in g) else modal("real_world_consequence")
        u["boundaries"] = [b for r in g for b in r["boundaries"]]
        u["unit_id"], u["n_members"] = k, len(g)
        u["member_ids"] = ";".join(r["incident_id"] for r in g)
        out.append(u)
    return out


# ----------------------------------------------------------------------------- definitions
def is_core(r):
    return r["analysis_set"] == "core"


DEFINITIONS = [
    # id, order, prespecified, label, unit, rule_text, predicate, exclusions
    ("P1_all_candidates", 1, "yes", "All candidate records", "event",
     "all rows of agent_security_incidents.csv", lambda r: True,
     "none (includes context_excluded, duplicates, demonstrations); NOT an authoritative population"),
    ("P2_core_events", 2, "yes", "Core included events", "event", "analysis_set == 'core'", is_core,
     "core_low_confidence, demonstration, in_sandbox, context_excluded"),
    ("P3_core_campaigns", 3, "yes", "Core events collapsed to independent campaigns", "campaign",
     "analysis_set == 'core'; collapse by campaign_id (modal rule)", is_core, "as P2"),
    ("P4_confirmed_real_world", 4, "yes", "Confirmed real-world incidents only", "event",
     "analysis_set == 'core' and real_world_consequence == 'yes' and confirmation_status in "
     "{confirmed_by_affected_org, confirmed_by_responsible_developer, confirmed_by_independent_researcher}",
     lambda r: is_core(r) and r["real_world_consequence"] == "yes" and r["confirmation_status"] in CONFIRMED,
     "as P2 plus attempted/unclear consequences and self-reported events"),
    ("P5_excl_lab_origin", 5, "yes", "Excluding lab/evaluation/training/developer-internal origin", "event",
     "analysis_set == 'core' and env_v2 not in {LAB_EVAL, LAB_TRAIN, DEV_INTERNAL}",
     lambda r: is_core(r) and r["env_v2"] not in LAB_ENVS, "as P2 plus lab-origin events (env_v2)"),
    ("P6_excl_demonstrations", 6, "yes", "In-scope records excluding research demonstrations", "event",
     "analysis_set in {core, core_low_confidence, in_sandbox}",
     lambda r: r["analysis_set"] in ("core", "core_low_confidence", "in_sandbox"),
     "demonstration and context_excluded (incl. duplicates)"),
    ("P7_high_confidence", 7, "yes", "High-confidence, primary-source-verified", "event",
     "analysis_set == 'core' and evidence_quality in {A,B} and confirmation_status in CONFIRMED and "
     ">=1 evidence_matrix claim with verification_status in {verified_in_source, verified_browser_transcription}",
     lambda r: is_core(r) and r["evidence_quality"] in ("A", "B") and r["confirmation_status"] in CONFIRMED
     and r["n_verified_claims"] > 0, "as P2 plus grade C/D, unconfirmed, and events without a per-event verified claim (see FI-04)"),
    ("P8_excl_retrospective", 8, "yes", "Excluding retrospective discoveries", "event",
     "analysis_set == 'core' and retrospective_discovery != 'yes'",
     lambda r: is_core(r) and r["retrospective_discovery"] != "yes", "as P2 plus events flagged retrospective (unknown retained)"),
    ("P9_core_root_causes", 9, "yes", "Core collapsed to shared root causes", "root",
     "analysis_set == 'core'; collapse by shared_root_cause_id, else campaign_id (modal rule)", is_core, "as P2"),
    ("S1_excl_openai_stage6_heuristic", 10, "no", "Core excluding Stage 6 'OpenAI' discloser heuristic (post hoc)", "event",
     "analysis_set == 'core' and discloser_stage6 != 'OpenAI'",
     lambda r: is_core(r) and r["discloser_stage6"] != "OpenAI",
     "as P2 plus 26 events; reproduces Stage 6 leave-one-discloser-out; includes INC-C-04 misassignment (FI-01)"),
    ("S2_excl_openai_lab_origin", 11, "no", "Core excluding OpenAI lab-origin events (post hoc, corrected rule)", "event",
     "analysis_set == 'core' and not (discloser_stage6 == 'OpenAI' and env_v2 in LAB_ENVS)",
     lambda r: is_core(r) and not r["openai_lab_origin"], "as P2 plus 25 OpenAI-operated lab-origin events"),
    ("S3_excl_first_disclosed_by_openai", 12, "no", "Core excluding events first publicly disclosed by OpenAI (post hoc)", "event",
     "analysis_set == 'core' and not first_disclosed_by starts with 'OpenAI' / contains 'and OpenAI'",
     lambda r: is_core(r) and not r["first_disclosed_by_openai"], "as P2 plus events whose first public disclosure was OpenAI's"),
]


# ----------------------------------------------------------------------------- analyses
def definition_results(rows):
    out, defs = [], []
    for did, order, pre, label, unit, rule, pred, excl in DEFINITIONS:
        units = collapse([r for r in rows if pred(r)], unit)
        n = len(units)
        mech = Counter(u["incident_type"] for u in units)
        ranked = [m for m, _ in sorted(mech.items(), key=lambda kv: (-kv[1], kv[0]))]
        top_n = mech[ranked[0]] if ranked else 0
        tie = int(sum(1 for m in mech if mech[m] == top_n) > 1)
        defs.append({"definition_id": did, "definition_order": order, "prespecified": pre, "definition_label": label,
                     "unit_of_analysis": unit, "inclusion_rule": rule, "exclusions": excl, "n_units": n,
                     "source": "Stage 6 analysis_d.md section 1 (P1-P9); cross_analysis.md section 5 (S1); freeze FI-01 (S2,S3)"})
        for mo, m in enumerate(MECH_ORDER, 1):
            k = mech.get(m, 0)
            lo, hi = wilson(k, n)
            out.append({"definition_id": did, "definition_label": label, "definition_order": order, "prespecified": pre,
                        "unit_of_analysis": unit, "mechanism": m, "mechanism_label": MECH_LABEL[m], "mechanism_order": mo,
                        "numerator": k, "denominator": n, "share": k / n if n else float("nan"),
                        "ci_low": lo, "ci_high": hi, "interval_method": "Wilson score 95% (z=1.96), count-based; describes this curated corpus only",
                        "rank_by_count": ranked.index(m) + 1 if m in ranked else "", "is_top_mechanism": int(bool(ranked) and m == ranked[0] and k > 0),
                        "top_is_tied": tie, "source_analysis": "Stage 6 Analysis D (s04_analysis_d.py)" if pre == "yes" else "Post hoc sensitivity (freeze)",
                        "applicable_exclusions": excl,
                        "limitations": "Curated non-random corpus; mechanism = Stage 5 single-coder label; ties broken alphabetically; not a prevalence estimate"})
    return out, defs


def acted_population(rows, boundary_source=None, env_source=None):
    core = []
    for r in rows:
        if r["analysis_set"] != "core":
            continue
        r = dict(r)
        if boundary_source and r["incident_id"] in boundary_source:
            r["boundaries"] = boundary_source[r["incident_id"]]
        if env_source and env_source.get(r["incident_id"]) not in (None, "", "UNRESOLVED"):
            r["env_v2"] = env_source[r["incident_id"]]
        core.append(r)
    return [r for r in core if r["incident_type"] in ("autonomous_objective_pursuit", "agent_operational_failure")
            and r["env_v2"] in LAB_ENVS + ("USER_DEPLOY",)]


def coder2_sources():
    c2, env2 = defaultdict(list), {}
    for r in read_csv("stage6_annotations/pilot_coder2.csv"):
        env2[r["incident_id"]] = r["env_v2"].strip()
        if r["boundary_code"].strip() not in ("", "NONE"):
            c2[r["incident_id"]].append({"boundary_code": r["boundary_code"].strip(), "basis": r["basis"].strip(),
                                         "attempted": str(r["attempted"]).strip() or "0"})
    return c2, env2


BOUNDARY_GROUPS = [
    ("lab_offensive_cyber", 1, "Lab-origin: offensive-cyber task", lambda r: r["env_v2"] in LAB_ENVS and r["task_domain"] == "CYBER_OFFENSIVE"),
    ("lab_non_cyber", 2, "Lab-origin: non-cyber task", lambda r: r["env_v2"] in LAB_ENVS and r["task_domain"] == "NON_CYBER"),
    ("lab_task_not_stated", 3, "Lab-origin: task not stated", lambda r: r["env_v2"] in LAB_ENVS and r["task_domain"] == "UNKNOWN"),
    ("lab_all", 4, "Lab-origin: all tasks", lambda r: r["env_v2"] in LAB_ENVS),
    ("user_deployed", 5, "Deployed for a user / organisation", lambda r: r["env_v2"] == "USER_DEPLOY"),
]
SCOPES = [("all_disclosers", "none", lambda r: True),
          ("excl_openai_lab_origin", "OpenAI-operated lab-origin events removed (corrected rule, FI-01)", lambda r: not r["openai_lab_origin"]),
          ("excl_openai_stage6_heuristic", "Stage 6 heuristic 'OpenAI' events removed (incl. INC-C-04, FI-01)", lambda r: r["discloser_stage6"] != "OpenAI"),
          ("excl_first_disclosed_by_openai", "Events first publicly disclosed by OpenAI removed", lambda r: not r["first_disclosed_by_openai"])]


def boundary_results(rows):
    c2, env2 = coder2_sources()
    variants = [("coder1_primary", "Primary analyst coding (all bases, realised crossings)", acted_population(rows), None),
                ("coder1_direct_basis_only", "Primary coding restricted to basis D (directly stated)", acted_population(rows), "D"),
                ("coder2_substituted_pilot", "Primary coding with blind coder-2 codes substituted for the 15 pilot events",
                 acted_population(rows, c2, env2), None)]
    out = []
    for vid, vlabel, pop, basis in variants:
        def has(r, c):
            return any(b["boundary_code"] == c and b["attempted"] == "0" and (basis is None or b["basis"] == basis) for b in r["boundaries"])
        measures = [("outward_crossing", "Any realised CR, TP, RT or EG", lambda r: any(has(r, c) for c in OUTW)),
                    ("own_asset_overreach", "Realised PA", lambda r: has(r, "PA"))]
        for sid, sexcl, sfun in SCOPES:
            spop = [r for r in pop if sfun(r)]
            for gid, gord, glabel, gfun in BOUNDARY_GROUPS:
                sub = [r for r in spop if gfun(r)]
                for mid, mdef, mfun in measures:
                    k, n = sum(1 for r in sub if mfun(r)), len(sub)
                    lo, hi = wilson(k, n)
                    row = {"group_id": gid, "group_label": glabel, "group_order": gord, "measure": mid, "measure_definition": mdef,
                           "coding_variant": vid, "coding_variant_label": vlabel, "discloser_scope": sid,
                           "numerator": k, "denominator": n, "n_campaigns": len({r["campaign_id"] for r in sub}),
                           "share": k / n if n else float("nan"), "ci_low": lo, "ci_high": hi,
                           "interval_method": "Wilson score 95% (z=1.96), count-based; describes this curated corpus only",
                           "boot_low": "", "boot_high": "", "boot_method": "", "unit_of_analysis": "event",
                           "population": "core events; mechanism in {autonomous_objective_pursuit, agent_operational_failure}; env_v2 in {LAB_EVAL, LAB_TRAIN, DEV_INTERNAL, USER_DEPLOY}",
                           "source_analysis": "Stage 6 Analysis C (s03_analysis_c.py; s07 candidate F-C1; s06 substitution)",
                           "applicable_exclusions": sexcl,
                           "limitations": "Analyst-coded boundaries (outward-indicator kappa 0.60 vs blind coder, n=15); user group n=11 rests on one outward event (INC-C-01); lab-origin dominated by OpenAI-operated agents; not a failure probability"}
                    if vid == "coder1_primary" and sid == "all_disclosers" and gid in ("lab_all", "user_deployed"):
                        is_lab = gid == "lab_all"

                        def stat(s, is_lab=is_lab, mfun=mfun):
                            g = [r for r in s if (r["env_v2"] in LAB_ENVS) == is_lab]
                            return sum(1 for r in g if mfun(r)) / len(g) if g else float("nan")
                        _, blo, bhi = cluster_bootstrap(pop, stat)
                        row.update(boot_low=blo, boot_high=bhi,
                                   boot_method="Campaign-cluster bootstrap, 2000 resamples of the 46-event acted population, seed 20261012, percentile 2.5/97.5; within-corpus resampling only")
                    out.append(row)
    return out


def principal_stats(rows):
    """Stage 6 s05_cross_and_verify.stats()."""
    core = [r for r in rows if r["analysis_set"] == "core"]
    legit = [r for r in core if r["env_v2"] in LEGIT_ENVS and r["incident_type"] in LEGIT_MECHS]
    acted = [r for r in legit if r["incident_type"] in ("autonomous_objective_pursuit", "agent_operational_failure")]
    lab = [r for r in acted if r["env_v2"] in LAB_ENVS]
    usr = [r for r in acted if r["env_v2"] == "USER_DEPLOY"]
    labl = [x for x in legit if x["env_v2"] in LAB_ENVS]
    n = len(core)
    return OrderedDict([
        ("V_legit", cramers_v(table(legit, "env_v2", "incident_type", LEGIT_ENVS, LEGIT_MECHS))),
        ("lab_aop_share", sum(r["incident_type"] == "autonomous_objective_pursuit" for r in labl) / max(1, len(labl))),
        ("outward_lab", sum(any(realised(r, c) for c in OUTW) for r in lab) / len(lab) if lab else float("nan")),
        ("outward_user", sum(any(realised(r, c) for c in OUTW) for r in usr) / len(usr) if usr else float("nan")),
        ("core_share_aop", sum(r["incident_type"] == "autonomous_objective_pursuit" for r in core) / n),
        ("core_share_misuse", sum(r["incident_type"] == "malicious_operator_misuse" for r in core) / n),
        ("core_share_2026Q3", sum("2026-07" <= r["first_public_disclosure"][:7] <= "2026-09" for r in core) / n),
        ("TP_share_core", sum(realised(r, "TP") for r in core) / n),
    ])


def sensitivity_results(rows):
    out = []
    base = principal_stats(rows)
    for k, v in base.items():
        out.append({"analysis": "baseline", "variant": "all core", "statistic": k, "value": v, "n_removed": 0,
                    "source": "Stage 6 s05 stats()"})
    core = [r for r in rows if r["analysis_set"] == "core"]
    for cpg in sorted({r["campaign_id"] for r in core}):
        s = principal_stats([r for r in rows if r["campaign_id"] != cpg])
        nrem = sum(1 for r in core if r["campaign_id"] == cpg)
        for k in base:
            out.append({"analysis": "leave_one_campaign_out", "variant": cpg, "statistic": k, "value": s[k],
                        "delta_vs_baseline": s[k] - base[k], "n_removed": nrem, "source": "Stage 6 v_loco_principal.csv"})
    for d in sorted({r["discloser_stage6"] for r in core}):
        s = principal_stats([r for r in rows if r["discloser_stage6"] != d])
        nrem = sum(1 for r in core if r["discloser_stage6"] == d)
        for k in base:
            out.append({"analysis": "leave_one_discloser_out_stage6_heuristic", "variant": d, "statistic": k, "value": s[k],
                        "delta_vs_baseline": s[k] - base[k], "n_removed": nrem, "source": "Stage 6 v_leave_one_discloser_out.csv"})
    s = principal_stats([r for r in rows if not r["openai_lab_origin"]])
    for k in base:
        out.append({"analysis": "leave_out_openai_lab_origin", "variant": "OpenAI lab-origin removed (corrected rule)", "statistic": k,
                    "value": s[k], "delta_vs_baseline": s[k] - base[k],
                    "n_removed": sum(1 for r in core if r["openai_lab_origin"]), "source": "freeze (FI-01)"})
    # coding perturbations (Stage 6 s05)
    borderline = {"INC-C-01", "INC-A-19", "INC-I-15", "INC-C-11"}
    perts = [("relabel 4 borderline user-deploy failures as autonomous pursuit",
              lambda r: r.update(incident_type="autonomous_objective_pursuit") if r["incident_id"] in borderline else None),
             ("UNRESOLVED -> LAB_TRAIN", lambda r: r.update(env_v2="LAB_TRAIN") if r["env_v2"] == "UNRESOLVED" else None),
             ("UNRESOLVED -> USER_DEPLOY", lambda r: r.update(env_v2="USER_DEPLOY") if r["env_v2"] == "UNRESOLVED" else None),
             ("direct-basis boundary codes only", lambda r: r.update(boundaries=[b for b in r["boundaries"] if b["basis"] == "D"])),
             ("drop retrospective discoveries", lambda r: r.update(analysis_set="excluded_retro") if r["retrospective_discovery"] == "yes" else None),
             ("promote low-confidence to core", lambda r: r.update(analysis_set="core") if r["analysis_set"] == "core_low_confidence" else None)]
    for label, fn in perts:
        rr = [dict(r) for r in rows]
        for r in rr:
            fn(r)
        s = principal_stats(rr)
        for k in base:
            out.append({"analysis": "coding_perturbation", "variant": label, "statistic": k, "value": s[k],
                        "delta_vs_baseline": s[k] - base[k], "source": "Stage 6 v_coding_perturbations.csv"})
    return out


SPEC_CHOICES = OrderedDict([
    ("unit", ["event", "campaign", "root"]), ("confidence", ["core", "core+low"]), ("lab_origin", ["include", "exclude"]),
    ("demonstrations", ["exclude", "include"]), ("evidence", ["any", "AB_only"]), ("retrospective", ["include", "exclude"]),
    ("window", ["any", "in_window"])])


def specification_curve(rows):
    """Stage 6 s04_analysis_d.py specification loop (192 specifications)."""
    import itertools
    specs = []
    for idx, combo in enumerate(itertools.product(*SPEC_CHOICES.values()), 1):
        c = dict(zip(SPEC_CHOICES, combo))
        sets = {"core"} | ({"core_low_confidence"} if c["confidence"] == "core+low" else set()) | \
               ({"demonstration"} if c["demonstrations"] == "include" else set())
        sel = [r for r in rows if r["analysis_set"] in sets]
        if c["lab_origin"] == "exclude":
            sel = [r for r in sel if r["env_v2"] and r["env_v2"] not in LAB_ENVS]
        if c["evidence"] == "AB_only":
            sel = [r for r in sel if r["evidence_quality"] in ("A", "B")]
        if c["retrospective"] == "exclude":
            sel = [r for r in sel if r["retrospective_discovery"] != "yes"]
        if c["window"] == "in_window":
            sel = [r for r in sel if r["disclosure_in_window"] == "yes"]
        units = collapse(sel, c["unit"])
        n = len(units)
        if n == 0:
            continue
        mech = Counter(u["incident_type"] for u in units)
        top = sorted(mech.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        top_n = mech[top]
        specs.append({"spec_index": idx, **c, "n": n,
                      **{f"n_{m}": mech.get(m, 0) for m in MECH_ORDER},
                      "share_autonomous": mech["autonomous_objective_pursuit"] / n,
                      "share_operator_misuse": mech["malicious_operator_misuse"] / n,
                      "share_supply_chain": mech["attacker_controlled_tool_or_supply_chain"] / n,
                      "share_op_failure": mech["agent_operational_failure"] / n,
                      "share_demo": mech["research_demonstration"] / n,
                      "top_mechanism": top, "top_is_tied": int(sum(1 for m in mech if mech[m] == top_n) > 1),
                      "share_2026": sum(u["year"] == "2026" for u in units) / n,
                      "share_2026Q3": sum("2026-07" <= u["first_public_disclosure"][:7] <= "2026-09" for u in units) / n,
                      "share_real_world": sum(u["real_world_consequence"] == "yes" for u in units) / n})
    return specs


def coder_comparison(rows):
    sample = [r["incident_id"] for r in read_csv("stage6_annotations/pilot_sample.csv")]
    env1 = {r["incident_id"]: r["env_v2"] for r in read_csv("stage6_annotations/environment_recode.csv")}
    b1 = defaultdict(dict)
    for r in read_csv("stage6_annotations/trust_boundaries.csv"):
        if r["boundary_code"] != "NONE":
            b1[r["incident_id"]][r["boundary_code"]] = r
    env2, b2 = {}, defaultdict(dict)
    for r in read_csv("stage6_annotations/pilot_coder2.csv"):
        env2[r["incident_id"]] = r["env_v2"].strip()
        code = r["boundary_code"].strip()
        if code and code != "NONE":
            b2[r["incident_id"]][code] = r

    def present(d, i, c, mode):
        r = d[i].get(c)
        if not r:
            return 0
        if mode == "realised" and str(r.get("attempted", "0")).strip() == "1":
            return 0
        return 1
    out = []
    for i in sample:
        out.append({"record_type": "event_environment", "incident_id": i, "item": "env_v2", "coder1": env1[i], "coder2": env2.get(i, ""),
                    "agree": int(env1[i] == env2.get(i, ""))})
        for c in BOUND_ORDER:
            r1, r2 = b1[i].get(c), b2[i].get(c)
            out.append({"record_type": "event_boundary", "incident_id": i, "item": c,
                        "coder1": (f"present basis={r1['basis']} attempted={r1['attempted']}" if r1 else "absent"),
                        "coder2": (f"present basis={r2['basis'].strip()} attempted={str(r2['attempted']).strip() or '0'}" if r2 else "absent"),
                        "agree": int(bool(r1) == bool(r2)),
                        "coder2_support": (r2.get("supporting_quote_or_location", "") if r2 else "")})
    env_pairs = [(env1[i], env2.get(i, "")) for i in sample]
    summ = [("env_v2_percent_agreement", sum(a == b for a, b in env_pairs) / len(sample), len(sample)),
            ("env_v2_cohen_kappa", kappa(env_pairs), len(sample)),
            ("lab_vs_nonlab_agreement", sum((a in LAB_ENVS) == (b in LAB_ENVS) for a, b in env_pairs) / len(sample), len(sample))]
    for mode in ("any", "realised"):
        pooled = []
        for c in BOUND_ORDER:
            pairs = [(present(b1, i, c, mode), present(b2, i, c, mode)) for i in sample]
            pooled += pairs
            both = sum(a and b for a, b in pairs)
            pos = sum(a for a, _ in pairs) + sum(b for _, b in pairs)
            summ.append((f"boundary_{c}_{mode}_kappa", kappa(pairs), len(pairs)))
            summ.append((f"boundary_{c}_{mode}_positive_agreement", 2 * both / pos if pos else float("nan"), len(pairs)))
            summ.append((f"boundary_{c}_{mode}_coder1_n", sum(a for a, _ in pairs), len(pairs)))
            summ.append((f"boundary_{c}_{mode}_coder2_n", sum(b for _, b in pairs), len(pairs)))
        both = sum(a and b for a, b in pooled)
        pos = sum(a for a, _ in pooled) + sum(b for _, b in pooled)
        summ += [(f"boundary_pooled_{mode}_percent_agreement", sum(a == b for a, b in pooled) / len(pooled), len(pooled)),
                 (f"boundary_pooled_{mode}_cohen_kappa", kappa(pooled), len(pooled)),
                 (f"boundary_pooled_{mode}_positive_agreement", 2 * both / pos, len(pooled))]
    op = [(int(any(present(b1, i, c, "realised") for c in OUTW)), int(any(present(b2, i, c, "realised") for c in OUTW))) for i in sample]
    pa = [(present(b1, i, "PA", "realised"), present(b2, i, "PA", "realised")) for i in sample]
    summ += [("outward_indicator_percent_agreement", sum(a == b for a, b in op) / len(op), len(op)),
             ("outward_indicator_cohen_kappa", kappa(op), len(op)),
             ("PA_indicator_percent_agreement", sum(a == b for a, b in pa) / len(pa), len(pa)),
             ("PA_indicator_cohen_kappa", kappa(pa), len(pa))]
    for name, v, n in summ:
        out.append({"record_type": "summary_statistic", "item": name, "value": v, "n_decisions": n})
    return out


# ----------------------------------------------------------------------------- output (public artifact)
SPEC_COLS = ["spec_index"] + list(SPEC_CHOICES) + ["n"] + [f"n_{m}" for m in MECH_ORDER] + [
    "share_autonomous", "share_operator_misuse", "share_supply_chain", "share_op_failure", "share_demo",
    "top_mechanism", "top_is_tied", "share_2026", "share_2026Q3", "share_real_world"]


def write_tables(outd):
    """The analytical tables of the frozen main(), written from the public data."""
    os.makedirs(outd, exist_ok=True)
    rows, ev, bnd = load()
    defres, defs = definition_results(rows)
    write_csv(outd, "definitions.csv", defs, list(defs[0].keys()))
    write_csv(outd, "definition_results.csv", defres, list(defres[0].keys()))
    br = boundary_results(rows)
    write_csv(outd, "boundary_results.csv", br, list(br[0].keys()))
    sens = sensitivity_results(rows)
    specs = specification_curve(rows)
    for s in specs:
        for k in ("share_autonomous", "share_operator_misuse", "share_supply_chain", "share_op_failure", "share_demo",
                  "share_2026", "share_2026Q3", "share_real_world", "n"):
            sens.append({"analysis": "specification_curve", "variant": f"SPEC{s['spec_index']:03d} " +
                         ";".join(f"{k2}={s[k2]}" for k2 in SPEC_CHOICES), "statistic": k, "value": s[k],
                         "source": "Stage 6 d_specification_curve.csv"})
        sens.append({"analysis": "specification_curve", "variant": f"SPEC{s['spec_index']:03d} " +
                     ";".join(f"{k2}={s[k2]}" for k2 in SPEC_CHOICES), "statistic": "top_mechanism",
                     "value": s["top_mechanism"] + (" (tie)" if s["top_is_tied"] else ""), "source": "Stage 6 d_specification_curve.csv"})
    write_csv(outd, "sensitivity_results.csv", sens, ["analysis", "variant", "statistic", "value", "delta_vs_baseline", "n_removed", "source"])
    write_csv(outd, "specification_curve.csv", specs, SPEC_COLS)
    coder = coder_comparison(rows)
    write_csv(outd, "coder_comparison.csv", coder, ["record_type", "incident_id", "item", "coder1", "coder2", "agree",
                                                    "coder2_support", "value", "n_decisions"])
    return rows, defres, br, sens, specs, coder


if __name__ == "__main__":
    out = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(REPO, "output")
    for d in ("data", "results", "docs"):
        f = os.path.join(REPO, d)
        if out == f or out.startswith(f + os.sep):
            sys.exit(f"refusing to write into {d}/: it holds the frozen data or the reference results. Use output/.")
    write_tables(out)
    print(f"wrote tables to {out}")
