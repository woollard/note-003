"""
Lightweight checks for the Technical Note 03 artifact (standard-library unittest).

    python3 -m unittest discover -s tests -v

These are structural and computational checks. Passing them shows that the data are internally consistent
and that the analysis reproduces the note; it does not independently verify the underlying source evidence.
"""
import contextlib
import csv
import hashlib
import io
import os
import subprocess
import sys
import tempfile
import unittest
from collections import Counter

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(REPO, "analysis"))

import tn03_analysis as T      # noqa: E402
import reproduce_note          # noqa: E402

FROZEN_TN03_V1_SHA256 = {      # from the TN03-v1 manifest.sha256 (private package), for the identical tables
    "definition_results.csv": "b46b5729d4d822f7504e3b9b08b40d25e51b530005c82e0f2f959e218a7365e5",
    "definitions.csv": "e8b77e335badcf65ead39a589c307d991d9c6240ee9fb887d605e09aeb7513c0",    # definitions_frozen.csv
    "boundary_results.csv": "28c9118b212d7f87ff207da7d89be01fe1ce315e5b3f5b518bd0f92ab37a9f31",
    "coder_comparison.csv": "4b3870c7fd29f7a6b8feebca2c29a79748db6563586663893605c0d48ffb42ca",
}
V010_DATA_SHA256 = {           # agent-security-measurement v0.1.0 (commit f556084)
    "data/campaigns.csv": "fcaa76b028906714b481b43a2834990cde280e7bee740b5175f65030d8736cae",
    "data/incidents.csv": "4fc9999361d2c16f752d0755a243cb05553500329a5affca02b708b688c87158",
    "data/sources.csv": "cce75c4792d38df5d9c770318184305a263ce91159bfe118c27344cd6f2c17c7",
}


def sha(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def read(rel):
    with open(os.path.join(REPO, rel), newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


ROWS, _EV, _BND = T.load()
CORE = [r for r in ROWS if r["analysis_set"] == "core"]


class Integrity(unittest.TestCase):
    def test_checksums(self):
        for listing, base in (("data/SHA256SUMS", REPO), ("results/SHA256SUMS", os.path.join(REPO, "results"))):
            with open(os.path.join(REPO, listing)) as f:
                for line in f:
                    digest, rel = line.split(maxsplit=1)
                    self.assertEqual(sha(os.path.join(base, rel.strip())), digest, rel)

    def test_data_is_the_v010_release(self):
        for rel, digest in V010_DATA_SHA256.items():
            self.assertEqual(sha(os.path.join(REPO, rel)), digest, rel)

    def test_tables_identical_to_tn03_v1(self):
        for name, digest in FROZEN_TN03_V1_SHA256.items():
            self.assertEqual(sha(os.path.join(REPO, "results", name)), digest, name)


class Corpus(unittest.TestCase):
    def test_identifiers_and_references(self):
        ids = [r["incident_id"] for r in ROWS]
        self.assertEqual(len(ids), 245)
        self.assertEqual(len(set(ids)), 245)
        idset = set(ids)
        for r in ROWS:
            if r["duplicate_of"]:
                self.assertIn(r["duplicate_of"], idset)
                self.assertEqual(r["analysis_set"], "context_excluded")
        for rel in ("data/annotations/environment_recode.csv", "data/annotations/task_domain.csv",
                    "data/annotations/trust_boundaries.csv", "data/annotations/pilot_sample.csv",
                    "data/annotations/pilot_coder2.csv"):
            for x in read(rel):
                self.assertIn(x["incident_id"], idset, rel)
        # evidence claims refer to a record or to one of the documented aggregate references (capability and
        # exposure rows, registers, campaign- or programme-level claims), as in the v0.1.0 verify.py
        import verify
        src = read("data/sources.csv")
        self.assertEqual(len(src), 1096)
        self.assertLessEqual({x["incident_id"] for x in src}, idset | verify.AGGREGATE_REFS)
        claims = [x["claim_id"] for x in src if x["incident_id"] != "CAP"]
        self.assertEqual(len(claims), len(set(claims)))
        self.assertTrue(all(x["source_url"] or x["verification_status"] in ("fetch_failed",) or x["incident_id"] in
                            verify.AGGREGATE_REFS or x["location"] for x in src))

    def test_partition_and_units(self):
        sets = Counter(r["analysis_set"] for r in ROWS)
        self.assertEqual(sets, {"core": 87, "context_excluded": 65, "demonstration": 56,
                                "core_low_confidence": 22, "in_sandbox": 15})
        self.assertEqual(sum(1 for r in ROWS if r["duplicate_of"]), 30)
        self.assertEqual(len({r["campaign_id"] for r in CORE}), 72)
        self.assertEqual(len({r["root_unit"] for r in CORE}), 68)
        self.assertTrue(all(r["campaign_id"] for r in ROWS))

    def test_campaign_table_agrees_with_records(self):
        camps = {c["campaign_id"]: c for c in read("data/campaigns.csv")}
        self.assertEqual(set(camps), {r["campaign_id"] for r in ROWS})
        for cid, c in camps.items():
            members = sorted(r["incident_id"] for r in ROWS if r["campaign_id"] == cid)
            self.assertEqual(sorted(c["member_incident_ids"].split(";")), members, cid)
        units = {u["unit_id"]: u for u in T.collapse(CORE, "campaign")}
        for cid, u in units.items():
            self.assertEqual(camps[cid]["core_unit_mechanism"], u["incident_type"], cid)

    def test_classification_completeness(self):
        for r in ROWS:
            self.assertIn(r["incident_type"], T.MECH_ORDER, r["incident_id"])
        envs = {x["incident_id"]: x["env_v2"] for x in read("data/annotations/environment_recode.csv")}
        for r in ROWS:
            if r["analysis_set"] in ("core", "core_low_confidence", "in_sandbox"):
                self.assertIn(envs.get(r["incident_id"]), T.ENV_ORDER, r["incident_id"])
        for r in CORE:
            self.assertIn(r["disclosure_in_window"], ("yes", "no"))
            self.assertEqual(r["disclosure_in_window"] == "yes",
                             T.WINDOW_START <= r["first_public_disclosure"][:10] <= T.WINDOW_END, r["incident_id"])

    def test_boundary_subset(self):
        acted = T.acted_population(ROWS)
        self.assertEqual(len(acted), 46)
        self.assertTrue(all(r["analysis_set"] == "core" for r in acted))
        self.assertEqual(Counter(r["env_v2"] in T.LAB_ENVS for r in acted), {True: 35, False: 11})
        lab = [r for r in acted if r["env_v2"] in T.LAB_ENVS]
        self.assertEqual(Counter(r["task_domain"] for r in lab),
                         {"CYBER_OFFENSIVE": 16, "NON_CYBER": 16, "UNKNOWN": 3})
        # outward and own-asset indicators overlap; attempted crossings never count
        both = [r for r in acted if any(T.realised(r, c) for c in T.OUTW) and T.realised(r, "PA")]
        self.assertGreater(len(both), 0)
        for r in acted:
            for b in r["boundaries"]:
                if b["attempted"] != "0":
                    self.assertFalse(T.realised(dict(r, boundaries=[b]), b["boundary_code"]))


class Analysis(unittest.TestCase):
    def test_reproduce_note(self):
        with tempfile.TemporaryDirectory() as tmp, contextlib.redirect_stdout(io.StringIO()) as buf:
            status = reproduce_note.main(["--out", tmp])
        self.assertEqual(status, 0, buf.getvalue()[-4000:])
        self.assertIn("ALL MATCH", buf.getvalue())

    def test_collapse_rule(self):
        """Modal value per unit; ties go to the earliest-disclosed member (TN03-v1 collapse)."""
        a = {"incident_id": "a", "campaign_id": "C", "root_unit": "C", "first_public_disclosure": "2025-02-01",
             "incident_type": "x", "env_v2": "", "setting": "", "evidence_quality": "A", "confirmation_status": "",
             "real_world_consequence": "no", "boundaries": []}
        b = dict(a, incident_id="b", first_public_disclosure="2025-01-01", incident_type="y")
        u = T.collapse([a, b], "campaign")
        self.assertEqual(len(u), 1)
        self.assertEqual(u[0]["incident_type"], "y")
        self.assertEqual(u[0]["n_members"], 2)

    def test_kappa(self):
        self.assertAlmostEqual(T.kappa([(1, 1), (0, 0), (1, 0), (0, 0)]), 0.5)

    def test_v010_scripts_still_pass(self):
        p = subprocess.run([sys.executable, "-I", os.path.join(REPO, "analysis", "verify.py")],
                           capture_output=True, text=True)
        self.assertEqual(p.returncode, 0, p.stdout[-2000:])
        self.assertIn("VERIFICATION PASSED", p.stdout)

    def test_refuses_to_overwrite_frozen_dirs(self):
        for d in ("data", "results"):
            p = subprocess.run([sys.executable, "-I", os.path.join(REPO, "analysis", "tn03_analysis.py"),
                                os.path.join(REPO, d)], capture_output=True, text=True)
            self.assertNotEqual(p.returncode, 0)


if __name__ == "__main__":
    unittest.main()
