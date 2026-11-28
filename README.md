# Technical Note 03 — What Counts as an Agent Security Failure? Population Definitions and Trust Boundaries in Reported AI Agent Incidents

David M. Woollard · Technical note published October 2026 · <https://labs.standard.ai/notes/Note-03.pdf>

This repository is the research artifact for Technical Note 03. It contains:
- the privacy-reviewed incident corpus and its classification and trust-boundary annotations;
- the second-coder pilot;
- the codebook and methodology;
- the deterministic analysis that reproduces the note's numbers from the record-level data.

Everything runs offline with the Python standard library.

## Overview

Reports of AI agents crossing security boundaries come from very different places: lab evaluations,
developers' own workloads, and deployments for users. This study asks how much the characterization of
"agent security failures" changes when the measured population changes. Three choices are varied:
- which records count;
- whether connected reports are counted as events, campaigns or shared root causes;
- which operating environment the observations come from.

It does not ask which class of agent is more dangerous; the data cannot answer that.

**The corpus.** 245 candidate records were assembled from public incident reports, developer
disclosures, research registers and security reporting, mostly from January 2024 to September 2026.
After duplicates, out-of-scope records, research demonstrations, in-sandbox behavior and
lower-confidence reports are set aside, the core contains 87 events in 72 campaigns. The collection is
intentionally heterogeneous. It is a curated set of public disclosures, not a sample of deployed agents
or of incidents.

**Principal findings.**
- **The mechanism ranking depends on the population definition.**
  - In the 87 core events, autonomous pursuit of an assigned objective is the largest mechanism
    category (36/87). Attacker-operated misuse has 20/87.
  - Excluding lab, evaluation, training and developer-internal origins reverses this: 2/52 against
    20/52.
  - Collapsing the core to 68 shared root causes gives a tie at 20/68 each.
- **Documented boundary crossings differ between reported environments.**
  - The comparison covers 46 core events in which the agent acted without an attacker operating it.
  - Documented outward crossings occur in 30/35 lab-origin events and 1/11 user-deployment events.
  - 10/11 user-deployment events instead document overreach on the principal's own assets.
  - This contrast is more tentative. 25 of the 35 lab events involve OpenAI-operated agents, and the
    two environments reach the public through different disclosure channels.

These are counts within a curated disclosure corpus, not incident rates, risk comparisons or causal
effects. The main conclusion is methodological: the apparent empirical answer changes with the
definition of the measured population.

## Corpus and methodology

Detailed documentation is in [`docs/methodology.md`](docs/methodology.md), the codebook in
[`docs/codebook.md`](docs/codebook.md), the limitations in [`docs/limitations.md`](docs/limitations.md)
and the privacy treatment in [`docs/redaction_policy.md`](docs/redaction_policy.md). These documents
are carried over unchanged from the earlier public release (see "Data and provenance").

**Assembly.** Candidates came from five overlapping collection streams, recorded per record in
`source_stream`:

| Collection stream | Candidate records |
|---|---:|
| Curated developer campaigns (OpenAI, Anthropic) | 24 |
| Targeted incident gaps | 18 |
| Broader incident search | 131 |
| OWASP-derived or prior curated records | 14 |
| 2024 registers (OpenAI and METR registers, other 2024 sources) | 58 |
| **Total** | **245** |

The streams overlap. The 245 records are candidates, not 245 independently discovered incidents.
- **Retrieval:** all public sources were retrieved on 2026-10-12.
- **Evidence rules:** each factual claim was recorded with its source URL, location and a short excerpt.
  Occurrence, detection and first-disclosure dates are kept separate.
- **Media:** media reports were used only where no primary source could be found, and are graded
  accordingly.

**Disclosure window.** The nominal window is 2024-01-01 to 2026-09-30. Five core events first disclosed
in early October 2026 are retained and flagged `disclosure_in_window = no`. They belong to four
campaigns.

**Inclusion tiers** (`analysis_set`). These are assigned under the criteria in `docs/codebook.md` §2.
The tiers partition the 245 candidates.

| Disposition or unit | Count |
|---|---:|
| Candidate records | 245 |
| Duplicate records (`context_excluded` with `duplicate_of`) | 30 |
| Other context exclusions (out of scope, unsupported, non-agentic) | 35 |
| Research demonstrations (`demonstration`) | 56 |
| In-sandbox evaluation behavior (`in_sandbox`) | 15 |
| Lower-confidence real-world events (`core_low_confidence`: media-only, disputed, unverified) | 22 |
| **Core included events** (`core`) | **87** |
| Core independent campaigns | 72 |
| Core shared-root-cause units | 68 |
| Core events in the agent-acted boundary comparison | 46 |

The categories down to "core included events" partition the candidates. Campaign and root-cause counts
are aggregations of the core, and the 46-event comparison is a subset of it.

**Events, campaigns and shared root causes.**

| Unit | Identifier | Meaning |
|---|---|---|
| Event | `incident_id` | One distinguishable event |
| Campaign | `campaign_id` | Events connected by a causal chain or the same agent population, or explicitly linked by the sources |
| Root cause | `shared_root_cause_id` if set, else `campaign_id` | Campaigns by different agents that share one environment failure |

**Aggregation.** When events are collapsed to a campaign or root cause, each classification takes the
modal value among the unit's selected members. Ties go to the earliest-disclosed member. The unit's
disclosure date is its first member's. Its `real_world_consequence` is "yes" if any member's is.

**Mechanism** (`incident_type`, the Stage 5 classification, by a single coder). There are seven categories:

| Value | Meaning |
|---|---|
| `autonomous_objective_pursuit` | The agent pursued its assigned task beyond its authorised scope |
| `agent_operational_failure` | A destructive or unsafe action, with no attacker |
| `prompt_injection_or_hijack` | Attacker content redirected the agent |
| `attacker_controlled_tool_or_supply_chain` | A malicious package, extension, MCP server or agent configuration was involved |
| `malicious_operator_misuse` | A threat actor operated the agent ("attacker-operated misuse" in the note) |
| `research_demonstration` | Shown by researchers; no real-world victim |
| `in_sandbox_eval` | Boundary-testing inside evaluation or training infrastructure |

The note's principal comparison shows two of these categories. All seven stay in every denominator, and
any of them can be the largest category.

**Operating environment** (`env_v2`, in `data/annotations/environment_recode.csv`).
- **Values:** `LAB_EVAL`, `LAB_TRAIN`, `DEV_INTERNAL`, `USER_DEPLOY`, `ATTACKER_OPERATED` and
  `UNRESOLVED`. The field is recoded independently of mechanism for the 124 core, lower-confidence and
  in-sandbox records.
- **Groupings:** lab origin is `LAB_EVAL`, `LAB_TRAIN` or `DEV_INTERNAL`; user deployment is
  `USER_DEPLOY`.
- **Do not use `setting`:** the older `setting` column in `incidents.csv` was assigned from the
  mechanism label for 42 of the 87 core events. It is never crossed with mechanism.

**Trust boundaries** (`data/annotations/trust_boundaries.csv`). There are ten codes, and an event can
carry several.
- **Recorded per code:** a `basis` (`D` directly stated in the source-derived text, `I` interpreted)
  and an `attempted` flag (`0` realised, `1` attempted or unconfirmed).
- **Outward crossing:** a realised `CR` (credential or privileged resource), `TP` (third-party system),
  `RT` (unrelated real target) or `EG` (external network).
- **Own-asset overreach:** a realised `PA` (principal authority).
- **Overlap:** an event can satisfy both indicators. Attempted crossings never count.
- **Task domain:** the lab-origin assigned-task annotation (`task_domain`: `CYBER_OFFENSIVE`,
  `NON_CYBER`, `UNKNOWN`) was added after the initial analysis and is exploratory.

**Boundary subset.** The 46 events are the core events classified as autonomous objective pursuit or
operational failure, with `env_v2` lab-origin or `USER_DEPLOY`. In these, the agent acted without an
attacker operating it. 35 are lab-origin and 11 are user-deployed.

**Evidence and confidence.**
- **`evidence_quality`:** A, B, C or D, from a primary technical report with a timeline down to media
  only.
- **`confirmation_status`:** for example, confirmed by the affected organisation, the responsible
  developer or an independent researcher; self-reported by the user; media only; or disputed.
- **`retrospective_discovery`:** yes, no or unknown. 69 of the 87 core events are `unknown`.
- **Per-claim status:** each evidence claim in `data/sources.csv` carries a `verification_status`. Of
  1,096 claims, 764 are `verified_in_source` and 10 `verified_browser_transcription`. The others
  include `value_from_retrieved_file`, `unverified_snippet`, `fetch_failed`,
  `conflicts_with_other_source` and `verified_webfetch_summary`.
- **Uncertainty is kept:** media-only, disputed and aggregate-register evidence is marked, not
  resolved.

**Independent-coding pilot.** A blind second coder recoded a stratified sample of 15 events from the
primary sources, without seeing the primary labels (`data/annotations/pilot_sample.csv`,
`pilot_coder2.csv`). The primary annotations are recorded as coder `analyst-1`. The mechanism taxonomy
was coded by one analyst and was not double-coded.

**Tools and infrastructure.** No model API, cloud infrastructure or automated classifier is part of
the analysis, and none is needed to reproduce it. Each claim's `verification_status` records how the
evidence was retrieved, including browser transcriptions where scripted fetches were refused.

## Population definitions

Each definition answers a different measurement question: what counts as an incident, how connected
reports are grouped, and which origins are included. The nine definitions P1–P9 were specified during
the analysis, before the final freeze. S1–S3 are post hoc exclusions, added at the freeze to examine
source concentration. The definitions overlap heavily and are not independent samples. P1 includes
duplicates and excluded material; it is shown for completeness and is not an authoritative incident
population.

| ID | Definition | Unit | n | Autonomous pursuit | Attacker-operated misuse |
|---|---|---|---:|---:|---:|
| P1 | All candidate records (non-authoritative) | event | 245 | 57 | 35 |
| P2 | Core included (`analysis_set = core`) | event | 87 | 36 | 20 |
| P3 | Core collapsed to campaigns | campaign | 72 | 24 | 20 |
| P4 | Core, real-world consequence and confirmed | event | 70 | 32 | 17 |
| P5 | Core excluding lab/evaluation/training/developer-internal origin | event | 52 | 2 | 20 |
| P6 | In scope excluding demonstrations (core, lower-confidence, in-sandbox) | event | 124 | 40 | 22 |
| P7 | Core, evidence A/B, confirmed, ≥ 1 verified claim | event | 75 | 31 | 19 |
| P8 | Core excluding retrospective discoveries (`unknown` kept) | event | 77 | 26 | 20 |
| P9 | Core collapsed to shared root causes | root cause | 68 | 20 | 20 |
| S1 | Core excluding the Stage 6 "OpenAI" discloser heuristic (post hoc) | event | 61 | 12 | 20 |
| S2 | Core excluding OpenAI-operated lab-origin events (post hoc) | event | 62 | 12 | 20 |
| S3 | Core excluding events first publicly disclosed by OpenAI (post hoc) | event | 68 | 18 | 20 |

The exact rules are in `results/definitions.csv` and in `DEFINITIONS` in `analysis/tn03_analysis.py`,
which is normative.

**The three OpenAI exclusions.** They distinguish who operated the agent from who disclosed the event.
- **S1:** reproduces an earlier heuristic, which labels an event "OpenAI" by identifier prefix or by
  "OpenAI" in `first_disclosed_by`. That label mostly captures OpenAI-operated agents, and it also
  catches one user's own session (INC-C-04).
- **S2:** applies the corrected rule, removing only OpenAI-operated agents in lab environments.
- **S3:** uses a text match on `first_disclosed_by`.

The note reports S2 and S3; S1 is included here because it is part of the frozen analysis.

## Repository structure

```text
README.md, LICENSE (Apache-2.0), LICENSE-CODE (MIT), LICENSE-DATA (CC BY 4.0), NOTICE, CITATION.cff, requirements.txt
data/                                  the privacy-reviewed corpus (unchanged from agent-security-measurement v0.1.0)
    incidents.csv                      245 candidate records: identifiers, groupings, dates, tiers, mechanism, evidence, sources
    sources.csv                        1,096 evidence claims: source URL, location, short excerpt, verification status
    campaigns.csv                      one row per campaign: members, root unit, campaign-level classification
    annotations/environment_recode.csv operating environment (env_v2) for 124 records
    annotations/task_domain.csv        assigned-task domain for lab-origin records
    annotations/trust_boundaries.csv   boundary codes with basis and attempted flags
    annotations/pilot_sample.csv       the 15 pilot events
    annotations/pilot_coder2.csv       blind second-coder codes with supporting locations
    SHA256SUMS                         checksums of the public data files
docs/                                  codebook, methodology, provenance, limitations, redaction policy (from v0.1.0)
analysis/
    tn03_analysis.py                   the frozen TN03-v1 analysis rules, run on data/ (Apache-2.0)
    reproduce_note.py                  recomputes and checks every number in the note (Apache-2.0)
    note03_reported.json               values as printed in the note (used only for comparison)
    analyze.py, verify.py              the v0.1.0 principal-findings analysis and data checks (MIT, unchanged)
results/                               reference tables generated by tn03_analysis.py from data/
    definitions.csv                    P1-P9 and S1-S3 with their exact rules
    definition_results.csv             mechanism counts, shares and Wilson intervals under every definition
    boundary_results.csv               boundary measures by group, coding variant and discloser scope
    sensitivity_results.csv            leave-one-campaign-out, leave-one-discloser-out, coding perturbations, specification curve
    specification_curve.csv            the 192 specifications in wide form
    coder_comparison.csv               primary versus second coder, per event and code, and agreement statistics
    SHA256SUMS
tests/test_artifact.py                 integrity, partition, aggregation, subset and expected-result checks
```

## Getting started

Requirements: Python 3.9 or later, tested with 3.12 and 3.14 on macOS. No third-party packages are needed.

```bash
git clone https://github.com/woollard/note-003.git
```

```bash
cd note-003
```

A virtual environment is optional, since nothing is installed. To use one anyway:

```bash
python3 -m venv .venv
```

```bash
source .venv/bin/activate
```

## Reproducing the reported results

This workflow makes no model calls and needs no credentials, cloud infrastructure or retrieval of live
sources. It costs nothing and only reads `data/` and `results/`.

```bash
python3 analysis/reproduce_note.py
```

It reads the record-level data and applies the frozen population definitions, aggregation and
boundary rules. It then:
1. prints the corpus disposition, the collection streams, P1–P9 and S1–S3, the boundary table, the
   source-concentration checks, the boundary sensitivity checks, the specification curve and the pilot
   agreement;
2. compares 62 reported quantities with the note;
3. writes the analytical tables to `output/` and checks that they are byte-identical to `results/`.

It ends with `ALL MATCH`. Expected boundary results:

| Selected agent-acted group | Events | Outward crossing | Own-asset overreach |
|---|---:|---:|---:|
| Lab, offensive-cyber task | 16 | 15 | 4 |
| Lab, non-cyber task | 16 | 12 | 1 |
| Lab, task not stated | 3 | 3 | 1 |
| Lab, all tasks | 35 | 30 | 6 |
| User deployment | 11 | 1 | 10 |

**Source concentration** (post hoc; descriptive):
- **Lab campaigns:** the 35 lab-origin events form 23 campaigns.
- **OpenAI involvement:**
  - 25 of the 35 involve OpenAI-operated agents.
  - Only 19 of the 35 were first publicly disclosed by OpenAI.
  - 15 of the 16 non-cyber lab events involve OpenAI-operated agents.
- **Excluding OpenAI-operated lab events (S2 rule):** 10 lab events remain, in nine campaigns. All 10
  are coded as outward crossings, against 1/11 for user deployments. Only one non-cyber lab event
  remains.
- **Excluding first OpenAI disclosures instead (S3 rule):** 15/16 lab outward crossings.

**Boundary sensitivity** (descriptive):

| Check | Lab outward | User outward |
|---|---:|---:|
| Primary coding | 30/35 | 1/11 |
| Directly stated (`basis = D`) codes only | 25/35 | 1/11 |
| Second-coder codes substituted for the 15 pilot events | 32/35 | 1/11 |
| Leave one campaign out (72 runs) | share 0.833–0.882 | — |

**Specification curve.** The curve covers 192 combinations of seven choices:

| Choice | Options |
|---|---|
| unit | event, campaign, root cause |
| confidence | core, core plus low-confidence |
| lab origin | include, exclude |
| demonstrations | exclude, include |
| evidence | any, A/B only |
| retrospective discoveries | include, exclude |
| disclosure window | any, in window |

The largest mechanism category across the 192 specifications:

| Largest category | Specifications |
|---|---:|
| Attacker-operated misuse | 115 |
| Research demonstration | 44 |
| Autonomous objective pursuit | 27 |
| Operational failure | 6 |

- **Lab origin excluded:** misuse is the largest category in all 96 specifications that exclude lab
  origin.
- **Ties:** two specifications tie for the top category, and the frozen rule breaks ties
  alphabetically. Both are flagged in `results/specification_curve.csv` (`top_is_tied`).
- **Overlap:** the specifications overlap, so they are not 192 independent replications.

**Second-coder pilot** (15 events, unconditional Cohen's κ):

| Indicator | Agreement | κ |
|---|---:|---:|
| Operating environment (`env_v2`) | 14/15 | 0.914 |
| Outward crossing (realised) | 12/15 | 0.595 |
| Principal-authority overreach (realised `PA`) | 13/15 | 0.444 |
| All ten boundary codes, pooled (150 decisions) | — | 0.719 any / 0.698 realised |

The note does not print the principal-authority agreement count; 13/15 is computed from the
annotations. Count-based Wilson intervals for every share are in `results/definition_results.csv` and
`results/boundary_results.csv`. So are the campaign-cluster bootstrap intervals for the lab-versus-user
boundary measures (2,000 resamples, `random.Random(20261012)`). The intervals describe fractions within
this curated corpus, not real-world probabilities.

To run only the tables, or the original v0.1.0 scripts:

```bash
python3 analysis/tn03_analysis.py output
```

```bash
python3 analysis/verify.py
```

```bash
python3 analysis/analyze.py
```

`verify.py` and `analyze.py` are the earlier release's schema, integrity and principal-findings scripts,
included unchanged. `verify.py` prints `VERIFICATION PASSED`.

To run the checks:

```bash
python3 -m unittest discover -s tests -v
```

**What validation shows.** The checks are structural and computational:
- identifiers are unique;
- references resolve;
- the tiers partition the candidates;
- campaigns agree with their members;
- classifications are complete;
- the disclosure-window flags agree with the dates;
- the published numbers follow from the annotations.

They do not, and cannot, show that each incident happened as described or that each classification is
correct. That requires re-reading the cited sources.

## Data and provenance

**Three artifacts are involved.**

1. **TN03-v1**, the private frozen evidence package, created 2026-10-12.
   - **Contents:** the unredacted 245-record inventory, source evidence, annotations, campaign
     mappings, population definitions, the full analysis (`reproduce.py`) and its verification.
   - **Hashes:** the study directory was not under version control, so no source commit exists. A
     SHA-256 manifest serves instead: `frozen_tn03_v1.zip` `96d6b9ae…2a9b1d`, `manifest.sha256`
     `a535f0a7…b363390`, `reproduce.py` `792e171f…8b98c`.
   - **Availability:** the package is retained privately and is not distributed.
2. **agent-security-measurement v0.1.0**, the earlier public release: annotated tag `v0.1.0`, commit
   `f556084`, <https://github.com/woollard/agent-security-measurement>. It has no separate GitHub Release
   object.
   - **What it is:** a privacy-reviewed derivative of TN03-v1, with the 245 records, source references,
     campaigns, annotations, codebook, documentation and an MIT-licensed analysis of the principal
     findings.
   - **Redaction:** names and handles of private individuals and other identifying details were
     selectively redacted. 55 cells in 20 records of `incidents.csv` and 175 cells in 57 claims of
     `sources.csv` were changed, and only free-text and URL fields were affected
     (`docs/redaction_policy.md`, `docs/provenance.md`).
   - **Not public:** the redaction log and the original values are private.
   - That repository remains available and is unchanged.
3. **This repository**, which adds no records and restores no redacted information.
   - **Reused unchanged from v0.1.0:** `data/`, `docs/`, `LICENSE-CODE`, `LICENSE-DATA`,
     `analysis/analyze.py` and `analysis/verify.py`, byte-identical and checked by the tests.
   - **New:** the frozen TN03-v1 analysis code (`analysis/tn03_analysis.py`), the tables it produces
     (`results/`), the reproduction script, tests and documentation.
   - **Self-contained:** nothing here requires the earlier repository.

**What is identical to TN03-v1, and what is not.** The public data differ from the private package in
the redacted free-text and URL fields, so they are not byte-identical. The analytical fields are
unchanged: identifiers, groupings, tiers, mechanism, environment, boundary codes, evidence grades,
confirmation, dates and flags. Run on the public data, the frozen rules reproduce TN03-v1's own result
tables:

| Table in `results/` | Relation to TN03-v1 |
|---|---|
| `definition_results.csv` | byte-identical (SHA-256 `b46b5729…a7365e5`) |
| `definitions.csv` | byte-identical to `definitions_frozen.csv` (`e8b77e33…7513c0`) |
| `boundary_results.csv` | byte-identical (`28c9118b…37a9f31`) |
| `coder_comparison.csv` | byte-identical (`4b3870c7…ffb42ca`) |
| `sensitivity_results.csv` | identical in 2,560 of 2,960 rows (see below) |
| `specification_curve.csv` | new layout of the same 192 specifications |

The exception is one leave-one-discloser-out analysis (400 rows), which uses the S1 heuristic.
- **Matching groups:** its "OpenAI", "Anthropic" and "UK AISI" groups match exactly.
- **Differing groups:** its other groups are labelled "other (<first 24 characters of
  `first_disclosed_by`>)". Where that text was redacted, those labels, and hence the grouping and
  values, differ from the private package.
- **Note impact:** none. The note reports nothing from this analysis.

These comparisons were made on 2026-11-28 against the private package. The hashes above let anyone
holding TN03-v1 repeat them.

**The note version.** The URL above serves the version of the note this repository was checked against
(SHA-256 `067dbdaf…a143165`). It says that five October-disclosed core events are retained.
`docs/provenance.md`, carried over from v0.1.0, records an earlier copy (`22367985…`), whose text said
"three October-disclosed core events". It lists that wording as an erratum. The data are unchanged
between the two.

**Main fields of `data/incidents.csv`.** The codebook defines every field.

| Field | Meaning |
|---|---|
| `incident_id` | candidate-record and event identifier |
| `campaign_id`, `shared_root_cause_id` | campaign, and shared root cause where one exists |
| `analysis_set` | inclusion tier |
| `duplicate_of` | the record a duplicate repeats |
| `incident_type` | mechanism |
| `setting` | older environment field; not used for environment analysis |
| `real_world_consequence`, `confirmation_status`, `evidence_quality` | consequence and evidence indicators |
| `occurrence_start`, `detection_date`, `first_public_disclosure`, `disclosure_in_window` | dates, kept separate, and the window flag |
| `retrospective_discovery` | whether the event was discovered retrospectively (`unknown` where not stated) |
| `first_disclosed_by` | who first disclosed it (free text; used by the S1 and S3 rules) |
| `primary_source_url`, `secondary_source_urls`, `source_page_or_section` | source references |
| `source_stream` | collection stream |
| descriptive fields | organisation, agent or model, observed behavior, consequence, inferred motivation: analyst-written summaries of the cited sources |

**Other files.**
- **`data/sources.csv`:** the evidence claims, each with `incident_id` (or an aggregate reference such
  as a register), `source_url`, `location`, a short `quote` and `verification_status`.
- **`data/annotations/`:** these files join on `incident_id`.
- **Not redistributed:** source documents are referenced by URL and location only.

## Extending the analysis

Treat `data/` and `results/` as historical and immutable. Put any new or modified corpus in a separate
directory.
- **Alternative populations.** Add an entry to `DEFINITIONS` in `analysis/tn03_analysis.py`, or write a
  predicate over the rows returned by `load()`. Then call `collapse(rows, "event" | "campaign" | "root")`
  and count `incident_type`. State the unit and the population explicitly; results depend on both.
- **Thresholds.** Confidence (`analysis_set`), evidence grade, confirmation status, retrospective status
  and disclosure window are row fields. `specification_curve()` shows how to vary them together.
- **Applying the codebook to new incidents.** Use the definitions in `docs/codebook.md`:
  - record each claim with its source location;
  - keep the dates separate;
  - code `env_v2` independently of mechanism;
  - code boundaries with basis and attempted flags.
  A second coder on a sample, as in the pilot, makes the agreement measurable.
- **A separately collected corpus.** Use the same file layout in a new directory, and point
  `tn03_analysis.IN` there, for example by copying the module. The analysis has no other dependency on
  this corpus.
- **No rates.** There is no denominator of deployed agents, runs or exposures, in this corpus or in any
  extension of it built the same way.

## Reproducibility status

| Capability | Status |
|---|---|
| Inspect the privacy-reviewed candidate inventory | Included (245 records) |
| Inspect classification and boundary annotations | Included |
| Inspect the codebook and operational definitions | Included |
| Inspect source references | Included (1,096 claims; URLs and locations, no source documents) |
| Reproduce the corpus-disposition counts | Verified |
| Reproduce all nine pre-specified population definitions | Verified |
| Reproduce campaign and root-cause aggregation | Verified |
| Reproduce the trust-boundary analysis | Verified (byte-identical to TN03-v1) |
| Reproduce the post hoc OpenAI exclusions (S1–S3) | Verified |
| Reproduce the 192-specification sensitivity analysis | Verified (identical to TN03-v1) |
| Reproduce the independent-coding agreement | Verified (byte-identical to TN03-v1) |
| Reproduce the direct-evidence, second-coder and leave-one-campaign-out checks | Verified |
| Leave-one-discloser-out, "other" discloser groups | Not identical: labels are derived from redacted text |
| Verify `setting` was mechanism-derived for 42 core events | Not possible here: rests on a private provenance table |
| Access the full original frozen evidence package (TN03-v1) | Not available: private, contains unredacted personal information |
| Independent verification of the underlying source evidence | Not automated: requires re-reading the cited sources |

## Limitations

- **The corpus is not a probability sample.** It is an intentionally heterogeneous, curated collection
  of public disclosures, assembled through overlapping streams with uneven search effort. 2026 was
  searched more intensively than 2024–2025.
- **There are no denominators.** No count exists of agents run, tasks attempted, systems exposed or
  failures that went unreported. Shares are ratios of classified units within each definition.
  - The analysis cannot establish real-world incident prevalence or comparative deployment risk.
  - It cannot establish whether failures are becoming more frequent.
- **No causal claims are possible.** Environment differences are differences between reported
  populations.
  - Lab and evaluation events mostly reach the public through developers' own disclosures.
  - User-deployment events reach it through user postmortems, vendor acknowledgments and media.
  - The environment comparison is therefore confounded with the reporting channel.
- **The data are source-concentrated.** 25 of the 35 lab-origin agent-acted events involve
  OpenAI-operated agents. Without them, only one non-cyber lab event remains, so the non-cyber result
  cannot be generalized beyond that register. The post hoc exclusions show how much the contrast rests
  on one source; they do not remove the reporting-channel confounding.
- **Evidence is uneven.**
  - Some records rest on disputed or media-only reporting, and are kept as lower-confidence rather
    than treated as verified.
  - Some event-level evidence links point to aggregate registers rather than per-event claims.
  - Some openai.com sources exist only as browser transcriptions.
- **Coding has limited reliability.**
  - Mechanism labels were assigned by one coder and not double-coded.
  - The boundary pilot covers 15 events and shows moderate agreement on the outward indicator
    (κ = 0.595) and lower agreement on principal authority (κ = 0.444).
  - Some groups are small: the user-deployment group has 11 events, and its single outward crossing
    is one event (INC-C-01).
- **Definitions overlap.** The nine definitions, three exclusions and 192 specifications share most of
  their records, so they are not independent tests.
  - The retrospective-discovery filter is weak, because most core events are `unknown`.
  - Campaigns may be slightly under-grouped. Two campaigns (REG-OAI-MR-06 and GAP-G-09) may share
    agent populations with `C-OAI26-AU` but were kept separate. Merging them would remove at most two
    of the 72.
- **Intervals describe the corpus only.** Wilson and campaign-cluster bootstrap intervals describe
  count variability within this corpus, not real-world incident probabilities.
- **The study is fixed.** The repository reproduces the study as frozen on 2026-10-12. It does not
  incorporate later evidence, and it does not resolve disputed attributions or ambiguous labels.

## Citation

Please cite the technical note, and the repository if you use the code or tables:

> Woollard, D. M. (2026, October). *What Counts as an Agent Security Failure? Population Definitions and
> Trust Boundaries in Reported AI Agent Incidents.* Technical Note 03.
> <https://labs.standard.ai/notes/Note-03.pdf>

> Woollard, D. M. *Technical Note 03 research artifact* (version 1.0.0) [Software and data].
> https://github.com/woollard/note-003

The incident data were first published, privacy-reviewed, as:

> Woollard, D. M. *agent-security-measurement: a source-verified database of publicly disclosed AI agent
> security incidents* (version 0.1.0) [Dataset]. https://github.com/woollard/agent-security-measurement

Machine-readable metadata is in `CITATION.cff`. No DOI has been assigned to any of these.

## License

This repository combines material under different licences. No single licence covers all of it.

| Material | Licence |
|---|---|
| `analysis/tn03_analysis.py`, `analysis/reproduce_note.py`, `tests/` | Apache License 2.0 (`LICENSE`) |
| `analysis/analyze.py`, `analysis/verify.py` (from v0.1.0, unchanged) | MIT (`LICENSE-CODE`); they remain available under MIT |
| `data/` (from v0.1.0, unchanged) and `results/` (derived from it) | CC BY 4.0 (`LICENSE-DATA`), with attribution to the agent-security-measurement dataset |
| `docs/` | Carried over from v0.1.0, which states no separate licence for them |
| Third-party material | Not licensed here |

Third-party material includes the reports and other publications identified by URL, the short excerpts
in `data/sources.csv` and `data/annotations/pilot_coder2.csv`, and third-party names and trademarks.
`NOTICE` gives the mapping and the copyright statement.
