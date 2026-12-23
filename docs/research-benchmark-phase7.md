# Phase 7 — Reproducible research validation

The production monitor, API, dashboard, ML artifacts and security rules remain
unchanged. The explicit research CLI measures an unchanged deterministic baseline
and, when supplied, the separately validated local Ollama model. It does not
execute telemetry, modify a live DB, download files or generate alerts.

## Controlled baseline run (2026-12-23)

A real deterministic run on 16 metadata-only, hand-authored scenarios was
completed with Python 3.12.16, Linux x86_64. These are deliberately constructed
case assumptions, not independent ground truth or an estimate of operational
accuracy. Three event-type sequence groups have conflicting assumed labels
(ordinary repeated login failures vs guessing, ordinary shell input vs shell
abuse, ordinary download vs tool transfer).

| Technique | TP | FP | FN | Precision | Recall | F1 |
|---|---:|---:|---:|---:|---:|---:|
| T1110 | 3 | 1 | 0 | 0.75 | 1.00 | 0.8571 |
| T1059.004 | 4 | 1 | 0 | 0.80 | 1.00 | 0.8889 |
| T1105 | 4 | 1 | 0 | 0.80 | 1.00 | 0.8889 |

Baseline extraction latency, measured once: median 0.492 ms, p95 nearest rank
1.680 ms (16 samples). Not a production throughput test. The benchmark deliberately
selects event metadata matching the supported rules and ambiguous negative cases.
It cannot establish that those events signify malicious actions.

**Live model verification is pending:** no Ollama runtime/reachable local service
was available, and the complete official STIX collection could not be retrieved
in the execution environment. No live-model scores, latency, accuracy or real-world
validation are claimed. The tests exercise controlled response fixtures.

## Reproduce on Windows

Run from the Phase 7 repository root with the project's Python environment activated.

```powershell
python -m src.ml.research_benchmark fixture --out .\research-lab
python -m src.ml.research_benchmark benchmark --db-path .\research-lab\telemetry.db --labels .\research-lab\labels.json --label-source synthetic | Out-File -Encoding utf8 .\baseline-report.json
```

The fixture refuses an existing destination. It creates a new telemetry-only
database with empty raw payloads, labels and scenario descriptions; never touches
operational data or sends commands. To repeat, use a fresh output directory.

## Local model and catalog validation

Follow [local LLM research prerequisites](local-llm-research.md). Obtain a
specific trusted official Enterprise STIX 2.1 release from
https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack
and record its verified expected digest. Use the versioned file, not the moving
latest alias. The catalog command validates the supported 3 technique/tactic
pairs only, not every object or the entire ontology. Hash pinning does not
independently authenticate a file.

```powershell
python -m src.ml.research_benchmark catalog --stix .\enterprise-attack.json --stix-sha256 $stixDigest
```

Configure a trusted local-only Ollama server with cloud disabled and outbound
network access blocked after installing the model. Confirm exact model tag and
trusted digest from a local inventory. Use an actual installed tag, not the
illustrative tag below. Do not use a cloud model or expose the port.

```powershell
python -m src.ml.research_benchmark benchmark --db-path .\research-lab\telemetry.db --labels .\research-lab\labels.json --label-source synthetic --model "llama3.2:3b" --model-digest $modelDigest --stix .\enterprise-attack.json --stix-sha256 $stixDigest --confirm-local-only | Out-File -Encoding utf8 .\llm-lab-report.json
```

A missing local service yields `blocked_model_unavailable` with no model metrics,
and exit code 3. An unavailable/rejected response during a run yields
`partial_or_failed`, exit code 3, and explicitly reports failure coverage.
A completed benchmark means structured responses were accepted or abstained,
not that they are accurate. All outputs remain advisory.

## Independent annotation and experiment design

1. Obtain a **disposable, closed, sanitized telemetry-only snapshot** using SQLite
   backup, with no pending WAL content. Never use a live operational DB. Frozen
   snapshot size is limited to 512 MiB, and its SHA-256 is checked before and
   after the benchmark. A concurrent writer must not use the snapshot.
2. Select up to 200 sessions per run, group/deduplicate by command-sequence hash
   outside the benchmark, and avoid overlap between tuning and evaluation sets.
3. Have reviewers independently label supported technique candidates using
   adequate contextual evidence, without seeing either detector's predictions.
   Aim for about 120 labeled sessions and a second reviewer on at least 30.
   Record ambiguity and disagreements; compute per-technique Cohen's kappa on
   the shared subset before adjudication. Do not substitute the fixture labels
   for independent labels. Exclude or document unresolved cases.
4. Create a manifest according to Phase 6 format and set `--label-source
   operator-labeled`; this is a declaration, not a certification of independence.
5. Run baseline only, followed by live mode on identical snapshots/manifests.
   Preserve commit, model tag and digest, catalog digest, snapshot and label hashes,
   CPU/GPU/RAM, runtime version, and reports. Repeat on the same hardware, record
   cold and warm model conditions (the CLI does not force cache state).
6. Report per-technique TP, FP, FN, precision/recall/F1, coverage and p50/p95
   end-to-end latency. Undefined metrics are null. Unavailable/rejected model
   results count as empty predictions once a live run starts. Baseline-only and
   preflight-blocked runs leave model metrics null. Timings include snapshot
   extraction or model inventory, inference transport and validation respectively,
   not isolated generation time.
7. Analyze repeated bounded event-type shapes and conflicting labels: the
   reported group counts are not command-sequence deduplication or independent
   evidence. The LLM acceptance gate is a subset of baseline-supported behaviors;
   it cannot increase recall beyond the baseline under this policy. A subsequent
   semantic evidence research phase would be needed to test new techniques.

## Verification

```powershell
python -m unittest tests.test_research_benchmark tests.test_local_attack_llm -v
python -m unittest discover -s tests -v
```

Live acceptance gates: trusted official file validates, pinned local model runs
and reports valid evidence or explicit abstention, independent labels exist, and
the actual comparative report is reviewed. Synthetic tests alone do not close
these gates.

### Prompt v2 compatibility update

Live runs now explicitly disable model thinking and use stricter event-type
instructions with at most one correction attempt for a rejected response.
The benchmark measures latency across both attempts, including model identity
checks. Per-case attempt histories and aggregate rejection/correction counts
distinguish first-pass rejection from successful correction. No unsupported
claim is accepted and no retry occurs after transport/model availability failure.
Record the prompt version when comparing results; the deterministic fixture
baseline is unchanged. Live validation of the permanent v2 configuration remains
pending until the operator reruns the benchmark.
