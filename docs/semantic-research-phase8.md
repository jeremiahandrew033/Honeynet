# Phase 8 — Context-aware research (opt-in)

The original production detector, API, dashboard, Phase 7 fixture and prompt
v2 remain the defaults. The new CLI flag `--semantic` is isolated research
functionality, not a change to alerting, classifier artifacts, authentication
or demo deployment.

## Motivation from the operator's Phase 7 run

The operator reported a 16-session Windows Qwen 3.5 9B benchmark using
honeynet-local-attack-v2: rule micro precision 78.57%, recall 100%, F1 88%;
validated LLM micro precision 85.71%, recall 54.55%, F1 66.67%. There were 5
validated sessions, 10 abstentions, 1 rejected session and 0 availability
failures; median model latency 1774.865 ms. These are user-supplied synthetic
experiment results, not independently repeated here or real-world accuracy.
The accepted LLM candidates were a subset of baseline-supported techniques.

## Semantic evidence scope

The new protocol locally inspects bounded sanitized Cowrie command JSON.
It never runs shell commands. Only fixed abstract categories and renumbered
evidence IDs go to the model. No command text, arguments, internal DB IDs,
session identifier, URL, source IP, credentials or arbitrary free text are
transmitted. Malformed, long, Unicode/control-character, quoted, redirection,
pipeline, compound or otherwise unsupported forms remain unclassified.
Examples (never executed by this code):

| Candidate | Evidence category | Examples |
|---|---|---|
| [T1082 System Information Discovery](https://attack.mitre.org/techniques/T1082/) | system_information_request | simple uname / lscpu requests |
| [T1033 System Owner/User Discovery](https://attack.mitre.org/techniques/T1033/) | current_user_query | simple whoami / id requests |
| [T1083 File and Directory Discovery](https://attack.mitre.org/techniques/T1083/) | directory_listing_request | simple ls requests |

All three use Discovery (TA0007). The three original candidates (T1110,
T1059.004, T1105) remain. A shell request or failed command indicates observed
input/attempt, not successful execution or malicious intent. Ordinary usage
can have identical evidence. In particular, listing cron entries is not
persistence evidence, and this implementation does not claim persistence.
Complex command parsing, writes, encoded payloads and additional techniques are
outside scope. At most 32 earliest command events are abstracted per session,
with five samples per other known event type and an explicit truncation flag.

The new six-technique STIX check requires the operator-pinned active
Enterprise technique/tactic pairs. As before this is a subset check, not
complete STIX validation or cryptographic catalog authenticity. The prompt
version is honeynet-semantic-attack-v1, rule version honeynet-semantic-v1.
The model uses the same fixed loopback transport, identity checks, structured
output and at most one generic correction attempt. The complete response is
rejected if any evidence or tactic is unsupported. No ground-truth labels
or baseline predictions are sent to the model. Accepted semantic candidates
are still a subset of the contextual deterministic support rules; therefore
the LLM alone cannot exceed that support ceiling. Compare all three variants
(old metadata baseline, contextual baseline, validated contextual LLM) on
the *same* labeled snapshot.

## Controlled Phase 8 baseline measurement

A 12-session synthetic command fixture was evaluated in the execution
environment; ordinary/assumed malicious twins intentionally expose ambiguous
labels. Discovery candidates:
 
| Technique | Old baseline TP | Context baseline TP | Context FP | Context FN |
|---|---:|---:|---:|---:|
| T1082 | 0 | 3 | 1 | 0 |
| T1033 | 0 | 2 | 0 | 0 |
| T1083 | 0 | 2 | 1 | 0 |

Two conflicting evidence-shape groups remain. This is an intentionally
constructed smoke experiment, not evidence of generalization, ACTUAL
adversarial intent or independent LLM improvement. Model metrics are null;
no actual Phase 8 model inference took place here.

## Reproduce on Windows

The original fixture/database is never modified. Use a new directory.
Run from the project root on the Phase 8 branch:

```powershell
python -m src.ml.research_benchmark fixture --semantic --out D:\Honeynet-Research\semantic-lab
python -m src.ml.research_benchmark benchmark --semantic --db-path D:\Honeynet-Research\semantic-lab\telemetry.db --labels D:\Honeynet-Research\semantic-lab\labels.json --label-source synthetic
python -m src.ml.research_benchmark catalog --semantic --stix D:\Honeynet-Research\enterprise-attack.json --stix-sha256 $stixDigest
```

After validation succeeds, run local-only Ollama as described in
[Phase 7 guide](research-benchmark-phase7.md); use verified pins and restrict
outbound access. The following is a separate experiment, not comparable
to Phase 7 as if the dataset and catalog were unchanged.

```powershell
python -m src.ml.research_benchmark benchmark --semantic --db-path D:\Honeynet-Research\semantic-lab\telemetry.db --labels D:\Honeynet-Research\semantic-lab\labels.json --label-source synthetic --model "qwen3.5:9b" --model-digest $modelDigest --stix D:\Honeynet-Research\enterprise-attack.json --stix-sha256 $stixDigest --confirm-local-only | Tee-Object -FilePath D:\Honeynet-Research\semantic-report.json
```

## Independent labeling protocol

Use a **closed, sanitized disposable telemetry-only snapshot**, not a live DB.
The existing snapshot digest/nonempty WAL check applies. The cohort preparer
scans up to 10,000 sessions and refuses larger inputs. It excludes no-command
sessions (counts failed-login cases separately), malformed/incomplete command
sequences and sequences longer than 256 commands. It hashes exact ordered
(command event type, command text) sequences in memory with a fresh ephemeral
HMAC key and exports no hashes or command text. Representative choice is
ordered by session ID; sample selection is seeded and round-robin stratified
by short (1–5), medium (6–20) and long (21–256) command counts. This is a
bounded cohort, not random population sampling; report exclusions and
deduplication counts. Analyze no-command/brute-force-only sessions separately.

```powershell
python -m src.ml.semantic_annotations prepare --db-path D:\Honeynet-Research\sanitized-snapshot.db --limit 120 --second 30 --seed 42 | Out-File -Encoding utf8 D:\Honeynet-Research\review-cohort.json
```

Distribute only the reviewer_one and reviewer_two arrays to their respective
reviewers. They contain safe abstractions and local session identifiers, no
baseline predictions or LLM results. Keep private, do not publish. Human
reviewers should independently consult adequate sanitized contextual evidence
in a controlled local setting; if context remains ambiguous, document and
exclude the unresolved record rather than inventing labels. Label each of the
six supported technique candidates only where evidence supports the assumed
behavior and distinguish attempted from observed evidence in review notes.
Do not view model predictions while labeling. Store reviewer labels separately
using the existing JSON manifest format; an empty list means no supported
candidate under the guideline, not benign.

```powershell
python -m src.ml.semantic_annotations agreement --first D:\Honeynet-Research\reviewer-one.json --second D:\Honeynet-Research\reviewer-two.json
```

Per-technique binary Cohen's kappa uses the shared sessions and returns null
when undefined. Adjudicate disagreements independently and freeze the final
labels before running predictions. Reviewer independence is not verified by
software; no actual human annotations or inter-rater agreement are claimed.

## Acceptance gates

All existing tests and CI must pass. Controlled fixtures cover abstraction
privacy, negative controls, expanded STIX pairs, exact semantic evidence
validation, old baseline comparison, blinded deduplication and agreement.
Operator must still run the actual pinned six-pair STIX validation and
local model experiment, and obtain separately labeled human evidence before
claiming improved detection accuracy.
