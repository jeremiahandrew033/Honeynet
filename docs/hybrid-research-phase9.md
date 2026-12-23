# Phase 9 — Hybrid detection and bounded local review

This is an explicit offline research extension of Phase 8, not a new runtime
detector. The production monitor, API, SOC dashboard, authentication, demo,
classifier artifacts, and Phase 7/8 CLI defaults are unchanged.

## Design decision

The operator's Phase 8 Windows run on 12 synthetic sessions reported:

| Method | Micro precision | Micro recall | Micro F1 |
|---|---:|---:|---:|
| Original metadata rules | 81.82% | 56.25% | 66.67% |
| Contextual rules | 80% | 100% | 88.89% |
| Validated Qwen 3.5 9B | 100% | 18.75% | 31.58% |

The LLM validated three technique assignments in one session, abstained on
ten sessions, and rejected the remaining session after one retry. Two
conflicting evidence-shape groups remain; none of these numbers are
real-world accuracy or independently repeated live results.

The hybrid output always retains the full contextual candidate list.
The local model can review (select or abstain on) existing evidence-backed
options but cannot originate or suppress a detection. This intentionally
sacrifices independent technique discovery for bounded supplementary review.
The hybrid candidate metrics equal the contextual rule metrics by construction;
a higher model selection rate is not evidence of added detection accuracy.

## Review protocol and safety

1. Read and release a telemetry-only snapshot with Phase 8's bounded evidence
   abstraction. Calculate rule findings before any model request.
2. Construct numbered choices only for rule-supported ATT&CK candidates with
   sufficient matching sampled events. Include only canonical IDs/names,
   tactic IDs, renumbered evidence IDs, fixed event types and feature tokens.
   No raw commands, IDs, payloads, addresses, credentials, labels, or arbitrary text.
3. The local model returns only a JSON array of unique selected option IDs
   inside the required `selected_option_ids` object. Empty array is a valid
   abstention. The offered IDs are constrained by a per-session schema.
4. Translate selected IDs to canonical technique/tactic/evidence candidates
   and run the unchanged all-or-nothing semantic evidence validator. Retrying
   an invalid response is limited to once; use a fixed correction message.
   Never send back rejected free text. No retry on transport or identity loss.
5. Keep rule-supported candidates even when the model is unavailable, rejects
   or abstains. The same pinned local model and STIX catalog checks apply.
   Only the fixed loopback endpoint is accessed. The model has no tools.
   Use trusted local-only Ollama with cloud disabled and outbound isolation.

Evidence IDs are chosen by local rules, not independently cited by the LLM.
The report explicitly marks that provenance. The model cannot establish
compromise, actual execution, intent, attribution or calibrated confidence.

The `ReviewWorker` accepts at most one outstanding review and returns a
Future; callers can display `findings(baseline)` immediately and later consume
the review. The worker never holds a DB connection, cannot start in demo
mode, and is scoped to an explicit context manager. It is neither a persistent
queue nor a production service. The benchmark consumes futures sequentially
after primary detection has completed, for repeatable per-session timings.
A busy worker refuses another submission rather than building a queue.
Review provenance is emitted as `rule_supported` or
`rule_and_model_supported` in a separate research report; no live dashboard
integration or automatic writes have been added.

## Reproduce on Windows

Reuse the existing Phase 8 synthetic fixture (no new data required).
From the project root on the Phase 9 branch:

```powershell
python -m src.ml.research_benchmark benchmark --semantic --hybrid --db-path D:\Honeynet-Research\semantic-lab\telemetry.db --labels D:\Honeynet-Research\semantic-lab\labels.json --label-source synthetic
```

Keep the previously verified local-only server running and verify trusted
model and catalog pins before running:

```powershell
$modelDigest = ((Invoke-RestMethod http://127.0.0.1:11434/api/tags).models | Where-Object name -eq "qwen3.5:9b").digest
$stixDigest = (Get-FileHash "D:\Honeynet-Research\enterprise-attack.json" -Algorithm SHA256).Hash.ToLower()
python -m src.ml.research_benchmark benchmark --semantic --hybrid --db-path D:\Honeynet-Research\semantic-lab\telemetry.db --labels D:\Honeynet-Research\semantic-lab\labels.json --label-source synthetic --model "qwen3.5:9b" --model-digest $modelDigest --stix D:\Honeynet-Research\enterprise-attack.json --stix-sha256 $stixDigest --confirm-local-only | Tee-Object -FilePath D:\Honeynet-Research\hybrid-report.json
```

The new flag requires `--semantic`; catalog and fixture commands are
unchanged. The benchmark includes the original and contextual comparators,
hybrid findings/metrics and supplementary model review metrics. A skipped
session has no eligible review option, distinct from a model abstention.
Response coverage is measured over attempted reviews; candidate coverage
uses the entire cohort. No unrun inference metrics are fabricated; if all
sessions are skipped, the status is `complete_no_review_needed`. Model
preflight failure preserves baseline metrics and reports blocked; partial
model failures still yield exit code 3. Timings include local validation
and transport and exclude skipped sessions. Hash and label provenance
limitations remain as in Phase 8.

## Verification

The targeted suite tests constrained selections, malformed/duplicate options,
whole-response rejection, retry, model identity changes, sample privacy,
demo and STIX pin guards, asynchronous single-job capacity, no-review skips,
and unchanged rule metrics when models fail or abstain. Mock transport
tests do not measure a real LLM. Re-run the real pinned Qwen benchmark and
evaluate a separately labeled holdout before making research claims.
