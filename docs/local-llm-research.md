# Phase 6 — Local LLM research and evidence validation

This is an **explicit, optional command-line research path**. It is not enabled in
the monitor, API, public UI, Docker configuration, or demo mode. It does not
create or update alerts, sessions, models or authentication data.

## Architecture

1. Open an operator-supplied, disposable telemetry-only SQLite snapshot in read-only mode;
   reject combined identity/telemetry databases. Collect up to five events per known
   event type; compute the unchanged Phase 5 deterministic baseline in the same snapshot.
2. Check an operator-pinned STIX 2.1 Enterprise bundle for the supported technique IDs,
   names, active status, tactics and kill-chain phase consistency. No remote fetching.
3. Send a bounded, renumbered event-type sample and curated catalog to an explicitly
   selected installed Ollama model on 127.0.0.1:11434. Do not send session IDs, internal DB
   IDs, timestamps, addresses, payloads, shell text, URLs, credentials or IOC values.
4. Require JSON schema output; independently reject unknown, duplicate, contradictory,
   unsupported or insufficiently evidenced candidates. An empty list is abstention.
   Canonical explanations and raw-event references come from local evidence, never
   model-generated prose.
5. Print an advisory research report, preserving the deterministic baseline even if the
   model is unavailable or produces invalid output. Nothing is automatically promoted
   to a detector alert.

## Windows / PowerShell prerequisites

- Use a trusted, dedicated offline Ollama server bound only to loopback. Disable cloud
  functionality and block its outbound network access after obtaining a trusted local
  model, e.g. set `$env:OLLAMA_NO_CLOUD = "1"` and `$env:OLLAMA_HOST = "127.0.0.1:11434"`
  **before starting** the server. Quit any prior server/application first. Confirm the
  installed version supports this setting; do not expose the port or supply an API key.
  The CLI cannot attest a malicious/proxy server, or enforce the server's own egress policy.
- Install one compatible structured-output local model before disconnecting the network.
  Model tags are not immutable. Pin the complete digest from a trusted local inventory:
  `(Invoke-RestMethod http://127.0.0.1:11434/api/tags).models | Select-Object name,digest,size`.
  The CLI checks reported identity before and after inference, not the actual model bytes
  or an authenticated signature. Model size, model tag and explicit remote indicators
  are screened; the operator must independently enforce offline execution.
- Obtain a specific official Enterprise ATT&CK STIX 2.1 release from
  https://github.com/mitre-attack/attack-stix-data/tree/master/enterprise-attack
  using a trusted source. Preserve the file and independently verified expected SHA-256
  where available. `Get-FileHash -Algorithm SHA256 .\enterprise-attack.json` records its
  byte identity once trusted; computing a digest alone is not authenticity verification.
- Use a sanitized, telemetry-only disposable database snapshot with the Phase 5 schema.
  Do not provide the identity database or a live production database; do not copy a
  running SQLite WAL database with ordinary file copying. Use SQLite's backup mechanism
  to create a consistent snapshot, or generate a controlled synthetic lab database.
  The CLI does not migrate the database or create missing files.

### Analyze one session

Use your actual paths, session identifier, model tag and trusted full lowercase digests.

```powershell
python -m src.ml.local_attack_llm --db-path .\research\telemetry.db --session "LAB-SESSION-ID" --model "llama3.2:3b" --model-digest $modelDigest --stix .\research\enterprise-attack.json --stix-sha256 $stixDigest --confirm-local-only
```

Example tag is illustrative, not a tested model recommendation. The response has
`baseline`, `validated_candidates`, `status`, model-reported digest, STIX digest,
ruleset/prompt versions and the evidence digest. Status is validated, abstained,
rejected or unavailable. A report with no validated candidates does not imply benign
behavior. Socket operation timeout, output byte/token caps and bounded sample sizes
limit work; the socket timeout is not a hard whole-request deadline. No numerical
confidence, successful execution, attacker identity, or malware claim is inferred.

## Labeled evaluation

Create a JSON manifest with unique session IDs and independently adjudicated technique
labels from the supported three-technique subset. Empty labels mean no supported
candidate in the labeler's judgment, not a harmless session. Example only (replace
with actual independently labeled records):

```json
[
  {"session_id": "LAB-SESSION-A", "techniques": ["T1110"]},
  {"session_id": "LAB-SESSION-B", "techniques": []}
]
```

```powershell
python -m src.ml.local_attack_llm --db-path .\research\telemetry.db --labels .\research\labels.json --model "llama3.2:3b" --model-digest $modelDigest --stix .\research\enterprise-attack.json --stix-sha256 $stixDigest --confirm-local-only
```

For each technique the report calculates TP, FP, FN, precision, recall and F1 for the
unchanged baseline and the validated model candidates. Undefined metrics are null.
Unavailable, rejected and abstained model responses count as empty predictions;
response coverage, candidate coverage and status counts are reported separately.
Maximum 200 sessions per run; choose a small initial batch to measure latency. For
research, deduplicate by session/command sequence, avoid training/test overlap,
have two annotators label a shared subset, report per-technique agreement and
Cohen's kappa before adjudication; retain the label manifest, model/catalog pins,
snapshot and evaluation output. The CLI does not claim annotation independence.

**Important:** the validation gate uses the Phase 5 rules as a conservative support
boundary. Accepted LLM predictions are a subset of baseline-supported candidates, so
this is a constrained review/abstention experiment, not an independently capable TTP
detector or proof of increased recall. The full STIX catalog is checked only for
the supported three pairs, not automatically imported as detection rules. A real-world
accuracy claim requires independent labeled data and actual local-model runs.

## Verification

```powershell
python -m unittest tests.test_local_attack_llm tests.test_attack_mapping -v
python -m unittest discover -s tests -v
```

Tests use synthetic STIX objects and mocked local-model responses to verify digest
pinning, active technique/tactic consistency, output parsing, evidence grounding,
privacy, loopback-only transport, cloud and changed model refusal, safe failure,
demo isolation and metrics. These do not substitute for a live Ollama integration
test or validation using a trusted official full bundle and human-labeled telemetry.

## Prompt v2 compatibility update

A controlled Windows run of Qwen 3.5 9B with thinking disabled returned valid
JSON containing one supported brute-force candidate and an unsupported Unix
Shell candidate citing a connection event. The entire response was rejected
as intended. The new prompt explicitly prohibits common event-type confusion,
sets `think: false`, and allows one bounded whole-response correction attempt
only after invalid output. The retry is given generic validation feedback, not
baseline results, labels, rejected output, or expected techniques. Transport or
model identity failures are not retried.

Both the single-session and benchmark paths share the same attempt handling.
Reports include per-attempt status and non-sensitive reason codes. Aggregate
metrics include first-pass rejected sessions, retried sessions, correction
recoveries, and rejection reason counts. These are response-level diagnostics,
not a complete count of individual invalid technique predictions. Accepted
candidates still require the unchanged evidence and catalog checks; a second
invalid response rejects the complete result. Final metrics include correction
attempts and must not be compared as if they used the original prompt v1.
The fix is covered by controlled tests; rerun real inference to measure impact.
