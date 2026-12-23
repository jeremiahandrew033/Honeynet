# Phase 5: evidence-based ATT&CK enrichment

This is a curated, offline Enterprise ATT&CK subset, not a complete STIX catalog,
LLM classifier, commercial intelligence feed, or threat actor attribution system.
Catalog/rule version: honeynet-attack-v1 (reviewed 2026-12-23).

| Technique | Tactic | Cowrie evidence | Interpretation |
| --- | --- | --- | --- |
| [T1110 Brute Force](https://attack.mitre.org/techniques/T1110/) | TA0006 Credential Access | At least five failed logins in the same session | Candidate only; no password comparison, spraying/stuffing distinction, or proof of intent |
| [T1059.004 Unix Shell](https://attack.mitre.org/techniques/T1059/004/) | TA0002 Execution | Emulated command input or rejection | Observed input does not prove real execution |
| [T1105 Ingress Tool Transfer](https://attack.mitre.org/techniques/T1105/) | TA0011 Command and Control | Sensor-reported file download or failed download | Distinguishes reported download from attempt; not proof of malware or C2 |

No mapping is inferred from an IOC, ML score, connection or successful honeypot
login alone. No lateral movement, valid account compromise or group attribution
is inferred. The fixed five-failure rule is independent of configurable alert
thresholds. Commands are not parsed, executed or exposed. The mapper reads only
event types and database IDs; no external requests, model downloads or feeds.

The existing analyst/admin-only session detail API returns the current mapping
from retained events. The dashboard displays candidate technique, tactic, reason
and stable raw-event IDs. A maximum of five matching IDs per event type is
returned; an explicit flag indicates additional matching events. Evidence may
refer to events beyond the inspector's limited chronological event list.
New corresponding deterministic alerts include the mapping snapshot when
supported. Existing alerts are not rewritten, and the mapper does not generate,
suppress, or change severity of any alerts. Missing candidates do not imply a
benign session. Evidence may expire under existing retention rules.

## Verification

Run the backend tests (including test_attack_mapping and the API access test)
and the frontend lint/build plus browser and deployment smoke tests. Synthetic
fixtures exercise positive and negative cases, attempt versus observed transfer,
catalog tactic consistency, evidence caps, query index, privacy and deduplication.
For research accuracy, label independent sanitized sessions with a second reviewer,
measure agreement and per-technique precision/recall/F1; this is not yet measured.
