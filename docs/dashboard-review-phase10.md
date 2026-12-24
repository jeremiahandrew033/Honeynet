# Session inspector and optional local review

Analysts and admins can inspect six contextual ATT&CK candidates on a
telemetry-only deployment. The viewer role has no access. Demo and combined
databases retain metadata-only mappings. An empty or truncated sample cannot
establish that a session was benign.

Local model requests are disabled by default. For a trusted, outbound-isolated
local Ollama server with cloud disabled on 127.0.0.1:11434, configure the
following in the PowerShell window that starts the native API. Use independently
trusted lowercase SHA-256 pins in the two digest variables.

```powershell
$env:HONEYNET_REVIEW_MODEL = "qwen3.5:9b"
$env:HONEYNET_REVIEW_DIGEST = $modelDigest
$env:HONEYNET_REVIEW_STIX = "D:\Honeynet-Research\enterprise-attack.json"
$env:HONEYNET_REVIEW_STIX_SHA256 = $stixDigest
$env:HONEYNET_LOCAL_REVIEW = "1"
```

Restart the API with its usual launch command. Use one API process. The
container's loopback cannot reach a host Ollama service. Do not expose Ollama
on an external interface. Remove HONEYNET_LOCAL_REVIEW and restart to disable.

Open an analyst session with findings and select **Review with local AI**.
The authenticated POST checks the displayed evidence revision. Refresh on
conflict. The browser polls the job with the requesting login. The API keeps
up to 64 results in process memory with ten minutes of access, one active
review and a five-second interval between starts. A restart clears jobs.
Audit entries record operator, job ID, request and outcome through the
existing audit logger. A shutdown may interrupt pending reviews.

Opening AI Intelligence or choosing **Check status** reads the local model list.
It does not load the model, check the STIX catalog or start inference. If the
inventory is empty, compare `ollama list` with the server's `OLLAMA_MODELS`
setting. On Windows, if the model is in the default directory, quit the previous
Ollama process and run the following in a dedicated PowerShell window.

```powershell
$env:OLLAMA_MODELS = "$env:USERPROFILE\.ollama\models"
$env:OLLAMA_HOST = "127.0.0.1:11434"
$env:OLLAMA_NO_CLOUD = "1"
ollama serve
```

These settings apply to this terminal only. Restart the native Live Lab
launcher in a separate terminal with the trusted review settings above.
For a digest mismatch, verify the model's origin before changing its pin.

The ML review flag asks for human inspection. A session with only connection
events has no rule finding to offer to the model. Eligible reviews use the
pinned catalog and model checks, bounded abstractions and strict selection
validation. Completed reviews return selected and offered technique IDs and
elapsed model review time in milliseconds. This time includes model checks
and any retry, and excludes catalog loading. Findings outside the sample were
never offered. An abstention leaves all rule findings intact. The analyst
checks in each expanded finding are fixed guidance written for that technique.
Selections refer to the displayed snapshot and never change labels or alerts.
Test with an offline server to confirm the rules remain visible, then with
the pinned server to check selections. No automatic model request occurs
on session open. Never use real credentials or sensitive telemetry for tests.
