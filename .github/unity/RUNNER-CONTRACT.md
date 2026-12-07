# Shared runner contract

Install this directory under `.github/unity/` on protected main with the shipped LF attributes. Both workflows call `harness.ps1 -Phase Execute` and `harness.ps1 -Phase Return`. Activation precedes the candidate account launch. Return runs under `always()` and uses the client at the fixed install path with an approved digest.

| Artifact | Files | Publication |
| --- | --- | --- |
| `unity-advisory-<attempt_id>` | `results.xml`, `receipt.json` | Internally consistent counts reported by the candidate run and local client success |
| `unity-editmode-<attempt_id>` | `results.xml`, `receipt.json` | Same rule, with the production empty-entitlement digest check |
| `unity-license-<attempt_id>` | `license-receipt.json` | Whenever Return produces its receipt, including failed, skipped, or no-grant return |

The reports carry a candidate-reported verdict. Candidate code runs inside the Editor and can forge results. The existing local Unity gate has the same result trust because it also executes candidate code inside the Editor. Both test dispatch paths require `UNITY_ADVISORY_MIN_TEST_TOTAL` and `UNITY_ADVISORY_MAX_TEST_TOTAL` to be positive integers with the minimum at most the maximum. The minimum is a tripwire for unexpectedly small reports. Forged reports can meet both bounds.

The pinned upload action reads only these runner-owned paths. Retention is seven days. Hash the sanitized XML and match all receipt bindings to the exact workflow, run, admission and approved LF harness bytes. Treat a missing or mismatched receipt as unavailable evidence. `return_client_ok` requires verified account cleanup, a grant present before the call, client exit 0, and local grant absence afterward. Production also requires the configured empty-entitlement digest. `return_no_grant` records exit 0 with no grant before or after the call. `grant_before_client_call` is null when return never reaches the call. Settle the lease only after Unity inventory reconciliation, including delayed allocations. A fresh recovery VM can test the recovery path and return its own grant. Release of a grant stranded on a discarded VM requires provider-side reconciliation.

Qualify actual Windows process ownership lookup, ACL inheritance and the pinned checkout post hooks on the hosted image. The ownership sweep allows pre-existing opaque OS processes by PID and creation time and fails closed on a new surviving process with unresolved ownership. The account and writable scratch are ephemeral. The runner and trusted client retain ordinary network access.
