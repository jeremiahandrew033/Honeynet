# Phase 4B: privilege and step-up hardening

- Administrative step-up proofs now bind database, operator, session and authentication epoch. A mismatched session cannot consume a valid proof; expired proofs are removed and matching proofs are consumed atomically once.
- Reauthentication checks the returned authentication epoch and restricted-account flags and revalidates the acting session before issuing a proof.
- Operator creation and updates recheck the acting session, role, epoch, and enrollment/password restrictions inside the identity write transaction.
- Six disposable-state regressions cover cross-session proof handling, expiration, role promotion/MFA, account disabling, epoch changes during privileged writes, and stale reauthentication.
- The local single-process model remains the supported deployment. Distributed rate limiting and proof storage, request-body budgets, and cross-database transaction isolation remain separate acceptance items. No new roles or user accounts are introduced into operational state.

Run `python -m unittest tests.test_privilege_hardening -v` followed by the full CI suite. Do not approve release solely from this patch.
