# jenkins-ci-library-public

Public Jenkins Shared Library with common CI rules for KMG, MUD, Remi and HAG.

## CI quality contracts

`resources/ci/quality` contains versioned JSON examples, JSON Schemas and a Python 3 standard-library validator. It covers enablement, product catalogs, critical flows, API/MCP/settings contracts, UI acceptance, sprint test plans, failures, resource forecasts, budget exceptions, release manifests and approvals.

The executor preserves independent results after a failure, records actionable failure diagnostics and does not remove mandatory cases to fit a budget. A plan's `identity.test_plan_sha256` must equal `canonical_plan_sha256(plan)`; an over-budget plan cannot execute until a human decision bound to that hash is approved. Blocking activation requires three candidate-bound representative runs, a human approver and rollback evidence. AI and self-approval are rejected.

Release-gate CLI returns exit status 2 only for `BLOCKED`; `ADVISORY_FAIL` keeps `status: FAIL` in JSON but exits 0 so advisory checks do not fail the surrounding Jenkins step. Incomplete results, zero discovered tests and mismatched candidate identities produce `INVALID_EVIDENCE`, never `PASS`.

Local validation requires no dependency installation:

```bash
python3 -m unittest discover -s tests -v
python3 resources/ci/quality/quality_gate.py validate resources/ci/quality/examples/enablement.json
python3 resources/ci/quality/quality_gate.py synthetic --output reports/ci/quality-synthetic
```

The synthetic candidate intentionally produces a visible advisory `FAIL` in `summary.json`; `validation.json` passes only when independent execution, dependency skipping, timeout diagnostics, budget decisions and evidence-preserving rollback all behave as required.

Jenkins adapter:

```groovy
ciQuality(action: 'validate', document: 'ci/quality/enablement.json')
ciQuality(action: 'synthetic', output: 'reports/ci/quality-synthetic')
ciQuality(action: 'release-gate', document: 'ci/quality/release-manifest.json')
```

The adapter runs checks and archives evidence. It does not create Jobs, change enforcement or activate release gates. Existing `standardPipeline` behavior is unchanged.
