# jenkins-ci-library-public

Public Jenkins Shared Library with common CI rules for KMG, MUD, Remi and HAG.

## CI quality contracts

`resources/ci/quality` contains versioned JSON examples, JSON Schemas and a Python 3 standard-library validator. It covers enablement, product catalogs, critical flows, API/MCP/settings contracts, UI acceptance, sprint test plans, failures, resource forecasts, budget exceptions, release manifests and approvals.

The executor preserves independent results after a failure, records actionable failure diagnostics and does not remove mandatory cases to fit a budget. Blocking activation requires three representative runs, a human approver and rollback evidence. AI and self-approval are rejected.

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
