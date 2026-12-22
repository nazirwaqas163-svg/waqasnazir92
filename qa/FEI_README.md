# Forensa Engineering Intelligence (FEI) — v1

FEI v1 creates one evidence report from the repository's existing offline pytest suite.

## Run locally

Install the same test dependencies used by CI:

```bash
python -m pip install pytest==8.3.5 httpx==0.28.1
python -m qa.fei_runner
```

FEI writes:
- `artifacts/fei/report.md` — plain-English summary.
- `artifacts/fei/report.json` — machine-readable feature results.
- `artifacts/fei/junit.xml` — underlying test evidence.

## Result meanings

- **PASS** — the tests mapped to that feature group passed. It does not certify untested behaviour.
- **PARTIAL** — tests were skipped or the overall suite still has feature groups without adequate tests.
- **FAIL** — a mapped test failed or the pytest run failed.
- **NOT TESTED** — no automated tests are mapped to that feature group.
- **BLOCKED** — FEI itself could not start or complete its run.

## Safety boundary

This version runs only the local automated test suite. It does not call Render, Supabase, or any live Forensa API. It does not use API keys, edit application source, create code patches, merge pull requests, or deploy.

Staging workflow tests and candidate patch generation are later stages. They must use a dedicated staging organisation and database, never production credentials.
