# Synthetic engagement walkthrough

This example uses the reserved `app.example.test` host and synthetic records from the report fixture. It is for checking the local workflow and report format. It makes no request to a real target.

| Step | Example observation | Application state |
| --- | --- | --- |
| Validate profile | `config/programs/example-program.yaml` contains a reserved host and bounded passive policy. | Scope and policy hashes are displayed; no request sent. |
| Plan collection | `prometheus recon run --program config/programs/example-program.yaml --target https://app.example.test/ --plan-only` | Target and activity are checked; no request sent. |
| Inspect saved source | A synthetic `/profile` handler and response contain `SAFE_MARKER_42` as inert text. | Raw data is retained with a hash and linked evidence IDs. |
| Analyze | The model may propose a candidate, and schema/evidence checks bind claims to the exact saved source. | A model cannot mark the candidate verified. |
| Review | The saved response shows the marker as text, with no script execution or demonstrated impact. | The operator should reject or narrow any stronger XSS claim. |
| Draft report | The report builder uses linked local records to produce [Markdown](synthetic-report.md) and [JSON](synthetic-report.json). | The example remains **DRAFT - AWAITING OPERATOR SIGN-OFF** and is not submitted. |

For a real program, replace the example profile with a separately reviewed scope and allowed activity, then confirm its exact displayed hashes at assessment start. The sample's marker, title and evidence IDs are synthetic; they are not a reusable proof of vulnerability.
