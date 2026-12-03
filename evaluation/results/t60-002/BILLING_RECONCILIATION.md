# Billing reconciliation: t60 batch vs Gemini console (2026-12-03)

## Model actually served

The harness requested `gemini-2.5-flash` (the planner default at the time). Since 2026-12-01 Google
serves calls to that name with `gemini-3.5-flash-lite` and bills them at the successor's rate.
Evidence:

- A probe call to `models/gemini-2.5-flash:generateContent` on 2026-12-03 returned
  `"modelVersion": "gemini-3.5-flash-lite"`.
- The Gemini API console (Usage per model, 1-day range) lists only "Gemini 3.5 Flash Lite".

`usage.jsonl` in this batch records the *requested* name (`model: gemini-2.5-flash`). That field
is left as recorded. Later runs record the served model in `served_model` and price that model.

## Counts

| Metric | Console | Telemetry | Difference |
|---|---|---|---|
| Requests | 600 | 600 = 578 (t60) + 22 (`smoke-001`) | 0 |
| Input tokens | 1,735,423 | 1,732,576 = 1,669,949 + 62,627 | −2,847 (0.16%) |
| Output tokens | 63,045 | 62,956 = 60,965 + 1,991 | −89 (0.14%) |
| Cost | 17,522 VND (billing) | $0.678 at $0.30 / $2.50 per 1M | unit price to confirm |

Telemetry sums `usageMetadata` per response (`promptTokenCount`, `candidatesTokenCount`,
`thoughtsTokenCount` = 0 for all calls). The t60 share alone is $0.653 (`cost-report.md`).

## Price status

The $0.30 / $2.50 per 1M token rate for `gemini-3.5-flash-lite` is **provisional**. It was not
read off Google's official pricing page. It comes from a third-party check (digitalapplied.com,
2026-11-27), which says 3.5 Flash-Lite kept 2.5 Flash's text rates. The bill is consistent with
it: $0.678 × ~25,800 VND/USD ≈ 17,500 VND. Confirm with the unit price of the billing SKU before
quoting it as official.
