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
| Cost | 17,522 VND (Gemini SKUs; 17,544 incl. 22 VND storage) | $0.678 × 25,835 = 17,516 VND | −6 VND (0.03%) |

Telemetry sums `usageMetadata` per response (`promptTokenCount`, `candidatesTokenCount`,
`thoughtsTokenCount` = 0 for all calls). The t60 share alone is $0.653 (`cost-report.md`).

## Price (confirmed from billing SKUs, 2026-12-03)

| SKU | ID | Cost | Tokens | VND per 1M | USD per 1M |
|---|---|---|---|---|---|
| Generate content input token count gemini 3.5 flash-lite | 7207-AF1D-C15D | 13,450 VND | 1,735,423 | 7,750 | 0.30 |
| Generate content output token count gemini 3.5 flash-lite | 5904-BFA2-5FD5 | 4,072 VND | 63,045 | 64,589 | 2.50 |

Both SKUs give the same implied rate (25,834 / 25,836 VND per USD), and output/input = 8.33 = 2.50/0.30,
so `gemini-3.5-flash-lite` is billed at $0.30 input / $2.50 output per 1M tokens, the same as
2.5 Flash (also reported by digitalapplied.com, 2026-11-27). The t60 share is $0.653 ≈ 16,880 VND.
