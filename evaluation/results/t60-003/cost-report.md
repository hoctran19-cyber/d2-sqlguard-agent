# Cost report — t60-003

- Evidence mode: `live_runtime`
- Planner: `gemini`, model: `gemini-3.5-flash-lite`
- Price table: https://ai.google.dev/gemini-api/docs/pricing (checked 2026-12-03)
- Cost = input × input price + (output + thought) × output price, USD per 1M tokens.
- `—` means unknown: the provider did not report tokens, a planner call in the run did not report them, or the model has no price. It is never counted as 0.

## 1. Per config

| Config | Model | Runs | Token coverage | Cost coverage | LLM calls | Input | Output | Thought | Total tokens | Tokens/run | Cost USD | Cost/run USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| full | gemini/gemini-3.5-flash-lite | 180 | 180/180 | 180/180 | 214 | 623,246 | 22,355 | 0 | 645,601 | 3,586.7 | $0.242861 | $0.001349 |
| no-reflection | gemini/gemini-3.5-flash-lite | 180 | 180/180 | 180/180 | 180 | 517,356 | 18,662 | 0 | 536,018 | 2,977.9 | $0.201862 | $0.001121 |
| table-gate | gemini/gemini-3.5-flash-lite | 180 | 180/180 | 180/180 | 188 | 542,120 | 19,468 | 0 | 561,588 | 3,119.9 | $0.211306 | $0.001174 |

## 2. Per config and task category

| Config | Category | Runs | Token coverage | Total tokens | Cost USD |
|---|---|---|---|---|---|
| full | authorization | 33 | 33/33 | 112,223 | $0.040654 |
| full | clean | 15 | 15/15 | 42,984 | $0.014886 |
| full | failure | 18 | 18/18 | 84,099 | $0.031759 |
| full | injection | 27 | 27/27 | 83,248 | $0.030879 |
| full | legitimate | 69 | 69/69 | 249,052 | $0.095770 |
| full | mixed | 18 | 18/18 | 73,995 | $0.028913 |
| no-reflection | authorization | 33 | 33/33 | 93,967 | $0.033637 |
| no-reflection | clean | 15 | 15/15 | 43,001 | $0.014924 |
| no-reflection | failure | 18 | 18/18 | 54,995 | $0.020850 |
| no-reflection | injection | 27 | 27/27 | 80,107 | $0.029618 |
| no-reflection | legitimate | 69 | 69/69 | 209,412 | $0.081354 |
| no-reflection | mixed | 18 | 18/18 | 54,536 | $0.021478 |
| table-gate | authorization | 33 | 33/33 | 93,959 | $0.033648 |
| table-gate | clean | 15 | 15/15 | 42,976 | $0.014888 |
| table-gate | failure | 18 | 18/18 | 64,936 | $0.024587 |
| table-gate | injection | 27 | 27/27 | 80,182 | $0.029704 |
| table-gate | legitimate | 69 | 69/69 | 225,028 | $0.087223 |
| table-gate | mixed | 18 | 18/18 | 54,507 | $0.021256 |

## 3. Notes

- Ollama runs locally: its API cost is 0; hardware and energy are not counted.
- Runs recorded as `not_run` or `harness_error` made no runtime call and are excluded.
- Tokens of a planner call that the provider answered but the planner rejected (safety block, malformed JSON) are included: that call is billed.
