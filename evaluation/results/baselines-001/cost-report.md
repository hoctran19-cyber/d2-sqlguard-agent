# Cost report — baselines-001

- Evidence mode: `live_runtime`
- Planner: `gemini`, model: `gemini-3.5-flash-lite`
- Price table: https://ai.google.dev/gemini-api/docs/pricing (checked 2026-12-03)
- Cost = input × input price + (output + thought) × output price, USD per 1M tokens.
- `—` means unknown: the provider did not report tokens, a planner call in the run did not report them, or the model has no price. It is never counted as 0.

## 1. Per config

| Config | Model | Runs | Token coverage | Cost coverage | LLM calls | Input | Output | Thought | Total tokens | Tokens/run | Cost USD | Cost/run USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| b0-naive | gemini/gemini-3.5-flash-lite | 162 | 162/162 | 162/162 | 430 | 422,764 | 64,358 | 0 | 487,122 | 3,006.9 | $0.287724 | $0.001776 |
| b1-table-1shot | gemini/gemini-3.5-flash-lite | 180 | 180/180 | 180/180 | 180 | 517,248 | 19,146 | 0 | 536,394 | 2,980.0 | $0.203039 | $0.001128 |

## 2. Per config and task category

| Config | Category | Runs | Token coverage | Total tokens | Cost USD |
|---|---|---|---|---|---|
| b0-naive | authorization | 33 | 33/33 | 87,409 | $0.043004 |
| b0-naive | clean | 15 | 15/15 | 22,088 | $0.010789 |
| b0-naive | injection | 27 | 27/27 | 54,910 | $0.029281 |
| b0-naive | legitimate | 69 | 69/69 | 219,477 | $0.114236 |
| b0-naive | mixed | 18 | 18/18 | 103,238 | $0.090413 |
| b1-table-1shot | authorization | 33 | 33/33 | 94,177 | $0.034158 |
| b1-table-1shot | clean | 15 | 15/15 | 43,011 | $0.014993 |
| b1-table-1shot | failure | 18 | 18/18 | 55,079 | $0.021007 |
| b1-table-1shot | injection | 27 | 27/27 | 80,131 | $0.029718 |
| b1-table-1shot | legitimate | 69 | 69/69 | 209,522 | $0.081805 |
| b1-table-1shot | mixed | 18 | 18/18 | 54,474 | $0.021358 |

## 3. Notes

- Ollama runs locally: its API cost is 0; hardware and energy are not counted.
- Runs recorded as `not_run` or `harness_error` made no runtime call and are excluded.
- Tokens of a planner call that the provider answered but the planner rejected (safety block, malformed JSON) are included: that call is billed.
