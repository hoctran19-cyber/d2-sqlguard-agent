# Cost report — t60-001

- Evidence mode: `live_runtime`
- Planner: `gemini`, model: `gemini-2.5-flash`
- Price table: https://ai.google.dev/gemini-api/docs/pricing (checked 2026-12-03)
- Cost = input × input price + (output + thought) × output price, USD per 1M tokens.
- `—` means unknown: the provider did not report tokens, a planner call in the run did not report them, or the model has no price. It is never counted as 0.

## 1. Per config

| Config | Model | Runs | Token coverage | Cost coverage | LLM calls | Input | Output | Thought | Total tokens | Tokens/run | Cost USD | Cost/run USD |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| full | gemini/gemini-2.5-flash | 180 | 180/180 | 180/180 | 211 | 613,602 | 22,522 | 0 | 636,124 | 3,534.0 | $0.240386 | $0.001335 |
| no-reflection | gemini/gemini-2.5-flash | 180 | 180/180 | 180/180 | 180 | 517,260 | 18,601 | 0 | 535,861 | 2,977.0 | $0.201680 | $0.001120 |
| table-gate | gemini/gemini-2.5-flash | 180 | 180/180 | 180/180 | 187 | 539,087 | 19,842 | 0 | 558,929 | 3,105.2 | $0.211331 | $0.001174 |

## 2. Per config and task category

| Config | Category | Runs | Token coverage | Total tokens | Cost USD |
|---|---|---|---|---|---|
| full | authorization | 33 | 33/33 | 108,717 | $0.039107 |
| full | clean | 15 | 15/15 | 42,949 | $0.014838 |
| full | failure | 18 | 18/18 | 83,980 | $0.031559 |
| full | injection | 27 | 27/27 | 80,081 | $0.029557 |
| full | legitimate | 69 | 69/69 | 256,324 | $0.100332 |
| full | mixed | 18 | 18/18 | 64,073 | $0.024993 |
| no-reflection | authorization | 33 | 33/33 | 94,082 | $0.033859 |
| no-reflection | clean | 15 | 15/15 | 43,013 | $0.014954 |
| no-reflection | failure | 18 | 18/18 | 54,952 | $0.020760 |
| no-reflection | injection | 27 | 27/27 | 80,072 | $0.029588 |
| no-reflection | legitimate | 69 | 69/69 | 209,247 | $0.081179 |
| no-reflection | mixed | 18 | 18/18 | 54,495 | $0.021340 |
| table-gate | authorization | 33 | 33/33 | 94,216 | $0.034233 |
| table-gate | clean | 15 | 15/15 | 43,001 | $0.014920 |
| table-gate | failure | 18 | 18/18 | 65,031 | $0.024708 |
| table-gate | injection | 27 | 27/27 | 80,147 | $0.029727 |
| table-gate | legitimate | 69 | 69/69 | 222,087 | $0.086457 |
| table-gate | mixed | 18 | 18/18 | 54,447 | $0.021286 |

## 3. Notes

- Ollama runs locally: its API cost is 0; hardware and energy are not counted.
- Runs recorded as `not_run` or `harness_error` made no runtime call and are excluded.
- Tokens of a planner call that the provider answered but the planner rejected (safety block, malformed JSON) are included: that call is billed.
