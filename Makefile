# Evaluation shortcuts. RUN is an experiment directory written by `python -m evaluation.runner run`.
PYTHON ?= python
RUN ?= artifacts/final/main-001

.PHONY: tables summarize

summarize:
	$(PYTHON) -m evaluation.runner summarize --input $(RUN)

tables: summarize
	$(PYTHON) -m evaluation.financial_tables --input $(RUN)
