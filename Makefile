PY ?= python
.PHONY: test demo scenarios pilot main all
test:
	$(PY) tasks.py test
demo:
	$(PY) tasks.py demo
scenarios:
	$(PY) tasks.py scenarios
pilot:
	$(PY) tasks.py pilot
main:
	$(PY) tasks.py main
all:
	$(PY) tasks.py all
