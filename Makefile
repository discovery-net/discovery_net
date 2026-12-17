PYTHON ?= $(if $(wildcard .venv/bin/python),.venv/bin/python,python3)

.PHONY: lint lint-all
lint:
	$(PYTHON) -m tools.lint

lint-all:
	$(PYTHON) -m tools.lint --all
