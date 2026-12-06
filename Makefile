# RatchetChat. Every target uses only Node.js 22+ and, for the interop tests,
# Python 3 with the "cryptography" package.

NODE   ?= node
PYTHON ?= python3
PORT   ?= 8080

.PHONY: help run demo test test-quick test-long interop mutate bench figures results check-env clean

help:
	@echo "make run        start the server on http://127.0.0.1:$(PORT)"
	@echo "make demo       two command-line clients chat through a local relay"
	@echo "make test       full test suite (unit, RFC vectors, random, interop, end to end)"
	@echo "make test-long  same, with 10x more random scenarios"
	@echo "make mutate     bug injection: every mutant must be caught by the tests"
	@echo "make bench      measure protocol and relay performance (docs/results/bench.json)"
	@echo "make figures    redraw the SVG figures in docs/ from docs/results/"
	@echo "make results    bench + mutate + figures"

check-env:
	@$(NODE) -e "if (+process.versions.node.split('.')[0] < 22) { console.error('Node.js 22 or newer is required'); process.exit(1) }"
	@$(PYTHON) -c "import cryptography" 2>/dev/null || echo "note: Python cryptography package not found, interop tests will be skipped (pip install cryptography)"

run: check-env
	PORT=$(PORT) $(NODE) server/index.js

demo: check-env
	$(NODE) tools/demo.mjs

test: check-env
	PYTHON=$(PYTHON) $(NODE) --test 'test/*.test.js'

test-quick:
	TEST_SCALE=0.2 $(NODE) --test 'test/*.test.js'

test-long:
	TEST_SCALE=10 PYTHON=$(PYTHON) $(NODE) --test 'test/*.test.js'

interop:
	REQUIRE_INTEROP=1 PYTHON=$(PYTHON) $(NODE) --test test/interop.test.js

mutate:
	PYTHON=$(PYTHON) $(NODE) tools/mutate.mjs

bench:
	$(NODE) tools/bench.mjs

figures:
	$(NODE) tools/figures.mjs

results: bench mutate figures

clean:
	rm -rf node_modules coverage
