PYTHON ?= python3
LOG ?= logs/dns.log
REPORT ?= reports/report.json

.PHONY: generate analyze clean

generate:
	$(PYTHON) app/generator.py --out $(LOG)

analyze: generate
	$(PYTHON) app/analyzer.py --in $(LOG) --out $(REPORT)

clean:
	rm -f $(LOG) $(REPORT)
