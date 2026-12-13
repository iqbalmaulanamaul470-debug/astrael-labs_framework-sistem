PYTHON ?= python3
REPORT ?= astrael-demo-report.html

.PHONY: test demo clean

test:
	$(PYTHON) -m unittest discover -s tests -t . -v

demo:
	$(PYTHON) -m astrael demo --output $(REPORT)

clean:
	find . -type d -name __pycache__ -prune -exec rm -rf {} +
	rm -f $(REPORT) astrael-demo-report.json