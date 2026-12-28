all:
	$(MAKE) -C scanner
test:
	$(MAKE) -C scanner test
run: all
	cd backend && python3 run.py
.PHONY: all test run
