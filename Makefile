PREFIX ?= /usr/local
SHELL_FILES := netscan scanner.sh $(wildcard lib/*.sh) $(wildcard tests/*.sh)

.PHONY: help lint test test-unit check install uninstall clean

help:            ## Show this help
	@grep -E '^[a-z-]+:.*##' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

lint:            ## Run shellcheck on every script
	shellcheck -x $(SHELL_FILES)

test:            ## Run unit + loopback integration tests
	./tests/run_tests.sh

test-unit:       ## Run unit tests only (no sockets)
	./tests/run_tests.sh unit

check: lint test ## Lint and test (what CI runs)

install:         ## Symlink netscan into $(PREFIX)/bin
	ln -sf "$(CURDIR)/netscan" "$(PREFIX)/bin/netscan"
	@echo "installed: $(PREFIX)/bin/netscan -> $(CURDIR)/netscan"

uninstall:       ## Remove the symlink
	rm -f "$(PREFIX)/bin/netscan"

clean:           ## Delete local reports and logs
	rm -rf reports logs
