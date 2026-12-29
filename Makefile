SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

SH_FILES := setup.sh install.sh $(wildcard lib/*.sh) $(wildcard modules/*.sh) $(wildcard tests/*.sh)

.PHONY: help lint test test-vm check dry-run report clean

help: ## Show available make targets
	@awk 'BEGIN {FS = ":.*##"} /^[a-zA-Z0-9_-]+:.*##/ { printf "  %-14s %s\n", $$1, $$2 }' $(MAKEFILE_LIST)

lint: ## Run bash syntax checks (and shellcheck if installed)
	@echo "Running bash -n syntax checks..."
	@for f in $(SH_FILES); do \
		bash -n "$$f" || exit 1; \
	done
	@if command -v shellcheck >/dev/null 2>&1; then \
		echo "Running shellcheck..."; \
		shellcheck -x -S warning $(SH_FILES) templates/profile-aliases.sh; \
	else \
		echo "shellcheck not installed; skipped static lint."; \
	fi
	@bash -n templates/profile-aliases.sh
	@if command -v fish >/dev/null 2>&1; then \
		echo "Running fish -n syntax check on templates/fish-*.fish..."; \
		for f in templates/fish-*.fish; do \
			fish -n "$$f" || exit 1; \
		done; \
	fi
	@echo "Lint checks passed."

test: ## Run automated static, configuration, idempotency, security, and Fish tests
	@bash tests/test-static.sh
	@bash tests/test-config.sh
	@bash tests/test-idempotency.sh
	@bash tests/test-security.sh
	@bash tests/test-fish.sh

test-vm: ## Show command to run live 12-scenario test suite on AlmaLinux 10 VM
	@echo "Run on a fresh AlmaLinux 10 test VM:"
	@echo "  sudo ./tests/test-almalinux10-vm.sh --ssh-pubkey-file /path/to/lane.pub --server-name stark"
	@echo "  sudo reboot"
	@echo "  sudo ./tests/test-almalinux10-vm.sh --post-reboot"

check: ## Run read-only system audit on AlmaLinux 10 host
	@sudo ./setup.sh --check

dry-run: ## Simulate full bootstrap without modifying the system
	@sudo ./setup.sh --dry-run

report: ## Generate live verification report
	@sudo ./setup.sh --report

clean: ## Remove local temporary logs and scratch artifacts
	@rm -f *.log *.bak *.tmp
	@rm -rf backups reports
