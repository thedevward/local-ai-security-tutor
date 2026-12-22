SHELL := /bin/bash
VULN_IMAGE := tutor-vuln:local
HARDENED_IMAGE := tutor-hardened:local
BASE_IMAGE := cgr.dev/chainguard/node:latest
MENTOR_MODEL := llama3.1:8b
REVIEWER_MODEL := qwen2.5-coder:7b
OLLAMA_URL := http://127.0.0.1:11434

# Hardware notes for llama3.1:8b & qwen2.5-coder:7b:
# Min 8 GB RAM (CPU-only) or 16 GB RAM / 6-8 GB VRAM recommended. See README.md.

.PHONY: help check-tools pull-models build-vuln build-hardened scan-vuln scan-hardened verify-base review-loop test clean

help:
	@echo "Available targets:"
	@echo "  check-tools    - Detect OS, verify required CLIs + Ollama daemon, print install commands & README link"
	@echo "  pull-models    - Pull local Ollama models ($(MENTOR_MODEL) and $(REVIEWER_MODEL))"
	@echo "  build-vuln     - Build baseline vulnerable image ($(VULN_IMAGE))"
	@echo "  build-hardened - Build minimal non-root image ($(HARDENED_IMAGE))"
	@echo "  scan-vuln      - Generate Syft SBOM and Grype JSON/table for $(VULN_IMAGE)"
	@echo "  scan-hardened  - Generate Syft SBOM and Grype JSON/table for $(HARDENED_IMAGE)"
	@echo "  verify-base    - Verify Cosign signature & SLSA provenance on $(BASE_IMAGE)"
	@echo "  review-loop    - Run Mentor + Review-Agent loop and generate SKILL.md"
	@echo "  test           - Run pytest suite"
	@echo "  clean          - Remove generated artifacts/skills and local test images"

check-tools:
	@OS_NAME="$$(uname -s 2>/dev/null || echo Unknown)"; \
	case "$$OS_NAME" in \
		Linux)   PKG_HINT="apt-get install -y python3-pytest (or distro package manager)";; \
		Darwin)  PKG_HINT="brew install";; \
		*)       echo "[!] Unsupported/WSL shell ($$OS_NAME). See README.md (Windows / WSL2 section)."; exit 1;; \
	esac; \
	MISSING=0; \
	for bin in docker syft grype cosign ollama python3 pytest; do \
		if ! command -v "$$bin" >/dev/null 2>&1; then \
			echo "  [MISSING] $$bin ($$PKG_HINT; see README.md)"; \
			MISSING=1; \
		fi; \
	done; \
	if ! curl -sf "$(OLLAMA_URL)/api/tags" >/dev/null 2>&1; then \
		echo "  [WARN] Ollama not reachable at $(OLLAMA_URL) -> run 'ollama serve' (https://ollama.com/download)"; \
		MISSING=1; \
	fi; \
	if [ "$$MISSING" -ne 0 ]; then \
		echo "[!] Missing prerequisites. Install links & setup: README.md (https://ollama.com/download, https://github.com/anchore/syft, https://github.com/anchore/grype, https://docs.sigstore.dev/cosign/system_config/installation/)"; \
		exit 1; \
	fi; \
	echo "[+] Prerequisites ready on $$OS_NAME. See README.md for details."

pull-models:
	ollama pull $(MENTOR_MODEL)
	ollama pull $(REVIEWER_MODEL)

build-vuln:
	docker build -f docker/Dockerfile.vulnerable -t $(VULN_IMAGE) .

build-hardened:
	docker build -f docker/Dockerfile.hardened -t $(HARDENED_IMAGE) .

scan-vuln: build-vuln
	./scripts/scan.sh $(VULN_IMAGE) artifacts/vuln

scan-hardened: build-hardened
	./scripts/scan.sh $(HARDENED_IMAGE) artifacts/hardened

verify-base:
	./scripts/verify_base.sh $(BASE_IMAGE)

review-loop:
	MENTOR_MODEL=$(MENTOR_MODEL) REVIEWER_MODEL=$(REVIEWER_MODEL) OLLAMA_HOST=$(OLLAMA_URL) python3 scripts/run_loop.py \
		--grype-json artifacts/vuln/grype.json \
		--sbom-json artifacts/vuln/syft.json \
		--app-file app/server.js \
		--out-dir generated_skills

test:
	pytest -v tests/

clean:
	rm -rf artifacts generated_skills/*
	docker rmi -f $(VULN_IMAGE) $(HARDENED_IMAGE) 2>/dev/null || true