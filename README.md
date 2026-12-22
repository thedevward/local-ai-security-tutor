# Local AI Security Tutor

Vulnerability scanners love dumping 500+ lines of JSON whenever you build a container. Junior developers hit alert fatigue fast, either ignoring real issues or asking an AI to blindly bump dependencies without checking if the vulnerable code is even reachable.

This lab showcases a local workflow using **Ollama** (`llama3.1:8b` and `qwen2.5-coder:7b`), **Syft**, **Grype**, **Cosign**, and free public **Chainguard** container images (`cgr.dev/chainguard/node:latest`). A **Mentor Agent** explains what matters, and hands off to a second, independent **Review-Agent** to check claims against scanner facts and test requirements. Passing runs generate a reusable `SKILL.md`.

## Architecture

```mermaid
flowchart LR
    subgraph LocalLab["Linux / macOS / WSL2 - Lab"]
        App["app/server.js\n(Node Service)"]
        DockerV["Dockerfile.vulnerable\n(node:20-slim, root)"]
        DockerH["Dockerfile.hardened\n(cgr.dev/chainguard/node:latest)"]

        Syft["Syft\n(SBOM)"]
        Grype["Grype\n(CVE JSON)"]
        Cosign["Cosign\n(OIDC Verify)"]

        Filter["tutor_sdk/scanner_filter.py\n(Compact JSON + Reachability)"]
        Mentor["Mentor Agent\n(Ollama: llama3.1:8b)"]
        Reviewer["Review-Agent\n(Ollama: qwen2.5-coder:7b\n+ Deterministic Rubric)"]
        SkillGen["Skill Generator\n(Verified SKILL.md)"]
    end

    App --> DockerV
    App --> DockerH
    DockerH -->|"Free Public Image"| Cosign
    DockerV --> Syft --> Grype --> Filter
    DockerH --> Syft --> Grype --> Filter
    App --> Filter

    Filter --> Mentor
    Mentor --> Reviewer
    Reviewer -->|"Fail (<=2 retries)"| Mentor
    Reviewer -->|"Pass + Metrics"| SkillGen
```

## Minimum Hardware for Local Models (llama3.1:8b & qwen2.5-coder:7b)

- Minimum viable (CPU-only): 8 GB RAM, AVX2 64-bit CPU, ~10-15 GB free disk
- Recommended: 16 GB+ RAM or 6-8 GB+ GPU VRAM (CUDA, Apple Silicon, ROCm/Vulkan). Check [Ollama](https://ollama.com/download) for additional details 

## Prerequisites

- [Ollama](https://ollama.com/download)
  - Linux: `curl -fsSL https://ollama.com/install.sh | sh`
  - macOS: `brew install --cask ollama`
- Docker
  - Linux: https://docs.docker.com/engine/install
  - macOS: https://docs.docker.com/desktop/setup/install/mac-install
- [Syft](https://github.com/anchore/syft)
  - Linux: `curl -sSfL https://get.anchore.io/syft | sudo sh -s -- -b /usr/local/bin`
  - macOS: `brew install syft`
- [Grype](https://github.com/anchore/grype)
  - Linux: `curl -sSfL https://get.anchore.io/grype | sudo sh -s -- -b /usr/local/bin`
  - macOS: `brew install grype`
- [Cosign](https://docs.sigstore.dev/cosign)
  - Linux: https://docs.sigstore.dev/cosign/system_config/installation
  - macOS: `brew install cosign`
- Python 3 & pytest
  - Linux: `sudo apt-get install -y python3 python3-pytest` (Debian/Ubuntu)
  - macOS: `brew install python pytest`
- `make`
- `jq`

## Windows / WSL2 Notes

`make check-tools` intentionally targets Linux and macOS. On Windows, run inside WSL2 (Ubuntu):

- How to install [WSL2 and Ubuntu](https://learn.microsoft.com/windows/wsl/install)
- Enable Docker Desktop [WSL2 integration](https://docs.docker.com/desktop/setup/install/windows-install)
- Install [Ollama](https://ollama.com/download) and point `OLLAMA_URL` to `http://127.0.0.1:11434` (or `http://host.docker.internal:11434` if running Ollama on the Windows host)

Run `make pull-models verify-base scan-vuln scan-hardened review-loop` test inside WSL2

## Walkthrough

### 1. Check local tools and daemon
Confirm the required CLIs are in `$PATH` and Ollama is responding:

```bash
make check-tools
```

If anything is missing, `make check-tools` prints the OS-specific hint and points back here. Make sure `ollama serve` (or the desktop app) is running before moving on

### 2. Pull local Mentor and Reviewer models
Download both local weights once:

```bash
make pull-models
ollama list
```

### 3. Verify Chainguard base image before building on it
Check the signature and SLSA provenance attestation on the free public `cgr.dev/chainguard/node:latest` image:

```bash
make verify-base
```

### 4. Establish baseline noise (node:20-slim)
Build the intentionally unhardened image (`docker/Dockerfile.vulnerable`) and capture its SBOM and Grype JSON:

```bash
make scan-vuln
wc -l artifacts/vuln/grype.json
head -n 25 artifacts/vuln/grype.table.txt
```

This gives you the baseline: hundreds of lines of JSON and OS/transitive noise that make blind fixes tempting

### 5. Build, scan, and smoke-test hardened image
Build `docker/Dockerfile.hardened` as non-root node, scan it into `artifacts/hardened/`, and verify `/health`:

```bash
make scan-hardened
docker run --rm -d --name tutor-smoke -p 8080:8080 tutor-hardened:local
curl -fsS http://127.0.0.1:8080/health
docker stop tutor-smoke
```

### 6. Mentor + Review-Agent loop and generate a `SKILL.md`
Filter `artifacts/vuln/grype.json` against `app/server.js` for import reachability, run the two-agent loop (with deterministic CVE/package guardrails and up to 2 retries), and inspect the output:

```bash
make review-loop
cat generated_skills/review_report.json
find generated_skills -name "SKILL.md" -exec head -n 40 {} +
```

### 7. Run unit tests and clean up
Verify reachability filtering, hallucination retry gating, and skill writing without touching Ollama:

```bash
make test
make clean
```

## Watch-Outs

- `cgr.dev/chainguard/node:latest` has no shell or package manager; inspect logs or use a debug sidecar container
- Copy with `--chown=node:node` and keep runtime writes out of `/app`
- Keep Cosign OIDC flags `--certificate-oidc-issuer` and `--certificate-identity` exact

## Why bother?
Pasting a 500-line scanner dump into an LLM burns context on noise and makes it easy to accept confident-sounding guesses, i.e., chasing an unreachable OS library or trusting a hallucinated CVE ID. Pairing a deterministic reachability filter with a minimal signed base image and a Mentor → Review-Agent check gives junior engineers an actual mental model for risk, and turns verified triage habits into a `SKILL.md` you can reuse and test instead of repeating one-off prompts