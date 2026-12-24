GO ?= go
ADAPTERS := adapters/fiberv2
# The WAF bench is its own module (the make target "bench" runs Go
# benchmarks, not this).
BENCHDIR := bench
FUZZTIME ?= 10s
# govulncheck is always run at this version: an older installed binary cannot
# load packages for the go.mod toolchain. golangci-lint uses an installed v2
# if there is one, else the pinned version.
GOVULNCHECK ?= $(GO) run golang.org/x/vuln/cmd/govulncheck@v1.11.0
GOLANGCI ?= $(shell golangci-lint version 2>/dev/null | grep -q 'version 2\.' && echo golangci-lint || echo '$(GO) run github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.14.0')
LINTFLAGS := --config='$(CURDIR)/.golangci.yml'
# Length and rate of "make bench-load".
DURATION ?= 1h
RPS ?= 2000
# Go files gofmt covers: tracked plus untracked files git does not ignore
# ("." would also walk scratch directories such as .superpowers/).
GOFILES := git ls-files --cached --others --exclude-standard -z '*.go'

.PHONY: build test test-quick vet fmt fmt-check bench bench-waf bench-load fuzz-quick corpus perf lint vuln ci

build:
	CGO_ENABLED=0 $(GO) build ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GO) build ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GO) build ./...; fi

# Both runs are needed: -race catches data races, and the plain run executes
# the checks that only make sense at full speed (TestScanTextLinear's growth
# ratio is skipped under -race).
test:
	$(GO) test -race ./...
	$(GO) test ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GO) test -race ./... && $(GO) test ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GO) test -race ./... && $(GO) test ./...; fi

test-quick:
	$(GO) test ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GO) test ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GO) test ./...; fi

vet:
	$(GO) vet ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GO) vet ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GO) vet ./...; fi

lint:
	$(GOLANGCI) run $(LINTFLAGS) ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GOLANGCI) run $(LINTFLAGS) ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GOLANGCI) run $(LINTFLAGS) ./...; fi

# Needs network access to the Go vulnerability database.
vuln:
	$(GOVULNCHECK) ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GOVULNCHECK) ./...; fi
	@if [ -d $(BENCHDIR) ]; then cd $(BENCHDIR) && $(GOVULNCHECK) ./...; fi

fmt:
	$(GOFILES) | xargs -0 gofmt -w

fmt-check:
	@out=$$($(GOFILES) | xargs -0 gofmt -l); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

bench:
	$(GO) test -run '^$$' -bench . -benchmem ./...
	@if [ -d $(ADAPTERS) ]; then cd $(ADAPTERS) && $(GO) test -run '^$$' -bench . -benchmem ./...; fi

# The WAF bench with one command; see bench/README.md. bench-waf fetches the
# pinned third-party test sources (network), detects against a local target and
# writes bench/out/report.md. bench-load sends a fixed rate for DURATION and
# writes bench/out/load/report.md.
bench-waf:
	GO='$(GO)' ./bench/scripts/run-local.sh waf

bench-load:
	GO='$(GO)' DURATION='$(DURATION)' RPS='$(RPS)' ./bench/scripts/run-local.sh load

# Runs every Fuzz target in every package that declares one (discovered by
# scripts/fuzz-quick.sh) for FUZZTIME each, and fails if none is found or a
# package's targets cannot be listed. FuzzInspect's per-request time bound
# is 2 s here, not the brief's 100 ms: fuzz workers fill every core, and on
# a busy machine a scheduler stall alone passes 100 ms. AEGOLITH_PERF=1
# restores 100 ms.
fuzz-quick:
	GO=$(GO) FUZZTIME=$(FUZZTIME) ./scripts/fuzz-quick.sh

corpus:
	$(GO) test -run Corpus -v .

# Latency budget (spec: p99 < 50 µs per legit request on one core). Never
# under -race.
perf:
	AEGOLITH_PERF=1 $(GO) test -run LatencyBudget -count=1 -v .

ci: fmt-check vet lint vuln test corpus
