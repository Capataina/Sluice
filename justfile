set shell := ["bash", "-cu"]

default:
    @just --list

# Build release simulator, native N-API addon, and TypeScript Crawlee adapter
build:
    cargo build --release -p sluice-sim
    pnpm run build

# Run Rust L1/L2 tests (including proptest & live TLS/JA4/SOCKS5/streaming) and L3 Crawlee v4 Vitest tests
test: build
    cargo test --workspace
    pnpm run test

# Run upstream Crawlee v4 compatibility gate (CheerioCrawler, 50 MB streaming, SOCKS5, #6 fetch, #7 TUI)
verify-compat: build
    pnpm run test:compat

# Run pure-Rust example crate directly (zero Node/N-API)
example-rust:
    cargo run -p sluice-core --example multi_proxy_crawl

# Run strict Rust clippy, rustfmt check, and TypeScript typecheck
lint:
    cargo fmt --all -- --check
    cargo clippy --workspace --all-targets -- -D warnings
    pnpm run typecheck

# Fast £0 loopback benchmark (600 reqs/scenario x 4 scenarios)
bench-quick: build
    node benchmarks/run.mjs --scale quick --repeats 1

# Standard £0 multi-proxy 20-domain 3-repeat benchmark (matches README medians)
bench: build
    node benchmarks/run.mjs --scale standard --repeats 3

# Full 10k-request benchmark comparison
bench-full: build
    node benchmarks/run.mjs --scale full --repeats 1

# Opt-in live internet TLS JA4 + HTTP/2 Akamai fingerprint parity check (requires internet)
verify-live: build
    node scripts/verify-live.mjs

# Validate committed v1.0/v1.1 research bundle schema & parity
verify-bundle:
    node results/schema/validate-bundle.mjs results/v1.0-research-bundle.json

# Build reproducible vector figures and compile paper/sluice.pdf via Tectonic
paper:
    uv run paper/generate_figures.py
    tectonic paper/sluice.tex

# Launch local 4-panel trace & benchmark viewer (prints free-port URL + PID)
view:
    node benchmarks/serve-viewer.mjs

# Full verification gate: lint + L1/L2/L3 tests + Crawlee v4 compat + pure-Rust example
verify: lint test verify-compat example-rust
