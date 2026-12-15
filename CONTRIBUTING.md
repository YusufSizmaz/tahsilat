# Contributing

Thanks for helping. Issues, fixes and new providers are all welcome.

## Development

```sh
cargo test --workspace                     # everything; no network, no credentials
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
cargo run -p tahsilat-server -- --demo     # demo shop on http://localhost:8080
```

## Adding a provider

Read [docs/design.md](docs/design.md) first. A provider PR needs:

1. **Known-answer vectors from the provider's own material** (official docs, SDK or sample code) in
   `crates/tahsilat/tests/vectors.rs`, with a comment saying where they come from. A test that compares
   our code with itself doesn't count.
2. A `Gateway` implementation behind a cargo feature of the same name.
3. A `tests/flows.rs` case with a wiremock server that verifies signatures the way the provider does.
4. Config support in `crates/tahsilat-server/src/config.rs` and a row in both READMEs.

Never commit real credentials. Public test credentials published by the provider are fine.

## Commit style

Short imperative subject ("Add Garanti GVP gateway"), body explaining *why* when it isn't obvious.
