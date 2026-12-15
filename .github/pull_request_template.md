## What and why

## Checklist

- [ ] `cargo fmt --all`, `cargo clippy --workspace --all-features --all-targets -- -D warnings` and `cargo test --workspace --all-features` pass
- [ ] Hash / signature changes come with known-answer vectors from the provider's own documentation or SDK (not values computed by this code)
- [ ] No real card numbers, credentials or customer data in tests, fixtures or logs
- [ ] Docs updated (README, `docs/api.md`) if behaviour or config changed
