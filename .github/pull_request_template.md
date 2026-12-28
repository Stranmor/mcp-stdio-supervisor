## Summary

- What changed and why?

## Verification

- [ ] `cargo fmt --all -- --check`
- [ ] `cargo clippy --all-targets --locked -- -D warnings`
- [ ] `RUSTDOCFLAGS=-D warnings cargo doc --no-deps --locked`
- [ ] `cargo test --locked`
- [ ] Added or updated regression / `proptest` tests covering the change
