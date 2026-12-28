## Summary
-

## Verification
- [ ] `scripts/vm.sh ci` (local FreeBSD CI: format, clippy, deny, vet, machete, geiger, tests, coverage)
- [ ] `scripts/vm.sh ci --long` (proptest 3k, fuzz, litmus, mutants — when required)
- [ ] No private/local references in code, docs, commits, or PR text
