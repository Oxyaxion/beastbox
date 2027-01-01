# Testing policy and how to run it

Stance, as SQLite's: tests are the product's proof. Every branch that matters is run by a test, every defect found leaves
a test that reproduces it, and a feature without its tests is not finished. Tests are **security-first** (plan §0.3, §4.1,
§10): before "does it work", "can it be abused, can it leak, can it lose data". Results go to `VALIDATION.md`; this file
says what is required and how to run it.

## What every change ships with

| Layer | Required | Where |
|---|---|---|
| Unit | the logic, its limits (at, below, above every bound) and its refusals | next to the code (`#[cfg(test)]`) |
| End to end | through the real router: success, refusal, **other user and other tenant**, read-only mode, hostile input | `src/http.rs`, `src/web/tests.rs` |
| Robustness & invariants | syscall fault injection (`FaultPlan`), `debug_assert!` post-conditions, FD-leak check, SQLite migration + `integrity_check`/`foreign_key_check`, concurrent single-use races, MCP schema contract | `src/fs/write.rs`, `src/db/mod.rs`, `src/auth/oidc.rs`, `src/mcp/tests.rs` |
| Heavy / memory budget | streaming RSS budget and CLI tests on ZFS; kept in `tests/` so `cargo mutants -- --lib` does not re-run them on every mutant | `tests/streaming_budget.rs`, `tests/cli.rs` |
| Property (`proptest`) | the feature's rules as properties; a **model-based test** for anything with state | `dav::model`, `nc::share_model` |
| Fuzzing | a target for every parser of client input; new routes added to the `http` target | `fuzz/fuzz_targets/` |
| Regression | every defect: the crashing input kept in the corpus and a unit test | corpus `regress-*`, tests named after the defect |
| Front end | every page rendered and audited (HTML, CSP, CSRF, labels, unused CSS, dangerous JS); a new page is added to the audit. JavaScript rules tested by behavior (`node --test`); layout checked on the owner's preview, never by tests matching CSS or JS text | `web::audit`, `tests/js/` |
| Docs | `SURFACE.md` for any new surface; `VALIDATION.md` with the numbers; `CHANGELOG.md` | `docs/dev/` |

## Dev/test dependency optimization (measured 2026-12-23)

`Cargo.toml` sets `opt-level = 2` for **dependencies only** in `profile.dev.package."*"` and
`profile.test.package."*"`. The local crate keeps its normal debug settings and assertions; `profile.release` is unchanged.
This targets argon2, proptest and codec time without changing production code or features. A verbose rustc check confirmed
`argon2` receives `-C opt-level=2`, while `beastbox` receives no optimization override and keeps the dev default
(`opt-level = 0`, debug assertions on).

The A/B protocol used two fresh FreeBSD 15.1 VMs (8 cores, 14 GiB RAM, 10 GiB RAM disk), the same source and the same
targeted commands. Numbers, RSS and disk usage are recorded in `VALIDATION.md`. The first cold build is slower and a
profile change invalidates existing artifacts. **No mutation-testing speedup is claimed until a mutant batch is measured.**

## Security checks every relevant test covers (plan §10)

- **Isolation**: the same action from the other tenant's user, by path, `fileid`, token, session, link token, `Host`.
- **Authentication**: no credentials, wrong ones, the human password where an app password is expected, a session where
  an app password is expected and the reverse, an expired or revoked credential.
- **Traversal and names**: `..`, `%2e%2e`, double encoding, NUL, `\`, reserved names, outgoing symlinks, Unicode forms.
- **Limits and denial of service**: sizes, counts, slow bodies, concurrency caps, `Depth`, huge headers.
- **Durability**: a failure in the middle never leaves a mixed file, a lost identity or a stale ETag.
- **Output**: what a user wrote is escaped in HTML, XML and JSON; nothing from a client reaches a header unchecked.

## Commands

```sh
cargo test                                         # everything, 48 model sequences each (a few minutes)
PROPTEST_CASES=3000 cargo test --lib -- _the_model alpha_never_touches_beta login_return qr_login \
  identity_and_etag_follow_the_content restore_never_touches_the_current_tree \
  restored_name_is_legal_and_keeps_the_extension glob_is_the_recursive_definition the_page_chosen_holds_the_item \
  copy_names_are_new_and_legal alice_never_touches_bob weakness_is_monotonic must_change_follows_who_set_the_password \
  second_step_model a_code_is_accepted_once ip_key_is_the_64 constant_time_eq_is_equality \
  unknown_failures_never_lock_unrelated_accounts parse_never_panics_and_round_trips client_values_never_panic \
  accounts_model hiding_removes_exactly_the_hidden type_order_is_total favorite_order_is_total looks_text_holds \
  move_takes_the_first_free_name other_site_rule notes_sanitizers_never_escape_or_panic \
  arbitrary_parser_input_never_panics token_access_rules_hold cookie_bytes_and_tenants_are_bound \
  after_login_is_bounded snapshot_name_property version_mtime_property closed_tenant_opens_nothing safepath_invariants_hold \
  markdown_never_emits_dangerous_html drop_name_invariants_hold parse_range_bounds_hold \
  grep_excerpt_and_matcher_never_panic_and_stay_bounded host_resolution_rejects_hostile_inputs \
  body_rate_guard_is_monotonic ip_slots_never_exceed_limit_and_clean_up \
  metrics_listener_is_distinct histogram_and_in_flight_match_requests   # long property runs, before a release
cargo +nightly fuzz run http -- -timeout=10 -max_total_time=600 -jobs=3 -workers=3
cargo +nightly fuzz cmin http                      # then put back the regress-* inputs cmin dropped
cargo llvm-cov --lib --html                        # coverage, report in target/llvm-cov/html/index.html
cargo llvm-cov --lib --summary-only                # coverage per file, in the terminal
# Floors and report count the product only: --ignore-filename-regex 'src/(main|.*/(audit|.*model|isolation|tests(_[a-z]+)?))\.rs$'
cargo mutants --in-place -f src/fs/write.rs        # mutation testing of one file (long: one test run per mutant)
node --test 'tests/js/*.test.mjs'                  # rules of static/app.js without a browser (optional: needs node)
```

Tools (developer machine only, never in the product; pinned in `scripts/vm.sh`): `cargo-machete` 0.9.1, `cargo-vet` 0.10.3,
`cargo-geiger` 0.13.0 (the newest releases need a newer rustc than 1.95), `cargo-fuzz` (nightly), `cargo-llvm-cov` 0.9.1 with the
`llvm-tools` component, `cargo-mutants` 27.1.0, optionally `node` (JavaScript rules; `check.sh` skips them without it). Fuzzing: `-jobs`/`-workers`, not `-j` (fork mode hangs on FreeBSD), and
always `-timeout=10` (the default of 20 minutes per input hides a hang).

## How much, when

| When | What | Time |
|---|---|---|
| Draft PR / push | GitHub CI (`hygiene` + `linux-checks`): private-term check, `cargo fmt --check`, `node --test`, `shellcheck` (`scripts/*.sh`, `rc/beastbox`), `actionlint` + `zizmor`, `cargo deny check`, `cargo vet --locked`, `cargo machete` (also weekly `schedule` for advisories) | ~25 s |
| Ready PR / `main` | GitHub CI (`freebsd-tests` via `scripts/check.sh --pr`): FreeBSD 15 VM running `clippy` (normal + `fuzzing`, with `undocumented_unsafe_blocks`, `unreachable`, `todo`, `unimplemented`, `dbg_macro`, `mem_forget` denied), `cargo geiger`, `cargo test` (including CLI on ZFS and `tests/streaming_budget.rs`), `check-names`, `fuzz_seeds`, `cargo llvm-cov` coverage floors, extended `proptest` (500 cases), and `litmus` WebDAV compliance; followed by `PR Agent` review once all checks pass | ~10–12 min |
| `main` (`src/fs/**` or `Cargo.lock`) / manual | GitHub CI (`sanitizers.yml` / `freebsd-sanitizers`): FreeBSD 15 VM running `cargo +nightly test --lib` under AddressSanitizer (`-Z sanitizer=address`), covering `src/fs/` FFI `unsafe` and bundled SQLite C only when relevant code/dependencies change (never idle on schedule, never slowing down PRs or local releases) | ~10–15 min |
| Local quick check | `scripts/vm.sh ci` (`scripts/check.sh`): all quick gates + coverage floors in the local throwaway VM | 3–5 min |
| Every release | `scripts/release.sh X.Y.Z` → `scripts/vm.sh ci --long` in the throwaway VM (nothing is compiled or measured on the bench host, it hosts the bench): + long property runs (all proptests × 3,000 cases), fuzz (`http` 10 min on 3 workers, the other 10 targets 60 s each), `litmus` against a server of the code started inside the VM, mutation testing of the **core** changed since the last tag (not page rendering: `web/mod.rs`, `web/render.rs`, held by end to end tests and the audit; `web/guard.rs` IS mutated), and the hardened release binary (`overflow-checks = true`, `--remap-path-prefix`, ELF `PIE`/`GNU_RELRO`/NX check, deterministic `--mtime`, optional `minisign` signature via `BEASTBOX_MINISIGN_KEY`) | a few hours |
| Now and then, overnight | long fuzz of every target, mutation testing of whole modules; then `scripts/bench-report.py record-…` | idle machine |

The test report is versioned: at each tag, after `scripts/vm.sh ci --long` (results and run records copied back from the VM):
`bench-report.py report --reuse`, `bench-report.py snapshot` (→ `docs/bench/vX.Y.Z.json`, committed with the release),
`bench-report.py site` (one page per version, `index.html` = the latest), and when the owner asks for it,
`scripts/report-pages.sh` → https://oxyaxion.github.io/beastbox/ (the `pages` branch, one commit, pushed by force). Weights of the "not tested yet" items (`[Before production]`, `[Important]`, `[Minor]`) are the owner's.

## GitHub CI (`.github/workflows/`)

- `ci.yml` runs read-only check jobs (`permissions: contents: read`) and writes results to `$GITHUB_STEP_SUMMARY` (never PR comments):
  - **Draft PRs**: only `hygiene` (`scripts/check-private.py` against `secrets.PRIVATE_TERMS`) and `linux-checks` (`fmt`, JS tests, `shellcheck`, `actionlint`, `zizmor`, `deny`, `vet`, `machete`).
  - **Ready for review PRs** (and pushes to `main`): adds `freebsd-tests` (`vmactions/freebsd-vm`, FreeBSD 15 + ZFS pool + `scripts/check.sh --pr`) so coverage floors, `geiger`, extended `proptest`, and `litmus` are already proven before merge.
  - **`pr-review`** (`The-PR-Agent/pr-agent` with `.pr_agent.toml`): runs only after all check jobs pass on a non-draft internal PR (`auto_describe = false`, review + suggestions only).
- `sanitizers.yml` runs `freebsd-sanitizers` (`cargo +nightly test --lib` under AddressSanitizer on FreeBSD 15) on pushes to `main` touching `src/fs/**` or `Cargo.lock`, and on manual `workflow_dispatch`.
- `pr-agent.yml` handles manual `/review` and `/improve` comments by repo maintainers.

## Local CI: a throwaway FreeBSD VM (`scripts/vm.sh`)

The code is FreeBSD-only (ZFS xattrs, Capsicum, `openat`): its tests cannot run on the Linux workstation. They run in a
FreeBSD VM on that workstation (QEMU/KVM, no display), **started clean for every run**, so a result never depends on what
a previous run left behind.

- **Golden image**, built once by `scripts/vm.sh create` (~20-30 min): the official FreeBSD 15.1 cloud-init image
  (checked against `CHECKSUM.SHA256`), configured at its first boot (user `dev`, its own SSH key, `doas`), Rust stable
  and nightly, the tool versions pinned in `scripts/vm.sh` (`cargo-mutants`, `cargo-llvm-cov`, `cargo-deny`, `cargo-machete`,
  `cargo-vet`, `cargo-geiger`, `cargo-fuzz`), `litmus`, the
  dependencies already fetched, a ZFS pool `ztest` on a second disk with the CLI test datasets. Then frozen, read-only.
  Rebuilt only for a new FreeBSD, Rust or tool version (`scripts/vm.sh rebuild`); the downloaded image is then deleted.
- **One run = one throwaway VM**: two qcow2 overlays on the golden disks (created in a fraction of a second), boot
  (~30 s), sources synced, `scripts/check.sh` or `check.sh --long`, results copied back to `target/`, VM stopped,
  overlays deleted. The golden image is never written.
- **Where things are written**: the tests' files on the ZFS disk (`ztest/tmp`, `xattr=sa`, as in production) and the
  CLI datasets beside them; the builds and the mutants' copies (the whole project rebuilt per copy: gigabytes) in
  `/ram`, a ZFS pool in RAM of fixed size (10 GiB), so they never reach the workstation's SSD and cannot grow past it.
  The ZFS cache of the VM is capped at 1 GiB; `ztest/tmp` has `sync=disabled` (an fsync once hung in the VM; no test
  checks durability across a power loss). A run that hangs fails after `BEASTBOX_CI_TIMEOUT` (11 h). The price: the dependencies are rebuilt at each CI run (the dev VM,
  `up`/`test`, keeps its builds while it is up).
- **litmus** runs against a server of the code under test, started by `check.sh --long` itself (`localhost:18080`).
- **Size**: 8 cores, 14 GiB of RAM by default; more for a long night run (`BEASTBOX_VM_CPUS`, `BEASTBOX_VM_MEM`,
  `BEASTBOX_VM_RAMDISK`, `--jobs` for the mutants). Disk: ~8-10 GiB for the golden image, an overlay of a few tens of MiB
  while a run lasts. Files in `~/.local/share/beastbox-vm`, outside the repository.
- **The bench host** stays the reference for performance (N100, the published figures), the test bench (jail `beastbox`, for
  trying a version by hand) and hard disk measurements on the HDD host.

```sh
scripts/vm.sh create          # once: the golden image
scripts/vm.sh ci              # check.sh in a clean VM (minutes)
scripts/vm.sh ci --long       # the whole campaign, litmus included (hours: mutants)
scripts/vm.sh ci --mutants    # mutation testing alone (~25 min): a fix to a failed campaign checked before the whole one
scripts/vm.sh test            # cargo test in a dev VM, started for it and gone after it
scripts/vm.sh up | down       # keep the dev VM (and its builds) between commands
scripts/vm.sh rebuild         # a new golden image
```

No VM outlives its command, except after `up`.

## Administration CLI (`tests/cli.rs`)

The real `beastbox` binary, a real configuration, two tenants: exit code, output and effect of every command. The binary
refuses two tenants on one dataset and a user folder that is not its own dataset, so the tests need real ZFS datasets,
created once on the bench host (their content is emptied before each test; the tests take turns):

```sh
doas zfs create -o mountpoint=/var/tmp/beastbox-ci -o xattr=sa zroot/beastbox-ci
doas zfs create zroot/beastbox-ci/alpha; doas zfs create zroot/beastbox-ci/beta; doas zfs create zroot/beastbox-ci/alpha/carol
doas chown -R "$USER" /var/tmp/beastbox-ci        # elsewhere: BEASTBOX_CI_ROOT=<mount point>
```
Cross build: copy `target/x86_64-unknown-freebsd/debug/beastbox` to the same path on the bench host with the test binary.

## Before a release

`scripts/release.sh X.Y.Z [--publish]` does all of it, in order, and tags only if every gate passed (45 to 90 min): the
CHANGELOG entry must be written first; a surviving mutant stops it unless it sits in a fuzz harness or is listed, with
its reason, in `docs/dev/mutants-accepted.txt`. Without `--publish` it prints the push and upload commands. The steps:

1. `cargo fmt`, `cargo clippy --all-targets` (and `--features fuzzing`), `cargo deny check`, `cargo machete`, `cargo vet --locked`, `cargo geiger`, `cargo test`, `node --test`.
2. Long property runs (27 proptests, 3,000 sequences each).
3. Fuzzing (`http` 10 min on 3 workers, the other 10 targets 60 s each) on the release code; any crash → fixed, input kept, rerun.
4. Coverage floors per module (product files only, enforced in `scripts/check.sh`).
5. Numbers in `VALIDATION.md` and `CHANGELOG.md`.

## Paranoid program (status)

Ordered; each completed step's numbers live in `VALIDATION.md` and `docs/bench/`.
1. Done: `http` fuzz oracle "never access without credentials": no 2xx on a protected route without valid credentials for that
   surface (app password for WebDAV/OCS/previews/MCP, session for `/web/` and `/index.php/f/`), nor with the other tenant's
   `Host`. Public: `/s/`, `/login`, `/status.php`, capabilities, Login Flow.
2. Done: coverage floors enforced per module in `scripts/check.sh` (~95 % regions, ~97 % lines across the whole product;
   all 35 product modules tracked individually).
3. Done / ongoing per release: mutation testing (`cargo mutants`) run on every diff since the last tag, with `web/guard.rs`
   split out of `web/mod.rs` so session/CSRF/reproof/same-site logic is also mutated; surviving mutants must be killed or
   justified in `docs/dev/mutants-accepted.txt`.
   **Which test kills what**: run whole modules, not a diff (a test of an unmutated module would seem useless), with
   `--no-fail-fast` passed to `cargo test` (every failing test seen, not only the first binary), and keep the run's
   `mutants.out/log/`. Then `bench-report.py record-mutants` reads the failed test names in each caught mutant's log and
   records test → mutants killed; the report lists each test as killing nothing, only mutants others kill too
   (redundant), or some no other test kills (needed). Audit and isolation tests guard code not written yet (a new route,
   query or page): no mutant models it, so "kills nothing" is judged by hand there, never removed on that alone.
4. Done: model and isolation proptests (`dav::model`, `nc::share_model`, `alpha_never_touches_beta`, `alice_never_touches_bob`,
   `accounts_model`, `second_step_model`, `restore_never_touches_the_current_tree`, etc.).
5. Done: disk fault injection in `fs/` (test builds only, zero global state via `fs::FaultPlan` on `Root`): fails the Nth
   system call of atomic writes and trash (`ENOSPC`, `EDQUOT`, `EIO`) and checks that the old content, identities, tags,
   trash, and `.beastbox-tmp/` stay clean (`fs::write::tests::syscall_fault_injection_preserves_integrity`).
6. Done: internal invariants (`debug_assert!`) after an atomic write commit, an ETag propagation (`renew_etags`), and a
   restore (`restore_from`); plus FD-leak burst check (`no_fd_leaks_under_burst`), SQLite v1→current migration with
   `PRAGMA integrity_check` and `foreign_key_check`, concurrent single-use races (`totp_use`, `activate`, `share_hit`,
   OIDC `UsedFlows`), MCP tool schema contract validation, and streaming RSS budget (`tests/streaming_budget.rs`).
7. Done: front end audit (`web::audit`, 28 rendered pages checked for well-formed HTML, unique ids, labels, `alt`, button
   types, CSRF on every POST form, no inline script, style or handler, `rel="noopener"`, no class missing from the CSS and
   no CSS class unused, no `innerHTML`/`eval`/`document.write` in the scripts) + `tests/js/*.test.mjs`.
8. Ongoing: overnight fuzz campaigns, ASan test sweeps on `src/fs/**` or `Cargo.lock` changes (`sanitizers.yml`); later,
   differential tests against a reference Nextcloud and optional headless CSP smoke checks.
