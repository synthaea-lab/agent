# Synthaea — project conventions

Multi-platform EDR/XDR (Windows/Linux/macOS) with on-device ML. Rust agent workspace +
Python training pipeline (`ml/`) + control plane (`server/`: Next.js + PostgreSQL).
Everything — code, comments, docs, commits — is in **English**.

The previous iteration lived in a local `old/` clone during migration (now deleted).
`old/...` paths in code comments are historical provenance. Docs are written fresh,
never copied.

## Repository layout / siblings

This repo is the agent workspace. The public repos that test against each other are
cloned side by side in one directory as sibling checkouts: `agent/` (this repo,
synthaea-lab/agent), `server/` (synthaea-lab/server), `ml/` (synthaea-lab/ml),
`rules/` (synthaea-lab/rules), and `scenarios/` (synthaea-lab/scenarios, the attack
scenarios).
This repo must never depend on anything outside those public repos. The ONNX Runtime
and build-machine toolchain scripts live here under `packaging/toolchain/`.

- Cross-repo contract tests (golden fixtures in `server/tests/fixtures` and
  `ml/tests/fixtures`, the shipped content in `rules/`, the server's routes) read the
  sibling through the dev-only `crates/siblings` crate: `siblings::require!(repo, rel)`
  (file text) / `siblings::require_path!(repo, rel)` return the value or print one
  `skipped: needs sibling repo ...` line and return from the test. Never reach into a
  sibling by relative path or `include_str!` — the agent must build and test alone.
- `SYNTHAEA_ROOT` points at the directory holding the siblings (default: this repo's
  parent directory).
- `SYNTHAEA_REQUIRE_SIBLINGS=1` turns every such skip into a panic; CI's `test` and
  `content` jobs check the siblings out and set it, so a contract test cannot pass by
  not running.
- `tools/attack-coverage.py` scans this repo plus the `rules/` sibling (resolved the
  same way) and writes `docs/attack-coverage.md` in this repo; its `--check` runs in
  CI's `content` job. Regenerate it when a rule's ATT&CK technique changes.

## Dependency direction (enforced by `tools/check-deps.py`, run in CI)

- `schema` is the platform boundary: event types + `Sensor`/`EventSink` contract.
  It depends on no workspace crate and stays dependency-light. Treat its public API as
  semi-frozen — changes there ripple everywhere and need explicit justification.
- `policy` sits next to `schema` as the base tier (shared agent/server types); it
  depends only on `schema`, everything else may depend on both.
- Sensor crates (`crates/sensors/*`) depend **only** on `schema`, plus their own
  platform's shared crates (`sensor-linux-wire`, `sensor-linux-container`) and the helper any
  sensor may use (`bounded-lines`).
- Detection crates (`rules`, `sigma`, `correlator`, `verdict`, `ml`, `yara`, `enrich`)
  depend on the base tier, each other, and `store` — **never on a sensor**. The engines never
  depend on `correlator` or `verdict`, which consume their output; what both sides share
  (the event window) lives in `event-window`, a leaf crate.
- Leaf crates (`response`, `transport`, `ipc`, `sinks`, `updater`, `config`, `store`)
  depend only on the base tier.
- Utility crates (`file-hash`, `workers`) depend on no workspace crate, and any detection or leaf crate
  may use them: code two tiers both need goes there instead of being copied into each.
- Composition crates (`delivery`, then `pipeline`) join crates that may not know each other: they
  may depend on the base, detection, leaf and utility tiers and on the composition crates listed
  before them, never on a sensor crate, and only binaries depend on them.
- Only the binaries (`apps/agent/`, `apps/cli/`, and the offline `tools/release/`) may depend on everything.
  The watchdog (`apps/watchdog/`) restarts the agent and must survive what kills it, so it may depend
  on the base, leaf and utility tiers only: never a sensor, a detection engine or a composition crate.

New crate? Add it to the rules in `tools/check-deps.py` in the same change.

## Platform code

- Core crates compile on all three OSes; CI tests ubuntu/windows/macos and clippy runs
  with `-D warnings`.
- Platform-specific code (`#[cfg(target_os = ...)]`, platform-only deps) is allowed
  **only inside `crates/sensors/*`, `crates/updater`, and the narrow filesystem
  permission and descriptor helpers in `crates/response/src/quarantine/`**. Sensors and updater compile to empty
  stubs elsewhere. `updater`'s exception is scoped narrowly: the updater is a
  Linux-first slice (the `bootstrap`/`current`/`versions` layout and its atomic
  symlink swap are POSIX-shaped by nature); the Windows self-update design (not built) is the
  Windows slice this led to (its own layout, marker swap and DACL — not shared
  with Linux's trait or module; the SCM orchestration stays in the `watchdog`
  binary); its code lands once that design is
  accepted, not before. macOS self-update still needs its own design
  before it gets a stub worth writing — this
  is not a general invitation for leaf crates to grow platform branches. The
  quarantine exception is limited to mode/ACL enforcement and to opening and moving the
  source by descriptor at the privileged response boundary; the quarantine directory must stay owner-only on every OS.
  Platform deps must be target-gated: `[target.'cfg(windows)'.dependencies]`, never
  unconditional.
- `tools/check-platform-cfg.py` enforces this in CI (`lint` job). It counts source lines with a
  platform `cfg` (`target_os`, `target_family`, `target_vendor`, `target_env`, `windows`, `unix`,
  `macos`, `linux`; an attribute split over several lines counts once), leaving out comments
  and the items a column-0 `#[cfg(test)]` opens (a `use`, `const`, `mod tests;`, a test
  module, found by bracket depth). It does not look at `Cargo.toml`: that platform
  dependencies are target-gated is not enforced by it. Not counted at all: the places above,
  `apps/` (each binary owns its OS entry point), `tools/` and test code. Everywhere else the
  count is zero, except the core-crate files in the script's `EXCEPTIONS` table, which hold a ceiling
  that may go down, never up: the check fails when a count drops below its ceiling, until the
  number is lowered in the same change. The exceptions, each with its reason:
  - `delivery` (`lib.rs`): the `release` module is compiled on Linux only, like the
    `updater::layout` it drives.
  - `pipeline` (`host.rs`): the one place the pipeline states what it knows about the OS it was
    built for (model family, what the sensor captures, the agent's uid). The code using those
    facts has no branch.
    `lib.rs` compiles the `integrity` module on Linux only, like the `updater::layout` it
    verifies.
  - `config`: default config path per OS (`discovery.rs`), the shape of `ipc.endpoint`
    (named pipe or socket path, `load.rs`), the Linux default template (`template.rs`).
  - `ipc` (`stream.rs`): the one place that picks a Unix socket or a Windows named pipe, with
    peer credentials.
  - `yara` (`access.rs`): opens a file as the requesting user, which only Unix has.
  - `sigma` (`engine.rs`): picks the content directory of the OS the binary is built for.
  - `rules` (`stateless/impair_defenses.rs`): signal numbers differ between Linux and macOS,
    and events carry the sending host's own.
  - `enrich` (`lib.rs`, `pe_info.rs`, `sig.rs`): code-signature and PE enrichment through
    OS APIs. A drift, not a decision: moving it to a sensor is #151.
  A new exception needs a line in `EXCEPTIONS` with its reason and a line here.
- `crates/sensors/linux/ebpf` (`sensor-linux-ebpf`) is a workspace member but not a default member
  (bpfel target, special toolchain, dual-licensed GPL-2.0-only OR MIT); it is built by `sensor-linux`'s
  `build.rs` on Linux, and `--workspace` commands must `--exclude sensor-linux-ebpf`.

## Conventions

- Errors: `thiserror` in library crates, `anyhow` only in binaries. No `unwrap`/`expect`
  outside tests and provably-infallible cases.
- Logging: `tracing`, structured fields; never log event payload contents at info level.
- Visibility: `pub(crate)` by default; a crate's `pub` surface is its contract — keep it
  minimal and deliberate.
- Config: TOML `agent.toml` — the agent **fails fast** on a missing or
  invalid file (`config::load`, discovery order in `crates/config`); `RUST_LOG` still
  overrides the configured log level for ad-hoc debugging.
- A decision is recorded, with its reasons, in the docs page of the area it concerns. A code
  comment states the reason itself; it never points at a document a reader of this
  repository cannot open.

## Code quality

- Curated lint bar in root `[workspace.lints]`; clippy runs `-D warnings`, so every
  listed lint is enforced: `dbg_macro`/`todo`/`unimplemented` and
  `undocumented_unsafe_blocks` (write `// SAFETY:` on every unsafe block) are deny
  (exception: `sensor-linux-ebpf` documents its four recurring unsafe patterns once in
  its crate-level `# Safety` section, and keeps `// SAFETY:` on everything else, raw
  kernel-pointer reads included);
  `doc_markdown`, `must_use_candidate`, `missing_errors_doc`, `missing_panics_doc`,
  `semicolon_if_nothing_returned` are enforced warns. `similar_names` is deliberately
  off (pid/ppid is kernel nomenclature).
- Every `pub` item documented; `Result` fns get `# Errors`, panicking fns `# Panics`.
- Functions stay at one level of abstraction — dispatchers dispatch, workers work.
- Comments state what code can't (invariants, calibration dates, incident lessons),
  never what the next line does.
- Explain mechanisms in `docs/`; keep code comments to the why/invariant in one or two
  lines, linking the doc section. Update the page (and `docs/capabilities.md`) in the same
  change; `tools/check-docs.py` checks the links in CI.
- Detection state is bounded + observable (`store::BoundedMap`, counted shedding);
  time windows are sliding (timestamp deques), never reset buckets; name-keyed
  exclusions must be gated on evidence (`policy::name_exclusion_applies`).
- Bug fixes land with the regression test that would have caught them, named after
  the behavior.
- Test event literals come from `schema::fixtures` (feature `test-fixtures`,
  dev-dependencies only) via struct-update syntax — never hand-write a full
  `EventMeta`/event literal in a test; the golden suite (`schema/tests/golden.rs`)
  is the one deliberate exception.
- Byte parsers (anything consuming kernel-socket or attacker-influenced bytes) get
  a never-panic robustness suite in their crate's `tests/` and, where high-value, a
  fuzz target in `tests/fuzz/`.
- Platform-gated code must be linted for its platform before pushing:
  `cargo clippy -p sensor-windows --target x86_64-pc-windows-msvc` (and the Linux
  equivalent) — host-only clippy misses it entirely.

## Parity seams (golden fixtures required)

- Event schema: versioned JSON fixtures; a serialization change that breaks a fixture is
  a schema version bump, not a silent edit.
- ML features: `crates/ml` (Rust) and `ml/` (Python) share feature definitions;
  both sides test against the same fixture vectors so they cannot drift.

## Commands

- `tools/gauntlet.sh` — the full local check matrix (fmt, deps, clippy on host +
  linux target + the Windows sensor crates, tests, cargo-deny, docs). `--fast`
  skips the cross-target/docs passes; opt-in pre-push gate:
  `git config core.hooksPath tools/hooks`. CI (`ci.yml`) is the enforcement
  again on every push and PR; the gauntlet is the pre-push convenience
  that catches the same failures on one machine before CI does.
- `cargo check` / `cargo test` (default members) — works on any OS; with `--workspace`, add `--exclude sensor-linux-ebpf` (bpfel target).
- `cargo clippy --workspace --exclude sensor-linux-ebpf --all-targets -- -D warnings` — must stay clean.
- `tools/clippy-ebpf.sh` — clippy for the excluded eBPF crate (pinned nightly, once per
  `bpf_target_arch`: x86_64, aarch64); CI and the gauntlet run it.
- `python3 tools/check-deps.py` — dependency direction check.
- `python3 tools/check-agent-layers.py` — module layering inside the agent binary (wiring on top, no import cycle).
- `python3 tools/check-docs.py` — docs links, anchors, and tracking issues on capability rows; `python3 tools/gen-roadmap.py` regenerates `docs/roadmap.md` (needs `gh`).
- `python3 tools/attack-coverage.py [--check]` — regenerate / verify `docs/attack-coverage.md` (needs the `rules/` sibling).
- `cargo +nightly fuzz run --fuzz-dir tests/fuzz audit_parse` / `netlink_parse` — coverage-guided parser
  fuzzing (`tests/fuzz/README.md`; workspace-excluded, needs `cargo-fuzz`).

## Migration order (from `old/`)

`schema` → `sensors/linux` + `rules` (walking skeleton: one synthetic
event end to end) → `correlator` + `ml` → `sensors/windows` → the rest.
