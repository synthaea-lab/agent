# On-device ML (`ml`)

The [`ml`](../../crates/ml/src/lib.rs) crate turns events into feature vectors and scores them
with Isolation Forest models trained by the Python pipeline in the public `ml` repo. The model
file is ONNX, the exchange format with that pipeline, and no ONNX runtime executes it: the agent
parses the trees out of the file and walks them itself ([`Forest::score`](../../crates/ml/src/forest/mod.rs)).
Every score can come with a per-feature attribution, computed from the same parsed trees.

Models are data. They are read from disk at load time, never embedded in the binary. A model
that is missing or broken degrades the agent to "no ML evidence"; it never stops detection.

## Tiers

| Tier | Scorer | Input | Output | Wired into the agent |
| --- | --- | --- | --- | --- |
| T0 | [`CmdlineScorer`](../../crates/ml/src/scorer.rs) | one command line, 9 features | anomaly score, alert on its own budget | **no** |
| T1 | [`BehaviorScorer`](../../crates/ml/src/scorer/behavior.rs) | one process incarnation, 17 features (cmdline 9 + correlation 8) | anomaly score | **no**, waits for a model trained on a real capture |
| T2 | [`CorrelationScorer`](../../crates/ml/src/scorer/correlation.rs) | one pid's correlator window, 8 features | a log-odds term for the correlator's belief, never an alert on its own | **yes**, when a model is present |

The tiers differ in when their input is available and in what it measures. A command line is
ready the moment an `Exec` arrives. A behaviour vector needs several events in the correlator
window, and it measures counts and spans rather than text. That is why they are separate models
and are never merged into one vector.

## Feature extractors and parity

Each extractor in [`features/`](../../crates/ml/src/features.rs) is the **only** definition of
its features: the training pipeline asks the agent for its vectors (`agent ml-features`, below)
instead of keeping a Python copy. A golden fixture in `crates/ml/tests/fixtures/` pins each one,
so a change to a feature is a deliberate change: update the golden and retrain the models that
read it, or they score vectors they were never trained on.

| Module | Features | Golden test |
| --- | --- | --- |
| [`cmdline`](../../crates/ml/src/features/cmdline.rs) | `length`, `entropy`, `suspicious_token_count`, `token_count`, `max_token_length`, `shell_metachar_count`, `digit_ratio`, `is_suspicious_win_path`, `is_legit_win_path` | [`features_golden.rs`](../../crates/ml/tests/features_golden.rs) |
| [`correlation`](../../crates/ml/src/features/correlation.rs) | `spawn_count`, `connect_count`, `filewrite_count`, `unique_daddr_count`, `unique_dport_count`, `has_full_chain`, `span_s`, `event_count` | [`capture_parity.rs`](../../crates/ml/tests/capture_parity.rs) (a real capture) |
| [`t1`](../../crates/ml/src/features/t1.rs) | cmdline (9) then correlation (8) | [`t1_golden.rs`](../../crates/ml/tests/t1_golden.rs) |
| [`lineage`](../../crates/ml/src/features/lineage.rs) | 6 parent-lineage flags | [`lineage_golden.rs`](../../crates/ml/tests/lineage_golden.rs) |
| [`rarity`](../../crates/ml/src/features/rarity.rs) | `rarity_known`, `image_in_common_set` | [`rarity_golden.rs`](../../crates/ml/tests/rarity_golden.rs) |
| [`common_set`](../../crates/ml/src/features/common_set.rs) | snapshot reader, not a feature | [`common_set_snapshot_golden.rs`](../../crates/ml/tests/common_set_snapshot_golden.rs), [`common_set_snapshot_robustness.rs`](../../crates/ml/tests/common_set_snapshot_robustness.rs) |

Notes on the definitions:

- **Command line.** The input is `ExecEvent::cmdline` with argv joined by `\0`, exactly as the
  training side joins it (`ml_cmdline_from_record`). The token and path lists came verbatim from
  the Python extractor the training had. The entropy is summed in f64 over the characters in a
  fixed order and rounded once to f32: it used to be summed in f32 in `HashMap` order, which
  changed its last bit from one call to the next. They are a
  known weakness (an attacker who reads them can avoid them, as with a static rule), and
  replacing them with hashed n-grams is future work.
- **Correlation.** Only process spawns, outbound connects, file opens and netlink flows count,
  because those are the event types the T2 training set has always counted. `span_s` and `event_count`
  are computed over the same subset. Counting a `DnsQuery` would inflate both relative to the
  training vectors.
- **Incarnations.** T1 and T2 read events through `EventBus::events_for_pid(pid, generation)`.
  A recycled pid's earlier life feeds neither the counts nor the command line. With no
  generation stamp, the lookup falls back to the pid alone.
- **No lineage in T1.** Six lineage columns were measured on lab captures. They improved
  detection of the few attacks with an unusual parent and made the forest worse for the
  majority whose lineage is ordinary (aggregate AUC down by about 0.08 on every split). The
  parent is judged by rules instead: a web or database service spawning a shell
  (`check_web_server_spawns_shell`) and an Office or PDF application spawning an interpreter
  (`check_parent_suspect`), both in [`state.rs`](../../crates/rules/src/state.rs). The
  `lineage` extractor stays, golden-tested, so the measurement can be repeated.

### Export for training: `agent ml-features`

The training pipeline reads every feature from the agent rather than from a second copy of the
extractors: `agent ml-features` reads files or the standard input and writes JSON Lines, and
needs no configuration file (the training machine has no install). The ml repo calls it through
`synthaea_ml.rust_features`, with the binary named by `$SYNTHAEA_AGENT` or found on the `PATH`.

| Command | Input | Output |
| --- | --- | --- |
| `cmdline` | one JSON string per line (argv separated by NUL) | one 9-number array per line |
| `lineage` | one `{parent_comm?, parent_image_path?}` per line | one 6-number array per line |
| `rarity --snapshots FILE` | one `{sha256, snapshot, min_hosts}` per line; the file holds `{id, hosts_covered, common}` lines | one 2-number array per line |
| `correlation --events F [--window 60] [--min-events 1]` | a capture as `run --events` records it | one `{pid, features, feature_names}` per process, over its window at its last event |
| `snapshots --events F [--window 60] [--min-events 1] [--connect-instants 40] [--regular-instants 25]` | a capture | one `{pid, generation, ts_ns, features, feature_names}` per instant of each `(pid, process_generation)`: its first connects, evenly spaced events and its last event, each over the window ending there |
| `incarnations --events F [--window S] [--min-events 1] [--require-exec]` | a capture | one record per `(pid, process_generation)`: the exec's fields, `correlation_features` and the 17 T1 `features` |
| `behavior --events F [--window 60]` | a capture | one `{pid, vectors}` per process: the Bayes filter's 9-feature vectors, one per window |
| `names` | nothing | the feature names of every vector and the lineage word lists |

The line-oriented ops (`cmdline`, `lineage`, `rarity`) flush each answer, so the robustness
evaluation keeps one child process open and asks one string at a time.

- **Instants.** The agent scores a process while it runs, at each of its events, and keeps the
  strongest ML term it sees. `snapshots` gives the vector the scorer would have seen at some of
  those instants, so a measure can ask whether a process was ever flagged, not only whether its
  last vector is. Its last snapshot of an incarnation equals the `correlation` vector of the pid
  (a test pins it). The default 40 connects and 25 regular instants keep the cost of a long
  process bounded: a 2.5-million-line capture is read in seconds.
- **Windows.** `correlation` cuts `last_ts - window` at a pid's last event. `incarnations` with
  `--window` ends the window at the incarnation's last event, keeps every event of the pid from
  then on and reads the incarnation out of it (the T1 training set). Without `--window` an
  incarnation is all of its own events (the robustness evaluation). `behavior` opens a window at
  a process's first event and closes it at the first event more than `window` later.
- **Precision.** Values are written as `f32`, the precision the model is scored in, in their
  shortest form (`2.5216405`, not the f64 they widen to). The entropy and the time spans
  (`span_s`, the behaviour delays) are computed in f64 and rounded once, which is also what the
  Python extractors fed the trainers (f64, cast to float32).
- **Bad input.** A capture line that is not a `schema::Event` is skipped and counted on stderr; a
  byte that is not UTF-8 is replaced (U+FFFD) and the line kept. A line-oriented op stops at a
  line it cannot parse and names its number. An empty capture gives no output and exit status 0.

Measured on the 97 lab captures of 2026-12-10 against the Python extractors the training used to
keep, before they were deleted: 5,542 correlation vectors, 3,402 distinct command lines, 590
lineage cases, the 25 rarity cases and 5,183 incarnation records, with no difference beyond
`1e-4` relative. The 11,350 behaviour vectors differed in one place: Rust's `is_suspicious_path`
also flags `/tmp/`, `/var/tmp/` and `/dev/shm/`, which the Python copy did not (44 vectors). The
Bayes filter runs on the Rust definition, so the LLR table calibrated on the Python vectors was
calibrated on a different feature 5; re-running `calibrate_llr` fixes it.

The same check end to end, on the three captures of 2026-12-07 (3.8 million lines): the
correlation, T1 and behaviour datasets built by the old Python path and through `ml-features`
are equal as float32 (behaviour feature 5 aside), and `train_linux`, `train_windows`,
`train_behavior` and `train_correlation` write byte-identical `model.onnx` and
`model_metadata.json` from either (with `PYTHONHASHSEED` fixed: skl2onnx orders the opset
imports of the file by hash, so the bytes of two runs can differ without the model changing). A
regenerated dataset file is still not the same file: the numbers are written in their f32 form,
so its sha256, which a model record binds, changes.

The golden fixtures are this crate's own (`crates/ml/tests/fixtures/`, and
`crates/correlator/tests/fixtures/behavior_golden.jsonl`): first written by the Python
extractors, they are kept as snapshots of the values. The tolerance is `1e-4` relative: the
goldens are f64 and the extractors compute in f32. [`export_parity.rs`](../../crates/ml/tests/export_parity.rs)
checks the export against the same goldens. Only the common-set snapshot golden, which the
server's builder writes, is still read from the `ml` sibling repo through the
[`siblings`](../../crates/siblings/src/lib.rs) crate.

## Scoring

All three scorers follow the same shape:

```mermaid
flowchart LR
    B[model.onnx bytes] --> F[Forest::from_onnx_bytes]
    M[model_metadata.json] --> T[threshold]
    M --> FB[FeatureBounds]
    X[features] --> OOD{FeatureBounds::validate}
    OOD -->|outside| E[Err FeatureOutOfBounds]
    OOD -->|inside| R[Forest::score]
    R --> TH{score >= threshold?}
    TH -->|yes: normal| N[Ok None]
    TH -->|no: anomalous| Y[Ok Some score]
    Y -.score_explained.-> A[Forest::attribute → top-k]
```

- **Score.** `Forest::score` computes `IsolationForest.decision_function`: negative is anomalous,
  positive is normal. It sums the leaf values of the trees and applies the arithmetic skl2onnx
  puts after them (`0.5 - 2^(-sum / divisor)`), with the constants read back out of the graph.
  A graph whose tail is not that shape is refused at load, never scored with other arithmetic
  (`ScorerError::Parse`). The walk is pinned against onnxruntime by
  [`forest_score_parity.rs`](../../crates/ml/tests/forest_score_parity.rs).
- **Conformal threshold.** `threshold` in `model_metadata.json` is calibrated in the pipeline
  against a false-positive budget on held-out benign data. A score at or above it returns
  `Ok(None)`. A normal point contributes nothing, so the budget is enforced on the device.
- **Out-of-distribution guard.** [`FeatureBounds`](../../crates/ml/src/bounds.rs) holds a
  per-feature `[min, max]` from training, with a margin. A vector outside it returns
  `ScorerError::FeatureOutOfBounds`. Callers treat that as **no score**, not as benign: an
  Isolation Forest scores a value beyond its training range no more anomalous than the range's
  edge, so its score there means nothing. `check_invariant` refuses bounds whose three arrays
  differ in length at load time, so `validate` cannot index out of range.
- **Arity.** Every scorer refuses a model whose input width differs from its extractor
  (`ScorerError::FeatureArity`). That catches a T0 model shipped to the T2 slot.
- **Metadata modes.** T0 and T2 accept metadata with either field or none (legacy: no
  threshold, no guard). T1 is stricter: metadata must carry **both** the threshold and bounds for
  exactly the 17 T1 features, in order, or the model is refused. Without metadata T1 runs
  uncalibrated. A half-calibrated model would leave one guard off without anyone noticing.
- **T2 gate.** `CorrelationScorer::score` returns `None` while the pid's window holds fewer
  than [`MIN_EVENT_COUNT`](../../crates/ml/src/scorer/correlation.rs) (3) events. The vector is
  then almost all zeros, and training excluded such points too.
- **No `&mut`.** Scoring reads the parsed trees and changes nothing, so `score` takes `&self`.

### Attribution

[`forest/`](../../crates/ml/src/forest/mod.rs) parses the tree structure back out of the ONNX
file. The score and its explanation both need the path through the trees, so one parse feeds
both. The parser reads `ai.onnx.ml` `TreeEnsembleRegressor` nodes as skl2onnx emits them for an
`IsolationForest`: one node per tree behind a `Gather` that selects input columns, and the two
`LabelEncoder`s that map a leaf to its path length and its training-sample count.

The attribution is Saabas-style path attribution over **effective depth**. A leaf's value is
`depth + c(n)`, where `n` is the number of training samples that reached the leaf and `c` is
scikit-learn's average path length of an unbuilt subtree. Each internal node gets the
sample-weighted mean of the leaf values below it. As an input walks a tree, each split moves
that mean, and the move is charged to the split's feature. Per tree the sum is exact: leaf
value = root mean + sum of moves. Contributions are averaged over the trees and negated, so a
positive contribution pushes toward anomalous. A model without the sample-count encoder falls
back to uniform weights and no `c(n)` term. The Python reference implementation and this one
are pinned together by [`attribution_golden.rs`](../../crates/ml/tests/attribution_golden.rs).

The ONNX file comes from the update channel, so its parser is a minimal hand-written protobuf
reader ([`proto.rs`](../../crates/ml/src/proto.rs)). It handles only the wire types it needs,
skips unknown fields, is bounded, and fails closed with `ParseError` (`Truncated`,
`Malformed`). Because score and attribution come from the same bytes, the explanation always
describes the model that produced the score.

`score_explained` (top-k attributions) exists on every scorer, but the agent does not call it
yet. The T2 path uses `score` only.

## T2 in the agent

### Loading and degraded mode

At construction, [`load_correlation_scorer`](../../crates/pipeline/src/sink/correlation.rs) looks for
`correlation-iforest-{linux,windows,macos}/0.1.0/model.onnx` under
`<state_dir>/ml/registry` (`model_root`), then under `ml/registry` relative to the working
directory (for a source checkout). The `model_metadata.json` next to it is optional. On any
failure it logs `ML correlation scorer unavailable — agent works without ML` and runs with
`None`. The correlator's hand-calibrated features keep working. Models are not reloaded on
`reload_content`.

### Per event

[`DetectionSink::correlate`](../../crates/pipeline/src/sink/correlation.rs) runs on the capture thread, inside the
correlator lock. With ONNX Runtime one run of the shipped model (about 2,700 graph nodes) cost 0.5 to 0.9 ms; since
the `Forest` computes the score (#530) it costs microseconds. The sink still does not score every event, which
bounds the load of a larger model: [`ml_throttle`](../../crates/pipeline/src/sink/ml_throttle.rs) scores a process again
only after 250 ms of **event** time (never the wall clock, so a replay decides as the recorded run did):

- The key is `(pid, process generation)`, so a reused pid starts with a fresh slot.
- An `Exec`, a `Connect` or a `NetworkFlow` always scores, and so do the first 8 events of a key.
- An event stamped before the slot scores, whatever the interval.
- The table holds at most 4,096 keys; an evicted process is scored again at once.

This cannot hide a rule alert (the rules never read the ML term) and cannot clear suspicion: the belief keeps the
strongest score seen and a skipped score adds nothing, so scoring less often can only miss a peak, within the
+0.5 cap of the term.

| `score()` result | Effect |
| --- | --- |
| `Ok(Some(s))` | `update_belief_with_ml(pid, gen, score_to_llr(s))`, then a debug line (below) |
| `Ok(None)` (gated or normal) | nothing: no evidence, which is not "benign" |
| `Err(FeatureOutOfBounds)` | warning with the feature and its bounds, no evidence |
| other `Err` | error logged, no evidence (fail open) |

The correlator cannot call `ml` itself, because `ml` depends on `correlator` for `EventBus`. So
the sink computes the score and hands it over.

### Reading the ML term

A belief is the prior (-4.6) plus three terms: behaviour (the hand-calibrated LLRs of the
`BehaviorVector`), ML and rarity. Each keeps the strongest evidence seen and decays with the belief
([`bayes.rs`](../../crates/correlator/src/bayes.rs)). Two places say how much of a belief is the model's:

- **The `BAYES` alert** ends with the terms, after the total:
  `pid=4466 comm=pip: high Bayesian score (log_odds=2.31, P=91%, behavior=+6.41, ml=+0.50, rarity=+0.00)`.
  A term the entity never received reads `none` (`ml=none`: no score under the threshold, or no model),
  which is not the same as `+0.00`. Without the ML term this alert would have needed
  `log_odds - ml` above the threshold of 2.0.
- **A debug line per score**, `ML evidence folded into the belief`, with `pid`, `generation`, `comm`,
  `score`, its `llr`, and the belief after it: `log_odds`, `behavior`, `ml_term` (the strongest score so
  far, so it can exceed this `llr`) and `rarity`. It also shows the scores that raised no alert, for
  example a package manager brought to 1.8 by a +0.5 term. Enable it without the rest of the debug output:

  ```sh
  RUST_LOG=info,pipeline::sink::correlation=debug \
    agent replay --config <agent.toml> --events <events.jsonl> --model-root <registry>
  ```

  The line is written only when the model gives evidence (a score under its threshold), so its volume
  is the number of such scores after the throttle, not the number of events.

[`score_to_llr`](../../crates/ml/src/scorer/correlation.rs) maps the score linearly:
`(-score × 20).clamp(-0.25, 0.5)`. The cap of +0.5 is a measured margin, not a guarantee. A package
manager (`dnf`, `pip`, `npm`) or a Chromium helper reaches about +1.3 log-odds from the
hand-calibrated terms alone, and the alert threshold is +2.0; the former cap of +3.0, with T2 terms of
+1.06 to +1.16 on those processes' first connections, tipped them over it. The floor is lower in
magnitude because a behaviour model clears a process much more weakly than it accuses one.

What the cap rests on (agent#465, `correlation-iforest-linux` 0.1.0, 2026-12-07):

- On 28 256 benign processes (Rocky 9 and Debian 12 captures) and 1 203 processes from 60 runs of
  the 20 lab scenarios (Rocky 9), the model flags 24 benign processes and no malicious one. Every
  scenario's lowest score stays above the conformal threshold, so there is no score range where
  malicious processes outnumber benign ones, and no likelihood ratio to calibrate. The 95% upper
  bound of the ratio below the threshold is about +1.0.
- The gain of 20 only shapes the sliver between the threshold (-0.017) and the cap (-0.025).
  It stays as it was; it is not calibrated, because there is nothing to calibrate it against.
- Raise the cap only with a corpus that shows a measured separation (real attacks, several
  operating systems). The simulated scenarios are benign by construction and ran on one OS.
- `agent replay --events <capture> --model-root <registry>` reproduces the effect offline.

No T2 model is trained on real multi-event captures yet. The extractor and the scorer exist so
that data can be scored as soon as it does.

## Rarity and the common set

The fleet's **common set** is the set of image hashes seen on at least K hosts of the tenant.
The server publishes it as a Bloom filter snapshot, and the agent loads it from
`<content_root>/snapshots/common-set.bin` (at most 64 MiB, `MAX_COMMON_SET_BYTES` in
[`sink/content.rs`](../../crates/pipeline/src/sink/content.rs)).

- [`CommonSetSnapshot::parse`](../../crates/ml/src/features/common_set.rs) is strict and
  total. An unknown magic or version, an out-of-range size, or a length that is not exactly
  header plus body is an error, never a guess. No input panics, and no allocation is sized by
  an untrusted header field. The byte layout is pinned against the server's writer by the
  golden test.
- [`rarity::extract_features`](../../crates/ml/src/features/rarity.rs) takes the hash, any
  `CommonSet` (a membership test and the number of hosts covered) and a minimum coverage, and
  returns two numbers. `rarity_known` keeps "rare" separate from "no basis to say": a fleet
  that has just enrolled has an empty snapshot, and without this every binary would look rare.
- In the agent, [`note_image_rarity`](../../crates/pipeline/src/sink/rarity.rs) runs on the enrichment worker
  (only it knows the hash). It uses the same extractor, so the agent and a future model cannot
  disagree about what is known. "Not in the common set" becomes capped evidence in the
  correlator (`apply_rarity_evidence`). The evidence is withheld when there is no snapshot,
  when it covers fewer than `RARITY_MIN_HOSTS_COVERED` (10) hosts, when it is older than three
  days (`updater::snapshot::DEFAULT_MAX_AGE_SECS`), or when the exec has no hash. The outcomes
  are counted (`applied`, `withheld`, `unapplied`) for the health beacon.

K, the minimum coverage, the maximum age and the filter's false-positive rate are all
provisional.

## Build

There is no ONNX runtime to build, download or link: the default and the packaged builds
(`--no-default-features`, which only drops the test signing key) compile the same `ml` crate.
Until the walk replaced it, the agent linked onnxruntime through `ort`, built from source on
every platform for a release; that was the cause of
[#53](https://github.com/synthaea-lab/agent/issues/53) (the prebuilt library needed a recent
libstdc++).

## Testing

| Test | What it pins |
| --- | --- |
| [`scorer.rs`](../../crates/ml/tests/scorer.rs) | T0: Rust extraction and scoring reproduce the Python/onnxruntime scores (`scorer_golden.json`) |
| [`forest_score_parity.rs`](../../crates/ml/tests/forest_score_parity.rs) | `Forest::score` against what onnxruntime scored for the fixture models (`forest_score_reference.jsonl`, regenerated by `tools/gen-forest-score-reference.py`): 300 inputs each, NaN and out-of-range values included, tolerance 1e-6. When the walk replaced onnxruntime it was run live on 8 models, 4,000 inputs each: worst difference 1.9e-7 |
| [`correlation_scorer.rs`](../../crates/ml/tests/correlation_scorer.rs) | T2: scores from an `EventBus` window match the Python reference, including the `MIN_EVENT_COUNT` gate |
| [`t1_scorer.rs`](../../crates/ml/tests/t1_scorer.rs) | T1: score parity, recycled pids scored as their own incarnation, threshold, out-of-bounds error, metadata strictness |
| golden tests above | Rust/Python feature parity, attribution parity, snapshot format |
| `threshold_tests` in [`scorer.rs`](../../crates/ml/src/scorer.rs) | legacy mode returns every score; a threshold filters normal ones |

The fixture models are trained on synthetic vectors. They pin that Rust and Python inference
agree, not how well the model detects anything.
