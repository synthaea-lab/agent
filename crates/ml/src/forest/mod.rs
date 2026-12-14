//! Tree-ensemble structure extracted from an ONNX model, and per-feature score
//! attribution over it.
//!
//! ## Why the structure is parsed at all
//!
//! The agent executes no ONNX graph: the score is computed from this parse
//! ([`Forest::score`]), and the "explanations at detection time" commitment
//! (`docs/detection/ml.md`) needs the *walk*, not just the result. So this module
//! reads the tree structure back out of the model file itself: an `ai.onnx.ml`
//! `TreeEnsembleRegressor` node stores its trees as flat attribute arrays
//! (`nodes_featureids`, `nodes_values`, children, modes). skl2onnx emits one such
//! node per tree of an `IsolationForest`, fed through a `Gather` that selects input
//! columns, and pairs it with two `LabelEncoder`s mapping leaf id → path length and
//! leaf id → training-sample count; both that layout and a bare tree node are
//! supported.
//!
//! ## The two score heads
//!
//! The `scores` output is read in one of two shapes. The first is the isolation forest
//! above: `scores` is the tail of an arithmetic chain over the tree sums, and the forest
//! reproduces `IsolationForest.decision_function`. The second is the additive shape, which
//! a gradient-boosted model exports as one `TreeEnsembleRegressor` with a `SUM` aggregate,
//! one base value, no other node, and `scores` as its direct output: `scores = base value +
//! sum of the leaf weights` (`target_weights`). It reads the input `X` directly, and the
//! declared width of `X` is the feature space, since the model need not split on its last
//! columns. Both are decision-style: negative is anomalous.
//!
//! ## Attribution semantics
//!
//! Saabas-style path attribution over **effective depth**, the quantity the isolation
//! score is a monotone function of: a leaf's value is `depth + c(n)` where `n` is the
//! number of training samples that reached the leaf and `c` is sklearn's average
//! unbuilt-subtree path length — in a depth-capped tree, landing in a crowded leaf is
//! effectively deep and landing in a lonely one is effectively shallow, and dropping
//! `c(n)` loses most of the signal. Every internal node is assigned the
//! sample-count-weighted expectation of the leaf values below it (the expected
//! effective depth of a random *training* point under that node); as an input walks
//! the tree, each split moves that expectation and the move is charged to the split's
//! feature. Per tree the decomposition telescopes exactly:
//! `leaf value = root expectation + Σ moves`. Ensemble values are averaged over trees
//! and **negated**, so a positive contribution pushes toward anomalous (isolation
//! forests isolate anomalies *shallow*).
//!
//! Models without the sample-count `LabelEncoder` fall back to uniform leaf weights
//! and no `c(n)` term (pure structural depth).
//!
//! The additive shape has no sample counts, so the same walk runs on its leaf weights with
//! the score itself as the depth: `depth` is `base + Σ leaf weights` (the score before its
//! `f32` rounding), `expected_depth` is `base` plus the per-tree expectations, no averaging
//! over trees, and each contribution is the negated sum of the moves its feature caused. The
//! sum of the contributions is `expected_depth - depth`. Caveat: without counts, a node's
//! expectation is the uniform mean of the leaf weights below it, not a mean over training
//! points, so `expected_depth` is a baseline of the model's own leaves rather than the
//! training mean of the scores.
//!
//! The Python reference (`ml/tests/attribution_reference.py`) implements the same
//! definition; the two are pinned against each other by
//! `tests/fixtures/attribution_golden.json`.

mod onnx;

use onnx::{
    ScoreHead, build_trees, find_graph, is_additive, leaf_encoders, parse_graph,
    resolve_column_mapping, score_head,
};

/// Model files come from the update channel; parsing must fail closed and loudly.
#[derive(Debug, thiserror::Error)]
pub enum ParseError {
    /// The file ends in the middle of a protobuf field.
    #[error("model file truncated")]
    Truncated,
    /// The bytes are not valid protobuf, or a field the parser needs is invalid; the payload
    /// names what was wrong.
    #[error("malformed protobuf: {0}")]
    Malformed(&'static str),
    /// Valid ONNX, but not a tree-ensemble shape this parser attributes (for example
    /// `nodes_missing_value_tracks_true` set); the payload names the unsupported feature.
    #[error("unsupported model shape: {0}")]
    Unsupported(&'static str),
    /// The tree arrays contradict each other (bad child ids, missing root, length mismatch);
    /// the payload names the check that failed.
    #[error("inconsistent tree structure: {0}")]
    Inconsistent(&'static str),
}

#[derive(Debug, Clone)]
pub(crate) enum NodeKind {
    /// `x[feature] <= threshold` takes the true child; NaN takes the false child
    /// (models with `nodes_missing_value_tracks_true` set are rejected).
    Branch {
        feature: usize,
        threshold: f32,
        true_child: u32,
        false_child: u32,
    },
    Leaf,
}

#[derive(Debug, Clone)]
pub(crate) struct TreeNode {
    pub(crate) kind: NodeKind,
    /// Sample-count-weighted expected effective depth of the leaves under this node
    /// (module docs). For a leaf: `depth + c(n_samples)`. Precomputed at parse time.
    pub(crate) expected: f64,
}

#[derive(Debug)]
pub(crate) struct Tree {
    /// Indexed by node id; node 0 is the root (validated at parse time).
    pub(crate) nodes: Vec<TreeNode>,
}

/// A parsed tree ensemble, ready for attribution walks.
#[derive(Debug)]
pub struct Forest {
    trees: Vec<Tree>,
    n_features: usize,
    /// The arithmetic around the trees, when the graph has the shape [`Forest::score`]
    /// reproduces; `None` leaves the forest usable for attribution only.
    head: Option<ScoreHead>,
}

/// One input's per-feature attribution (see module docs for the semantics).
#[derive(Debug, Clone)]
pub struct Attribution {
    /// Indexed by original input feature. Positive pushes toward anomalous.
    /// `expected_depth - depth == contributions.iter().sum()` up to float error.
    pub contributions: Vec<f64>,
    /// Effective depth of this input, averaged over trees. For the additive shape, the score
    /// itself (base value plus the sum of the leaf weights, before its `f32` rounding).
    pub depth: f64,
    /// Ensemble baseline: expected effective depth of a training point. For the additive
    /// shape, the base value plus the per-tree uniform means of the leaf weights (module docs).
    pub expected_depth: f64,
}

/// sklearn's `_average_path_length`: expected path length of an unbuilt subtree
/// holding `n` samples (Euler–Mascheroni constant, harmonic approximation).
pub(crate) fn average_path_length(n: f64) -> f64 {
    if n <= 1.0 {
        0.0
    } else if n == 2.0 {
        1.0
    } else {
        2.0 * ((n - 1.0).ln() + std::f64::consts::EULER_GAMMA) - 2.0 * (n - 1.0) / n
    }
}

impl Forest {
    /// Parses the tree structure (and per-leaf sample counts where present) out of a
    /// serialized ONNX model.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError`] when the bytes are not a parseable ONNX graph or the
    /// graph does not contain the expected `TreeEnsembleRegressor` structure.
    pub fn from_onnx_bytes(model: &[u8]) -> Result<Self, ParseError> {
        let graph = find_graph(model)?;
        let parsed = parse_graph(graph)?;
        let additive = is_additive(&parsed)?;

        let mut trees = Vec::new();
        let mut n_features = 0usize;
        for ensemble in &parsed.tree_nodes {
            let mapping = resolve_column_mapping(ensemble, &parsed)?;
            let encoders = leaf_encoders(ensemble, &parsed)?;
            build_trees(
                ensemble,
                mapping.as_deref(),
                &encoders,
                &mut trees,
                &mut n_features,
                additive,
            )?;
        }
        if trees.is_empty() {
            return Err(ParseError::Unsupported(
                "no TreeEnsembleRegressor node in graph",
            ));
        }
        let head = score_head(&parsed, trees.len()).ok();
        if let Some(ScoreHead::Additive { width, .. }) = head {
            // The declared width of `X` is the feature space. A split on a column past it
            // reads a column the model does not have.
            if n_features > width {
                return Err(ParseError::Inconsistent(
                    "tree splits on a feature beyond the input width",
                ));
            }
            n_features = width;
        }
        Ok(Forest {
            trees,
            n_features,
            head,
        })
    }

    /// Size of the feature space the model reads. For the additive shape, the declared width of
    /// its input `X`; for the isolation-forest shape, the highest referenced index + 1 (or the
    /// `Gather` width, when the graph has one).
    #[must_use]
    pub fn n_features(&self) -> usize {
        self.n_features
    }

    /// Number of trees in the ensemble. Never 0: construction fails when the graph has no
    /// `TreeEnsembleRegressor` node.
    #[must_use]
    pub fn n_trees(&self) -> usize {
        self.trees.len()
    }

    /// `true` when [`Forest::score`] can reproduce the graph's `scores` output.
    #[must_use]
    pub fn can_score(&self) -> bool {
        self.head.is_some()
    }

    /// `true` when the model uses the additive tree-ensemble score head (gradient boosting)
    /// rather than an Isolation Forest.
    #[must_use]
    pub fn is_additive(&self) -> bool {
        matches!(self.head, Some(ScoreHead::Additive { .. }))
    }

    /// The model's `scores` output for `x`, computed from the tree walk and the constants read
    /// back out of the graph, so no ONNX runtime is needed. For the isolation-forest shape this
    /// is sklearn's `IsolationForest.decision_function`; for the additive shape it is the base
    /// value plus the sum of the leaf weights. Negative is anomalous in both.
    ///
    /// The graph computes in `f32`; this sums the leaf values in `f64` and rounds once,
    /// so the two agree to a few units of the last `f32` digit, not bit for bit.
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Unsupported`] when the graph's tail is not the shape the
    /// head reader knows, and [`ParseError::Inconsistent`] when `x` is shorter than the
    /// model's feature space.
    pub fn score(&self, x: &[f32]) -> Result<f32, ParseError> {
        let head = self.head.ok_or(ParseError::Unsupported(
            "score head is not the skl2onnx isolation-forest shape",
        ))?;
        if x.len() < self.n_features {
            return Err(ParseError::Inconsistent(
                "input shorter than the feature space",
            ));
        }
        let mut leaf_sum = 0.0f64;
        for tree in &self.trees {
            let mut current = 0usize;
            loop {
                let node = &tree.nodes[current];
                match node.kind {
                    NodeKind::Leaf => {
                        leaf_sum += node.expected;
                        break;
                    }
                    NodeKind::Branch {
                        feature,
                        threshold,
                        true_child,
                        false_child,
                    } => {
                        current = if x[feature] <= threshold {
                            true_child as usize
                        } else {
                            false_child as usize
                        };
                    }
                }
            }
        }
        Ok(head.apply(leaf_sum))
    }

    /// Walks every tree with `x` and returns the per-feature attribution.
    ///
    /// `x` must have at least [`Forest::n_features`] values (extra values are
    /// ignored, matching how a model reads only the columns it was trained on).
    ///
    /// # Errors
    ///
    /// Returns [`ParseError::Inconsistent`] when `x` is shorter than the model's
    /// feature space.
    pub fn attribute(&self, x: &[f32]) -> Result<Attribution, ParseError> {
        if x.len() < self.n_features {
            return Err(ParseError::Inconsistent(
                "input shorter than the feature space",
            ));
        }
        let mut contributions = vec![0.0f64; self.n_features];
        let mut depth_sum = 0.0f64;
        let mut expected_sum = 0.0f64;

        for tree in &self.trees {
            expected_sum += tree.nodes[0].expected;
            let mut current = 0usize;
            loop {
                let node = &tree.nodes[current];
                match node.kind {
                    NodeKind::Leaf => {
                        depth_sum += node.expected;
                        break;
                    }
                    NodeKind::Branch {
                        feature,
                        threshold,
                        true_child,
                        false_child,
                    } => {
                        // NaN compares false and takes the false branch, matching
                        // ONNX semantics with missing_value_tracks_true unset.
                        let next = if x[feature] <= threshold {
                            true_child as usize
                        } else {
                            false_child as usize
                        };
                        contributions[feature] += tree.nodes[next].expected - node.expected;
                        current = next;
                    }
                }
            }
        }

        // Isolation forest: the mean effective depth over trees. Additive: the score itself,
        // so the walk is not averaged and the base value is carried into both ends.
        let (scale, depth, expected_depth) = match self.head {
            Some(ScoreHead::Additive { offset, .. }) => {
                let offset = f64::from(offset);
                (1.0, offset + depth_sum, offset + expected_sum)
            }
            _ => {
                let n = self.trees.len() as f64;
                (n, depth_sum / n, expected_sum / n)
            }
        };
        for c in &mut contributions {
            // Negate: a split toward a lower expectation (shallower, for the isolation
            // forest; lower score, for the additive shape) is what makes an input
            // anomalous, and positive must mean "pushes toward anomalous".
            *c = -*c / scale;
        }
        Ok(Attribution {
            contributions,
            depth,
            expected_depth,
        })
    }
}

/// The top-k attributions by absolute contribution, paired with the feature values
/// the model saw — ready to attach to a `schema::detection::Detection`.
#[must_use]
pub fn top_attributions(
    attribution: &Attribution,
    x: &[f32],
    feature_names: &[&str],
    k: usize,
) -> Vec<schema::detection::ScoreAttribution> {
    let mut order: Vec<usize> = (0..attribution.contributions.len()).collect();
    order.sort_by(|&a, &b| {
        attribution.contributions[b]
            .abs()
            .total_cmp(&attribution.contributions[a].abs())
    });
    order
        .into_iter()
        .take(k)
        .filter_map(|i| {
            Some(schema::detection::ScoreAttribution {
                feature: (*feature_names.get(i)?).to_string(),
                value: f64::from(*x.get(i)?),
                contribution: attribution.contributions[i],
            })
        })
        .collect()
}
