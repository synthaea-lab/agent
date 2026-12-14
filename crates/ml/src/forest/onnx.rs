//! ONNX graph walking: extracting the `TreeEnsembleRegressor` structure (nodes,
//! column mapping, leaf encoders, per-leaf sample counts) out of the serialized
//! model. Consumed only by [`super::Forest::from_onnx_bytes`]; the walk and the
//! attribution semantics live in the parent module.

use std::collections::{BTreeMap, BTreeSet};

use super::{NodeKind, ParseError, Tree, TreeNode, average_path_length};
use crate::proto::{Reader, Wire, read_f32s, read_i64s};

/// A `NodeProto` reduced to what we read.
pub(super) struct GraphNode<'a> {
    op_type: &'a [u8],
    inputs: Vec<&'a [u8]>,
    outputs: Vec<&'a [u8]>,
    attributes: Vec<&'a [u8]>,
}

/// A graph input: its name and its declared dimensions (`None` where a dimension is unset or
/// symbolic).
pub(super) struct ValueInfo<'a> {
    name: &'a [u8],
    dims: Vec<Option<i64>>,
}

pub(super) struct ParsedGraph<'a> {
    pub(super) tree_nodes: Vec<GraphNode<'a>>,
    other_nodes: Vec<GraphNode<'a>>,
    /// INT64 initializers by name (`Gather` column indices).
    int_initializers: Vec<(&'a [u8], Vec<i64>)>,
    /// FLOAT initializers by name (the constants of the score head).
    float_initializers: Vec<(&'a [u8], Vec<f32>)>,
    inputs: Vec<ValueInfo<'a>>,
    output_names: Vec<&'a [u8]>,
}

impl<'a> ParsedGraph<'a> {
    fn producer_of(&self, name: &[u8]) -> Option<&GraphNode<'a>> {
        self.other_nodes
            .iter()
            .find(|n| n.outputs.first() == Some(&name))
    }

    fn consumers_of(&self, name: &[u8]) -> impl Iterator<Item = &GraphNode<'a>> {
        self.other_nodes
            .iter()
            .filter(move |n| n.inputs.contains(&name))
    }
}

/// `ModelProto.graph` is field 7.
pub(super) fn find_graph(model: &[u8]) -> Result<&[u8], ParseError> {
    let mut reader = Reader::new(model);
    let mut graph = None;
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        if field == 7 && wire == Wire::Len {
            graph = Some(reader.bytes()?);
        } else {
            reader.skip(wire)?;
        }
    }
    graph.ok_or(ParseError::Malformed("model has no graph"))
}

/// `GraphProto`: node = 1, initializer = 5, input = 11.
pub(super) fn parse_graph(graph: &[u8]) -> Result<ParsedGraph<'_>, ParseError> {
    let mut parsed = ParsedGraph {
        tree_nodes: Vec::new(),
        other_nodes: Vec::new(),
        int_initializers: Vec::new(),
        float_initializers: Vec::new(),
        inputs: Vec::new(),
        output_names: Vec::new(),
    };
    let mut reader = Reader::new(graph);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => {
                let node = parse_node(reader.bytes()?)?;
                if node.op_type == b"TreeEnsembleRegressor" {
                    parsed.tree_nodes.push(node);
                } else {
                    parsed.other_nodes.push(node);
                }
            }
            (5, Wire::Len) => {
                let tensor = reader.bytes()?;
                if let Some(entry) = parse_int64_initializer(tensor)? {
                    parsed.int_initializers.push(entry);
                } else if let Some(entry) = parse_float_initializer(tensor)? {
                    parsed.float_initializers.push(entry);
                }
            }
            (11, Wire::Len) => parsed.inputs.push(value_info(reader.bytes()?)?),
            (12, Wire::Len) => parsed.output_names.push(value_info(reader.bytes()?)?.name),
            _ => reader.skip(wire)?,
        }
    }
    Ok(parsed)
}

/// `ValueInfoProto`: name = 1, type = 2. Only the tensor shape of the type is read.
fn value_info(info: &[u8]) -> Result<ValueInfo<'_>, ParseError> {
    let mut name: &[u8] = b"";
    let mut dims = Vec::new();
    let mut reader = Reader::new(info);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => name = reader.bytes()?,
            (2, Wire::Len) => dims = type_dims(reader.bytes()?)?,
            _ => reader.skip(wire)?,
        }
    }
    Ok(ValueInfo { name, dims })
}

/// `TypeProto.tensor_type` = 1; `Tensor.shape` = 2 (`elem_type` = 1 is not read).
fn type_dims(ty: &[u8]) -> Result<Vec<Option<i64>>, ParseError> {
    let mut dims = Vec::new();
    let mut reader = Reader::new(ty);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => {
                let mut tensor = Reader::new(reader.bytes()?);
                while !tensor.done() {
                    let (field, wire) = tensor.tag()?;
                    match (field, wire) {
                        (2, Wire::Len) => dims = shape_dims(tensor.bytes()?)?,
                        _ => tensor.skip(wire)?,
                    }
                }
            }
            _ => reader.skip(wire)?,
        }
    }
    Ok(dims)
}

/// `TensorShapeProto.dim` = 1, one `Dimension` per axis.
fn shape_dims(shape: &[u8]) -> Result<Vec<Option<i64>>, ParseError> {
    let mut dims = Vec::new();
    let mut reader = Reader::new(shape);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => dims.push(dimension_value(reader.bytes()?)?),
            _ => reader.skip(wire)?,
        }
    }
    Ok(dims)
}

/// `Dimension.dim_value` = 1 (`dim_param` = 2 is symbolic, so `None`).
fn dimension_value(dim: &[u8]) -> Result<Option<i64>, ParseError> {
    let mut value = None;
    let mut reader = Reader::new(dim);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Varint) => value = Some(reader.varint()? as i64),
            _ => reader.skip(wire)?,
        }
    }
    Ok(value)
}

/// `NodeProto`: input = 1, output = 2, `op_type` = 4, attribute = 5.
fn parse_node(node: &[u8]) -> Result<GraphNode<'_>, ParseError> {
    let mut parsed = GraphNode {
        op_type: b"",
        inputs: Vec::new(),
        outputs: Vec::new(),
        attributes: Vec::new(),
    };
    let mut reader = Reader::new(node);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => parsed.inputs.push(reader.bytes()?),
            (2, Wire::Len) => parsed.outputs.push(reader.bytes()?),
            (4, Wire::Len) => parsed.op_type = reader.bytes()?,
            (5, Wire::Len) => parsed.attributes.push(reader.bytes()?),
            _ => reader.skip(wire)?,
        }
    }
    Ok(parsed)
}

/// An INT64 initializer: (tensor name, values).
type Int64Initializer<'a> = (&'a [u8], Vec<i64>);

/// `TensorProto`: `data_type` = 2, `int64_data` = 7, name = 8, `raw_data` = 9.
/// Returns `Some((name, values))` for INT64 tensors, `None` for every other type.
fn parse_int64_initializer(tensor: &[u8]) -> Result<Option<Int64Initializer<'_>>, ParseError> {
    const INT64: u64 = 7;
    let mut name: &[u8] = b"";
    let mut data_type = 0u64;
    let mut values = Vec::new();
    let mut raw: Option<&[u8]> = None;
    let mut reader = Reader::new(tensor);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (2, Wire::Varint) => data_type = reader.varint()?,
            (7, _) => read_i64s(&mut values, &mut reader, wire)?,
            (8, Wire::Len) => name = reader.bytes()?,
            (9, Wire::Len) => raw = Some(reader.bytes()?),
            _ => reader.skip(wire)?,
        }
    }
    if data_type != INT64 {
        return Ok(None);
    }
    if values.is_empty()
        && let Some(raw) = raw
    {
        if raw.len() % 8 != 0 {
            return Err(ParseError::Malformed("INT64 raw_data not 8-aligned"));
        }
        values.extend(
            raw.as_chunks::<8>()
                .0
                .iter()
                .map(|c| i64::from_le_bytes(*c)),
        );
    }
    Ok(Some((name, values)))
}

/// A FLOAT initializer: (tensor name, values).
type FloatInitializer<'a> = (&'a [u8], Vec<f32>);

/// `TensorProto`: `data_type` = 2, `float_data` = 4, name = 8, `raw_data` = 9.
/// Returns `Some((name, values))` for FLOAT tensors, `None` for every other type.
fn parse_float_initializer(tensor: &[u8]) -> Result<Option<FloatInitializer<'_>>, ParseError> {
    const FLOAT: u64 = 1;
    let mut name: &[u8] = b"";
    let mut data_type = 0u64;
    let mut values = Vec::new();
    let mut raw: Option<&[u8]> = None;
    let mut reader = Reader::new(tensor);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (2, Wire::Varint) => data_type = reader.varint()?,
            (4, _) => read_f32s(&mut values, &mut reader, wire)?,
            (8, Wire::Len) => name = reader.bytes()?,
            (9, Wire::Len) => raw = Some(reader.bytes()?),
            _ => reader.skip(wire)?,
        }
    }
    if data_type != FLOAT {
        return Ok(None);
    }
    if values.is_empty()
        && let Some(raw) = raw
    {
        if raw.len() % 4 != 0 {
            return Err(ParseError::Malformed("FLOAT raw_data not 4-aligned"));
        }
        values.extend(
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|c| f32::from_le_bytes(*c)),
        );
    }
    Ok(Some((name, values)))
}

/// Maps a tree node's feature ids back to original input columns.
///
/// skl2onnx feeds each `TreeEnsembleRegressor` through a `Gather(X, indices)`; the
/// indices initializer is the column mapping. A tree node reading the graph input
/// directly maps identically (`None`).
pub(super) fn resolve_column_mapping<'a>(
    ensemble: &GraphNode<'a>,
    graph: &ParsedGraph<'a>,
) -> Result<Option<Vec<i64>>, ParseError> {
    let source = *ensemble
        .inputs
        .first()
        .ok_or(ParseError::Malformed("tree node with no input"))?;
    if graph.inputs.iter().any(|v| v.name == source) {
        return Ok(None);
    }
    let producer = graph.producer_of(source).ok_or(ParseError::Unsupported(
        "tree input produced by no known node",
    ))?;
    if producer.op_type != b"Gather" {
        return Err(ParseError::Unsupported(
            "tree input produced by a node other than Gather",
        ));
    }
    let indices_name = *producer
        .inputs
        .get(1)
        .ok_or(ParseError::Malformed("Gather with no indices input"))?;
    let indices = graph
        .int_initializers
        .iter()
        .find(|(name, _)| *name == indices_name)
        .map(|(_, v)| v.clone())
        .ok_or(ParseError::Unsupported(
            "Gather indices are not an initializer",
        ))?;
    Ok(Some(indices))
}

/// A `LabelEncoder` keyed by leaf node id.
pub(super) struct LeafEncoder {
    keys: Vec<i64>,
    values: Vec<f32>,
}

/// Finds the `LabelEncoder`s hanging off a tree node's output (via `Cast`):
/// skl2onnx's `IsolationForest` converter emits one mapping leaf id → path length and
/// one mapping leaf id → training-sample count. Which is which is decided later
/// against the actual tree structure ([`pick_sample_counts`]) — never by node name.
pub(super) fn leaf_encoders(
    ensemble: &GraphNode<'_>,
    graph: &ParsedGraph<'_>,
) -> Result<Vec<LeafEncoder>, ParseError> {
    let mut encoders = Vec::new();
    let Some(output) = ensemble.outputs.first() else {
        return Ok(encoders);
    };
    for cast in graph.consumers_of(output) {
        if cast.op_type != b"Cast" {
            continue;
        }
        let Some(cast_out) = cast.outputs.first() else {
            continue;
        };
        for enc in graph.consumers_of(cast_out) {
            if enc.op_type != b"LabelEncoder" {
                continue;
            }
            let mut keys = Vec::new();
            let mut values = Vec::new();
            for raw in &enc.attributes {
                let (name, ints, floats, _) = parse_attribute(raw)?;
                match name {
                    b"keys_int64s" => keys = ints,
                    b"values_floats" => values = floats,
                    _ => {}
                }
            }
            if keys.len() != values.len() {
                return Err(ParseError::Inconsistent(
                    "LabelEncoder key/value length mismatch",
                ));
            }
            encoders.push(LeafEncoder { keys, values });
        }
    }
    Ok(encoders)
}

// ── Score head ────────────────────────────────────────────────────────────────

/// The arithmetic that turns the sum of the leaf values of a tree ensemble into the `scores`
/// output. Two shapes are read.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum ScoreHead {
    /// skl2onnx's `IsolationForest`: `scores = offset - base^(-(sum of leaf values) / divisor)`,
    /// with `base` 2, `offset` 0.5 (sklearn's `decision_function`) and `divisor` the number of
    /// trees times the average path length of an unbuilt tree of `max_samples` samples.
    IsolationForest {
        offset: f32,
        base: f32,
        divisor: f32,
    },
    /// An additive ensemble written as one `TreeEnsembleRegressor` with a `SUM` aggregate:
    /// `scores = offset + sum of leaf weights`. Decision-style like the isolation forest:
    /// negative is anomalous. `width` is the declared width of the input `X`, which is the
    /// feature space (a model may have no split on its last columns).
    Additive { offset: f32, width: usize },
}

impl ScoreHead {
    /// The score of an ensemble whose leaf values add up to `leaf_sum`.
    pub(crate) fn apply(&self, leaf_sum: f64) -> f32 {
        match *self {
            ScoreHead::IsolationForest {
                offset,
                base,
                divisor,
            } => {
                let exponent = -(leaf_sum / f64::from(divisor));
                (f64::from(offset) - f64::from(base).powf(exponent)) as f32
            }
            ScoreHead::Additive { offset, .. } => (f64::from(offset) + leaf_sum) as f32,
        }
    }
}

/// The error for a graph tail that is not the shape [`score_head`] reproduces.
const NOT_THE_HEAD: ParseError =
    ParseError::Unsupported("score head is not the skl2onnx isolation-forest shape");

/// The node producing `name`, when it is an `op`.
fn producer_op<'g, 'a>(
    graph: &'g ParsedGraph<'a>,
    name: &[u8],
    op: &[u8],
) -> Result<&'g GraphNode<'a>, ParseError> {
    graph
        .producer_of(name)
        .filter(|n| n.op_type == op)
        .ok_or(NOT_THE_HEAD)
}

/// A one-element FLOAT initializer.
fn scalar(graph: &ParsedGraph<'_>, name: &[u8]) -> Option<f32> {
    graph
        .float_initializers
        .iter()
        .find(|(n, _)| *n == name)
        .and_then(|(_, v)| <[f32; 1]>::try_from(v.as_slice()).ok())
        .map(|[v]| v)
}

/// The only input of a one-input node.
fn only_input<'a>(node: &GraphNode<'a>) -> Result<&'a [u8], ParseError> {
    match node.inputs.as_slice() {
        [a] => Ok(*a),
        _ => Err(NOT_THE_HEAD),
    }
}

/// A two-input node as (scalar constant, the other input), the constant in either place.
fn constant_and_other<'a>(
    graph: &ParsedGraph<'a>,
    node: &GraphNode<'a>,
) -> Result<(f32, &'a [u8]), ParseError> {
    match node.inputs.as_slice() {
        [a, b] => match (scalar(graph, a), scalar(graph, b)) {
            (Some(c), None) => Ok((c, *b)),
            (None, Some(c)) => Ok((c, *a)),
            _ => Err(NOT_THE_HEAD),
        },
        _ => Err(NOT_THE_HEAD),
    }
}

/// Reads the score head back from the graph. When `scores` is written by a tree ensemble
/// it is the additive shape ([`additive_head`]); otherwise the isolation-forest tail is
/// walked from the `scores` output: `Add(Neg(Pow(base, Neg(Div(Sum(per-tree values),
/// divisor)))), offset)`. Anything else is refused rather than guessed: a model this walk
/// cannot reproduce must not silently score differently from the graph it came from.
pub(super) fn score_head(graph: &ParsedGraph<'_>, n_trees: usize) -> Result<ScoreHead, ParseError> {
    if !graph.output_names.contains(&b"scores".as_slice()) {
        return Err(ParseError::Unsupported("model has no `scores` output"));
    }
    if is_additive(graph)? {
        return additive_head(graph);
    }
    let add = producer_op(graph, b"scores", b"Add")?;
    let (offset, negated_pow) = constant_and_other(graph, add)?;
    let pow = producer_op(
        graph,
        only_input(producer_op(graph, negated_pow, b"Neg")?)?,
        b"Pow",
    )?;
    // Pow(base, exponent): the base is the constant, in that order.
    let [base_name, exponent] = pow.inputs.as_slice() else {
        return Err(NOT_THE_HEAD);
    };
    let base = scalar(graph, base_name).ok_or(NOT_THE_HEAD)?;
    let div = producer_op(
        graph,
        only_input(producer_op(graph, exponent, b"Neg")?)?,
        b"Div",
    )?;
    // Div(sum, divisor): the divisor is the constant, in that order.
    let [sum_name, divisor_name] = div.inputs.as_slice() else {
        return Err(NOT_THE_HEAD);
    };
    let divisor = scalar(graph, divisor_name).ok_or(NOT_THE_HEAD)?;
    let sum = producer_op(graph, sum_name, b"Sum")?;
    if sum.inputs.len() != n_trees || !(divisor.is_finite() && divisor > 0.0) {
        return Err(ParseError::Inconsistent(
            "score head disagrees with the number of trees",
        ));
    }
    Ok(ScoreHead::IsolationForest {
        offset,
        base,
        divisor,
    })
}

/// The tree ensemble node that writes `scores` directly, if any.
fn scores_ensemble<'g, 'a>(graph: &'g ParsedGraph<'a>) -> Option<&'g GraphNode<'a>> {
    graph
        .tree_nodes
        .iter()
        .find(|n| n.outputs.first() == Some(&b"scores".as_slice()))
}

/// `true` when `scores` is one tree ensemble's output with a `SUM` aggregate and one base
/// value: the additive shape. Its leaves are the ensemble's `target_weights`, not the
/// isolation-forest depths and sample counts. The rest of the shape is checked by
/// [`additive_head`], and a graph failing that check is refused as unscoreable.
pub(super) fn is_additive(graph: &ParsedGraph<'_>) -> Result<bool, ParseError> {
    let Some(ensemble) = scores_ensemble(graph) else {
        return Ok(false);
    };
    let attrs = parse_tree_attrs(ensemble)?;
    Ok(attrs.aggregate == b"SUM" && attrs.base_values.len() == 1)
}

/// The additive head: the graph is exactly one `TreeEnsembleRegressor` (no `Gather`, no
/// `LabelEncoder`, no arithmetic tail) that reads the graph input `X` directly, with one
/// target, no post-transform, a finite base value, and a fixed width for `X` (the feature
/// space, which a model may not fully split on).
fn additive_head(graph: &ParsedGraph<'_>) -> Result<ScoreHead, ParseError> {
    let ensemble = scores_ensemble(graph).ok_or(NOT_THE_HEAD)?;
    if graph.tree_nodes.len() != 1 || !graph.other_nodes.is_empty() {
        return Err(ParseError::Unsupported(
            "additive head: the graph has nodes besides its tree ensemble",
        ));
    }
    let attrs = parse_tree_attrs(ensemble)?;
    if attrs.n_targets.is_some_and(|n| n != 1) {
        return Err(ParseError::Unsupported(
            "additive head: more than one target",
        ));
    }
    if attrs
        .post_transform
        .as_deref()
        .is_some_and(|p| p != b"NONE")
    {
        return Err(ParseError::Unsupported(
            "additive head: post_transform is not NONE",
        ));
    }
    let [offset] = attrs.base_values.as_slice() else {
        return Err(ParseError::Unsupported(
            "additive head: base_values is not one value",
        ));
    };
    if !offset.is_finite() {
        return Err(ParseError::Inconsistent(
            "additive base value is not finite",
        ));
    }
    let [input] = ensemble.inputs.as_slice() else {
        return Err(ParseError::Unsupported(
            "additive head: tree node input count",
        ));
    };
    let x = graph
        .inputs
        .iter()
        .find(|v| v.name == *input)
        .ok_or(ParseError::Unsupported(
            "additive head: the tree does not read the graph input",
        ))?;
    let [_, Some(width)] = x.dims.as_slice() else {
        return Err(ParseError::Unsupported(
            "additive head: the input X has no fixed width",
        ));
    };
    let width = usize::try_from(*width)
        .ok()
        .filter(|&w| w >= 1)
        .ok_or(ParseError::Unsupported("additive head: input X width"))?;
    Ok(ScoreHead::Additive {
        offset: *offset,
        width,
    })
}

// ── Tree construction ─────────────────────────────────────────────────────────

#[derive(Default)]
struct TreeAttrs {
    tree_ids: Vec<i64>,
    node_ids: Vec<i64>,
    feature_ids: Vec<i64>,
    values: Vec<f32>,
    modes: Vec<Vec<u8>>,
    true_ids: Vec<i64>,
    false_ids: Vec<i64>,
    missing_tracks_true: Vec<i64>,
    /// The ensemble-level attributes the additive head reads (empty or `None` when absent).
    aggregate: Vec<u8>,
    base_values: Vec<f32>,
    n_targets: Option<i64>,
    post_transform: Option<Vec<u8>>,
    /// The leaf weights: one entry per leaf, naming the tree and node it belongs to.
    target_tree_ids: Vec<i64>,
    target_node_ids: Vec<i64>,
    target_ids: Vec<i64>,
    target_weights: Vec<f32>,
}

/// `AttributeProto`: name = 1; the single values `f` = 2, `i` = 3, `s` = 4 and the lists
/// `floats` = 7, `ints` = 8, `strings` = 9. A single value lands in the matching list as
/// one element, so a scalar attribute reads like a one-element list.
type Attribute<'a> = (&'a [u8], Vec<i64>, Vec<f32>, Vec<Vec<u8>>);

fn parse_attribute(raw: &[u8]) -> Result<Attribute<'_>, ParseError> {
    let mut name: &[u8] = b"";
    let mut ints = Vec::new();
    let mut floats = Vec::new();
    let mut strings = Vec::new();
    let mut reader = Reader::new(raw);
    while !reader.done() {
        let (field, wire) = reader.tag()?;
        match (field, wire) {
            (1, Wire::Len) => name = reader.bytes()?,
            (2, Wire::Fixed32) | (7, _) => read_f32s(&mut floats, &mut reader, wire)?,
            (3, Wire::Varint) | (8, _) => read_i64s(&mut ints, &mut reader, wire)?,
            (4, Wire::Len) | (9, Wire::Len) => strings.push(reader.bytes()?.to_vec()),
            _ => reader.skip(wire)?,
        }
    }
    Ok((name, ints, floats, strings))
}

fn parse_tree_attrs(ensemble: &GraphNode<'_>) -> Result<TreeAttrs, ParseError> {
    let mut attrs = TreeAttrs::default();
    for raw in &ensemble.attributes {
        let (name, ints, floats, strings) = parse_attribute(raw)?;
        match name {
            b"nodes_treeids" => attrs.tree_ids = ints,
            b"nodes_nodeids" => attrs.node_ids = ints,
            b"nodes_featureids" => attrs.feature_ids = ints,
            b"nodes_values" => attrs.values = floats,
            b"nodes_modes" => attrs.modes = strings,
            b"nodes_truenodeids" => attrs.true_ids = ints,
            b"nodes_falsenodeids" => attrs.false_ids = ints,
            b"nodes_missing_value_tracks_true" => attrs.missing_tracks_true = ints,
            b"aggregate_function" => {
                attrs.aggregate = strings.into_iter().next().unwrap_or_default();
            }
            b"base_values" => attrs.base_values = floats,
            b"n_targets" => attrs.n_targets = ints.first().copied(),
            b"post_transform" => attrs.post_transform = strings.into_iter().next(),
            b"target_treeids" => attrs.target_tree_ids = ints,
            b"target_nodeids" => attrs.target_node_ids = ints,
            b"target_ids" => attrs.target_ids = ints,
            b"target_weights" => attrs.target_weights = floats,
            _ => {}
        }
    }
    Ok(attrs)
}

/// Checks the flat attribute arrays agree before any indexing: same length
/// everywhere, at least one node, no `missing_value_tracks_true`. Returns the
/// node count.
fn validate_tree_attrs(attrs: &TreeAttrs) -> Result<usize, ParseError> {
    let n = attrs.node_ids.len();
    if n == 0 {
        return Err(ParseError::Inconsistent("tree node with no tree nodes"));
    }
    if [
        attrs.tree_ids.len(),
        attrs.feature_ids.len(),
        attrs.values.len(),
        attrs.modes.len(),
        attrs.true_ids.len(),
        attrs.false_ids.len(),
    ]
    .iter()
    .any(|&len| len != n)
    {
        return Err(ParseError::Inconsistent(
            "node attribute arrays disagree in length",
        ));
    }
    if attrs.missing_tracks_true.iter().any(|&v| v != 0) {
        return Err(ParseError::Unsupported("missing_value_tracks_true is set"));
    }
    Ok(n)
}

pub(super) fn build_trees(
    ensemble: &GraphNode<'_>,
    mapping: Option<&[i64]>,
    encoders: &[LeafEncoder],
    trees: &mut Vec<Tree>,
    n_features: &mut usize,
    additive: bool,
) -> Result<(), ParseError> {
    let attrs = parse_tree_attrs(ensemble)?;
    let n = validate_tree_attrs(&attrs)?;

    // One TreeEnsembleRegressor can hold several trees (contiguous runs of
    // nodes_treeids); skl2onnx's IsolationForest emits one tree per node, and only
    // that layout carries leaf encoders (their keys are ids in a single tree).
    // The Gather mapping is the model's input contract: it sets the feature-space
    // width even when no tree happens to split on the last columns, so contribution
    // vectors stay aligned with the extracted feature vector.
    if let Some(map) = mapping {
        *n_features = (*n_features).max(map.len());
    }

    let leaves = if additive {
        Some(additive_leaves(&attrs)?)
    } else {
        None
    };
    let multi_tree = attrs.tree_ids.iter().any(|&t| t != attrs.tree_ids[0]);
    let encoders: &[LeafEncoder] = if multi_tree { &[] } else { encoders };

    let mut start = 0usize;
    while start < n {
        let tree_id = attrs.tree_ids[start];
        let mut end = start;
        while end < n && attrs.tree_ids[end] == tree_id {
            end += 1;
        }
        trees.push(build_one_tree(
            &attrs,
            start..end,
            mapping,
            encoders,
            n_features,
            leaves.as_ref(),
        )?);
        start = end;
    }
    Ok(())
}

/// The additive shape's leaf weights, keyed by (tree id, node id) as the `target_*` arrays
/// name them. Validated here: one target, unique (tree, node) pairs across the whole node
/// table (so the keys name one node each), and exactly one weight per leaf and none on a
/// branch.
fn additive_leaves(attrs: &TreeAttrs) -> Result<BTreeMap<(i64, i64), f32>, ParseError> {
    let entries = attrs.target_tree_ids.len();
    if attrs.target_node_ids.len() != entries
        || attrs.target_ids.len() != entries
        || attrs.target_weights.len() != entries
    {
        return Err(ParseError::Inconsistent("target arrays disagree in length"));
    }
    if attrs.target_ids.iter().any(|&t| t != 0) {
        return Err(ParseError::Unsupported(
            "additive head: more than one target",
        ));
    }
    let nodes: BTreeSet<(i64, i64)> = attrs
        .tree_ids
        .iter()
        .copied()
        .zip(attrs.node_ids.iter().copied())
        .collect();
    if nodes.len() != attrs.node_ids.len() {
        return Err(ParseError::Inconsistent("duplicate tree node id"));
    }
    let mut weights = BTreeMap::new();
    for ((&tree, &node), &weight) in attrs
        .target_tree_ids
        .iter()
        .zip(&attrs.target_node_ids)
        .zip(&attrs.target_weights)
    {
        if weights.insert((tree, node), weight).is_some() {
            return Err(ParseError::Inconsistent("duplicate leaf weight"));
        }
    }
    let leaf_rows = attrs
        .modes
        .iter()
        .filter(|m| m.as_slice() == b"LEAF")
        .count();
    if leaf_rows != weights.len() {
        return Err(ParseError::Inconsistent(
            "target weights do not match the leaves",
        ));
    }
    Ok(weights)
}

fn build_one_tree(
    attrs: &TreeAttrs,
    range: core::ops::Range<usize>,
    mapping: Option<&[i64]>,
    encoders: &[LeafEncoder],
    n_features: &mut usize,
    leaves: Option<&BTreeMap<(i64, i64), f32>>,
) -> Result<Tree, ParseError> {
    let count = range.len();
    let mut nodes = vec![None; count];
    // Additive leaf weights, by node id (unused for the isolation-forest layout).
    let mut weight_of = vec![0.0f64; count];
    for i in range.clone() {
        let node_id = usize::try_from(attrs.node_ids[i])
            .map_err(|_| ParseError::Inconsistent("negative node id"))?;
        if node_id >= count {
            return Err(ParseError::Inconsistent("node id outside the tree"));
        }
        let kind = node_kind(attrs, i, mapping, count, n_features)?;
        if let Some(leaves) = leaves
            && matches!(kind, NodeKind::Leaf)
        {
            let weight = leaves
                .get(&(attrs.tree_ids[i], attrs.node_ids[i]))
                .ok_or(ParseError::Inconsistent("leaf without a target weight"))?;
            weight_of[node_id] = f64::from(*weight);
        }
        if nodes[node_id].is_some() {
            return Err(ParseError::Inconsistent("duplicate node id"));
        }
        nodes[node_id] = Some(TreeNode {
            kind,
            expected: 0.0,
        });
    }
    let mut nodes: Vec<TreeNode> = nodes
        .into_iter()
        .collect::<Option<_>>()
        .ok_or(ParseError::Inconsistent("node ids are not dense"))?;

    let (depth, post_order) = walk_structure(&nodes)?;
    let (leaf_value, leaf_weight) = if leaves.is_some() {
        // Additive: a leaf is worth its weight; the expectation is the uniform mean.
        (weight_of, vec![1.0; count])
    } else {
        let counts = pick_sample_counts(&nodes, &depth, encoders)?;
        isolation_leaves(&nodes, &depth, counts.as_deref())
    };
    compute_expectations(&mut nodes, &post_order, &leaf_value, &leaf_weight);
    Ok(Tree { nodes })
}

/// The isolation-forest leaf value and weight per node id (module docs): with sample counts,
/// value `depth + c(n)` and weight `n`; without, value `depth` and weight 1. Entries for
/// branches are never read.
fn isolation_leaves(
    nodes: &[TreeNode],
    depth: &[u32],
    counts: Option<&[f64]>,
) -> (Vec<f64>, Vec<f64>) {
    (0..nodes.len())
        .map(|i| match (counts, &nodes[i].kind) {
            (Some(c), NodeKind::Leaf) => (f64::from(depth[i]) + average_path_length(c[i]), c[i]),
            (None, NodeKind::Leaf) => (f64::from(depth[i]), 1.0),
            (_, NodeKind::Branch { .. }) => (0.0, 0.0),
        })
        .unzip()
}

/// Builds one node's [`NodeKind`] from the flat attribute row `i`: leaves as-is,
/// branches with the feature id resolved through the Gather `mapping` (the
/// model's input contract) and both child ids bounds-checked against `count`.
/// Widens `n_features` as columns are referenced.
fn node_kind(
    attrs: &TreeAttrs,
    i: usize,
    mapping: Option<&[i64]>,
    count: usize,
    n_features: &mut usize,
) -> Result<NodeKind, ParseError> {
    match attrs.modes[i].as_slice() {
        b"LEAF" => Ok(NodeKind::Leaf),
        b"BRANCH_LEQ" => {
            let raw_feature = attrs.feature_ids[i];
            let column = match mapping {
                Some(map) => *usize::try_from(raw_feature)
                    .ok()
                    .and_then(|f| map.get(f))
                    .ok_or(ParseError::Inconsistent(
                        "feature id outside Gather mapping",
                    ))?,
                None => raw_feature,
            };
            let feature = usize::try_from(column)
                .map_err(|_| ParseError::Inconsistent("negative feature column"))?;
            *n_features = (*n_features).max(feature + 1);
            let child = |id: i64| {
                u32::try_from(id)
                    .ok()
                    .filter(|&c| (c as usize) < count)
                    .ok_or(ParseError::Inconsistent("child id outside the tree"))
            };
            Ok(NodeKind::Branch {
                feature,
                threshold: attrs.values[i],
                true_child: child(attrs.true_ids[i])?,
                false_child: child(attrs.false_ids[i])?,
            })
        }
        _ => Err(ParseError::Unsupported("branch mode other than BRANCH_LEQ")),
    }
}

/// Depth of every node plus a parent-before-children visit order, validating that
/// the child pointers form a tree rooted at node 0 (each node reached exactly once).
fn walk_structure(nodes: &[TreeNode]) -> Result<(Vec<u32>, Vec<usize>), ParseError> {
    let count = nodes.len();
    let mut depth = vec![u32::MAX; count];
    let mut order = Vec::with_capacity(count);
    let mut stack = vec![0usize];
    depth[0] = 0;
    while let Some(current) = stack.pop() {
        order.push(current);
        if let NodeKind::Branch {
            true_child,
            false_child,
            ..
        } = nodes[current].kind
        {
            for child in [true_child as usize, false_child as usize] {
                if depth[child] != u32::MAX {
                    return Err(ParseError::Inconsistent("node reachable twice (cycle)"));
                }
                depth[child] = depth[current] + 1;
                stack.push(child);
            }
        }
    }
    if order.len() != count {
        return Err(ParseError::Inconsistent("unreachable nodes in tree"));
    }
    Ok((depth, order))
}

/// Decides which leaf encoder holds training-sample counts — structurally, never by
/// name: the path-length encoder is the one whose value is `depth + 1` for every
/// leaf; the sample-count one is the other (positive integers). `None` when the
/// model ships no encoders (fallback semantics, module docs).
fn pick_sample_counts(
    nodes: &[TreeNode],
    depth: &[u32],
    encoders: &[LeafEncoder],
) -> Result<Option<Vec<f64>>, ParseError> {
    if encoders.is_empty() {
        return Ok(None);
    }
    let is_path_length = |enc: &LeafEncoder| {
        enc.keys.iter().zip(&enc.values).all(|(&k, &v)| {
            usize::try_from(k)
                .ok()
                .and_then(|k| depth.get(k))
                .is_some_and(|&d| v == (d + 1) as f32)
        })
    };
    let candidates: Vec<&LeafEncoder> = encoders.iter().filter(|e| !is_path_length(e)).collect();
    let [counts_encoder] = candidates.as_slice() else {
        return Err(ParseError::Inconsistent(
            "cannot identify the sample-count leaf encoder",
        ));
    };

    let mut counts = vec![f64::NAN; nodes.len()];
    for (&key, &value) in counts_encoder.keys.iter().zip(&counts_encoder.values) {
        let id = usize::try_from(key)
            .ok()
            .filter(|&k| k < nodes.len())
            .ok_or(ParseError::Inconsistent(
                "leaf encoder key outside the tree",
            ))?;
        if !matches!(nodes[id].kind, NodeKind::Leaf) {
            return Err(ParseError::Inconsistent("leaf encoder key is not a leaf"));
        }
        if value < 1.0 || value.fract() != 0.0 {
            return Err(ParseError::Inconsistent(
                "sample count is not a positive integer",
            ));
        }
        counts[id] = f64::from(value);
    }
    for (i, node) in nodes.iter().enumerate() {
        if matches!(node.kind, NodeKind::Leaf) && counts[i].is_nan() {
            return Err(ParseError::Inconsistent("leaf without a sample count"));
        }
    }
    Ok(Some(counts))
}

/// Fills every node's expectation (module docs): a leaf is worth `leaf_value[i]` and weighs
/// `leaf_weight[i]`; an internal node is the weight-averaged expectation of its children.
fn compute_expectations(
    nodes: &mut [TreeNode],
    parent_first: &[usize],
    leaf_value: &[f64],
    leaf_weight: &[f64],
) {
    let mut weight = vec![0.0f64; nodes.len()];
    for &i in parent_first.iter().rev() {
        // Children were pushed after their parent, so the reverse order sees
        // children before parents.
        match nodes[i].kind {
            NodeKind::Leaf => {
                weight[i] = leaf_weight[i];
                nodes[i].expected = leaf_value[i];
            }
            NodeKind::Branch {
                true_child,
                false_child,
                ..
            } => {
                let (t, f) = (true_child as usize, false_child as usize);
                weight[i] = weight[t] + weight[f];
                nodes[i].expected =
                    (weight[t] * nodes[t].expected + weight[f] * nodes[f].expected) / weight[i];
            }
        }
    }
}
