//! Pins every redaction entry point byte for byte over a broad corpus, so a refactor of the
//! credential knowledge cannot silently leak a secret or hide a command a rule reads.
//!
//! Each line of `fixtures/characterization.jsonl` holds an input (`image`, `line`, and an
//! `argv` when the whitespace split of `line` is not the argument vector wanted) and the
//! output of each entry point. An output that is absent is the input itself, borrowed: a
//! `Cow::Owned` result is always written out, even when equal, so a change of ownership
//! shows too. The inputs are the crate's own test literals plus a generated cross product of
//! tools, credential flags, value forms, wrappers, headers, URLs, form bodies and odd input.
//!
//! A deliberate behaviour change regenerates the outputs with
//! `REDACT_CHARACTERIZATION_BLESS=1 cargo test -p redact --test characterization`; the diff
//! of the fixture is then the review of that change.

use std::{borrow::Cow, fmt::Write as _, fs, path::PathBuf};

use redact::{
    CommandDialect, redact_argv, redact_command_line, redact_command_text, redact_url_secrets,
};
use serde_json::{Map, Value};

const BLESS_VARIABLE: &str = "REDACT_CHARACTERIZATION_BLESS";

/// How many mismatches a failure prints in full; the rest are counted.
const SHOWN_MISMATCHES: usize = 20;

fn corpus_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/characterization.jsonl")
}

struct Case {
    image: String,
    line: String,
    argv: Option<Vec<String>>,
}

impl Case {
    fn from_json(record: &Map<String, Value>) -> Self {
        let text = |key: &str| {
            record[key]
                .as_str()
                .unwrap_or_else(|| panic!("`{key}` is not a string in {record:?}"))
                .to_owned()
        };
        let argv = record.get("argv").map(|argv| {
            argv.as_array()
                .unwrap_or_else(|| panic!("`argv` is not an array in {record:?}"))
                .iter()
                .map(|arg| arg.as_str().expect("argv element is a string").to_owned())
                .collect()
        });
        Self {
            image: text("image"),
            line: text("line"),
            argv,
        }
    }

    fn input_argv(&self) -> Vec<String> {
        self.argv
            .clone()
            .unwrap_or_else(|| self.line.split_whitespace().map(str::to_owned).collect())
    }

    /// The record of this case's input and of what every entry point makes of it now.
    fn observed(&self) -> Map<String, Value> {
        let mut record = Map::new();
        record.insert("image".into(), self.image.clone().into());
        record.insert("line".into(), self.line.clone().into());
        if let Some(argv) = &self.argv {
            record.insert("argv".into(), argv.clone().into());
        }
        insert_owned(
            &mut record,
            "command_line",
            redact_command_line(&self.image, &self.line),
        );
        let input_argv = self.input_argv();
        let mut argv = input_argv.clone();
        redact_argv(&self.image, &mut argv);
        if argv != input_argv {
            record.insert("redacted_argv".into(), argv.into());
        }
        for (key, dialect) in [
            ("posix", CommandDialect::Posix),
            ("powershell", CommandDialect::PowerShell),
            ("opaque", CommandDialect::Opaque),
        ] {
            insert_owned(&mut record, key, redact_command_text(&self.line, dialect));
        }
        let url = redact_url_secrets(&self.line);
        if url != self.line {
            record.insert("url".into(), url.into());
        }
        record
    }
}

fn insert_owned(record: &mut Map<String, Value>, key: &str, output: Cow<'_, str>) {
    if let Cow::Owned(output) = output {
        record.insert(key.into(), output.into());
    }
}

fn recorded_corpus() -> Vec<Map<String, Value>> {
    let text = fs::read_to_string(corpus_path()).expect("the characterization corpus is readable");
    text.lines()
        .map(|line| match serde_json::from_str(line) {
            Ok(Value::Object(record)) => record,
            other => panic!("corpus line is not a JSON object: {line} ({other:?})"),
        })
        .collect()
}

fn bless(observed: &[Map<String, Value>]) {
    let mut text = String::new();
    for record in observed {
        let line = serde_json::to_string(record).expect("a JSON map serializes");
        writeln!(text, "{line}").expect("writing to a String cannot fail");
    }
    fs::write(corpus_path(), text).expect("the characterization corpus is writable");
}

#[test]
fn every_entry_point_redacts_the_corpus_exactly_as_recorded() {
    let recorded = recorded_corpus();
    let observed: Vec<_> = recorded
        .iter()
        .map(|record| Case::from_json(record).observed())
        .collect();
    if std::env::var_os(BLESS_VARIABLE).is_some() {
        bless(&observed);
        return;
    }
    let mismatches: Vec<_> = recorded
        .iter()
        .zip(&observed)
        .filter(|(recorded, observed)| recorded != observed)
        .collect();
    let mut report = String::new();
    for (recorded, observed) in mismatches.iter().take(SHOWN_MISMATCHES) {
        writeln!(report, "recorded {recorded:?}\nobserved {observed:?}\n")
            .expect("writing to a String cannot fail");
    }
    assert!(
        mismatches.is_empty(),
        "{} of {} corpus cases changed:\n{report}",
        mismatches.len(),
        recorded.len()
    );
}
