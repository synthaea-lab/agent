//! The MOF text of a WMI-Activity EID 5861 record's `PossibleCause`: the bound event filter's
//! instance, then, after a `Perm. Consumer:` line, the consumer's, each as
//!
//! ```text
//! instance of CommandLineEventConsumer
//! {
//!     CommandLineTemplate = "C:\\Users\\Public\\update.exe";
//!     Name = "Updater";
//! };
//! ```
//!
//! Every string in it is a property the binding's creator chose, so it is read defensively: a
//! property that is absent or not a well-formed string reads as `None`, never a panic. WMI
//! escapes a string's quotes, backslashes and line breaks, so a line can only start a property
//! or the consumer part where WMI started one: no string value can forge either.

/// The line that ends the filter's instance and starts the consumer's.
const CONSUMER_MARKER: &str = "Perm. Consumer:";

/// A binding's `PossibleCause`, split into the filter's and the consumer's instances.
pub(crate) struct BindingInstances<'text> {
    pub(crate) filter: &'text str,
    pub(crate) consumer: &'text str,
}

impl<'text> BindingInstances<'text> {
    /// The two instances; the consumer's is empty when the text has no consumer part.
    pub(crate) fn split(possible_cause: &'text str) -> Self {
        let mut offset = 0;
        for line in possible_cause.split_inclusive('\n') {
            if line.trim_end() == CONSUMER_MARKER {
                return Self {
                    filter: &possible_cause[..offset],
                    consumer: &possible_cause[offset + line.len()..],
                };
            }
            offset += line.len();
        }
        Self {
            filter: possible_cause,
            consumer: "",
        }
    }
}

/// The string value of property `name` in `instance`, unescaped; `None` when the instance
/// does not set it to a well-formed string.
pub(crate) fn string_property(instance: &str, name: &str) -> Option<String> {
    instance.lines().find_map(|line| {
        let value = line
            .trim_start()
            .strip_prefix(name)?
            .strip_prefix(" = \"")?;
        unescape_string(value)
    })
}

/// A `Class="Key"` object path's class and key, the key unescaped; `None` when it is not one.
pub(crate) fn object_path(path: &str) -> Option<(String, String)> {
    let (class, key) = path.split_once('=')?;
    let key = unescape_string(key.strip_prefix('"')?)?;
    (!class.is_empty()).then(|| (class.to_string(), key))
}

/// The string that starts `text` (just after its opening quote), up to its closing quote.
fn unescape_string(text: &str) -> Option<String> {
    let mut value = String::new();
    let mut characters = text.chars();
    while let Some(character) = characters.next() {
        match character {
            '"' => return Some(value),
            '\\' => value.push(match characters.next()? {
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                escaped => escaped,
            }),
            _ => value.push(character),
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A binding's `PossibleCause` as the Windows 11 lab logged it (2026-12-11), the
    /// `CreatorSID` arrays shortened.
    const LOGGED: &str = "Binding EventFilter: \n\
        instance of __EventFilter\n\
        {\n\
        \tCreatorSID = {1, 5, 0, 0};\n\
        \tEventNamespace = \"root\\\\cimv2\";\n\
        \tName = \"SynthaeaScenario\";\n\
        \tQuery = \"SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA 'Win32_LocalTime' AND TargetInstance.Year = 1999\";\n\
        \tQueryLanguage = \"WQL\";\n\
        };\n\
        Perm. Consumer: \n\
        instance of CommandLineEventConsumer\n\
        {\n\
        \tCommandLineTemplate = \"C:\\\\synthaea-scenario-absent\\\\payload.exe\";\n\
        \tCreatorSID = {1, 5, 0, 0};\n\
        \tName = \"SynthaeaScenario\";\n\
        };\n";

    #[test]
    fn the_logged_text_splits_into_the_filter_and_the_consumer() {
        let instances = BindingInstances::split(LOGGED);
        assert!(instances.filter.contains("instance of __EventFilter"));
        assert!(!instances.filter.contains("CommandLineEventConsumer"));
        assert!(
            instances
                .consumer
                .contains("instance of CommandLineEventConsumer")
        );
    }

    #[test]
    fn a_string_property_is_read_unescaped_from_its_own_instance() {
        let instances = BindingInstances::split(LOGGED);
        assert_eq!(
            string_property(instances.filter, "Query").as_deref(),
            Some(
                "SELECT * FROM __InstanceModificationEvent WITHIN 3600 WHERE TargetInstance ISA \
                 'Win32_LocalTime' AND TargetInstance.Year = 1999"
            )
        );
        assert_eq!(
            string_property(instances.consumer, "CommandLineTemplate").as_deref(),
            Some(r"C:\synthaea-scenario-absent\payload.exe")
        );
        assert_eq!(string_property(instances.consumer, "Query"), None);
    }

    #[test]
    fn a_property_name_inside_a_string_value_is_not_a_property() {
        let instance = "\tName = \"x\\n\\tCommandLineTemplate = \\\"forged\\\";\";\n";
        assert_eq!(string_property(instance, "CommandLineTemplate"), None);
        assert_eq!(
            string_property(instance, "Name").as_deref(),
            Some("x\n\tCommandLineTemplate = \"forged\";")
        );
    }

    #[test]
    fn the_consumer_marker_inside_a_string_value_does_not_split() {
        let text = "\tQuery = \"a\\nPerm. Consumer:\\n\";\n";
        let instances = BindingInstances::split(text);
        assert_eq!(instances.filter, text);
        assert_eq!(instances.consumer, "");
    }

    #[test]
    fn an_unterminated_or_non_string_property_reads_as_none() {
        assert_eq!(string_property("\tQuery = \"open", "Query"), None);
        assert_eq!(string_property("\tQuery = \"ends in \\", "Query"), None);
        assert_eq!(
            string_property("\tCreatorSID = {1, 5};", "CreatorSID"),
            None
        );
    }

    #[test]
    fn an_object_path_reads_its_class_and_unescaped_key() {
        assert_eq!(
            object_path("CommandLineEventConsumer=\"SynthaeaScenario\""),
            Some(("CommandLineEventConsumer".into(), "SynthaeaScenario".into()))
        );
        assert_eq!(
            object_path("ActiveScriptEventConsumer=\"a \\\"b\\\"\""),
            Some(("ActiveScriptEventConsumer".into(), "a \"b\"".into()))
        );
        assert_eq!(object_path("CommandLineEventConsumer"), None);
        assert_eq!(object_path("=\"x\""), None);
        assert_eq!(object_path("X=unquoted"), None);
    }
}
