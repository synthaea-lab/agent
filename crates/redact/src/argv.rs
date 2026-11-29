//! Redacting a command line held as an argument vector.

use super::{
    REDACTED,
    cmdline::redact_command_line,
    form::redact_form_data,
    headers::header_secret_value,
    net::{NetMode, net_password_argv_index, net_subcommand_argv},
    options::{
        CredentialOption, credential_option, effective_tool, secret_offset_in_value,
        should_redact_next,
    },
    tokens::{image_name, token_ranges},
    url::{redact_url_secrets, url_range},
    wrappers::{CmdSwitch, MAX_WRAPPER_DEPTH, wrapped_command_index},
};

/// Redacts recognized secrets in argv in place while retaining its number and order
/// of arguments.
pub fn redact_argv(image: &str, argv: &mut [String]) {
    redact_nested_argv(image, argv, 0);
}

/// Shells whose one command-string argument (`bash -c "curl -u a:b h"`) is a command line
/// of its own, read as one string.
const COMMAND_STRING_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "powershell",
    "pwsh",
    "cmd",
    "cmd.exe",
];

fn redact_nested_argv(image: &str, argv: &mut [String], wrapper_depth: u8) {
    if wrapper_depth < MAX_WRAPPER_DEPTH
        && let Some(target) = wrapped_argument(argv)
    {
        redact_wrapped_argv(argv, target, wrapper_depth);
        return;
    }
    redact_arguments(&image_name(image), argv);
}

/// The index of the argument holding the command `argv`'s wrapper runs.
fn wrapped_argument(argv: &[String]) -> Option<usize> {
    let wrapper = image_name(argv.first()?);
    let words: Vec<&str> = argv.iter().map(String::as_str).collect();
    wrapped_command_index(&wrapper, &words, CmdSwitch::Optional)
}

fn redact_wrapped_argv(argv: &mut [String], target: usize, wrapper_depth: u8) {
    let wrapper = image_name(&argv[0]);
    let is_command_string = COMMAND_STRING_SHELLS.contains(&wrapper.as_str())
        && target + 1 == argv.len()
        && argv[target].contains(char::is_whitespace);
    if is_command_string {
        argv[target] = redact_command_string(&argv[target]);
    } else {
        let image = argv[target].clone();
        redact_nested_argv(&image, &mut argv[target..], wrapper_depth + 1);
    }
}

fn redact_command_string(command: &str) -> String {
    let image = token_ranges(command, false)
        .first()
        .map_or("", |&(s, e)| &command[s..e]);
    redact_command_line(image, command).into_owned()
}

/// Redacts `argv`'s arguments as `tool` reads them. An argument taken as a flag's value is
/// that value only: nothing else is read in it.
fn redact_arguments(tool: &str, argv: &mut [String]) {
    let tool = effective_tool(tool, argv.get(1).map(String::as_str));
    let net_mode = net_subcommand_argv(tool, argv);
    let mut scan = ArgvScan {
        tool,
        argv,
        net_mode,
    };
    let mut index = 0;
    while index < scan.argv.len() {
        let option = credential_option(tool, &scan.argv[index]);
        let takes_next = scan.takes_next_argument(index, &option);
        scan.redact_argument(index, &option);
        if takes_next {
            scan.redact_flag_value(index, index + 1);
            index += 1;
        }
        index += 1;
    }
}

/// One argument vector being redacted argument by argument.
struct ArgvScan<'a> {
    tool: &'a str,
    argv: &'a mut [String],
    net_mode: Option<NetMode>,
}

impl ArgvScan<'_> {
    fn takes_next_argument(&self, index: usize, option: &CredentialOption) -> bool {
        *option == CredentialOption::ValueInNextToken
            && index + 1 < self.argv.len()
            && should_redact_next(self.tool, &self.argv[index], &self.argv[index + 1])
    }

    fn redact_flag_value(&mut self, flag: usize, value: usize) {
        let offset = secret_offset_in_value(self.tool, &self.argv[flag], &self.argv[value]);
        self.argv[value].replace_range(offset.., REDACTED);
    }

    /// The edits read in the argument as it was given, applied to it as it becomes.
    fn redact_argument(&mut self, index: usize, option: &CredentialOption) {
        let given = self.argv[index].clone();
        if let CredentialOption::ValueAt(value) = option {
            self.argv[index].replace_range(value.clone(), REDACTED);
        }
        self.redact_curl_form(index, &given);
        self.redact_flag_header(index, &given);
        // Header-shaped argv elements can arrive through options other than
        // curl's `-H`/`--header` (for example `--proxy-header`), or as ordinary
        // arguments to tools such as httpie. Match the command-line path's
        // generic header scan so these values cannot bypass redaction.
        redact_header_value_from(&mut self.argv[index], 0);
        redact_url_argument(&mut self.argv[index]);
        self.redact_net_password(index);
    }

    fn redact_curl_form(&mut self, index: usize, given: &str) {
        if self.tool != "curl" {
            return;
        }
        if given == "-d" || given.starts_with("--data") {
            match given.find('=') {
                Some(equal) => self.redact_form_from(index, equal + 1, given),
                // Bare `-d`/`--data`/`--data-raw`/`--data-binary`/`--data-urlencode`:
                // the value is the next argv element, not attached with `=`.
                None => self.redact_next_form_argument(index),
            }
            return;
        }
        if given.starts_with("-d") && given.len() > 2 {
            self.redact_form_from(index, 2, given);
        }
    }

    /// Redacts the form body from byte `body_start` of the argument as it now stands, not as it
    /// was given: an earlier step may already have redacted the value (a secret-named option
    /// such as `--data-password=x`), and the body as given would write the secret back.
    fn redact_form_from(&mut self, index: usize, body_start: usize, given: &str) {
        let current = self.argv[index]
            .get(body_start..)
            .unwrap_or(&given[body_start..])
            .to_owned();
        let body = redact_form_data(&current);
        self.argv[index].replace_range(body_start.., &body);
    }

    fn redact_next_form_argument(&mut self, index: usize) {
        if let Some(next) = self.argv.get_mut(index + 1) {
            *next = redact_form_data(next);
        }
    }

    /// `-H 'Authorization: Bearer x'`, `-HAuthorization:…`, `--header=…`.
    fn redact_flag_header(&mut self, index: usize, given: &str) {
        if let Some(prefix) = attached_header_prefix(given) {
            redact_header_value_from(&mut self.argv[index], prefix);
            return;
        }
        if matches!(given, "-H" | "--header")
            && let Some(header) = self.argv.get_mut(index + 1)
        {
            redact_header_value_from(header, 0);
        }
    }

    fn redact_net_password(&mut self, index: usize) {
        let is_password = self
            .net_mode
            .and_then(|mode| net_password_argv_index(mode, self.argv))
            .is_some_and(|password| password == index);
        let argument = &self.argv[index];
        if is_password && !argument.starts_with('/') && argument != "*" {
            self.argv[index] = REDACTED.to_owned();
            self.net_mode = Some(NetMode::Done);
        }
    }
}

/// Where the header starts in a header flag with the header attached to it.
fn attached_header_prefix(argument: &str) -> Option<usize> {
    argument
        .strip_prefix("--header=")
        .or_else(|| {
            argument
                .strip_prefix("-H")
                .filter(|header| !header.is_empty())
        })
        .map(|header| argument.len() - header.len())
}

/// Replaces the secret of the header that starts at byte `prefix` of `argument`.
fn redact_header_value_from(argument: &mut String, prefix: usize) {
    if let Some((start, end)) = header_secret_value(&argument[prefix..], 0) {
        argument.replace_range(prefix + start..prefix + end, REDACTED);
    }
}

fn redact_url_argument(argument: &mut String) {
    if !argument.contains("://") {
        return;
    }
    let Some((start, end)) = url_range(argument, 0) else {
        return;
    };
    let redacted = redact_url_secrets(&argument[start..end]);
    if redacted != argument[start..end] {
        argument.replace_range(start..end, &redacted);
    }
}
