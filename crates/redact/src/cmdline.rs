//! Redacting a command line held as one string.

use std::borrow::Cow;

use super::{
    REDACTED,
    form::add_form_edits,
    headers::{add_header_edits, header_secret_value},
    net::{NetMode, net_password_index, net_subcommand},
    options::{
        CredentialOption, credential_option, effective_tool, push_value_edit,
        secret_offset_in_value, should_redact_next,
    },
    tokens::{image_name, token_ranges, trim_quotes, uses_windows_quotes},
    url::{redact_url_secrets, redacted_keeping_quotes, url_range},
    wrappers::{CmdSwitch, MAX_WRAPPER_DEPTH, wrapped_command_index},
};

/// Redacts well-known command-line credential forms without reformatting the line.
/// Detection must consume the original event; call this only on copies at output
/// boundaries. Unsupported positional/encoded forms are documented there.
#[must_use]
pub fn redact_command_line<'a>(image: &str, cmdline: &'a str) -> Cow<'a, str> {
    redact_nested(image, cmdline, Nesting::default(), redacted_keeping_quotes)
}

/// [`redact_command_line`] with the function that writes a redacted value: free command
/// text (`text`) also keeps escape characters, whose dialect a command line does not have.
pub(super) fn redact_command_line_with<'a>(
    image: &str,
    cmdline: &'a str,
    redacted: fn(&str) -> String,
) -> Cow<'a, str> {
    redact_nested(image, cmdline, Nesting::default(), redacted)
}

/// How deep a command line sits inside the wrappers and shells that run it.
#[derive(Clone, Copy, Default)]
struct Nesting {
    shells: u8,
    wrappers: u8,
}

impl Nesting {
    fn inside(self, is_shell: bool) -> Self {
        Self {
            shells: self.shells + u8::from(is_shell),
            wrappers: self.wrappers + 1,
        }
    }
}

/// Shells whose command string is read as a command line. Only one such layer is parsed:
/// a shell string inside a shell string is a command language of its own, left opaque.
const PARSED_SHELLS: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "powershell",
    "pwsh",
    "powershell.exe",
    "pwsh.exe",
];

fn redact_nested<'a>(
    image: &str,
    cmdline: &'a str,
    nesting: Nesting,
    redacted: fn(&str) -> String,
) -> Cow<'a, str> {
    let windows = uses_windows_quotes(image);
    let tokens = token_ranges(cmdline, windows);
    if let Some(safe) = redact_wrapped_command(cmdline, &tokens, nesting, redacted) {
        return Cow::Owned(safe);
    }
    let mut edits = credential_edits(&image_name(image), cmdline, &tokens);
    add_header_edits(cmdline, windows, &mut edits);
    apply_edits(cmdline, edits, redacted)
}

/// `line` with the command its wrapper runs redacted, when that changes anything.
fn redact_wrapped_command(
    line: &str,
    tokens: &[(usize, usize)],
    nesting: Nesting,
    redacted: fn(&str) -> String,
) -> Option<String> {
    if nesting.wrappers >= MAX_WRAPPER_DEPTH {
        return None;
    }
    let wrapper = wrapper_word(line, tokens)?;
    let (start, end) = wrapped_command_range(line, tokens, &wrapper)?;
    let is_shell = PARSED_SHELLS.contains(&wrapper.as_str());
    if is_shell && nesting.shells >= 1 {
        return None;
    }
    let (inner_start, inner_end) = trim_quotes(line, start, end);
    let inner = &line[inner_start..inner_end];
    let inner_image = token_ranges(inner, false)
        .first()
        .map_or("", |&(s, e)| &inner[s..e]);
    let safe = redact_nested(inner_image, inner, nesting.inside(is_shell), redacted);
    (safe != inner).then(|| [&line[..inner_start], &safe, &line[inner_end..]].concat())
}

/// The first word of `line`, unquoted and lowercase: the program that may wrap the rest.
fn wrapper_word(line: &str, tokens: &[(usize, usize)]) -> Option<String> {
    let &(start, end) = tokens.first()?;
    Some(
        line[start..end]
            .trim_matches(['"', '\''])
            .to_ascii_lowercase(),
    )
}

/// The byte range of the command `wrapper` runs in `line`.
fn wrapped_command_range(
    line: &str,
    tokens: &[(usize, usize)],
    wrapper: &str,
) -> Option<(usize, usize)> {
    let words: Vec<&str> = tokens.iter().map(|&(s, e)| &line[s..e]).collect();
    let index = wrapped_command_index(wrapper, &words, CmdSwitch::Required)?;
    let (start, end) = tokens[index];
    // A quoted wrapped command (`cmd /c "net user bob S3cret /add" && echo
    // done`) is already one token with its own matching closing quote;
    // spanning to the end of the line would swallow `&& echo done` too and
    // leave `trim_quotes` looking for a closing quote at the very end of the
    // line, which isn't there, so nothing downstream gets redacted (#843
    // review). Only an unquoted wrapped command, where the rest of the line
    // really is the command, needs the wider span.
    if matches!(line.as_bytes()[start], b'"' | b'\'') {
        Some((start, end))
    } else {
        Some((start, line.len()))
    }
}

/// The byte ranges of the secrets in `line`'s tokens when `tool` reads them. A token taken
/// as a flag's value is that value only: nothing else is read in it.
fn credential_edits(tool: &str, line: &str, tokens: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let tool = effective_tool(tool, tokens.get(1).map(|&(s, e)| &line[s..e]));
    let mut scan = TokenScan {
        line,
        tokens,
        tool,
        net_mode: net_subcommand(tool, tokens, line),
        edits: Vec::new(),
    };
    let mut indices = 0..tokens.len();
    while let Some(index) = indices.next() {
        let option = credential_option(tool, scan.token(index));
        scan.add_token_edits(index, &option);
        if scan.takes_next_token(index, &option)
            && let Some(value) = indices.next()
        {
            scan.add_flag_value_edit(index, value);
        }
    }
    scan.edits
}

/// The edits found so far in one command line, read token by token.
struct TokenScan<'a> {
    line: &'a str,
    tokens: &'a [(usize, usize)],
    tool: &'a str,
    net_mode: Option<NetMode>,
    edits: Vec<(usize, usize)>,
}

impl TokenScan<'_> {
    fn token(&self, index: usize) -> &str {
        let (start, end) = self.tokens[index];
        &self.line[start..end]
    }

    fn takes_next_token(&self, index: usize, option: &CredentialOption) -> bool {
        *option == CredentialOption::ValueInNextToken
            && index + 1 < self.tokens.len()
            && should_redact_next(self.tool, self.token(index), self.token(index + 1))
    }

    fn add_flag_value_edit(&mut self, flag: usize, value: usize) {
        let (start, end) = self.tokens[value];
        let offset = secret_offset_in_value(self.tool, self.token(flag), self.token(value));
        push_value_edit(self.line, start + offset, end, &mut self.edits);
    }

    fn add_token_edits(&mut self, index: usize, option: &CredentialOption) {
        if let CredentialOption::ValueAt(value) = option {
            let start = self.tokens[index].0;
            push_value_edit(
                self.line,
                start + value.start,
                start + value.end,
                &mut self.edits,
            );
        }
        self.add_curl_form_edits(index);
        self.add_header_edit(index);
        self.add_url_edit(index);
        self.add_net_password_edit(index);
    }

    fn add_curl_form_edits(&mut self, index: usize) {
        if self.tool != "curl" {
            return;
        }
        let (start, end) = self.tokens[index];
        let next = self.tokens.get(index + 1).copied();
        if let Some((body_start, body_end)) = curl_form_body(self.token(index), start, end, next) {
            add_form_edits(self.line, body_start, body_end, &mut self.edits);
        }
    }

    fn add_header_edit(&mut self, index: usize) {
        if let Some((start, end)) = header_secret_value(self.token(index), self.tokens[index].0) {
            push_value_edit(self.line, start, end, &mut self.edits);
        }
    }

    /// Records the whole URL: [`apply_edits`] hands it to the URL scrubber.
    fn add_url_edit(&mut self, index: usize) {
        let token = self.token(index);
        if !token.contains("://") {
            return;
        }
        let Some((start, end)) = url_range(token, self.tokens[index].0) else {
            return;
        };
        let url = &self.line[start..end];
        if redact_url_secrets(url) != url {
            self.edits.push((start, end));
        }
    }

    fn add_net_password_edit(&mut self, index: usize) {
        let Some(mode) = self.net_mode else {
            return;
        };
        let Some(password) = net_password_index(mode, index, self.tokens, self.line) else {
            return;
        };
        let (start, end) = self.tokens[password];
        push_value_edit(self.line, start, end, &mut self.edits);
        self.net_mode = Some(NetMode::Done);
    }
}

/// Where the form body of a `curl` data flag is: attached (`-dtoken=x`, `--data=token=x`)
/// or the next token (`-d token=x`, `--data-raw token=x`).
fn curl_form_body(
    token: &str,
    start: usize,
    end: usize,
    next: Option<(usize, usize)>,
) -> Option<(usize, usize)> {
    if token == "-d" {
        return next;
    }
    if token.starts_with("--data") {
        return token
            .find('=')
            .map_or(next, |equal| Some((start + equal + 1, end)));
    }
    (token.starts_with("-d") && token.len() > 2).then_some((start + 2, end))
}

/// `line` with every edit replaced: a URL by the URL scrubber, any other value by
/// `redacted`, which keeps the quote characters around it.
fn apply_edits<'a>(
    line: &'a str,
    mut edits: Vec<(usize, usize)>,
    redacted: fn(&str) -> String,
) -> Cow<'a, str> {
    edits.sort_unstable();
    edits.dedup();
    let mut out = String::with_capacity(line.len().saturating_add(edits.len() * REDACTED.len()));
    let mut cursor = 0;
    for (start, end) in edits {
        if start < cursor || start >= end || end > line.len() {
            continue;
        }
        out.push_str(&line[cursor..start]);
        let original = &line[start..end];
        if original.contains("://") {
            out.push_str(&redact_url_secrets(original));
        } else {
            out.push_str(&redacted(original));
        }
        cursor = end;
    }
    if cursor == 0 {
        return Cow::Borrowed(line);
    }
    out.push_str(&line[cursor..]);
    Cow::Owned(out)
}
