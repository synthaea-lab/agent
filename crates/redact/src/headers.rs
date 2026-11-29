//! Secrets in HTTP headers given on a command line.

use super::{
    options::push_value_edit,
    secrets::is_secret_key,
    tokens::{token_ranges, trim_quotes},
};

/// The byte range, offset by `offset`, of the secret in `token` when it is a header whose
/// name marks its value secret. An `Authorization` value keeps its scheme.
pub(super) fn header_secret_value(token: &str, offset: usize) -> Option<(usize, usize)> {
    let (base, end) = trim_quotes(token, 0, token.len());
    let header = &token[base..end];
    let secret = SecretHeader::parse(header)?;
    let value_start = if secret.is_authorization() {
        secret.value_start + credentials_start(secret.value)?
    } else {
        secret.value_start
    };
    (value_start < header.len())
        .then_some((offset + base + value_start, offset + base + header.len()))
}

pub(super) fn is_authorization_scheme(value: &str) -> bool {
    ["basic", "bearer", "digest", "negotiate", "ntlm"]
        .iter()
        .any(|scheme| value.eq_ignore_ascii_case(scheme))
}

/// A header whose name marks its value secret.
struct SecretHeader<'a> {
    /// The name, unquoted and lowercase.
    name: String,
    /// What follows the colon and the whitespace after it.
    value: &'a str,
    /// Where `value` starts in the header.
    value_start: usize,
}

impl<'a> SecretHeader<'a> {
    fn parse(header: &'a str) -> Option<Self> {
        let colon = header.find(':')?;
        let name = header[..colon]
            .trim_matches(['\'', '"', ' '])
            .to_ascii_lowercase();
        if !is_secret_header_name(&name) {
            return None;
        }
        let after_colon = &header[colon + 1..];
        let value = after_colon.trim_start();
        Some(Self {
            name,
            value,
            value_start: header.len() - value.len(),
        })
    }

    fn is_authorization(&self) -> bool {
        self.name.ends_with("authorization")
    }
}

fn is_secret_header_name(name: &str) -> bool {
    matches!(name, "authorization" | "proxy-authorization" | "cookie")
        || is_secret_key(&name.replace('-', "_"))
}

/// Where the credentials start in an `Authorization` value: after its scheme and the
/// whitespace that follows it. A value that is a scheme alone holds no credentials.
fn credentials_start(value: &str) -> Option<usize> {
    if is_authorization_scheme(value) {
        return None;
    }
    let Some((scheme_end, whitespace)) = value.char_indices().find(|(_, ch)| ch.is_whitespace())
    else {
        return Some(0);
    };
    let after_scheme = &value[scheme_end + whitespace.len_utf8()..];
    Some(value.len() - after_scheme.trim_start().len())
}

/// Adds the secret of every header on the line, including one whose value is in a later
/// token (`-H "Authorization: Bearer" abc`, `-H Authorization: Bearer abc`).
pub(super) fn add_header_edits(input: &str, windows: bool, edits: &mut Vec<(usize, usize)>) {
    let tokens = token_ranges(input, windows);
    for index in 0..tokens.len() {
        let Some((header, header_offset)) = header_at(input, &tokens, index) else {
            continue;
        };
        if let Some((value_start, value_end)) = header_secret_value(header, header_offset) {
            push_value_edit(input, value_start, value_end, edits);
        }
        let later_secret = secret_token_after(input, &tokens, index, header);
        if let Some(&(secret_start, secret_end)) = later_secret.and_then(|i| tokens.get(i)) {
            push_value_edit(input, secret_start, secret_end, edits);
        }
    }
}

/// The header the token at `index` holds or introduces (`-H`, `--header` before it), and
/// where that header starts in `input`.
fn header_at<'a>(
    input: &'a str,
    tokens: &[(usize, usize)],
    index: usize,
) -> Option<(&'a str, usize)> {
    let (start, end) = tokens[index];
    let (base, unquoted_end) = trim_quotes(input, start, end);
    let unquoted = &input[base..unquoted_end];
    if let Some(header) = unquoted
        .strip_prefix("--header=")
        .or_else(|| unquoted.strip_prefix("-H"))
    {
        return Some((header, unquoted_end - header.len()));
    }
    if unquoted.eq_ignore_ascii_case("-H") || unquoted.eq_ignore_ascii_case("--header") {
        let &(next_start, next_end) = tokens.get(index + 1)?;
        return Some((&input[next_start..next_end], next_start));
    }
    Some((unquoted, base))
}

/// The index of the token after `index` that holds the secret of `header`, when the
/// header's own token ends before its value does.
fn secret_token_after(
    input: &str,
    tokens: &[(usize, usize)],
    index: usize,
    header: &str,
) -> Option<usize> {
    let secret = SecretHeader::parse(header)?;
    let next = index + 1;
    match (secret.is_authorization(), secret.value.is_empty()) {
        (true, true) => credentials_token_from(input, tokens, next),
        (true, false) => is_authorization_scheme(secret.value).then_some(next),
        (false, true) => Some(next),
        (false, false) => None,
    }
}

/// The token holding an `Authorization` header's credentials when its value starts at
/// token `next` (normally the scheme): the token after it when there is one, else `next`
/// itself unless it is a scheme alone.
fn credentials_token_from(input: &str, tokens: &[(usize, usize)], next: usize) -> Option<usize> {
    let &(start, end) = tokens.get(next)?;
    let after = next + 1;
    if after < tokens.len() {
        return Some(after);
    }
    (!is_authorization_scheme(&input[start..end])).then_some(next)
}
