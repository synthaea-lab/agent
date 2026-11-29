//! Command-line options that take a credential, per tool.

use std::ops::Range;

use super::{REDACTED, secrets::is_secret_key, tokens::trim_quotes};

pub(super) fn push_value_edit(
    input: &str,
    start: usize,
    end: usize,
    edits: &mut Vec<(usize, usize)>,
) {
    let (start, end) = trim_quotes(input, start, end);
    if start < end && &input[start..end] != REDACTED {
        edits.push((start, end));
    }
}

/// What one command-line token says about a credential.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum CredentialOption {
    /// The token is not an option that carries a credential.
    NotACredential,
    /// The token is an option whose credential is the next token (`-p S3cret`).
    ValueInNextToken,
    /// The credential is attached to the option, at this byte range of the token
    /// (`-pS3cret`, `--password=S3cret`).
    ValueAt(Range<usize>),
}

/// The `MySQL` clients, whose `--password` without a value prompts for the password: the
/// next token is then the database name, not a secret.
const MYSQL_CLIENTS: &[&str] = &["mysql", "mariadb", "mysqldump", "mysqladmin", "mysqlimport"];

const LDAP_CLIENTS: &[&str] = &["ldapsearch", "ldapmodify", "ldapadd"];

/// Tools whose `-p` holds the password when a value is attached to it (`-pS3cret`).
const ATTACHED_PASSWORD_TOOLS: &[&str] = &[
    "mysql",
    "mariadb",
    "mysqldump",
    "mysqladmin",
    "mysqlimport",
    "psexec",
    "psexec64",
    "sshpass",
    "7z",
];

/// How a token is compared with a [`ToolFlag`]'s flags.
#[derive(Clone, Copy)]
enum Spelling {
    /// As written: `zip -P` is the password, `zip -p` stores paths.
    Exact,
    /// Compared in lowercase, as Windows tools read their switches.
    AnyCase,
}

/// Where a [`ToolFlag`]'s credential is.
#[derive(Clone, Copy)]
enum FlagValue {
    /// The token is the flag and the credential is the next token.
    NextToken,
    /// The credential follows the flag in the same token, possibly empty (`/pass:`).
    Attached,
    /// The credential follows the flag in the same token, and something must follow:
    /// the bare flag means something else (`sqlcmd -P` alone takes the next token).
    AttachedNonEmpty,
}

/// One tool-specific credential flag.
struct ToolFlag {
    tools: &'static [&'static str],
    flags: &'static [&'static str],
    spelling: Spelling,
    value: FlagValue,
}

/// The per-tool credential flags, read in order: the first that matches decides. Long
/// secret-named options (`--password=`) are read before this table for every tool.
const TOOL_FLAGS: &[ToolFlag] = &[
    ToolFlag {
        tools: &["cmdkey"],
        flags: &["/pass:"],
        spelling: Spelling::AnyCase,
        value: FlagValue::Attached,
    },
    ToolFlag {
        tools: &["openssl"],
        flags: &["-pass", "-passin", "-passout"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["smbclient"],
        flags: &["-u"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["curl"],
        flags: &["--proxy-user", "-u"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["curl"],
        flags: &["--proxy-user="],
        spelling: Spelling::AnyCase,
        value: FlagValue::Attached,
    },
    ToolFlag {
        tools: &["psexec", "psexec64", "sshpass", "docker-login"],
        flags: &["-p"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["redis-cli"],
        flags: &["-a"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: LDAP_CLIENTS,
        flags: &["-w"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["zip"],
        flags: &["-P"],
        spelling: Spelling::Exact,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["zip"],
        flags: &["-P"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: &["docker-login"],
        flags: &["-p"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: ATTACHED_PASSWORD_TOOLS,
        flags: &["-p"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: &["redis-cli"],
        flags: &["-a"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: LDAP_CLIENTS,
        flags: &["-w"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: &["curl", "wget"],
        flags: &["-u", "--user"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["curl", "wget"],
        flags: &["--user="],
        spelling: Spelling::AnyCase,
        value: FlagValue::Attached,
    },
    ToolFlag {
        tools: &["sqlcmd", "bcp"],
        flags: &["-P"],
        spelling: Spelling::Exact,
        value: FlagValue::NextToken,
    },
    ToolFlag {
        tools: &["sqlcmd", "bcp"],
        flags: &["-P"],
        spelling: Spelling::Exact,
        value: FlagValue::AttachedNonEmpty,
    },
    ToolFlag {
        tools: &["schtasks", "wmic"],
        flags: &["/password:", "/pass:", "/p:", "/rp:"],
        spelling: Spelling::AnyCase,
        value: FlagValue::Attached,
    },
    ToolFlag {
        tools: &["schtasks", "wmic"],
        flags: &["/password", "/pass", "/p", "/rp"],
        spelling: Spelling::AnyCase,
        value: FlagValue::NextToken,
    },
];

/// A token read as an option: the text inside its quotes, where that text starts and ends
/// in the token, and its lowercase spelling (same byte length: ASCII lowercasing).
struct OptionToken<'a> {
    written: &'a str,
    lower: String,
    start: usize,
    end: usize,
}

impl<'a> OptionToken<'a> {
    fn parse(token: &'a str) -> Option<Self> {
        let (start, end) = trim_quotes(token, 0, token.len());
        let written = &token[start..end];
        written.starts_with(['-', '/']).then(|| Self {
            written,
            lower: written.to_ascii_lowercase(),
            start,
            end,
        })
    }

    fn spelled(&self, spelling: Spelling) -> &str {
        match spelling {
            Spelling::Exact => self.written,
            Spelling::AnyCase => &self.lower,
        }
    }

    /// The credential from byte `offset` of the unquoted text to its end.
    fn value_from(&self, offset: usize) -> CredentialOption {
        CredentialOption::ValueAt(self.start + offset..self.end)
    }
}

impl ToolFlag {
    fn read(&self, tool: &str, token: &OptionToken<'_>) -> Option<CredentialOption> {
        if !self.tools.contains(&tool) {
            return None;
        }
        let spelled = token.spelled(self.spelling);
        let flag = self
            .flags
            .iter()
            .find(|flag| self.value.matches(flag, spelled))?;
        Some(match self.value {
            FlagValue::NextToken => CredentialOption::ValueInNextToken,
            FlagValue::Attached | FlagValue::AttachedNonEmpty => token.value_from(flag.len()),
        })
    }
}

impl FlagValue {
    fn matches(self, flag: &str, spelled: &str) -> bool {
        match self {
            Self::NextToken => spelled == flag,
            Self::Attached => spelled.starts_with(flag),
            Self::AttachedNonEmpty => spelled.len() > flag.len() && spelled.starts_with(flag),
        }
    }
}

/// What `token` says about a credential when `tool` reads it.
pub(super) fn credential_option(tool: &str, token: &str) -> CredentialOption {
    let Some(token) = OptionToken::parse(token) else {
        return CredentialOption::NotACredential;
    };
    secret_named_long_option(tool, &token)
        .or_else(|| TOOL_FLAGS.iter().find_map(|flag| flag.read(tool, &token)))
        .or_else(|| smbclient_password(tool, &token))
        .or_else(|| curl_or_wget_attached_user(tool, &token))
        .or_else(|| curl_user_in_option_cluster(tool, &token))
        .unwrap_or(CredentialOption::NotACredential)
}

/// `--password=x`, `--api-key x`: any tool's long option whose name is secret, except a
/// `--…-file` that names where the secret is kept.
fn secret_named_long_option(tool: &str, token: &OptionToken<'_>) -> Option<CredentialOption> {
    let option = token.lower.strip_prefix("--")?;
    let name_end = option.find('=');
    let key = option[..name_end.unwrap_or(option.len())].replace('-', "_");
    if key.ends_with("_file") || !is_secret_key(&key) {
        return None;
    }
    if let Some(equal) = name_end {
        return Some(token.value_from("--".len() + equal + 1));
    }
    if MYSQL_CLIENTS.contains(&tool) && matches!(key.as_str(), "password" | "passwd") {
        return Some(CredentialOption::NotACredential);
    }
    Some(CredentialOption::ValueInNextToken)
}

/// `smbclient -Uuser%S3cret`: the password follows the `%`.
fn smbclient_password(tool: &str, token: &OptionToken<'_>) -> Option<CredentialOption> {
    if tool != "smbclient" || !token.lower.starts_with("-u") {
        return None;
    }
    let percent = token.written.find('%')?;
    Some(token.value_from(percent + 1))
}

/// `curl -uuser:S3cret`, `wget -uuser:S3cret`: an attached `-u` value is a credential
/// when it holds the `:` of `user:password`.
fn curl_or_wget_attached_user(tool: &str, token: &OptionToken<'_>) -> Option<CredentialOption> {
    if !matches!(tool, "curl" | "wget") {
        return None;
    }
    let user = token.lower.strip_prefix("-u")?;
    (!user.is_empty() && user.contains(':')).then(|| token.value_from("-u".len()))
}

/// `curl -su user:S3cret`, `curl -suuser:S3cret`: a `u` inside a cluster of short options
/// takes the rest of the cluster, or the next token when it ends the cluster.
fn curl_user_in_option_cluster(tool: &str, token: &OptionToken<'_>) -> Option<CredentialOption> {
    let written = token.written;
    if tool != "curl"
        || !written.starts_with('-')
        || written.starts_with("--")
        || written.starts_with("-H")
    {
        return None;
    }
    let cluster = &token.lower[1..];
    let user = cluster.find('u')?;
    if user + 1 == cluster.len() {
        return Some(CredentialOption::ValueInNextToken);
    }
    Some(token.value_from("-".len() + user + 1))
}

/// The tool whose flags a token is read with: `docker login` takes a password where the
/// other `docker` commands take ports and publish flags.
pub(super) fn effective_tool<'a>(tool: &'a str, second_argument: Option<&str>) -> &'a str {
    if tool == "docker" && second_argument.is_some_and(|word| word.eq_ignore_ascii_case("login")) {
        "docker-login"
    } else {
        tool
    }
}

/// Where the secret starts in the value of a credential flag: `openssl -pass pass:S3cret`
/// and `smbclient -U user%S3cret` keep what precedes it, every other value is secret whole.
pub(super) fn secret_offset_in_value(tool: &str, flag: &str, value: &str) -> usize {
    match tool {
        "openssl"
            if matches!(flag, "-pass" | "-passin" | "-passout") && value.starts_with("pass:") =>
        {
            "pass:".len()
        }
        "smbclient" if flag.eq_ignore_ascii_case("-u") => {
            value.find('%').map_or(0, |percent| percent + 1)
        }
        _ => 0,
    }
}

pub(super) fn should_redact_next(tool: &str, flag: &str, value: &str) -> bool {
    if tool == "curl"
        && flag.starts_with('-')
        && !flag.starts_with("--")
        && flag[1..].ends_with('u')
    {
        return value.contains(':');
    }
    if matches!(tool, "curl" | "wget") && matches!(flag, "-u" | "--user" | "--proxy-user") {
        return value.contains(':');
    }
    if tool == "curl" && (flag == "-d" || flag.starts_with("--data")) {
        return false;
    }
    if tool == "docker" && flag == "-p" {
        return false;
    }
    if value.starts_with("--") {
        return false;
    }
    true
}
