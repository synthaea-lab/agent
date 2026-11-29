//! Programs that run another command given as their arguments: `sudo`, `env`, `timeout`,
//! `nice`, and the shells' `-c`/`/c`/`-Command`.

/// Wrappers read inside one another at most. The chain is attacker-written, so the bound
/// keeps a hostile `sudo sudo sudo …` from recursing without limit; past it the line is
/// read as written.
pub(super) const MAX_WRAPPER_DEPTH: u8 = 8;

/// Whether `cmd` without `/c` or `/k` still wraps the argument that follows it.
#[derive(Clone, Copy)]
pub(super) enum CmdSwitch {
    /// `cmd` runs a command only after `/c` or `/k`, as `cmd.exe` itself does.
    Required,
    /// The argument after `cmd` is read as a command even without the switch, so an
    /// argument vector errs toward reading a secret.
    Optional,
}

/// `sudo`/`doas` options that take a value, so the word after them is not the command.
const PRIVILEGE_OPTIONS_WITH_VALUE: &[&str] = &[
    "-u",
    "-g",
    "-h",
    "-p",
    "-C",
    "-T",
    "--user",
    "--group",
    "--host",
    "--prompt",
    "--chdir",
    "--close-from",
    "--command-timeout",
];

/// The index in `arguments` (the wrapper itself first) of the command `wrapper` runs, if
/// `wrapper` is a wrapper and a command follows its options.
pub(super) fn wrapped_command_index(
    wrapper: &str,
    arguments: &[&str],
    cmd_switch: CmdSwitch,
) -> Option<usize> {
    let index = match wrapper {
        "sudo" | "doas" | "nohup" => after_privilege_options(arguments),
        "env" => after_env_options(arguments),
        "timeout" => after_timeout_options(arguments),
        "nice" => after_nice_options(arguments),
        "cmd" | "cmd.exe" => after_cmd_switch(arguments, cmd_switch)?,
        "sh" | "bash" | "zsh" | "dash" => after_switch(arguments, |switch| switch == "-c")?,
        "powershell" | "pwsh" | "powershell.exe" | "pwsh.exe" => {
            after_switch(arguments, |switch| {
                switch.eq_ignore_ascii_case("-command") || switch.eq_ignore_ascii_case("-c")
            })?
        }
        _ => return None,
    };
    (index < arguments.len()).then_some(index)
}

fn after_privilege_options(arguments: &[&str]) -> usize {
    let mut index = 1;
    while let Some(option) = arguments.get(index).filter(|word| word.starts_with('-')) {
        index += if PRIVILEGE_OPTIONS_WITH_VALUE.contains(option) {
            2
        } else {
            1
        };
    }
    index
}

/// `env` options, then the `NAME=value` assignments it sets.
fn after_env_options(arguments: &[&str]) -> usize {
    let mut index = 1;
    while let Some(&word) = arguments.get(index) {
        index += match word {
            "-u" | "--unset" => 2,
            option if option.starts_with('-') => 1,
            assignment if assignment.contains('=') => 1,
            _ => break,
        };
    }
    index
}

/// `timeout` options, then its duration.
fn after_timeout_options(arguments: &[&str]) -> usize {
    let mut index = 1;
    while let Some(&option) = arguments.get(index).filter(|word| word.starts_with('-')) {
        index += match option {
            "-k" | "--kill-after" | "-s" | "--signal" => 2,
            _ => 1,
        };
    }
    if index < arguments.len() {
        index += 1;
    }
    index
}

fn after_nice_options(arguments: &[&str]) -> usize {
    match arguments.get(1) {
        Some(&("-n" | "--adjustment")) => 3,
        _ => 1,
    }
}

fn after_cmd_switch(arguments: &[&str], cmd_switch: CmdSwitch) -> Option<usize> {
    let switched = arguments.get(1).is_some_and(|switch| {
        switch.eq_ignore_ascii_case("/c") || switch.eq_ignore_ascii_case("/k")
    });
    match (switched, cmd_switch) {
        (true, _) => Some(2),
        (false, CmdSwitch::Optional) => Some(1),
        (false, CmdSwitch::Required) => None,
    }
}

/// A shell runs the string after its command switch, and nothing without one.
fn after_switch(arguments: &[&str], is_command_switch: impl Fn(&str) -> bool) -> Option<usize> {
    arguments
        .get(1)
        .is_some_and(|switch| is_command_switch(switch))
        .then_some(2)
}
