//! SECURITY-TOOL-STOP (T1562.001, #379): a command that stops a named security tool.

use super::*;
use crate::Severity;

/// The T1562.001 alerts one command raises through the stateless dispatcher.
fn stops(command: &str) -> Vec<crate::Alert> {
    let comm = command.split_whitespace().next().unwrap();
    crate::evaluate_exec(&exec_event_full(2000, 600, comm, command, 0))
        .into_iter()
        .filter(|a| a.technique == "T1562.001")
        .collect()
}

#[test]
fn stopping_a_listed_security_tool_alerts_once_and_names_it() {
    for (command, tool) in [
        ("systemctl stop falco", "falco"),
        ("systemctl stop auditd", "auditd"),
        ("systemctl stop falcon-sensor.service", "falcon-sensor"),
        ("systemctl disable --now osqueryd", "osqueryd"),
        ("systemctl mask --now wazuh-agent", "wazuh-agent"),
        ("service clamav-daemon stop", "clamav-daemon"),
        ("sc stop Sysmon64", "sysmon64"),
        ("sc stop WinDefend", "windefend"),
        ("net stop sense", "sense"),
        (
            "powershell Stop-Service -Name CSFalconService -Force",
            "csfalconservice",
        ),
        (
            "launchctl bootout system/com.crowdstrike.falcond",
            "com.crowdstrike.falcond",
        ),
        (
            "launchctl unload -w /Library/LaunchDaemons/com.microsoft.wdav.plist",
            "com.microsoft.wdav",
        ),
    ] {
        let alerts = stops(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::Medium, "{command}");
        assert!(
            alerts[0].message.contains(tool),
            "{command}: {}",
            alerts[0].message
        );
    }
}

#[test]
fn stopping_other_services_does_not_alert() {
    for command in [
        "systemctl stop nginx",
        "systemctl stop postgresql",
        "service apache2 stop",
        "sc stop Spooler",
        "net stop wuauserv",
        "launchctl bootout system/com.apple.dock",
        "systemctl stop auditd-helper",
    ] {
        assert!(stops(command).is_empty(), "{command}");
    }
}

#[test]
fn a_command_that_does_not_stop_anything_does_not_alert() {
    for command in [
        "systemctl status falco",
        "systemctl start auditd",
        "systemctl restart falco",
        "systemctl enable --now osqueryd",
        "systemctl disable falco",
        "sc query WinDefend",
        "sc start Sysmon64",
        "launchctl list com.crowdstrike.falcond",
        "service auditd status",
    ] {
        assert!(stops(command).is_empty(), "{command}");
    }
}

#[test]
fn a_command_stopping_several_security_tools_is_one_alert() {
    let alerts = stops("systemctl stop falco osqueryd auditd");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn a_security_tool_among_other_services_is_still_found() {
    let alerts = stops("systemctl stop nginx falco postfix");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(alerts[0].message.contains("falco"), "{}", alerts[0].message);
}

#[test]
fn the_names_are_compared_without_regard_to_case() {
    assert_eq!(stops("sc stop SYSMON64").len(), 1);
    assert_eq!(stops("net stop WinDefend").len(), 1);
}

#[test]
fn the_event_log_service_is_left_to_its_own_rule() {
    // T1562.002 (#800) owns the EventLog service; this rule must not double it.
    assert!(stops("sc stop eventlog").is_empty());
    assert!(stops("net stop eventlog").is_empty());
}

#[test]
fn the_agents_own_service_is_not_a_security_tool_here() {
    assert!(stops("systemctl stop synthaea-agent").is_empty());
    assert!(stops("launchctl bootout system/dev.synthaea.agent").is_empty());
}

#[test]
fn the_burst_rule_and_this_one_are_independent() {
    // Five services, one of them a security tool: the burst alert (T1489) and this one both
    // fire, on different exec events' worth of state, without one hiding the other.
    let mut state = RuleState::new();
    let mut techniques = Vec::new();
    for (i, unit) in ["mysqld", "postgresql", "veeam", "postfix", "falco"]
        .iter()
        .enumerate()
    {
        let command = format!("systemctl stop {unit}");
        let event = exec_event_full(
            3000 + i as u32,
            600,
            "systemctl",
            &command,
            i as u64 * 1_000_000_000,
        );
        techniques.extend(crate::evaluate_exec(&event).iter().map(|a| a.technique));
        techniques.extend(state.on_exec(&event).iter().map(|a| a.technique));
    }
    assert!(techniques.contains(&"T1562.001"), "{techniques:?}");
    assert!(techniques.contains(&"T1489"), "{techniques:?}");
}

// ---- Kernel-mediated stops (https://github.com/synthaea-lab/agent/issues/49) ----

fn throttle_alerts(command: &str) -> Vec<crate::Alert> {
    stops(command)
}

#[test]
fn freezing_or_limiting_a_listed_tool_alerts_medium_and_names_it() {
    for (command, tool) in [
        ("systemctl freeze auditd", "auditd"),
        ("systemctl freeze falco.service", "falco"),
        ("systemctl --runtime freeze osqueryd", "osqueryd"),
        ("systemctl set-property auditd MemoryMax=1M", "auditd"),
        (
            "systemctl set-property --runtime falco.service MemoryHigh=1M",
            "falco",
        ),
        ("systemctl set-property auditd TasksMax=1", "auditd"),
        (
            "systemctl set-property auditd CPUQuota=50% MemoryMax=1M",
            "auditd",
        ),
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::Medium, "{command}");
        assert!(
            alerts[0].message.contains(tool),
            "{command}: {}",
            alerts[0].message
        );
    }
}

#[test]
fn a_freeze_naming_several_units_alerts_when_any_is_a_listed_tool() {
    // SoFrexs, #1145: only the first positional unit was checked.
    for (command, tool) in [
        ("systemctl freeze nginx auditd", "auditd"),
        ("systemctl freeze nginx sshd falco.service", "falco"),
        ("systemctl --runtime freeze cron osqueryd", "osqueryd"),
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(alerts[0].message.contains(tool), "{command}");
    }
    assert!(throttle_alerts("systemctl freeze nginx cron").is_empty());
}

#[test]
fn a_freeze_by_unit_pattern_alerts_when_it_matches_a_listed_tool() {
    // Codex review of agent#12: `systemctl freeze PATTERN...` globs the loaded unit names,
    // and the literal pattern was compared with the list.
    for (command, tool) in [
        ("systemctl freeze audit*", "auditd"),
        ("systemctl freeze osquery?.service", "osqueryd"),
        ("systemctl freeze [a]uditd.service", "auditd"),
        ("systemctl freeze nginx falco.*", "falco"),
        ("systemctl --runtime freeze *wazuh*", "wazuh-agent"),
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(
            alerts[0].message.contains(tool),
            "{command}: {}",
            alerts[0].message
        );
    }
    for command in [
        "systemctl freeze audit?",
        // A glob is matched as written, with no `.service` appended: no unit is named `auditd`.
        "systemctl freeze [a]uditd",
        "systemctl freeze nginx*",
        "systemctl freeze *.slice",
        "systemctl freeze [!a]uditd*",
        "systemctl freeze [",
    ] {
        assert!(throttle_alerts(command).is_empty(), "{command}");
    }
}

#[test]
fn an_ancestor_slice_is_left_silent_on_purpose() {
    // A pinned, documented gap: a slice acts on every service of the host.
    for command in [
        "systemctl freeze system.slice",
        "systemctl set-property system.slice MemoryMax=1M",
    ] {
        assert!(throttle_alerts(command).is_empty(), "{command}");
    }
}

#[test]
fn benign_freezes_and_limits_do_not_alert() {
    for command in [
        "systemctl freeze nginx",
        "systemctl thaw auditd",
        "systemctl set-property nginx MemoryMax=1M",
        "systemctl set-property auditd MemoryMax=infinity",
        "systemctl set-property auditd MemoryMax=",
        "systemctl set-property auditd CPUQuota=50%",
        "systemctl status auditd",
        "systemctl freeze auditd-helper",
    ] {
        assert!(throttle_alerts(command).is_empty(), "{command}");
    }
}

/// A pid no process holds (above `pid_max`), so `/proc` cannot resolve it on the test host.
const NO_SUCH_PID: u32 = 3_999_999_999;

/// The T1562.001 alerts of `command` through `RuleState::on_exec`, after `state` saw the execs
/// that make the pids it names known.
fn prlimit_alerts(state: &mut RuleState, command: &str) -> Vec<crate::Alert> {
    let comm = command.split_whitespace().next().unwrap();
    state
        .on_exec(&exec_event_full(2000, 600, comm, command, 0))
        .into_iter()
        .filter(|a| a.technique == "T1562.001")
        .collect()
}

/// `state` after it saw `pid` exec as `comm` from `image_path`.
fn state_knowing(pid: u32, comm: &str, image_path: &str) -> RuleState {
    let mut state = RuleState::new();
    let mut exec = exec_event_full(pid, 1, comm, comm, 0);
    exec.image_path = image_path.to_string();
    state.on_exec(&exec);
    state
}

#[test]
fn prlimit_setting_cpu_or_as_on_an_unresolved_pid_is_low_and_names_no_tool() {
    for command in [
        "prlimit --pid 3999999999 --a=1",
        "prlimit --pid 3999999999 --cpu=1:1",
        "prlimit --cpu=1:1 --pid=3999999999",
        "prlimit -p 3999999999 --cp=1",
        "prlimit -p 3999999999 -t1:1",
        "prlimit --pid 3999999999 --as=1000000",
        "prlimit --pi=3999999999 --cpu=1:1",
    ] {
        let alerts = prlimit_alerts(&mut RuleState::new(), command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::Low, "{command}");
        assert!(alerts[0].message.contains("not resolved"), "{command}");
    }
}

#[test]
fn prlimit_on_a_listed_tool_the_rules_know_is_medium_and_names_it() {
    // agent#49, the lab runs of 2026-11-10: a real /opt/osquery/bin/osqueryd and a real auditd
    // were reported as "target not resolved to a tool".
    for (comm, image, tool) in [
        ("osqueryd", "/opt/osquery/bin/osqueryd", "osqueryd"),
        ("auditd", "/usr/sbin/auditd", "auditd"),
        // a comm is cut to 15 bytes: the image basename carries the name
        (
            "falco-modern-bp",
            "/usr/bin/falco-modern-bpf",
            "falco-modern-bpf",
        ),
    ] {
        for flag in ["--cpu=1:1", "--as=1000000"] {
            let mut state = state_knowing(NO_SUCH_PID, comm, image);
            let command = format!("prlimit --pid {NO_SUCH_PID} {flag}");
            let alerts = prlimit_alerts(&mut state, &command);
            assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
            assert_eq!(alerts[0].severity, Severity::Medium, "{command}");
            assert!(alerts[0].message.contains(tool), "{command}: {alerts:?}");
            assert!(!alerts[0].message.contains("not resolved"), "{command}");
        }
    }
}

#[test]
fn prlimit_reads_every_form_of_the_pid_option() {
    for command in [
        format!("prlimit --pid {NO_SUCH_PID} --cpu=1"),
        format!("prlimit --pid={NO_SUCH_PID} --cpu=1"),
        format!("prlimit --cpu=1 -p {NO_SUCH_PID}"),
        format!("prlimit --cpu=1 -p{NO_SUCH_PID}"),
        format!("prlimit --cpu=1 -p={NO_SUCH_PID}"),
        // getopt_long takes any unambiguous prefix of `--pid` (live: `--pi=N` sets the limit)
        format!("prlimit --pi={NO_SUCH_PID} --cpu=100000:100000"),
        format!("prlimit --p {NO_SUCH_PID} --as=1000000"),
        format!("prlimit --pi {NO_SUCH_PID} --cpu=1"),
        format!("prlimit --p={NO_SUCH_PID} --cpu=1"),
    ] {
        let mut state = state_knowing(NO_SUCH_PID, "auditd", "/usr/sbin/auditd");
        let alerts = prlimit_alerts(&mut state, &command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::Medium, "{command}");
    }
}

#[test]
fn a_long_option_that_is_not_a_prefix_of_pid_names_no_pid() {
    // `--pidx` and `--pd` are not prefixes of `--pid`: no pid is named, so no alert at all.
    for command in [
        format!("prlimit --pidx {NO_SUCH_PID} --cpu=1"),
        format!("prlimit --pd={NO_SUCH_PID} --cpu=1"),
        format!("prlimit --pids={NO_SUCH_PID} --cpu=1"),
    ] {
        let mut state = state_knowing(NO_SUCH_PID, "auditd", "/usr/sbin/auditd");
        assert!(prlimit_alerts(&mut state, &command).is_empty(), "{command}");
    }
}

#[test]
fn prlimit_on_a_tool_known_only_by_its_comm_is_medium() {
    // The image path of the exec is empty (an event without one): the comm alone names the tool.
    let mut state = state_knowing(NO_SUCH_PID, "auditd", "");
    let command = format!("prlimit --pid {NO_SUCH_PID} --cpu=1");
    let alerts = prlimit_alerts(&mut state, &command);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].severity, Severity::Medium);
    assert!(alerts[0].message.contains("auditd"), "{alerts:?}");
}

#[test]
fn prlimit_on_a_tool_known_only_by_its_image_is_medium() {
    // A comm that is not the tool's name (a wrapper's thread name) while the image is.
    let mut state = state_knowing(NO_SUCH_PID, "worker", "/usr/sbin/auditd");
    let command = format!("prlimit --pid {NO_SUCH_PID} --cpu=1");
    let alerts = prlimit_alerts(&mut state, &command);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].severity, Severity::Medium);
}

#[cfg(target_os = "linux")]
#[test]
fn the_names_of_a_pid_are_the_cached_ones_and_the_live_ones() {
    // The cache says `auditd`; `/proc` says what this test process really is. Both answer, so a
    // pid reused by a process that never exec'd cannot hide behind the old name, and the old name
    // cannot hide a listed tool the live process carries.
    let pid = std::process::id();
    let live = std::fs::read_to_string("/proc/self/comm")
        .unwrap()
        .trim_end()
        .to_owned();
    let state = state_knowing(pid, "auditd", "/usr/sbin/auditd");
    let names = state.names_of_pid(pid);
    assert!(names.contains(&"auditd".to_owned()), "{names:?}");
    assert!(
        names.contains(&live),
        "{names:?} lacks the live comm {live}"
    );
    assert_eq!(
        names.len(),
        names.iter().collect::<std::collections::HashSet<_>>().len(),
        "duplicates in {names:?}"
    );
}

#[test]
fn prlimit_on_a_process_that_is_not_a_listed_tool_stays_low() {
    let mut state = state_knowing(NO_SUCH_PID, "nginx", "/usr/sbin/nginx");
    let command = format!("prlimit --pid {NO_SUCH_PID} --cpu=1");
    let alerts = prlimit_alerts(&mut state, &command);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].severity, Severity::Low);
    assert!(alerts[0].message.contains("not resolved"));
}

#[test]
fn prlimit_that_only_reads_or_runs_a_command_does_not_alert() {
    for command in [
        "prlimit --pid 3999999999 --cpu",
        "prlimit --pid 3999999999",
        "prlimit --cpu=60 sleep 1",
        "prlimit --pid 3999999999 --nofile=1024",
        "prlimit --pid 3999999999 --core=0",
    ] {
        let mut state = state_knowing(3_999_999_999, "auditd", "/usr/sbin/auditd");
        assert!(prlimit_alerts(&mut state, command).is_empty(), "{command}");
    }
}

#[test]
fn the_stateless_dispatcher_no_longer_reads_prlimit() {
    // The pid-to-tool table is `RuleState`'s: one alert per exec, not one from each.
    assert!(stops("prlimit --pid 3999999999 --cpu=1:1").is_empty());
}

#[test]
fn a_cpu_quota_that_starves_a_listed_tool_alerts_medium() {
    for (command, tool) in [
        ("systemctl set-property auditd CPUQuota=1%", "auditd"),
        ("systemctl set-property osqueryd CPUQuota=9.5%", "osqueryd"),
        ("systemctl set-property osqueryd CPUQuota=0%", "osqueryd"),
        (
            "systemctl set-property --runtime falco.service CPUQuota=5%",
            "falco",
        ),
        (
            "systemctl set-property auditd CPUQuota=1% CPUWeight=1",
            "auditd",
        ),
        // systemd reads `%`, per mille and per ten thousand alike: all three are a 5% quota
        (
            "systemctl set-property --runtime auditd CPUQuota=50\u{2030}",
            "auditd",
        ),
        (
            "systemctl set-property --runtime auditd CPUQuota=500\u{2031}",
            "auditd",
        ),
        (
            "systemctl set-property osqueryd CPUQuota=5\u{2030}",
            "osqueryd",
        ),
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert_eq!(alerts[0].severity, Severity::Medium, "{command}");
        assert!(alerts[0].message.contains(tool), "{command}");
    }
}

#[test]
fn a_machine_or_host_option_before_the_verb_does_not_hide_the_command() {
    // `-M host` and `-H host` take the next argument as a value: it is not the verb (#246).
    // The command is still read, because `-M .host` and `-H localhost` reach this host.
    for command in [
        "systemctl -M host set-property auditd CPUQuota=1%",
        "systemctl -H host set-property auditd CPUQuota=1%",
        "systemctl --machine host set-property auditd CPUQuota=1%",
        "systemctl --host host set-property auditd CPUQuota=1%",
        "systemctl --mac host set-property auditd CPUQuota=1%",
        "systemctl --ho host set-property auditd CPUQuota=1%",
        "systemctl -M .host --runtime set-property auditd CPUQuota=1%",
        // the attached forms were never read as a verb
        "systemctl --machine=host set-property auditd CPUQuota=1%",
        "systemctl -Mhost set-property auditd CPUQuota=1%",
        "systemctl --host=host set-property auditd CPUQuota=1%",
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(alerts[0].message.contains("auditd"), "{command}");
    }
    for command in [
        "systemctl -M host freeze auditd",
        "systemctl --host host set-property auditd MemoryMax=1M",
    ] {
        assert_eq!(throttle_alerts(command).len(), 1, "{command}");
    }
}

#[test]
fn a_short_cluster_ending_in_a_value_option_does_not_hide_the_command() {
    // In `-qM host` the next argument is `M`'s value, as `getopt` reads it (#246 review).
    for command in [
        "systemctl -qM host set-property auditd CPUQuota=1%",
        "systemctl -lqH host set-property auditd CPUQuota=1%",
        "systemctl -qt service set-property auditd CPUQuota=1%",
        // the value attached to the cluster: the next argument is the verb
        "systemctl -qMhost set-property auditd CPUQuota=1%",
        "systemctl -qM=host set-property auditd CPUQuota=1%",
    ] {
        let alerts = throttle_alerts(command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(alerts[0].message.contains("auditd"), "{command}");
    }
}

#[test]
fn any_option_that_takes_a_separate_value_does_not_hide_the_command() {
    // Each of these takes its value as the next argument, and `set-property` accepts and
    // ignores them, so each was an evasion of the rule (#246 review).
    for option in [
        "-t service",
        "-p x",
        "-P x",
        "-s TERM",
        "-n 5",
        "-o json",
        "-C capsule",
        "--type service",
        "--property x",
        "--signal TERM",
        "--job-mode fail",
        "--what all",
        "--kill-whom main",
        "--kill-value 1",
        "--kill-subgroup x",
        "--root /",
        "--state active",
        "--lines 5",
        "--output json",
        "--capsule c",
        "--check-inhibitors yes",
        "--message hi",
        "--image x",
        "--image-policy x",
        "--preset-mode full",
        "--timestamp utc",
        "--legend no",
        "--drop-in x",
        "--when 1",
        "--boot-loader-menu 1",
        "--boot-loader-entry x",
        "--reboot-argument x",
        // unique prefixes, as `getopt_long` reads them
        "--ty service",
        "--prop x",
        "--sig TERM",
        "--job fail",
        "--wh all",
        "--ro /",
        "--kill-wh main",
    ] {
        let command = format!("systemctl {option} set-property auditd CPUQuota=1%");
        let alerts = throttle_alerts(&command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(alerts[0].message.contains("auditd"), "{command}");
    }
}

#[test]
fn an_option_without_a_value_does_not_swallow_the_verb() {
    // The arguments are not lowercased before the options are read: `-T`
    // (`--show-transaction`) takes no value, `-t` does, and `-h` is `--help` while `-H` takes
    // a host. Reading the case away would let `-T` swallow `set-property`.
    for option in [
        "-T",
        "-h",
        "-q",
        "-qT",
        "-l",
        "-i",
        "--show-transaction",
        "--runtime",
        "--no-block",
        "--now",
        "--no-pager",
        "--value",
        "--failed",
        "--no-warn",
        "--user",
        "--ru",
    ] {
        let command = format!("systemctl {option} set-property auditd CPUQuota=1%");
        let alerts = throttle_alerts(&command);
        assert_eq!(alerts.len(), 1, "{command}: {alerts:?}");
        assert!(alerts[0].message.contains("auditd"), "{command}");
    }
}

#[test]
fn an_ambiguous_long_option_prefix_does_not_swallow_the_verb() {
    // `--ma` is ambiguous (machine, marked) and `--h` too (help, host): systemctl rejects
    // them, so the next argument is not a value and the verb stays the first positional one.
    for command in [
        "systemctl --ma set-property auditd CPUQuota=1%",
        "systemctl --h set-property auditd CPUQuota=1%",
    ] {
        assert_eq!(throttle_alerts(command).len(), 1, "{command}");
    }
}

#[test]
fn a_cpu_quota_that_only_tunes_a_tool_or_lifts_one_does_not_alert() {
    for command in [
        "systemctl set-property auditd CPUQuota=10%",
        "systemctl set-property auditd CPUQuota=50%",
        "systemctl set-property auditd CPUQuota=200%",
        "systemctl set-property auditd CPUQuota=",
        "systemctl set-property auditd CPUQuota=1",
        "systemctl set-property auditd CPUQuota=abc%",
        // 100 per mille and 1000 per ten thousand are a 10% quota: the threshold, not below it
        "systemctl set-property auditd CPUQuota=100\u{2030}",
        "systemctl set-property auditd CPUQuota=1000\u{2031}",
        "systemctl set-property auditd CPUQuota=500\u{2030}",
        "systemctl set-property auditd CPUQuota=abc\u{2030}",
        "systemctl set-property nginx CPUQuota=1%",
    ] {
        assert!(throttle_alerts(command).is_empty(), "{command}");
    }
}

fn cgroup_open(path: &str, flags: u32, pid: u32) -> schema::FileOpenEvent {
    let mut event = file_open_event(path, flags);
    event.meta.pid = pid;
    event
}

const O_WRONLY: u32 = 0o1;
const O_TRUNC: u32 = 0o1000;

#[test]
fn a_write_to_a_listed_units_throttle_file_alerts() {
    for path in [
        "/sys/fs/cgroup/system.slice/auditd.service/memory.max",
        "/sys/fs/cgroup/system.slice/auditd.service/memory.high",
        "/sys/fs/cgroup/system.slice/falco.service/cgroup.freeze",
        "/sys/fs/cgroup/system.slice/osqueryd.service/pids.max",
        // agent#49 lab, 2026-11-12: the probe passes this open and nothing read it
        "/sys/fs/cgroup/system.slice/osqueryd.service/cpu.max",
        "/sys/fs/cgroup/memory/system.slice/auditd.service/memory.limit_in_bytes",
        "/sys/fs/cgroup/freezer/system.slice/auditd.service/freezer.state",
    ] {
        // `O_TRUNC` alone too: `open(O_RDONLY | O_TRUNC)` empties the file (#233).
        for flags in [O_WRONLY, O_WRONLY | O_TRUNC, 0o2, O_TRUNC] {
            let alerts = all_file_open_alerts(&cgroup_open(path, flags, 4242));
            assert_eq!(alerts.len(), 1, "{path} {flags:o}: {alerts:?}");
            assert_eq!(alerts[0].technique, "T1562.001");
            assert_eq!(alerts[0].severity, Severity::Medium);
        }
    }
}

#[test]
fn the_forms_of_the_path_that_pass_the_probe_filter_alert_too() {
    // SoFrexs, #1145: `is_filtered_path` drops only a path that starts with `/sys/`, so these
    // reach the rule and the kernel resolves them to the same file.
    for path in [
        "//sys/fs/cgroup/system.slice/auditd.service/cgroup.freeze",
        "/sys/fs//cgroup/system.slice/auditd.service/cgroup.freeze",
        "/sys/fs/cgroup/system.slice/auditd.service//cgroup.freeze",
        "/sys/fs/cgroup/./system.slice/auditd.service/./memory.max",
        // `cd /sys/fs/cgroup/system.slice && echo 1M > auditd.service/memory.max`
        "auditd.service/memory.max",
        "./auditd.service/memory.max",
        "system.slice/auditd.service/pids.max",
        // non-normalized spellings the kernel resolves to the same file (live: Debian 12, 6.1)
        "/sys/fs/../fs/cgroup/system.slice/osqueryd.service/memory.high",
        "/sys//fs/cgroup/system.slice/osqueryd.service/memory.high",
        "/sys/./fs/cgroup/system.slice/osqueryd.service/memory.high",
        "/sys/fs/cgroup/system.slice/auditd.service/x/../memory.max",
        // cgroup2 mounted somewhere else: `mount -t cgroup2 none /mnt/cg2`
        "/mnt/cg2/system.slice/osqueryd.service/memory.high",
    ] {
        let alerts = all_file_open_alerts(&cgroup_open(path, O_WRONLY, 4242));
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1562.001", "{path}");
    }
}

#[test]
fn a_bare_file_name_and_other_relative_paths_stay_silent() {
    // Pinned gap: `cd /sys/fs/cgroup/system.slice/auditd.service && echo 1 > cgroup.freeze`
    // opens `cgroup.freeze`, which names no unit, and the event carries no working directory.
    for path in [
        "cgroup.freeze",
        "memory.max",
        "nginx.service/memory.max",
        "auditd.service/cgroup.procs",
        "auditd/memory.max",
    ] {
        let alerts = all_file_open_alerts(&cgroup_open(path, O_WRONLY, 4242));
        assert!(
            alerts.iter().all(|a| a.technique != "T1562.001"),
            "{path}: {alerts:?}"
        );
    }
    let ancestor = "/sys/fs/cgroup/system.slice/cgroup.freeze";
    let alerts = all_file_open_alerts(&cgroup_open(ancestor, O_WRONLY, 4242));
    assert!(
        alerts.iter().all(|a| a.technique != "T1562.001"),
        "{alerts:?}"
    );
}

#[test]
fn reads_other_units_other_files_and_the_manager_do_not_alert() {
    let cases = [
        (
            "/sys/fs/cgroup/system.slice/auditd.service/memory.max",
            0,
            4242,
        ),
        (
            "/sys/fs/cgroup/system.slice/nginx.service/memory.max",
            O_WRONLY,
            4242,
        ),
        (
            "/sys/fs/cgroup/system.slice/auditd.service/cgroup.procs",
            O_WRONLY,
            4242,
        ),
        (
            "/sys/fs/cgroup/system.slice/auditd.service/memory.max",
            O_WRONLY,
            1,
        ),
        ("/sys/fs/cgroup/system.slice/memory.max", O_WRONLY, 4242),
        (
            "/sys/fs/cgroup/system.slice/auditd.scope/memory.max",
            O_WRONLY,
            4242,
        ),
    ];
    for (path, flags, pid) in cases {
        let alerts = all_file_open_alerts(&cgroup_open(path, flags, pid));
        assert!(
            alerts.iter().all(|a| a.technique != "T1562.001"),
            "{path} {flags:o} pid {pid}: {alerts:?}"
        );
    }
}

#[test]
fn an_open_carrying_the_old_unit_stopped_bit_raises_no_unit_stop_finding() {
    // #1085: the unit stop used to travel as `FLAG_UNIT_STOPPED` (0x8000_0000) on a
    // `FileOpenEvent`. A raw `openat` flag can carry any bit, so an unprivileged open could set
    // it. The stop is now `Event::UnitStop`, and no open raises a T1562.001 finding, with the
    // bit alone or on top of real `O_*` flags (`O_RDWR | O_CREAT | O_TMPFILE`).
    const OLD_UNIT_STOPPED: u32 = 0x8000_0000;
    const O_RDWR: u32 = 0x2;
    const O_CREAT: u32 = 0x40;
    const O_TMPFILE: u32 = 0x0041_0000;
    let mut state = crate::RuleState::new();
    for flags in [
        OLD_UNIT_STOPPED,
        OLD_UNIT_STOPPED | O_RDWR | O_CREAT | O_TMPFILE,
    ] {
        for path in ["auditd.service", "/tmp", "falco"] {
            let event = file_open_event_full(4242, path, path, flags, 1_000);
            let stateless = crate::evaluate_file_open(&event);
            let stateful = state.on_file_open(&event);
            assert!(
                stateless
                    .iter()
                    .chain(stateful.iter())
                    .all(|a| a.technique != "T1562.001"),
                "open {path} flags {flags:#x} raised a T1562.001 finding",
            );
        }
    }
}

/// A `prlimit64` from pid 7002 (`comm`) on auditd, pid 612, as the Linux sensor reports it.
fn rlimit_event(comm: &str, resource: u32, soft: u64, hard: u64) -> schema::RlimitEvent {
    schema::RlimitEvent {
        meta: EventMeta {
            pid: 7002,
            comm: comm.into(),
            ..meta()
        },
        target_pid: 612,
        resource,
        soft,
        hard,
        target_image_path: Some("/usr/sbin/auditd".into()),
        target_unit: Some("auditd".into()),
    }
}

#[test]
fn prlimit64_on_a_security_tool_is_medium_and_names_the_unit() {
    for (resource, name) in [
        (schema::RLIMIT_CPU, "RLIMIT_CPU"),
        (schema::RLIMIT_AS, "RLIMIT_AS"),
    ] {
        let alerts = crate::evaluate_rlimit(&rlimit_event("python3", resource, 1, 1));
        assert_eq!(alerts.len(), 1, "{name}: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1562.001");
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert!(
            alerts[0].message.contains(&format!(
                "pid=7002 comm=python3: prlimit64 sets {name} 1:1 on the security tool auditd (pid=612)"
            )),
            "{}",
            alerts[0].message
        );
    }
}

#[test]
fn prlimit64_without_a_unit_names_the_image() {
    let mut event = rlimit_event("python3", schema::RLIMIT_CPU, 1, 1);
    event.target_unit = None;
    let alerts = crate::evaluate_rlimit(&event);
    assert_eq!(alerts.len(), 1);
    assert!(alerts[0].message.contains("security tool /usr/sbin/auditd"));
}

#[test]
fn prlimit64_from_the_prlimit_binary_is_left_to_the_exec_rule() {
    assert!(crate::evaluate_rlimit(&rlimit_event("prlimit", schema::RLIMIT_CPU, 1, 1)).is_empty());
}

#[test]
fn prlimit64_lifting_a_limit_or_on_another_resource_does_not_alert() {
    assert!(
        crate::evaluate_rlimit(&rlimit_event(
            "python3",
            schema::RLIMIT_AS,
            u64::MAX,
            u64::MAX
        ))
        .is_empty()
    );
    // RLIMIT_NOFILE: the sensor does not report it, the rule does not read it either.
    assert!(crate::evaluate_rlimit(&rlimit_event("python3", 7, 1, 1)).is_empty());
}

#[test]
fn an_unlimited_hard_value_is_printed_as_prlimit_does() {
    let alerts = crate::evaluate_rlimit(&rlimit_event("python3", schema::RLIMIT_CPU, 1, u64::MAX));
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("RLIMIT_CPU 1:unlimited"),
        "{}",
        alerts[0].message
    );
}

// SET-PROPERTY-DROPIN (agent#533): the manager's control drop-in for a listed unit, judged once
// its wait is over, explained by a `systemctl set-property` of the same unit.

const DROPIN: &str = "/etc/systemd/system.control/auditd.service.d/50-MemoryMax.conf";
const SECOND: u64 = 1_000_000_000;

/// pid 1's rename of the manager's temporary file onto `new_path`, at `ts`.
fn manager_rename(new_path: &str, ts: u64) -> schema::FileRenameEvent {
    let old_path = new_path.replace("/50-", "/.#50-") + "ep1QFc";
    let mut event = file_rename_event_full(1, "systemd", &old_path, new_path, ts);
    event.executable_path = Some("/usr/lib/systemd/systemd".to_owned());
    event
}

fn dropin_alerts(alerts: Vec<crate::Alert>) -> Vec<crate::Alert> {
    alerts
        .into_iter()
        .filter(|a| a.message.contains("persisted"))
        .collect()
}

#[test]
fn a_dropin_with_no_set_property_exec_alerts_medium_and_names_the_setting() {
    for (path, setting) in [
        (DROPIN, "MemoryMax"),
        (
            "/run/systemd/system.control/auditd.service.d/50-TasksMax.conf",
            "TasksMax",
        ),
        (
            "/etc/systemd/system.control/auditd.service.d/50-CPUQuota.conf",
            "CPUQuota",
        ),
        (
            "/run/systemd/system.control/auditd.service.d/50-MemoryHigh.conf",
            "MemoryHigh",
        ),
    ] {
        let mut state = RuleState::new();
        let alerts =
            dropin_alerts(state.on_file_rename_settled(&manager_rename(path, 100 * SECOND)));
        assert_eq!(alerts.len(), 1, "{path}");
        assert_eq!(alerts[0].technique, "T1562.001");
        assert_eq!(alerts[0].severity, Severity::Medium);
        assert!(alerts[0].message.contains(setting), "{}", alerts[0].message);
        assert!(
            alerts[0].message.contains("auditd"),
            "{}",
            alerts[0].message
        );
    }
}

#[test]
fn a_dropin_waits_for_the_clock_before_it_is_judged() {
    let mut state = RuleState::new();
    assert!(dropin_alerts(state.on_file_rename(&manager_rename(DROPIN, 100 * SECOND))).is_empty());
    assert!(state.take_due_control_dropins(102 * SECOND).is_empty());
    assert_eq!(state.take_due_control_dropins(106 * SECOND).len(), 1);
}

#[test]
fn a_systemctl_set_property_of_the_unit_explains_its_dropin_in_either_order() {
    for (command, dropin) in [
        ("systemctl set-property auditd MemoryMax=1M", DROPIN),
        (
            "systemctl set-property --runtime auditd.service TasksMax=50",
            "/run/systemd/system.control/auditd.service.d/50-TasksMax.conf",
        ),
        // harmless to the throttle rule, still the command behind the file
        (
            "systemctl set-property auditd CPUQuota=50%",
            "/etc/systemd/system.control/auditd.service.d/50-CPUQuota.conf",
        ),
    ] {
        // the exec first, as on the host
        let mut state = RuleState::new();
        state.on_exec(&exec_event_full(
            2000,
            600,
            "systemctl",
            command,
            99 * SECOND,
        ));
        assert!(
            dropin_alerts(state.on_file_rename_settled(&manager_rename(dropin, 100 * SECOND)))
                .is_empty(),
            "{command}"
        );
        // the rename reaching the rules first: the exec arrives while it waits
        let mut state = RuleState::new();
        state.on_file_rename(&manager_rename(dropin, 100 * SECOND));
        state.on_exec(&exec_event_full(
            2000,
            600,
            "systemctl",
            command,
            99 * SECOND,
        ));
        assert!(
            state.take_due_control_dropins(u64::MAX).is_empty(),
            "{command}"
        );
    }
}

#[test]
fn a_set_property_of_another_unit_long_ago_or_from_an_untrusted_image_explains_nothing() {
    let cases: [(&str, &str, u64); 3] = [
        ("systemctl set-property falco MemoryMax=1M", "", 99),
        ("systemctl set-property auditd MemoryMax=1M", "", 40),
        (
            "systemctl set-property auditd MemoryMax=1M",
            "/tmp/systemctl",
            99,
        ),
    ];
    for (command, image, at) in cases {
        let mut state = RuleState::new();
        let mut exec = exec_event_full(2000, 600, "systemctl", command, at * SECOND);
        exec.image_path = image.to_owned();
        state.on_exec(&exec);
        assert_eq!(
            dropin_alerts(state.on_file_rename_settled(&manager_rename(DROPIN, 100 * SECOND)))
                .len(),
            1,
            "{command} {image} {at}"
        );
    }
}

#[test]
fn one_call_that_writes_two_dropins_is_one_finding() {
    let mut state = RuleState::new();
    state.on_file_rename(&manager_rename(DROPIN, 100 * SECOND));
    state.on_file_rename(&manager_rename(
        "/etc/systemd/system.control/auditd.service.d/50-TasksMax.conf",
        100 * SECOND + 1_000,
    ));
    assert_eq!(state.take_due_control_dropins(u64::MAX).len(), 1);
}

#[test]
fn only_the_managers_rename_of_a_listed_units_limit_is_read() {
    for event in [
        // another process: not the manager's set-property path
        file_rename_event_full(2000, "mv", "/tmp/x", DROPIN, 100 * SECOND),
        // the manager writing an unlisted unit's or a harmless setting's drop-in
        manager_rename(
            "/etc/systemd/system.control/nginx.service.d/50-MemoryMax.conf",
            100 * SECOND,
        ),
        manager_rename(
            "/etc/systemd/system.control/auditd.service.d/50-Nice.conf",
            100 * SECOND,
        ),
    ] {
        let mut state = RuleState::new();
        assert!(
            dropin_alerts(state.on_file_rename_settled(&event)).is_empty(),
            "{}",
            event.new_path
        );
    }
}

#[test]
fn a_set_property_of_another_setting_of_the_unit_explains_nothing() {
    // the lab sequence: `systemctl set-property --runtime auditd TasksMax=50`, then a D-Bus
    // `CPUQuotaPerSecUSec` seven seconds later
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(
        2000,
        600,
        "systemctl",
        "systemctl set-property --runtime auditd TasksMax=50",
        93 * SECOND,
    ));
    assert!(
        dropin_alerts(state.on_file_rename_settled(&manager_rename(
            "/run/systemd/system.control/auditd.service.d/50-TasksMax.conf",
            93 * SECOND + 500_000_000,
        )))
        .is_empty()
    );
    let alerts = dropin_alerts(state.on_file_rename_settled(&manager_rename(
        "/etc/systemd/system.control/auditd.service.d/50-CPUQuota.conf",
        100 * SECOND,
    )));
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("CPUQuota"),
        "{}",
        alerts[0].message
    );
}
