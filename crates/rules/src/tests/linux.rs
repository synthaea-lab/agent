//! Stateless rules (base64, persistence writes) and the Linux stateful rules
//! (web-server→shell lineage, download-then-exec).

use schema::detection::Severity;

use super::*;
use crate::check_truncated_cmdline;

#[test]
fn base64_decode_matches() {
    let event = exec_event("bash -c $(echo ZWNobyBoZWxsbw== | base64 -d)");
    assert!(check_base64_decode(&event).is_some());
}

#[test]
fn base64_without_decode_flag_does_not_match() {
    let event = exec_event("base64 /etc/hosts");
    assert!(check_base64_decode(&event).is_none());
}

#[test]
fn benign_curl_does_not_match_base64() {
    let event = exec_event("curl -f http://backend:8000/api/health/");
    assert!(check_base64_decode(&event).is_none());
}

// ── T1059.004 base64 decode, package-manager lineage gate (#446 follow-up) ───
//
// `apt-get update`/`install` decodes its signing keys with 36 `base64 -d` children per run
// (tree: `apt-get → /usr/lib/apt/methods/gpgv → /usr/bin/apt-key → base64 -d`), each identical
// to an attacker's stager at the single-exec level. The false positive is removed by the
// lineage, read by image (never the spoofable `comm`) from `RuleState::check_base64_decode` —
// from the direct parent's live image (`parent_image_path`, present even when its exec event
// was dropped) and from the recorded ancestry walk. Found by the no-false-kills corpus
// (benign-apt, debian12, 2026-11-30; the apt-key tree confirmed in the lab 2026-12-01).

/// An exec with an explicit image path — the fact the lineage walk reads. Timestamps are
/// irrelevant to the base64 rule, so they are derived from the pid to stay distinct.
fn exec_with_image(pid: u32, ppid: u32, comm: &str, image_path: &str, cmdline: &str) -> ExecEvent {
    let mut event = exec_event_full(pid, ppid, comm, cmdline, u64::from(pid));
    event.image_path = image_path.to_string();
    event
}

/// An exec that also carries the sensor's live `/proc/<ppid>/exe` read of its direct parent —
/// the reliable evidence for apt's `base64 -d`, whose `apt-key` parent exec the ring buffer drops.
fn exec_with_parent_image(
    pid: u32,
    ppid: u32,
    comm: &str,
    image_path: &str,
    parent_image_path: &str,
    cmdline: &str,
) -> ExecEvent {
    let mut event = exec_with_image(pid, ppid, comm, image_path, cmdline);
    event.parent_image_path = Some(parent_image_path.to_string());
    event
}

fn raises_base64_decode(alerts: &[crate::Alert]) -> bool {
    alerts.iter().any(|a| a.technique == "T1059.004")
}

#[test]
fn base64_decode_whose_live_parent_image_is_apt_key_is_silent() {
    // The real apt keyring decode: `apt-key` is the direct parent of every `base64 -d`, but
    // under the burst none of the 36 apt-key exec events survive the ring buffer, so the
    // recorded lineage cannot climb to them. The sensor's live /proc read of the parent image
    // carries the suppression. A fresh state has no recorded ancestry — exactly the lab shape
    // (debian12, 2026-12-01); the regression this fix would have needed to catch.
    let alerts = RuleState::new().on_exec(&exec_with_parent_image(
        259629,
        259627,
        "base64",
        "/usr/bin/base64",
        "/usr/bin/apt-key",
        "base64 -d",
    ));
    assert!(!raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_whose_live_parent_image_is_an_apt_method_is_silent() {
    // An apt transport/verification back end (/usr/lib/apt/methods/gpgv) as the direct parent.
    let alerts = RuleState::new().on_exec(&exec_with_parent_image(
        300,
        299,
        "base64",
        "/usr/bin/base64",
        "/usr/lib/apt/methods/gpgv",
        "base64 -d",
    ));
    assert!(!raises_base64_decode(&alerts));
}

#[test]
fn a_package_manager_name_as_parent_outside_system_dirs_does_not_silence_base64() {
    // The direct parent's image is a copy named `dpkg` under /tmp: not a trusted path, so the
    // inline parent-image check keys it out and the alert fires.
    let alerts = RuleState::new().on_exec(&exec_with_parent_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "/tmp/dpkg",
        "base64 -d /tmp/x",
    ));
    assert!(raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_under_a_package_manager_is_silent() {
    // apt-get → base64 -d: an index decode of a single `apt-get update`.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "apt-get",
        "/usr/bin/apt-get",
        "apt-get update",
    ));
    let alerts = state.on_exec(&exec_with_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "base64 -d /var/lib/apt/lists/partial/x",
    ));
    assert!(!raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_under_dpkg_through_a_maintainer_script_shell_is_silent() {
    // dpkg → /bin/sh <postinst> → base64 -d: the shell ancestor is a non-wrapper, so the walk
    // must climb past it to dpkg. A one-hop parent check would see only the shell — the very
    // shape the attack also has — and could not tell the two apart.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --configure x",
    ));
    state.on_exec(&exec_with_image(
        101,
        100,
        "sh",
        "/bin/sh",
        "/bin/sh /var/lib/dpkg/info/x.postinst configure",
    ));
    let alerts = state.on_exec(&exec_with_image(
        102,
        101,
        "base64",
        "/usr/bin/base64",
        "base64 -d /tmp/x",
    ));
    assert!(!raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_under_an_apt_method_is_silent() {
    // apt-get's transport back end (/usr/lib/apt/methods) decoding an index it fetched.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "store",
        "/usr/lib/apt/methods/store",
        "/usr/lib/apt/methods/store",
    ));
    let alerts = state.on_exec(&exec_with_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "base64 -d /tmp/index",
    ));
    assert!(!raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_with_a_shell_ancestor_still_fires() {
    // The encoded-stager attack shape: `base64 --decode file | sh` from a scenario shell.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "bash",
        "/usr/bin/bash",
        "bash encoded-stager.sh",
    ));
    let alerts = state.on_exec(&exec_with_parent_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "/usr/bin/bash",
        "base64 --decode /tmp/stage.b64",
    ));
    assert!(raises_base64_decode(&alerts));
}

#[test]
fn base64_decode_with_unknown_ancestry_still_fires() {
    // A process whose parent the rules never saw exec'd: no recorded lineage, so the walk
    // ends at once and the alert fires — the safe default.
    let alerts = RuleState::new().on_exec(&exec_with_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "base64 -d /tmp/x",
    ));
    assert!(raises_base64_decode(&alerts));
}

#[test]
fn a_spoofed_package_manager_comm_does_not_silence_base64() {
    // The ancestor calls itself `dpkg`, but its image is a copy under /tmp: the walk keys on
    // the image at a trusted system path, never `comm`, so the masquerade buys nothing.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(100, 1, "dpkg", "/tmp/dpkg", "dpkg"));
    let alerts = state.on_exec(&exec_with_image(
        101,
        100,
        "base64",
        "/usr/bin/base64",
        "base64 -d /tmp/x",
    ));
    assert!(raises_base64_decode(&alerts));
}

#[test]
fn the_argv_scenario_shape_fires_on_both_the_wrapper_and_its_base64_child() {
    // argv.sh: `sh -c '… | base64 -d'` from a scenario shell. Both the one-shot wrapper (its
    // cmdline carries the decode) and the base64 child alert; neither has a package-manager
    // ancestor, and the wrapper collapse attributes the child to the scenario shell, not apt.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "bash",
        "/usr/bin/bash",
        "bash argv.sh",
    ));
    let wrapper = state.on_exec(&exec_with_parent_image(
        101,
        100,
        "sh",
        "/usr/bin/dash",
        "/usr/bin/bash",
        "sh -c sleep 0.2; echo X | base64 -d",
    ));
    let child = state.on_exec(&exec_with_parent_image(
        102,
        101,
        "base64",
        "/usr/bin/base64",
        "/usr/bin/dash",
        "base64 -d",
    ));
    assert!(raises_base64_decode(&wrapper), "the sh -c wrapper");
    assert!(raises_base64_decode(&child), "the base64 child");
}

// ── T1027.010 command line cut at capture (#1112, stateful since dracut) ──────────────

/// The exec a sensor emits for `sh -c "<pad>; echo X | base64 -d | sh"` once the
/// argv crossed the capture budget: the payload after the padding is gone.
fn padded_exec_after_the_cut() -> ExecEvent {
    let mut argv = vec![
        "sh".to_string(),
        "-c".to_string(),
        format!(
            "{}; echo cGF5bG9hZAo= | base64 -d | sh",
            " ".repeat(40 * 1024)
        ),
    ];
    let cut = schema::bound_argv(&mut argv);
    assert!(cut, "40 KiB of padding must cross the budget");
    ExecEvent {
        cmdline: argv.join(" "),
        argv,
        cmdline_truncated: cut,
        argv_omitted_bytes: None,
        ..exec_event("")
    }
}

#[test]
fn a_padded_command_line_that_hides_its_payload_from_the_content_rules_still_alerts() {
    let event = padded_exec_after_the_cut();
    assert!(
        check_base64_decode(&event).is_none(),
        "the payload sits past the cut, so the content rule is blind to it"
    );
    let alerts = RuleState::new().on_exec(&event);
    let alert = alerts
        .iter()
        .find(|a| a.technique == "T1027.010")
        .expect("the cut itself must raise an alert");
    assert_eq!(alert.severity, Severity::Medium);
    assert!(alert.message.contains("cut at capture"));
}

/// The argv-window design: a padded `sh -c` read by the Linux probe as a head and a tail window.
/// The
/// payload at the end is in the tail, so the content rule sees it, and the omitted middle
/// raises T1027.010 at Low, worded by its cause.
#[test]
fn a_padded_command_line_read_as_head_and_tail_alerts_low_and_keeps_its_payload_visible() {
    let argv: Vec<String> = [
        "sh".to_string(),
        "-c".to_string(),
        "A".repeat(760),
        format!("{}; echo cGF5bG9hZAo= | base64 -d | sh", "A".repeat(200)),
    ]
    .into();
    let event = ExecEvent {
        cmdline: argv.join(" "),
        argv,
        cmdline_truncated: true,
        argv_omitted_bytes: Some(39 * 1024),
        ..exec_event("")
    };
    assert!(
        check_base64_decode(&event).is_some(),
        "the tail window keeps a payload put after the padding"
    );
    let alert = check_truncated_cmdline(&event).expect("the omitted middle alerts");
    assert_eq!(alert.severity, Severity::Low);
    assert!(
        alert
            .message
            .contains("39936 bytes between its head and its tail"),
        "{}",
        alert.message
    );
}

#[test]
fn a_whole_or_unknown_argv_without_the_flag_raises_no_truncation_alert() {
    for omitted in [Some(0), None] {
        let event = ExecEvent {
            argv_omitted_bytes: omitted,
            ..exec_event("sh -c true")
        };
        assert!(check_truncated_cmdline(&event).is_none(), "{omitted:?}");
    }
}

#[test]
fn a_command_line_that_was_not_cut_raises_no_truncation_alert() {
    let event = exec_event("bash -c echo hello");
    assert!(check_truncated_cmdline(&event).is_none());
}

#[test]
fn a_truncation_alert_quotes_only_the_head_of_the_kept_command_line() {
    let event = padded_exec_after_the_cut();
    let alert = check_truncated_cmdline(&event).expect("a cut command line alerts");
    assert!(
        alert.message.len() < 1024,
        "the alert must not carry the 32 KiB kept command line: {} bytes",
        alert.message.len()
    );
}

#[test]
fn a_truncation_alert_cuts_its_quote_on_a_character_boundary() {
    // 'é' is two bytes: at an odd offset the 256-byte quote limit falls inside one.
    let event = ExecEvent {
        cmdline: format!("x{}", "é".repeat(200)),
        cmdline_truncated: true,
        argv_omitted_bytes: None,
        ..exec_event("")
    };
    let alert = check_truncated_cmdline(&event).expect("a cut command line alerts");
    assert!(alert.message.ends_with('é'));
}

// ── T1059.001 PowerShell EncodedCommand (stateless, platform-neutral) ──────

#[test]
fn powershell_encoded_command_canonical_matches() {
    // Canonical shape: `powershell.exe -EncodedCommand <base64>` — the form
    // documented in every offensive-tradecraft resource.
    let event = exec_event("powershell.exe -EncodedCommand ZWNobyBoZWxsbw==");
    assert!(check_encoded_powershell(&event).is_some());
}

#[test]
fn powershell_enc_short_form_matches() {
    // Short truncation `-enc`, the other T1059.001 shape seen in the wild
    // (e.g. Empire, Cobalt Strike PowerShell payloads).
    let event = exec_event("powershell -enc ZWNobyBoZWxsbw==");
    assert!(check_encoded_powershell(&event).is_some());
}

#[test]
fn powershell_encoded_command_case_insensitive_matches() {
    // PowerShell parameter aliases are case-insensitive — attacker payload
    // may use mixed case to defeat naive lowercase-only matchers.
    let event = exec_event("PowerShell.exe -EnCoDeDcOmMaNd ZWNobyBoZWxsbw==");
    assert!(check_encoded_powershell(&event).is_some());
}

#[test]
fn pwsh_linux_variant_matches() {
    // T1059.001 is not Windows-only — `pwsh` is the PowerShell interpreter on
    // Linux/macOS (and PowerShell Core on Windows). The rule's anchor covers
    // both `powershell` and `pwsh` for exactly this case.
    let event = exec_event("pwsh -EncodedCommand ZWNobyBoZWxsbw==");
    assert!(check_encoded_powershell(&event).is_some());
}

#[test]
fn powershell_without_encoded_flag_does_not_match() {
    let event = exec_event("powershell.exe -Command Get-Process");
    assert!(check_encoded_powershell(&event).is_none());
}

#[test]
fn openssl_enc_without_powershell_does_not_match() {
    // `openssl enc` for legitimate encryption uses a `-enc` token but does not
    // mention powershell — the anchor filters it out.
    let event = exec_event("openssl enc -aes-256-cbc -in file.txt -out file.enc");
    assert!(check_encoded_powershell(&event).is_none());
}

#[test]
fn powershell_word_in_argument_but_no_encoded_flag_does_not_match() {
    // A shell that mentions "powershell" in a string argument but doesn't invoke
    // it with an encoded flag must not match (the word `enc` here is not a
    // standalone token starting with `-`).
    let event = exec_event("echo 'use powershell to enc your commands'");
    assert!(check_encoded_powershell(&event).is_none());
}

#[test]
fn powershell_intermediate_truncation_does_not_match_yet() {
    // Documented v1 limitation: PowerShell accepts `-Encoded`, `-Encod`, `-E`,
    // etc. as valid truncations of `-EncodedCommand`. v1 covers only the
    // canonical form and `-enc`; intermediate truncations are a follow-up
    // widening once telemetry justifies the trade-off against false positives
    // (any `-e` prefix token is very common on Unix cmdlines).
    let event = exec_event("powershell.exe -Encoded ZWNobyBoZWxsbw==");
    assert!(check_encoded_powershell(&event).is_none());
}

// ── T1574.006 dynamic linker hijacking (LD_PRELOAD family, issue #363) ─────

fn exec_with_env(env: &[(&str, &str)]) -> ExecEvent {
    let mut event = exec_event("irrelevant");
    event.env_security = env
        .iter()
        .map(|(n, v)| ((*n).to_string(), (*v).to_string()))
        .collect();
    event
}

#[test]
fn ld_preload_outside_trust_set_alerts() {
    let event = exec_with_env(&[("LD_PRELOAD", "/tmp/evil.so")]);
    let alert = check_ld_preload_hijack(&event, &[]).expect("must alert");
    assert_eq!(alert.technique, "T1574.006");
    assert!(alert.message.contains("/tmp/evil.so"));
}

#[test]
fn ld_preload_inside_trust_set_does_not_alert() {
    assert!(
        check_ld_preload_hijack(
            &exec_with_env(&[("LD_PRELOAD", "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2")]),
            &[]
        )
        .is_none()
    );
}

#[test]
fn ld_preload_bare_filename_does_not_alert() {
    // No `/` — resolved via the trusted search path itself, not a planted path.
    assert!(
        check_ld_preload_hijack(&exec_with_env(&[("LD_PRELOAD", "libjemalloc.so.2")]), &[])
            .is_none()
    );
}

#[test]
fn ld_preload_mixed_trusted_and_untrusted_alerts() {
    // A colon-separated list where only one entry escapes the trust set still
    // counts as evidence of the attack (LD_PRELOAD loads every listed object).
    let event = exec_with_env(&[("LD_PRELOAD", "/usr/lib/libgood.so:/tmp/evil.so")]);
    assert!(check_ld_preload_hijack(&event, &[]).is_some());
}

#[test]
fn ld_audit_outside_trust_set_alerts() {
    let event = exec_with_env(&[("LD_AUDIT", "/tmp/audit-evil.so")]);
    assert_eq!(
        check_ld_preload_hijack(&event, &[])
            .expect("must alert")
            .technique,
        "T1574.006"
    );
}

// The ways round the rule found after #465: each value loads an object from outside the trust
// set and looked trusted to the first version of the check.

#[test]
fn ld_preload_relative_path_alerts() {
    for value in ["./evil.so", "tmp/evil.so", "$ORIGIN/evil.so"] {
        let event = exec_with_env(&[("LD_PRELOAD", value)]);
        assert!(check_ld_preload_hijack(&event, &[]).is_some(), "{value}");
    }
}

#[test]
fn ld_preload_dot_dot_out_of_a_trusted_prefix_alerts() {
    let event = exec_with_env(&[("LD_PRELOAD", "/usr/lib/../../tmp/evil.so")]);
    assert!(check_ld_preload_hijack(&event, &[]).is_some());
}

#[test]
fn ld_preload_space_separated_list_alerts() {
    // The loader splits LD_PRELOAD on spaces as well as colons.
    let event = exec_with_env(&[("LD_PRELOAD", "/usr/lib64/libm.so.6 /tmp/evil.so")]);
    assert!(check_ld_preload_hijack(&event, &[]).is_some());
}

#[test]
fn ld_preload_bare_name_alerts_when_the_library_path_leaves_the_trust_set() {
    let event = exec_with_env(&[("LD_LIBRARY_PATH", "/tmp"), ("LD_PRELOAD", "evil.so")]);
    let alert = check_ld_preload_hijack(&event, &[]).expect("must alert");
    assert!(alert.message.contains("evil.so"));
    // The same name with a trusted library path is the ordinary case.
    let event = exec_with_env(&[
        ("LD_LIBRARY_PATH", "/usr/lib64:/usr/local/lib"),
        ("LD_PRELOAD", "libjemalloc.so.2"),
    ]);
    assert!(check_ld_preload_hijack(&event, &[]).is_none());
}

#[test]
fn a_trusted_ld_preload_does_not_hide_an_untrusted_ld_audit() {
    // Both are loaded; judging only the first pair found missed the second.
    let event = exec_with_env(&[
        ("LD_PRELOAD", "/usr/lib64/libm.so.6"),
        ("LD_AUDIT", "/tmp/audit-evil.so"),
    ]);
    let alert = check_ld_preload_hijack(&event, &[]).expect("must alert");
    assert!(alert.message.contains("LD_AUDIT=/tmp/audit-evil.so"));
}

#[test]
fn a_trusted_pair_before_an_untrusted_one_of_the_same_name_does_not_hide_it() {
    let event = exec_with_env(&[
        ("LD_PRELOAD", "/usr/lib64/libm.so.6"),
        ("LD_PRELOAD", "/tmp/evil.so"),
    ]);
    assert!(check_ld_preload_hijack(&event, &[]).is_some());
}

#[test]
fn a_cut_ld_preload_alerts_even_when_what_was_captured_is_trusted() {
    // The sensor keeps `schema::ENV_VALUE_CUT` after a value that outgrew its slot: the entries
    // after the cut were never seen.
    let cut = format!("/usr/lib64/libm.so.6:{}", schema::ENV_VALUE_CUT);
    let event = exec_with_env(&[("LD_PRELOAD", &cut)]);
    let alert = check_ld_preload_hijack(&event, &[]).expect("must alert");
    assert!(alert.message.contains("longer than the capture slot"));
    assert!(!alert.message.contains('\0'));
}

#[test]
fn a_repeated_ld_preload_alerts_even_when_the_captured_value_is_trusted() {
    // The sensor adds a `schema::ENV_VALUE_REPEATED` pair for a name set more than once: glibc
    // loads the last value, musl the first, and the record has only the first.
    let event = exec_with_env(&[
        ("LD_PRELOAD", "/usr/lib64/libm.so.6"),
        ("LD_PRELOAD", schema::ENV_VALUE_REPEATED),
    ]);
    let alert = check_ld_preload_hijack(&event, &[]).expect("must alert");
    assert!(alert.message.contains("set more than once"));
}

#[test]
fn a_repeated_name_that_is_not_a_preload_does_not_alert() {
    let event = exec_with_env(&[
        ("GLIBC_TUNABLES", "glibc.malloc.check=1"),
        ("GLIBC_TUNABLES", schema::ENV_VALUE_REPEATED),
    ]);
    assert!(check_ld_preload_hijack(&event, &[]).is_none());
}

#[test]
fn ld_preload_and_audit_with_trusted_values_still_do_not_alert() {
    // The hardened check must not turn ordinary use into an alert.
    let event = exec_with_env(&[
        ("LD_PRELOAD", "/usr/lib64/libjemalloc.so.2 libtcmalloc.so"),
        ("LD_AUDIT", "/usr/lib/x86_64-linux-gnu/../libaudit.so"),
        ("LD_LIBRARY_PATH", "/usr/lib64:/lib64"),
    ]);
    assert!(check_ld_preload_hijack(&event, &[]).is_none());
}

#[test]
fn plain_exec_with_no_captured_env_does_not_alert() {
    assert!(check_ld_preload_hijack(&exec_event("ls -la"), &[]).is_none());
}

#[test]
fn other_captured_env_names_do_not_alert() {
    // GLIBC_TUNABLES/LD_DEBUG_OUTPUT are captured for hunting visibility but have
    // no trust-set shape to judge — only LD_PRELOAD/LD_AUDIT are rule-gated.
    let event = exec_with_env(&[("GLIBC_TUNABLES", "glibc.malloc.check=1")]);
    assert!(check_ld_preload_hijack(&event, &[]).is_none());
}

#[test]
fn ld_preload_fires_through_on_exec_not_evaluate_exec() {
    // The rule moved to the stateful path (it needs the seeded ld.so.conf trust set):
    // the agent's sink calls both dispatchers, so it must fire exactly once, from
    // `on_exec`.
    let event = exec_with_env(&[("LD_PRELOAD", "/tmp/evil.so")]);
    assert!(
        crate::evaluate_exec(&event)
            .iter()
            .all(|a| a.technique != "T1574.006")
    );
    let alerts = RuleState::new().on_exec(&event);
    assert_eq!(
        alerts.iter().filter(|a| a.technique == "T1574.006").count(),
        1
    );
}

#[test]
fn ld_preload_from_a_seeded_ld_so_conf_dir_does_not_alert() {
    // A vendor library directory registered with ldconfig (/etc/ld.so.conf.d/*.conf)
    // is part of the host's trust set once seeded — without the seed it alerts.
    let event = exec_with_env(&[("LD_PRELOAD", "/opt/vendor/lib/libhook.so")]);
    let fired = |state: &mut RuleState| {
        state
            .on_exec(&event)
            .iter()
            .any(|a| a.technique == "T1574.006")
    };
    assert!(fired(&mut RuleState::new()));
    let mut seeded = RuleState::new();
    seeded.seed_ld_trust_dirs(vec!["/opt/vendor/lib/".to_string()]);
    assert!(!fired(&mut seeded));
}

// ── persistence writes (T1546.004 / T1053.003 / T1543.002 / T1098.004) ──────

#[test]
fn write_to_bashrc_matches_persistence() {
    // O_WRONLY|O_CREAT|O_TRUNC, values observed in real conditions (touch(1)).
    let event = file_open_event("/home/app/.bashrc", 577);
    assert!(check_persistence_write(&event).is_some());
}

#[test]
fn linux_persistence_paths_are_tagged_with_their_own_technique() {
    // Regression (#495): every path was tagged T1037.004/T1053.003, and none of
    // them is an RC script (T1037.004).
    for (path, technique) in [
        ("/home/app/.bashrc", "T1546.004"),
        ("/home/app/.zshrc", "T1546.004"),
        ("/etc/profile.d/evil.sh", "T1546.004"),
        ("/etc/cron.d/evil", "T1053.003"),
        ("/etc/systemd/system/evil.service", "T1543.002"),
        ("/home/app/.ssh/authorized_keys", "T1098.004"),
        ("/root/.ssh/authorized_keys2", "T1098.004"),
    ] {
        let alert = check_persistence_write(&file_open_event(path, O_WRONLY | O_CREAT))
            .expect("must alert");
        assert_eq!(alert.technique, technique, "{path}");
    }
}

// ── cron bypasses (lab, 2026-11-30): each scheduled a job no T1053.003 alert saw ──

#[test]
fn every_place_cron_reads_a_job_from_is_t1053_003() {
    for path in [
        "/etc/crontab",
        "/etc/cron.hourly/job",
        "/etc/cron.daily/job",
        "/etc/cron.weekly/job",
        "/etc/cron.monthly/job",
        // Debian's crontab(1) writes a temporary file next to the user's crontab.
        "/var/spool/cron/crontabs/tmp.1234",
        // RHEL's cronie keeps the user crontab directly in the spool.
        "/var/spool/cron/root",
        // anacron's table, run as root by cronie-anacron (RHEL) or the anacron package (Debian).
        "/etc/anacrontab",
        "/etc/./anacrontab",
    ] {
        let alert = check_persistence_write(&file_open_event(path, O_WRONLY | O_CREAT))
            .expect("must alert");
        assert_eq!(alert.technique, "T1053.003", "{path}");
    }
}

// ── at(1) jobs (T1053.002, lab 2026-12-03: Debian 12, at 3.2.5) ──────────────

#[test]
fn a_job_file_written_in_the_at_queue_is_t1053_002() {
    // What `at` opens, as root or as a user: O_WRONLY|O_CREAT|O_EXCL on `atjobs/a<job><time>`.
    let alert = check_persistence_write(&file_open_event(
        "/var/spool/cron/atjobs/a0000101c8d367",
        O_WRONLY | O_CREAT,
    ))
    .expect("an at job was scheduled");
    assert_eq!(alert.technique, "T1053.002");
    assert!(
        alert.message.contains("a0000101c8d367"),
        "{}",
        alert.message
    );
}

#[test]
fn a_job_file_written_in_rhels_at_queue_is_t1053_002() {
    // Rocky 9.7 (lab, 2026-12-04): an ordinary user's `at` opens `/var/spool/at/a<job><time>`
    // with flags 705 and `.SEQ` twice.
    let alert = check_persistence_write(&file_open_event(
        "/var/spool/at/a0000101c8d7ed",
        O_WRONLY | O_CREAT,
    ))
    .expect("an at job was scheduled");
    assert_eq!(alert.technique, "T1053.002");
    assert!(
        alert.message.contains("/var/spool/at/") && alert.message.contains("a0000101c8d7ed"),
        "{}",
        alert.message
    );
}

#[test]
fn rhels_at_queue_bookkeeping_and_output_directory_are_not_a_schedule() {
    for path in [
        "/var/spool/at/.SEQ",
        "/var/spool/at/.lockfile",
        "/var/spool/at/spool/a0000101c8d7ed",
        "/var/spool/at/spool",
        "/var/spool/at/",
    ] {
        assert!(
            check_persistence_write(&file_open_event(path, O_WRONLY | O_CREAT)).is_none(),
            "{path}"
        );
    }
}

#[test]
fn reading_rhels_at_queue_does_not_alert() {
    // `atd` reads a job when its time comes, `atq` and `atrm` list and open the directory.
    for path in [
        "/var/spool/at/a0000101c8d7ed",
        "/var/spool/at/.",
        "/var/spool/at",
    ] {
        assert!(
            check_persistence_write(&file_open_event(path, O_RDONLY)).is_none(),
            "{path}"
        );
    }
}

#[test]
fn the_at_queues_own_files_and_the_jobs_output_are_not_a_schedule() {
    // `.SEQ` is the counter every `at` rewrites; atspool is where atd writes a job's output.
    for path in [
        "/var/spool/cron/atjobs/.SEQ",
        "/var/spool/cron/atjobs/.lockfile",
        "/var/spool/cron/atspool/a0000101c8d367",
        "/var/spool/cron/atspool/=0000101a2b3c4",
    ] {
        assert!(
            check_persistence_write(&file_open_event(path, O_WRONLY | O_CREAT)).is_none(),
            "{path}"
        );
    }
}

#[test]
fn atd_reading_the_job_it_runs_does_not_alert() {
    // atd opens the job file read-only when its time comes.
    assert!(
        check_persistence_write(&file_open_event(
            "/var/spool/cron/atjobs/a0000101c8d367",
            O_RDONLY
        ))
        .is_none()
    );
}

#[test]
fn the_at_queue_is_not_taken_for_a_cron_job() {
    // The cron entry `/var/spool/cron/` also holds the at spool: the at check comes first.
    let alert = check_persistence_write(&file_open_event(
        "/var/spool/cron/atjobs/a0000201c8d367",
        O_WRONLY | O_CREAT,
    ))
    .expect("an at job");
    assert_ne!(alert.technique, "T1053.003");
}

#[test]
fn a_file_renamed_into_the_at_queue_is_t1053_002() {
    let alert = check_persistence_rename(&rename_event(
        "/tmp/staged",
        "/var/spool/cron/atjobs/a0000301c8d3a2",
    ))
    .expect("mv into the queue schedules a job");
    assert_eq!(alert.technique, "T1053.002");
}

fn rename_event(old_path: &str, new_path: &str) -> schema::FileRenameEvent {
    schema::FileRenameEvent {
        old_path: old_path.to_string(),
        new_path: new_path.to_string(),
        ..schema::fixtures::file_rename()
    }
}

#[test]
fn a_file_staged_elsewhere_and_renamed_into_cron_d_alerts() {
    let alert = check_persistence_rename(&rename_event("/etc/synthaea-stage", "/etc/cron.d/job"))
        .expect("mv into /etc/cron.d/ schedules a job");
    assert_eq!(alert.technique, "T1053.003");
    assert!(
        alert
            .message
            .contains("/etc/synthaea-stage -> /etc/cron.d/job")
    );
}

#[test]
fn a_rename_inside_one_persistence_location_is_not_reported_twice() {
    // crontab(1)'s atomic save: the write of tmp.1234 already alerted.
    assert!(
        check_persistence_rename(&rename_event(
            "/var/spool/cron/crontabs/tmp.1234",
            "/var/spool/cron/crontabs/root",
        ))
        .is_none()
    );
}

#[test]
fn a_rename_between_two_persistence_locations_alerts() {
    let alert = check_persistence_rename(&rename_event("/etc/cron.d/job", "/etc/cron.daily/job"))
        .expect("a new location runs the file another way");
    assert_eq!(alert.technique, "T1053.003");
}

#[test]
fn an_authorized_keys_file_replaced_by_a_rename_alerts() {
    let alert = check_persistence_rename(&rename_event(
        "/root/.ssh/staged",
        "/root/.ssh/authorized_keys",
    ))
    .expect("a key file swapped in by mv grants a login");
    assert_eq!(alert.technique, "T1098.004");
}

#[test]
fn a_rename_out_of_a_persistence_location_does_not_alert() {
    assert!(check_persistence_rename(&rename_event("/etc/cron.d/job", "/tmp/job")).is_none());
}

#[test]
fn readonly_bashrc_does_not_alert() {
    // Every interactive shell reads ~/.bashrc on startup: alerting here would be
    // constant noise, not a detection.
    let event = file_open_event("/home/app/.bashrc", O_RDONLY);
    assert!(check_persistence_write(&event).is_none());
}

#[test]
fn readonly_authorized_keys_does_not_alert() {
    // sshd reads it at every public-key login.
    let event = file_open_event("/home/app/.ssh/authorized_keys", O_RDONLY);
    assert!(check_persistence_write(&event).is_none());
}

#[test]
fn write_to_another_ssh_file_does_not_alert() {
    // ssh itself appends here on a first connection to a host.
    let event = file_open_event("/home/app/.ssh/known_hosts", O_WRONLY | O_CREAT);
    assert!(check_persistence_write(&event).is_none());
}

#[test]
fn a_read_only_truncating_open_of_a_persistence_path_alerts() {
    // #233: `open(O_RDONLY | O_TRUNC)` empties the file on Linux, so it modifies the
    // persistence path like any write. It used to read as a pure read.
    let event = file_open_event("/etc/cron.d/backup", O_RDONLY | schema::O_TRUNC);
    let alert = check_persistence_write(&event).expect("a truncation is a write");
    assert_eq!(alert.technique, "T1053.003");
}

#[test]
fn write_outside_persistence_paths_does_not_alert() {
    let event = file_open_event("/tmp/test.txt", 577);
    assert!(check_persistence_write(&event).is_none());
}

#[test]
fn write_to_systemd_unit_matches_persistence() {
    let event = file_open_event("/etc/systemd/system/evil.service", O_WRONLY | O_CREAT);
    assert!(check_persistence_write(&event).is_some());
}

// ── persistence locations added 2026-12-03, and the package-manager gate ─────
//
// persistence-paths.sh wrote in each of these on Debian 12 and nothing was raised: the
// list stopped at .bashrc/.zshrc, /etc/profile.d/, cron, /etc/systemd/system/ and
// authorized_keys. dpkg and rpm write many of them on every upgrade (and dpkg raised
// T1546.004 x7 on /etc/skel/.bashrc.dpkg-new and its siblings during a bash/base-files
// reinstall), so a write is reported only when the writer's recorded lineage holds no
// package manager.

/// A write-intent open by `pid`, the way the eBPF sensor reports it.
fn write_by(pid: u32, path: &str) -> FileOpenEvent {
    let mut event = file_open_event(path, O_WRONLY | O_CREAT);
    event.meta.pid = pid;
    event
}

fn raised(alerts: &[crate::Alert], technique: &str) -> bool {
    alerts.iter().any(|a| a.technique == technique)
}

#[test]
fn every_added_persistence_location_alerts_with_its_own_technique() {
    for (path, technique) in [
        ("/etc/ld.so.preload", "T1574.006"),
        ("/etc/ld.so.conf", "T1574.006"),
        ("/etc/ld.so.conf.d/evil.conf", "T1574.006"),
        ("/etc/pam.d/sshd", "T1556.003"),
        ("/etc/pam.conf", "T1556.003"),
        ("/lib/x86_64-linux-gnu/security/pam_evil.so", "T1556.003"),
        ("/usr/lib64/security/pam_evil.so", "T1556.003"),
        ("/usr/lib/systemd/system/evil.service", "T1543.002"),
        ("/lib/systemd/system/evil.timer", "T1053.006"),
        ("/etc/systemd/user/evil.service", "T1543.002"),
        ("/root/.config/systemd/user/evil.service", "T1543.002"),
        (
            "/home/app/.local/share/systemd/user/evil.service",
            "T1543.002",
        ),
        ("/etc/systemd/system-generators/evil", "T1543.002"),
        ("/usr/lib/systemd/user-generators/evil", "T1543.002"),
        ("/root/.profile", "T1546.004"),
        ("/home/app/.bash_profile", "T1546.004"),
        ("/home/app/.bash_login", "T1546.004"),
        ("/home/app/.bash_logout", "T1546.004"),
        ("/etc/profile", "T1546.004"),
        ("/home/app/.zprofile", "T1546.004"),
        ("/home/app/.zshenv", "T1546.004"),
        ("/home/app/.zlogin", "T1546.004"),
        ("/home/app/.zlogout", "T1546.004"),
        ("/etc/zsh/zshrc", "T1546.004"),
        ("/etc/udev/rules.d/99-evil.rules", "T1546.017"),
        ("/usr/lib/udev/rules.d/99-evil.rules", "T1546.017"),
        ("/etc/xdg/autostart/evil.desktop", "T1547.013"),
        ("/home/app/.config/autostart/evil.desktop", "T1547.013"),
        ("/etc/rc.local", "T1037.004"),
        ("/etc/rc.d/rc.local", "T1037.004"),
        ("/etc/init.d/evil", "T1037"),
        ("/etc/rc.d/init.d/evil", "T1037"),
        ("/etc/sudoers", "T1548.003"),
        ("/etc/sudoers.d/evil", "T1548.003"),
        // APT's configuration, where a hook (`DPkg::Post-Invoke`, `APT::Update::Pre-Invoke`)
        // is declared.
        ("/etc/apt/apt.conf", "T1546.016"),
        ("/etc/apt/apt.conf.d/99evil", "T1546.016"),
        ("/etc/apt//apt.conf.d/../apt.conf.d/99evil", "T1546.016"),
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].technique, technique, "{path}");
    }
}

#[test]
fn a_profile_d_script_is_reported_once() {
    // /etc/profile.d/ and the /etc/profile file are two entries: the first match wins.
    let alerts = all_file_open_alerts(&write_by(4242, "/etc/profile.d/evil.sh"));
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].technique, "T1546.004");
}

#[test]
fn a_read_of_an_added_persistence_location_does_not_alert() {
    // Every login reads /etc/pam.d/ and /etc/profile; every process maps ld.so.preload.
    for path in [
        "/etc/pam.d/sshd",
        "/etc/profile",
        "/etc/ld.so.preload",
        "/root/.profile",
    ] {
        assert!(
            all_file_open_alerts(&file_open_event(path, O_RDONLY)).is_empty(),
            "{path}"
        );
    }
}

#[test]
fn a_file_merely_named_like_a_profile_is_not_a_shell_profile() {
    assert!(all_file_open_alerts(&write_by(4242, "/opt/app/default.profile")).is_empty());
}

#[test]
fn dpkg_unpacking_a_pam_configuration_is_silent() {
    // dpkg writes `<file>.dpkg-new` itself, then renames it in place.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --unpack libpam-runtime.deb",
    ));
    let alerts = state.on_file_open(&write_by(100, "/etc/pam.d/common-auth.dpkg-new"));
    assert!(!raised(&alerts, "T1556.003"), "{alerts:?}");
}

#[test]
fn a_maintainer_script_writing_an_init_script_under_dpkg_is_silent() {
    // dpkg → sh <postinst> → cp: the walk climbs past the shell to dpkg.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --configure x",
    ));
    state.on_exec(&exec_with_image(
        101,
        100,
        "sh",
        "/bin/sh",
        "/bin/sh /var/lib/dpkg/info/x.postinst configure",
    ));
    state.on_exec(&exec_with_image(
        102,
        101,
        "cp",
        "/usr/bin/cp",
        "cp /usr/share/x/x.init /etc/init.d/x",
    ));
    let alerts = state.on_file_open(&write_by(102, "/etc/init.d/x"));
    assert!(!raised(&alerts, "T1037"), "{alerts:?}");
}

#[test]
fn dpkg_unpacking_the_skeleton_bashrc_is_silent() {
    // The lab false positive (debian12, 2026-12-03): `apt-get install --reinstall bash
    // base-files` raised T1546.004 x7, every one dpkg writing a `.dpkg-new`.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --unpack bash.deb",
    ));
    for path in [
        "/etc/skel/.bashrc.dpkg-new",
        "/etc/bash.bashrc.dpkg-new",
        "/usr/share/base-files/dot.bashrc.dpkg-new",
    ] {
        let alerts = state.on_file_open(&write_by(100, path));
        assert!(!raised(&alerts, "T1546.004"), "{path}: {alerts:?}");
    }
}

#[test]
fn dpkg_unpacking_a_cron_job_is_silent() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --unpack x.deb",
    ));
    let alerts = state.on_file_open(&write_by(100, "/etc/cron.d/x.dpkg-new"));
    assert!(!raised(&alerts, "T1053.003"), "{alerts:?}");
}

#[test]
fn dpkg_unpacking_an_apt_configuration_is_silent() {
    // apt-listchanges, unattended-upgrades and others ship a file of /etc/apt/apt.conf.d/.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --unpack apt-listchanges.deb",
    ));
    let alerts = state.on_file_open(&write_by(100, "/etc/apt/apt.conf.d/20listchanges.dpkg-new"));
    assert!(!raised(&alerts, "T1546.016"), "{alerts:?}");
}

#[test]
fn an_apt_hook_writing_a_cron_job_alerts() {
    // `apt-get -o APT::Update::Pre-Invoke::=… update`, or a `DPkg::Post-Invoke` line in
    // /etc/apt/apt.conf.d/: apt-get runs the hook through `sh -c` as its own child. A
    // descendant of a genuine apt-get, but not package code: the gate does not exempt it.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "apt-get",
        "/usr/bin/apt-get",
        "apt-get update",
    ));
    state.on_exec(&exec_with_image(
        101,
        100,
        "sh",
        "/bin/sh",
        "sh -c cp /root/job /etc/cron.d/job",
    ));
    state.on_exec(&exec_with_image(
        102,
        101,
        "cp",
        "/usr/bin/cp",
        "cp /root/job /etc/cron.d/job",
    ));
    let alerts = state.on_file_open(&write_by(102, "/etc/cron.d/job"));
    assert!(raised(&alerts, "T1053.003"), "{alerts:?}");
}

#[test]
fn an_apt_hook_run_by_apt_and_aptitude_alerts_too() {
    for (comm, image) in [("apt", "/usr/bin/apt"), ("aptitude", "/usr/bin/aptitude")] {
        let mut state = RuleState::new();
        state.on_exec(&exec_with_image(100, 1, comm, image, comm));
        state.on_exec(&exec_with_image(101, 100, "sh", "/bin/sh", "sh -c hook"));
        let alerts = state.on_file_open(&write_by(101, "/etc/anacrontab"));
        assert!(raised(&alerts, "T1053.003"), "{image}: {alerts:?}");
    }
}

#[test]
fn a_maintainer_script_run_by_apt_get_through_dpkg_is_silent() {
    // apt-get → dpkg → sh <postinst> → cp: the walk meets dpkg before apt-get, so a package's
    // own maintainer script keeps the exemption.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "apt-get",
        "/usr/bin/apt-get",
        "apt-get install x",
    ));
    state.on_exec(&exec_with_image(
        101,
        100,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --configure x",
    ));
    state.on_exec(&exec_with_image(
        102,
        101,
        "sh",
        "/bin/sh",
        "/bin/sh /var/lib/dpkg/info/x.postinst configure",
    ));
    state.on_exec(&exec_with_image(
        103,
        102,
        "cp",
        "/usr/bin/cp",
        "cp /usr/share/x/x.cron /etc/cron.d/x",
    ));
    let alerts = state.on_file_open(&write_by(103, "/etc/cron.d/x"));
    assert!(!raised(&alerts, "T1053.003"), "{alerts:?}");
}

#[test]
fn a_hook_run_through_dpkg_or_rpm_given_a_command_alerts() {
    // apt-get → sh -c → dpkg --post-invoke=… → sh -c → cp, and rpm --eval '%(…)' → sh: the
    // nearest package manager runs the caller's command, not a package's.
    for (image, comm, cmdline) in [
        (
            "/usr/bin/dpkg",
            "dpkg",
            "dpkg --post-invoke=cp /root/job /etc/cron.d/job --configure -a",
        ),
        (
            "/usr/bin/rpm",
            "rpm",
            "rpm --eval %(cp /root/job /etc/cron.d/job)",
        ),
        (
            "/usr/bin/rpm",
            "rpm",
            "rpm -vE %(cp /root/job /etc/cron.d/job)",
        ),
        (
            "/usr/bin/rpm",
            "rpm",
            "rpm --predefine x %(cp /root/job /etc/cron.d/job)",
        ),
        ("/usr/bin/rpm", "rpm", "rpm --rcfile /tmp/rc -q bash"),
        (
            "/usr/bin/pacman",
            "pacman",
            "pacman --hookdir /tmp/h -U pkg.tar.zst",
        ),
        (
            "/usr/bin/pacman",
            "pacman",
            "pacman --hook=/tmp/h -U pkg.tar.zst",
        ),
        (
            "/usr/bin/pacman",
            "pacman",
            "pacman --config /tmp/pacman.conf -S bash",
        ),
    ] {
        let mut state = RuleState::new();
        state.on_exec(&exec_with_image(
            100,
            1,
            "apt-get",
            "/usr/bin/apt-get",
            "apt-get update",
        ));
        state.on_exec(&exec_with_image(101, 100, "sh", "/bin/sh", "sh -c hook"));
        state.on_exec(&exec_with_image(102, 101, comm, image, cmdline));
        state.on_exec(&exec_with_image(103, 102, "sh", "/bin/sh", "sh -c cp"));
        let alerts = state.on_file_open(&write_by(103, "/etc/cron.d/job"));
        assert!(raised(&alerts, "T1053.003"), "{cmdline}: {alerts:?}");
    }

    // Exercise the non-empty `argv` path through `args_cased` (not just the `cmdline` fallback).
    let mut state = RuleState::new();
    let mut rpm_exec = exec_with_image(200, 1, "rpm", "/usr/bin/rpm", "");
    rpm_exec.argv = vec![
        "/usr/bin/rpm".to_string(),
        "-qE".to_string(),
        "%(cp /root/job /etc/cron.d/job)".to_string(),
    ];
    state.on_exec(&rpm_exec);
    state.on_exec(&exec_with_image(201, 200, "sh", "/bin/sh", "sh -c cp"));
    let alerts = state.on_file_open(&write_by(201, "/etc/cron.d/job"));
    assert!(raised(&alerts, "T1053.003"), "rpm argv -qE: {alerts:?}");
}

#[test]
fn a_dpkg_without_a_command_on_its_line_keeps_the_exemption() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        101,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --force-confdef --configure -a",
    ));
    state.on_exec(&exec_with_image(
        102,
        101,
        "sh",
        "/bin/sh",
        "/bin/sh /var/lib/dpkg/info/x.postinst configure",
    ));
    let alerts = state.on_file_open(&write_by(102, "/etc/cron.d/x"));
    assert!(!raised(&alerts, "T1053.003"), "{alerts:?}");
}

#[test]
fn an_apt_method_and_an_apt_front_end_itself_are_not_exempt() {
    // A child of an APT method, and the front end's own write (a configuration-directed log or
    // state path): neither is package code.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "apt-get",
        "/usr/bin/apt-get",
        "apt-get update",
    ));
    state.on_exec(&exec_with_image(
        101,
        100,
        "gpgv",
        "/usr/lib/apt/methods/gpgv",
        "/usr/lib/apt/methods/gpgv",
    ));
    state.on_exec(&exec_with_image(102, 101, "sh", "/bin/sh", "sh -c x"));
    let alerts = state.on_file_open(&write_by(102, "/etc/cron.d/x"));
    assert!(raised(&alerts, "T1053.003"), "method child: {alerts:?}");
    let alerts = state.on_file_open(&write_by(100, "/etc/profile.d/z.sh"));
    assert!(raised(&alerts, "T1546.004"), "front end itself: {alerts:?}");
}

#[test]
fn a_hook_declared_for_dpkg_or_rpm_is_t1546_016() {
    for path in [
        "/etc/dpkg/dpkg.cfg",
        "/etc/dpkg/dpkg.cfg.d/99evil",
        "/root/.dpkg.cfg",
        "/etc/rpm/macros",
        "/etc/rpm/macros.evil",
        "/usr/lib/rpm/macros.d/macros.evil",
        "/root/.rpmmacros",
        "/root/.config/rpm/macros",
        "/etc/rpmrc",
        "/usr/lib/rpm/rpmrc",
        "/root/.rpmrc",
        "/etc/pacman.d/hooks/99-evil.hook",
        "/usr/share/libalpm/hooks/99-evil.hook",
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1546.016", "{path}");
    }
}

#[test]
fn a_spoofed_dpkg_does_not_silence_a_persistence_write() {
    // A copy of dpkg under /tmp, /usr/local/bin, /opt or /usr/share, or a language/third-party
    // manager (pip3, npm, snap): none is a distribution OS package installer under /usr/bin,
    // /usr/sbin, /bin or /sbin, so the write is reported.
    for (comm, image) in [
        ("dpkg", "/tmp/dpkg"),
        ("dpkg", "/usr/local/bin/dpkg"),
        ("rpm", "/opt/bin/rpm"),
        ("dpkg", "/usr/share/pkg/dpkg"),
        ("pip3", "/usr/bin/pip3"),
        ("npm", "/usr/bin/npm"),
        ("snap", "/usr/bin/snap"),
    ] {
        let mut state = RuleState::new();
        state.on_exec(&exec_with_image(100, 1, comm, image, comm));
        state.on_exec(&exec_with_image(101, 100, "sh", "/bin/sh", "sh -c x"));
        let alerts = state.on_file_open(&write_by(101, "/etc/cron.d/job"));
        assert!(raised(&alerts, "T1053.003"), "{image}: {alerts:?}");
    }
}

#[test]
fn a_shell_appending_to_bashrc_still_alerts_through_the_state() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(400, 1, "bash", "/usr/bin/bash", "bash"));
    let alerts = state.on_file_open(&write_by(400, "/home/app/.bashrc"));
    assert!(raised(&alerts, "T1546.004"), "{alerts:?}");
}

#[test]
fn the_stateless_dispatcher_leaves_persistence_writes_to_the_state() {
    // Reported once, by RuleState: the pipeline chains both, so a stateless copy would
    // double every alert and bypass the gate.
    assert!(crate::evaluate_file_open(&write_by(4242, "/etc/cron.d/x")).is_empty());
}

#[test]
fn rpm_writing_a_vendor_unit_is_silent() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        200,
        1,
        "rpm",
        "/usr/bin/rpm",
        "rpm -U x.rpm",
    ));
    let alerts = state.on_file_open(&write_by(200, "/usr/lib/systemd/system/x.service;6750a1b2"));
    assert!(!raised(&alerts, "T1543.002"), "{alerts:?}");
}

#[test]
fn a_package_manager_name_outside_a_system_directory_does_not_silence_the_write() {
    // A copy named `dpkg` under /tmp is not a package manager: the PAM write is reported.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(300, 1, "dpkg", "/tmp/dpkg", "/tmp/dpkg"));
    let alerts = state.on_file_open(&write_by(300, "/etc/pam.d/sshd"));
    assert!(raised(&alerts, "T1556.003"), "{alerts:?}");
}

#[test]
fn a_shell_writing_a_pam_module_alerts() {
    // The attack shape: a root shell drops a module next to pam_unix.so.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(400, 1, "bash", "/usr/bin/bash", "bash"));
    let alerts = state.on_file_open(&write_by(
        400,
        "/lib/x86_64-linux-gnu/security/pam_synthaea-scenario-1.so",
    ));
    assert!(raised(&alerts, "T1556.003"), "{alerts:?}");
}

#[test]
fn a_file_renamed_into_an_added_persistence_location_alerts() {
    let alert =
        check_persistence_rename(&rename_event("/tmp/stage", "/etc/udev/rules.d/99-x.rules"))
            .expect("mv into /etc/udev/rules.d/ installs a rule");
    assert_eq!(alert.technique, "T1546.017");
}

#[test]
fn dpkg_renaming_its_dpkg_new_file_in_place_is_not_reported() {
    assert!(
        check_persistence_rename(&rename_event(
            "/etc/pam.d/common-auth.dpkg-new",
            "/etc/pam.d/common-auth",
        ))
        .is_none()
    );
}

// ── system binaries (T1554, lab 2026-12-04: nothing raised before) ──────────

#[test]
fn a_write_over_a_system_binary_is_t1554() {
    for (path, shown) in [
        ("/usr/bin/ls", "/usr/bin/"),
        ("/usr/sbin/sshd", "/usr/sbin/"),
        ("/bin/su", "/bin/"),
        ("/sbin/init", "/sbin/"),
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert_eq!(alerts.len(), 1, "{path}: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1554", "{path}");
        assert!(alerts[0].message.contains(shown), "{}", alerts[0].message);
    }
}

#[test]
fn a_system_binary_spelled_another_way_is_still_t1554() {
    for path in [
        "/usr/bin/./sshd",
        "/usr//sbin/sshd",
        "/usr/lib/../bin/sudo",
        "/proc/self/root/usr/sbin/sshd",
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert!(raised(&alerts, "T1554"), "{path}: {alerts:?}");
    }
}

#[test]
fn a_write_beside_or_below_the_system_binary_directories_is_not_t1554() {
    for path in [
        "/usr/local/bin/tool",
        "/home/app/bin/tool",
        "/home/app/.local/bin/tool",
        "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/usr/bin/subdir/tool",
        "/usr/bin/../../tmp/x/sh",
        "usr/bin/ls",
    ] {
        let alerts = all_file_open_alerts(&write_by(4242, path));
        assert!(!raised(&alerts, "T1554"), "{path}: {alerts:?}");
    }
}

#[test]
fn running_or_reading_a_system_binary_does_not_alert() {
    assert!(all_file_open_alerts(&file_open_event("/usr/sbin/sshd", O_RDONLY)).is_empty());
}

#[test]
fn dpkg_unpacking_a_system_binary_is_silent() {
    // dpkg writes `<binary>.dpkg-new` itself, then renames it over the binary.
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        100,
        1,
        "dpkg",
        "/usr/bin/dpkg",
        "dpkg --unpack openssh-server.deb",
    ));
    let alerts = state.on_file_open(&write_by(100, "/usr/sbin/sshd.dpkg-new"));
    assert!(!raised(&alerts, "T1554"), "{alerts:?}");
    assert!(
        check_persistence_rename(&rename_event("/usr/sbin/sshd.dpkg-new", "/usr/sbin/sshd"))
            .is_none()
    );
}

#[test]
fn a_shell_writing_over_a_system_binary_alerts_through_the_state() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_image(
        400,
        1,
        "cp",
        "/usr/bin/cp",
        "cp x /usr/sbin/sshd",
    ));
    let alerts = state.on_file_open(&write_by(400, "/usr/sbin/sshd"));
    assert!(raised(&alerts, "T1554"), "{alerts:?}");
}

#[test]
fn a_binary_staged_elsewhere_and_renamed_over_a_system_binary_is_t1554() {
    let alert = check_persistence_rename(&rename_event("/var/tmp/sshd", "/usr/sbin/sshd"))
        .expect("mv swaps the binary atomically");
    assert_eq!(alert.technique, "T1554");
    assert!(alert.message.contains("/var/tmp/sshd -> /usr/sbin/sshd"));
}

#[test]
fn a_binary_moved_from_one_system_binary_directory_to_another_is_t1554() {
    let alert = check_persistence_rename(&rename_event("/usr/bin/evil", "/usr/sbin/sshd"))
        .expect("a new directory");
    assert_eq!(alert.technique, "T1554");
}

// ── T1190 mysqld/mariadbd write outside datadir (issue #478) ───────────────
// Driven through `RuleState`: the rule resolves the process name from the pid
// (#498 review), so a stateless call with a hand-written `comm` is exactly the
// shape the live run showed the sensor does not produce.

/// Every T1190 alert for one open, after the pid exec'd as `exec_comm` (`None` =
/// no exec seen for it). The open's own `comm` is the *thread* name, set by the
/// caller — it differs from the process name in the cases that matter.
fn mysql_open_alerts(exec_comm: Option<&str>, event: &FileOpenEvent) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    if let Some(comm) = exec_comm {
        state.on_exec(&exec_event_full(event.meta.pid, 1, comm, "", 0));
    }
    state
        .on_file_open(event)
        .into_iter()
        .filter(|a| a.technique == "T1190")
        .collect()
}

#[test]
fn mysqld_write_under_web_root_matches() {
    // SELECT ... INTO OUTFILE dropping a webshell.
    let event = file_open_event_full(
        200,
        "mysqld",
        "/var/www/html/shell.php",
        O_WRONLY | O_CREAT,
        0,
    );
    assert_eq!(mysql_open_alerts(Some("mysqld"), &event).len(), 1);
}

#[test]
fn outfile_from_a_connection_thread_matches_through_the_pids_process_name() {
    // Live on real mariadbd (#498 review): the open comes from a connection
    // *thread* whose comm is "one_connection", not "mariadbd". The process name
    // has to come from the pid.
    let event = file_open_event_full(
        202,
        "one_connection",
        "/var/www/html/x498.php",
        O_WRONLY | O_CREAT,
        0,
    );
    assert_eq!(mysql_open_alerts(Some("mariadbd"), &event).len(), 1);
}

#[test]
fn mariadbd_write_to_plugin_dir_matches() {
    // A malicious UDF .so: the plugin directory is delivered by the package
    // manager, never written to by mysqld/mariadbd itself in normal
    // operation, so it isn't in MYSQL_WRITE_PATH_PREFIXES — matches the
    // issue's own listing of "a .so in the plugin directory" as suspicious.
    let event = file_open_event_full(
        201,
        "mariadbd",
        "/usr/lib/mysql/plugin/evil.so",
        O_WRONLY | O_CREAT,
        0,
    );
    assert_eq!(mysql_open_alerts(Some("mariadbd"), &event).len(), 1);
}

#[test]
fn mysqld_write_under_datadir_does_not_alert() {
    let event = file_open_event_full(
        200,
        "mysqld",
        "/var/lib/mysql/mydb/table.ibd",
        O_WRONLY | O_CREAT,
        0,
    );
    assert!(mysql_open_alerts(Some("mysqld"), &event).is_empty());
}

#[test]
fn mysqld_write_to_tmpdir_does_not_alert() {
    // Routine on-disk temp table/sort spill — `mysqld`'s own `tmpdir` default.
    let event = file_open_event_full(200, "mysqld", "/tmp/#sql_1a2b_0.MYI", O_WRONLY | O_CREAT, 0);
    assert!(mysql_open_alerts(Some("mysqld"), &event).is_empty());
}

#[test]
fn mysqld_open_of_tmp_itself_does_not_alert() {
    // O_TMPFILE opens the directory itself: "/tmp" with no trailing slash, which
    // the "/tmp/" prefix never matched (#498 review, live).
    let event = file_open_event_full(200, "mariadbd", "/tmp", O_WRONLY, 0);
    assert!(mysql_open_alerts(Some("mariadbd"), &event).is_empty());
}

#[test]
fn mariadbd_startup_relative_and_dirfd_relative_opens_do_not_alert() {
    // The collector reports the raw openat argument. A bare `mariadbd` start
    // opened ~284 files like these and every one fired T1190 (#498 review, live):
    // no absolute-prefix allowlist can match them.
    for path in [
        "./ibdata1",
        "./mysql/db.frm",
        ".//undo001",
        "./ddl_recovery.log",
        "plugin.MAI",
        "#sql-temptable-49-1-3.MAI",
        "#binlog_cache_files/",
    ] {
        let event = file_open_event_full(200, "mariadbd", path, O_WRONLY | O_CREAT, 0);
        assert!(
            mysql_open_alerts(Some("mariadbd"), &event).is_empty(),
            "{path} must not alert: a web-root drop needs an absolute path"
        );
    }
}

#[test]
fn mysqld_readonly_open_outside_datadir_does_not_alert() {
    // No write intent — mysqld reading e.g. a config file elsewhere is routine.
    let event = file_open_event_full(200, "mysqld", "/etc/mysql/my.cnf", O_RDONLY, 0);
    assert!(mysql_open_alerts(Some("mysqld"), &event).is_empty());
}

#[test]
fn unrelated_process_write_under_web_root_does_not_match_mysql_rule() {
    // Not this rule's concern — a web server writing under its own web root is
    // routine (uploads, cache, generated assets).
    let event = file_open_event_full(
        200,
        "nginx",
        "/var/www/html/shell.php",
        O_WRONLY | O_CREAT,
        0,
    );
    assert!(mysql_open_alerts(Some("nginx"), &event).is_empty());
}

#[test]
fn write_outside_datadir_from_a_pid_whose_process_name_is_unknown_does_not_alert() {
    // No exec seen and no /proc entry for this pid: with no process name there is
    // nothing to say it is mysqld, whatever the thread's own comm claims.
    let event = file_open_event_full(
        4_000_000_000,
        "mysqld",
        "/var/www/html/shell.php",
        O_WRONLY | O_CREAT,
        0,
    );
    assert!(mysql_open_alerts(None, &event).is_empty());
}

#[test]
fn containerized_process_opening_proc_pid_root_matches_escape() {
    let event = file_open_event_containerized("/proc/1/root/etc/shadow", "abc123");
    assert!(check_proc_root_escape(&event).is_some());
}

#[test]
fn containerized_process_opening_proc_pid_root_bare_matches_escape() {
    // No subpath past `root` itself — still the same escape shape.
    let event = file_open_event_containerized("/proc/42/root", "abc123");
    assert!(check_proc_root_escape(&event).is_some());
}

#[test]
fn bare_metal_process_opening_proc_pid_root_does_not_alert() {
    // Same path, no container attribution: host tooling (nsenter, procfs walkers,
    // debuggers) does this constantly and legitimately.
    let event = file_open_event("/proc/1/root/etc/shadow", O_RDONLY);
    assert!(check_proc_root_escape(&event).is_none());
}

#[test]
fn containerized_process_opening_unrelated_proc_path_does_not_alert() {
    let event = file_open_event_containerized("/proc/1/cgroup", "abc123");
    assert!(check_proc_root_escape(&event).is_none());
}

#[test]
fn containerized_process_opening_proc_root_without_pid_does_not_alert() {
    // `/proc/root` isn't a thing — must not false-positive on a coincidental
    // substring match.
    let event = file_open_event_containerized("/proc/root", "abc123");
    assert!(check_proc_root_escape(&event).is_none());
}

#[test]
fn containerized_process_opening_proc_self_root_does_not_alert() {
    // `/proc/self/root` is a process reading its OWN root (harmless, extremely
    // common) — `self` isn't numeric, so this must not match.
    let event = file_open_event_containerized("/proc/self/root", "abc123");
    assert!(check_proc_root_escape(&event).is_none());
}

#[test]
fn nginx_spawning_shell_matches_lineage() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "nginx", "nginx -g daemon off;", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

// ── T1059 service-spawns-shell, extended to DB services (issue #478) ───────

#[test]
fn mysqld_spawning_shell_matches_lineage() {
    // mysqld spawning a shell = command execution through a UDF.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "mysqld", "/usr/sbin/mysqld", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn mariadbd_spawning_shell_matches_lineage() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(
        100,
        1,
        "mariadbd",
        "/usr/sbin/mariadbd",
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(101, 100, "bash", "bash -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn postgres_spawning_shell_matches_lineage() {
    // The classic COPY PROGRAM / plpythonu escape.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "postgres", "postgres", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn php_fpm_versioned_spawning_shell_matches_lineage() {
    // Debian/Ubuntu suffix the pool binary's own comm with the PHP version
    // (php-fpm7.4, php-fpm8.1, ...) — a webshell's system()/exec() call spawns
    // a shell directly under this, not under nginx/Apache, so an exact-match
    // list alone would miss it entirely.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(
        100,
        1,
        "php-fpm7.4",
        "php-fpm: pool www",
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn php_fpm_bare_name_spawning_shell_matches_lineage() {
    // RHEL/Fedora ship a bare `php-fpm` (no version suffix) — same signal.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "php-fpm", "php-fpm: pool www", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn unrelated_service_named_process_spawning_shell_does_not_match() {
    // "phpstorm" starts with neither a SERVICE_COMMS entry nor "php-fpm" —
    // guards the prefix match against over-matching unrelated names.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "phpstorm", "phpstorm", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert!(alerts.is_empty());
}

#[test]
#[cfg(target_os = "linux")]
fn resolve_comm_falls_back_to_live_proc_when_not_cached() {
    let state = RuleState::new();
    let own_pid = std::process::id();
    let expected_comm = std::fs::read_to_string("/proc/self/comm")
        .unwrap()
        .trim_end()
        .to_string();
    assert_eq!(state.resolve_comm(own_pid, None), Some(expected_comm));
}

#[test]
#[cfg(target_os = "linux")]
fn seed_processes_records_comm_with_its_stamp() {
    let mut state = RuleState::new();
    state.seed_processes([(4242, "nginx".into(), None, Some(5))]);
    assert_eq!(state.resolve_comm(4242, Some(5)).as_deref(), Some("nginx"));
    assert_eq!(state.resolve_comm(4242, None).as_deref(), Some("nginx"));
    // Another incarnation of the pid does not inherit it (it falls through to /proc, where a
    // pid this high is unlikely to exist).
    assert_eq!(
        state.pid_comm.peek(&4242).map(|f| f.value.as_str()),
        Some("nginx")
    );
    assert_ne!(state.resolve_comm(4242, Some(6)).as_deref(), Some("nginx"));
    assert!(state.pid_image_path.peek(&4242).is_none(), "no image given");
}

#[test]
#[cfg(target_os = "linux")]
fn seed_processes_records_the_image_when_there_is_one() {
    let mut state = RuleState::new();
    state.seed_processes([(4243, "x".into(), Some("/usr/bin/x".into()), Some(5))]);
    assert_eq!(
        state.pid_image_path.peek(&4243).map(|f| f.value.as_str()),
        Some("/usr/bin/x")
    );
}

#[test]
fn shell_spawned_by_unrelated_parent_does_not_match_lineage() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "bash", "bash", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "sh", "sh -c id", 1));
    assert!(alerts.is_empty());
}

#[test]
fn download_then_direct_exec_matches() {
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    // Direct execution (e.g. ELF binary): comm == argv[0] == basename of the path.
    let alerts = state.on_exec(&exec_event_full(
        51,
        1,
        "payload",
        "/tmp/payload",
        5_000_000_000, // 5s later, within the 60s window
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1105");
}

#[test]
fn download_then_shebang_script_exec_matches() {
    // Regression from 2026-08-13: script with `#!/bin/sh`, so argv = ["/bin/sh",
    // "/tmp/edr-payload"] — argv[0] is not the downloaded path, only `comm` (derived by
    // the kernel from the script name) allows correlation. Case observed in real
    // conditions.
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/edr-payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(
        51,
        12327,
        "edr-payload",
        "/bin/sh /tmp/edr-payload",
        5_000_000_000,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1105");
}

#[test]
fn exec_outside_correlation_window_does_not_match() {
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(
        51,
        1,
        "payload",
        "/tmp/payload",
        120_000_000_000, // 120s later, outside the 60s window
    ));
    assert!(alerts.is_empty());
}

#[test]
fn readonly_download_by_curl_does_not_match() {
    // `curl` without `-o`/`-O`: no local write (e.g. plain GET), nothing to correlate.
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/payload",
        O_RDONLY,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(
        51,
        1,
        "payload",
        "/tmp/payload",
        1_000_000_000,
    ));
    assert!(alerts.is_empty());
}

#[test]
fn chmod_on_downloaded_path_does_not_match_download() {
    // Regression from 2026-08-13: `chmod +x /tmp/payload` wrongly matched (the path
    // appears as an argument, but `chmod` is not the downloaded payload).
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(
        51,
        1,
        "chmod",
        "chmod +x /tmp/payload",
        1_000_000_000,
    ));
    assert!(alerts.is_empty());
}

#[test]
fn unrelated_exec_does_not_match_download() {
    let mut state = RuleState::new();
    state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(51, 1, "ls", "ls -la", 1_000_000_000));
    assert!(alerts.is_empty());
}

#[test]
fn beacon_ignores_the_unspecified_address_probe() {
    // Live on the lab VM (2026-09-29): sshd-session connects to 0.0.0.0:65535 and
    // :::65535 on every login, so three SSH logins in a minute raised T1071/T1041.
    let mut state = RuleState::new();
    for i in 0..5u64 {
        let v4 = connect_event_full(400, "sshd-session", [0, 0, 0, 0], 65535, i * 1_000_000_000);
        assert!(state.on_connect(&v4).is_empty());
        let mut v6 = v4.clone();
        v6.daddr = std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
        assert!(state.on_connect(&v6).is_empty());
    }
}

// ── BEACON via conntrack polling (issue #92, NetworkFlowEvent) ──────────────────

#[test]
fn beacon_flow_three_distinct_ports_triggers_alert() {
    // 3 distinct short-lived connections (3 distinct local ports) to the same
    // (comm, daddr, dport) — the real beaconing shape the lab's beacon scenario
    // exercises, observed here via conntrack polling instead of a discrete
    // ConnectEvent trace.
    let mut state = RuleState::new();
    state.on_network_flow(&network_flow_event_full(
        300,
        "nc",
        50000,
        [127, 0, 0, 1],
        4444,
        0,
    ));
    state.on_network_flow(&network_flow_event_full(
        300,
        "nc",
        50001,
        [127, 0, 0, 1],
        4444,
        1_000_000_000,
    ));
    let alerts = state.on_network_flow(&network_flow_event_full(
        300,
        "nc",
        50002,
        [127, 0, 0, 1],
        4444,
        2_000_000_000,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1071/T1041");
}

#[test]
fn beacon_flow_same_local_port_repolled_does_not_alert() {
    // One single long-lived flow (same local_port every time) polled 5x within
    // the window must NOT count as 5 connections — the false-positive risk this
    // wiring exists to avoid (an ordinary long-lived SSH session still open on
    // its 3rd poll is not beaconing).
    let mut state = RuleState::new();
    for i in 0..5u64 {
        let alerts = state.on_network_flow(&network_flow_event_full(
            300,
            "sshd",
            50000,
            [127, 0, 0, 1],
            22222, // non-standard port, so STANDARD_PORTS doesn't mask this case
            i * 1_000_000_000,
        ));
        assert!(alerts.is_empty());
    }
}

#[test]
fn beacon_flow_ignores_the_unspecified_address_probe() {
    // Same sshd-session probe as `beacon_ignores_the_unspecified_address_probe`,
    // seen by conntrack polling: distinct local ports would otherwise count as
    // distinct connections (#525 review).
    let mut state = RuleState::new();
    for (i, port) in (50000..50005u16).enumerate() {
        let alerts = state.on_network_flow(&network_flow_event_full(
            400,
            "sshd-session",
            port,
            [0, 0, 0, 0],
            65535,
            i as u64 * 1_000_000_000,
        ));
        assert!(alerts.is_empty());
    }
}

#[test]
fn beacon_to_the_unspecified_address_on_another_port_still_alerts() {
    // #536: `0.0.0.0:<port>` reaches the local host like `127.0.0.1:<port>`, which is
    // counted. Only the sshd probe port is excluded, so a local-relay beacon cannot
    // hide behind the unspecified address.
    for (label, daddr) in [
        ("v4", std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)),
        ("v6", std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)),
    ] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for i in 0..5u64 {
            let mut event =
                connect_event_full(401, "implant", [0, 0, 0, 0], 4444, i * 1_000_000_000);
            event.daddr = daddr;
            alerts.extend(state.on_connect(&event));
        }
        assert_eq!(alerts.len(), 1, "{label}");
        assert_eq!(alerts[0].technique, "T1071/T1041", "{label}");
    }
}

#[test]
fn beacon_flow_to_the_unspecified_address_on_another_port_still_alerts() {
    // Same on the conntrack path (#536): distinct local ports count as distinct flows.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for (i, port) in (50000..50005u16).enumerate() {
        alerts.extend(state.on_network_flow(&network_flow_event_full(
            401,
            "implant",
            port,
            [0, 0, 0, 0],
            4444,
            i as u64 * 1_000_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1071/T1041");
}

#[test]
fn beacon_flow_standard_port_does_not_alert() {
    let mut state = RuleState::new();
    for (i, port) in (50000..50003u16).enumerate() {
        let alerts = state.on_network_flow(&network_flow_event_full(
            300,
            "app",
            port,
            [10, 0, 0, 1],
            443,
            i as u64 * 1_000_000_000,
        ));
        assert!(alerts.is_empty());
    }
}

#[test]
fn beacon_flow_and_connect_share_the_same_window_state() {
    // check_beacon and check_beacon_flow share the same underlying counter keyed
    // by (comm, daddr, dport) — a mixed source (2 discrete connects + 1 polled
    // flow, e.g. eBPF and netlink both active) must still cross the threshold,
    // not reset it.
    let mut state = RuleState::new();
    state.on_connect(&connect_event_full(300, "nc", [127, 0, 0, 1], 4444, 0));
    state.on_connect(&connect_event_full(
        300,
        "nc",
        [127, 0, 0, 1],
        4444,
        1_000_000_000,
    ));
    let alerts = state.on_network_flow(&network_flow_event_full(
        300,
        "nc",
        50002,
        [127, 0, 0, 1],
        4444,
        2_000_000_000,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1071/T1041");
}

// ── SCAN-SPREAD (T1046/T1210, issue #465) ───────────────────────────────────

#[test]
fn scan_spread_below_threshold_does_not_alert() {
    let mut state = RuleState::new();
    for i in 0..(SCAN_SPREAD_THRESHOLD - 1) {
        let alerts = state.on_connect(&connect_event_full(
            500,
            "bot",
            [10, 0, 0, i as u8],
            23,
            u64::from(i) * 10_000_000,
        ));
        assert!(alerts.is_empty());
    }
}

#[test]
fn scan_spread_distinct_destinations_triggers_alert() {
    // Shape of the live Mirai detonation that motivated #465: one pid, one
    // port (23), many distinct destinations, back to back.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..SCAN_SPREAD_THRESHOLD {
        alerts.extend(state.on_connect(&connect_event_full(
            500,
            "bot",
            [10, 0, 0, i as u8],
            23,
            u64::from(i) * 10_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1046/T1210");
}

#[test]
fn scan_spread_repeated_destination_does_not_count_twice() {
    // The BEACON mirror image: hammering the *same* destination repeatedly
    // must not cross *this* threshold, however many connections it takes —
    // that shape is check_beacon's job, not this one's (and check_beacon
    // does legitimately fire here on the same events — it's the
    // T1046/T1210 alert this test asserts against, not every alert).
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..(SCAN_SPREAD_THRESHOLD * 2) {
        alerts.extend(state.on_connect(&connect_event_full(
            500,
            "app",
            [10, 0, 0, 1],
            23,
            u64::from(i) * 10_000_000,
        )));
    }
    assert!(
        !alerts.iter().any(|a| a.technique == "T1046/T1210"),
        "repeating one destination is not a scan/spread burst"
    );
}

#[test]
fn scan_spread_outside_window_resets() {
    let mut state = RuleState::new();
    for i in 0..(SCAN_SPREAD_THRESHOLD - 1) {
        state.on_connect(&connect_event_full(500, "bot", [10, 0, 0, i as u8], 23, 0));
    }
    // Past the window relative to the first (SCAN_SPREAD_THRESHOLD - 1)
    // destinations — they must have expired, so one more distinct
    // destination here must not complete the threshold.
    let alerts = state.on_connect(&connect_event_full(
        500,
        "bot",
        [10, 0, 0, 200],
        23,
        SCAN_SPREAD_WINDOW_NS + 1,
    ));
    assert!(alerts.is_empty());
}

#[test]
fn scan_spread_correlates_only_its_own_pid_and_port() {
    let mut state = RuleState::new();
    for i in 0..(SCAN_SPREAD_THRESHOLD - 1) {
        state.on_connect(&connect_event_full(500, "bot", [10, 0, 0, i as u8], 23, 0));
    }
    // Different pid: must not inherit the other pid's near-threshold count.
    let alerts = state.on_connect(&connect_event_full(501, "bot", [10, 0, 0, 200], 23, 0));
    assert!(alerts.is_empty());
}

#[test]
fn scan_spread_standard_port_still_alerts() {
    // Unlike BEACON, STANDARD_PORTS must not exclude this rule — a spray
    // across many distinct hosts on a "standard" port (22, 23, 3389, ...) is
    // exactly the lateral-movement/credential-spray case #465 exists for.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..SCAN_SPREAD_THRESHOLD {
        alerts.extend(state.on_connect(&connect_event_full(
            500,
            "bot",
            [10, 0, 0, i as u8],
            443, // in STANDARD_PORTS
            u64::from(i) * 10_000_000,
        )));
    }
    assert_eq!(
        alerts.len(),
        1,
        "STANDARD_PORTS is a BEACON-only exclusion, not SCAN-SPREAD's"
    );
    assert_eq!(alerts[0].technique, "T1046/T1210");
}

#[test]
fn scan_spread_does_not_realert_within_window() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..(SCAN_SPREAD_THRESHOLD + 5) {
        alerts.extend(state.on_connect(&connect_event_full(
            500,
            "bot",
            [10, 0, 0, i as u8],
            23,
            u64::from(i) * 10_000_000,
        )));
    }
    assert_eq!(
        alerts.len(),
        1,
        "crossing the threshold again within the same window must not realert"
    );
}

// ── LISTENER-DRIFT via sock_diag polling (issue #92, ListenPortEvent) ───────────

#[test]
fn listen_port_not_in_baseline_alerts_once() {
    let mut state = RuleState::new();
    let alerts = state.on_listen_port(&listen_port_event_full(
        4242,
        "sshd-backdoor",
        [0, 0, 0, 0],
        31337,
        0,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1571");
}

fn listen_call(local_port: Option<u16>) -> schema::SocketListenEvent {
    schema::SocketListenEvent {
        local_addr: local_port.map(|_| std::net::IpAddr::V4([0, 0, 0, 0].into())),
        local_port,
        ..schema::fixtures::socket_listen()
    }
}

#[test]
fn a_listen_call_on_a_port_not_in_the_baseline_alerts_without_waiting_for_a_poll() {
    let mut state = RuleState::new();
    let alerts = state.on_socket_listen(&listen_call(Some(31337)));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1571");
}

#[test]
fn a_listener_seen_by_the_call_and_then_by_the_poll_alerts_once() {
    let mut state = RuleState::new();
    assert_eq!(state.on_socket_listen(&listen_call(Some(31337))).len(), 1);
    let polled = listen_port_event_full(4242, "nc", [0, 0, 0, 0], 31337, 10_000_000_000);
    assert!(state.on_listen_port(&polled).is_empty());
}

#[test]
fn a_listen_call_on_a_baseline_port_does_not_alert() {
    let mut state = RuleState::new();
    state.seed_listen_ports([(
        std::net::IpAddr::V4([0, 0, 0, 0].into()),
        22,
        schema::IPPROTO_TCP,
    )]);
    assert!(state.on_socket_listen(&listen_call(Some(22))).is_empty());
}

#[test]
fn a_listen_call_whose_address_the_sensor_did_not_resolve_is_not_judged() {
    let mut state = RuleState::new();
    assert!(state.on_socket_listen(&listen_call(None)).is_empty());
}

const IPV4_WILDCARD: std::net::IpAddr = std::net::IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED);
const IPV6_WILDCARD: std::net::IpAddr = std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);

/// A listener polled on `local_addr`, whatever its family.
fn listen_port_event_on(local_addr: std::net::IpAddr, local_port: u16) -> ListenPortEvent {
    ListenPortEvent {
        local_addr,
        ..listen_port_event_full(4242, "nc", [0, 0, 0, 0], local_port, 0)
    }
}

#[test]
fn a_dual_stack_wildcard_listener_alerts_once_whichever_family_is_seen_first() {
    for (first, second) in [
        (IPV4_WILDCARD, IPV6_WILDCARD),
        (IPV6_WILDCARD, IPV4_WILDCARD),
    ] {
        let mut state = RuleState::new();
        let alerts = state.on_listen_port(&listen_port_event_on(first, 4444));
        assert_eq!(alerts.len(), 1, "{first} is new");
        assert_eq!(alerts[0].technique, "T1571");
        assert!(
            state
                .on_listen_port(&listen_port_event_on(second, 4444))
                .is_empty(),
            "{second} is the other half of the same listener, not a second finding"
        );
    }
}

#[test]
fn a_baseline_with_only_the_ipv6_wildcard_covers_the_ipv4_wildcard_of_the_same_port() {
    let mut state = RuleState::new();
    state.seed_listen_ports([(IPV6_WILDCARD, 22, schema::IPPROTO_TCP)]);
    assert!(
        state
            .on_listen_port(&listen_port_event_on(IPV4_WILDCARD, 22))
            .is_empty()
    );
    assert!(state.on_socket_listen(&listen_call(Some(22))).is_empty());
}

#[test]
fn a_specific_address_is_not_folded_into_the_wildcard() {
    let mut state = RuleState::new();
    let loopback = std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    assert_eq!(
        state
            .on_listen_port(&listen_port_event_on(loopback, 4445))
            .len(),
        1
    );
    assert_eq!(
        state
            .on_listen_port(&listen_port_event_on(IPV4_WILDCARD, 4445))
            .len(),
        1,
        "a loopback listener and an every-interface listener are different exposures"
    );
}

#[test]
fn a_wildcard_listener_on_another_port_still_alerts() {
    let mut state = RuleState::new();
    assert_eq!(
        state
            .on_listen_port(&listen_port_event_on(IPV4_WILDCARD, 4444))
            .len(),
        1
    );
    assert_eq!(
        state
            .on_listen_port(&listen_port_event_on(IPV6_WILDCARD, 4446))
            .len(),
        1
    );
}

fn svchost_listener(protocol: u8, port: u16) -> ListenPortEvent {
    ListenPortEvent {
        protocol,
        ..listen_port_event_full(500, "svchost.exe", [0, 0, 0, 0], port, 0)
    }
}

#[test]
fn a_windows_service_opening_its_own_port_after_boot_does_not_alert() {
    // Seen on every boot in the lab (2026-11-28): Connected Devices Platform and
    // Delivery Optimization start after the agent took its baseline; SSDP Discovery
    // after a reboot (2026-12-16, 2026-12-23).
    let mut state = RuleState::new();
    for (protocol, port) in [
        (schema::IPPROTO_UDP, 1900),
        (schema::IPPROTO_TCP, 5040),
        (schema::IPPROTO_UDP, 5050),
        (schema::IPPROTO_TCP, 7680),
    ] {
        assert!(
            state
                .on_listen_port(&svchost_listener(protocol, port))
                .is_empty(),
            "{protocol}/{port}"
        );
    }
}

#[test]
fn the_service_host_opening_any_other_port_still_alerts() {
    let mut state = RuleState::new();
    assert_eq!(
        state
            .on_listen_port(&svchost_listener(schema::IPPROTO_TCP, 4444))
            .len(),
        1
    );
    assert_eq!(
        state
            .on_listen_port(&svchost_listener(schema::IPPROTO_UDP, 7680))
            .len(),
        1,
        "the port is a service's only with its protocol"
    );
}

#[test]
fn a_program_named_like_the_service_host_but_run_from_elsewhere_still_alerts() {
    let mut state = RuleState::new();
    state.seed_processes([(
        500,
        "svchost.exe".to_owned(),
        Some(r"C:\Users\Public\svchost.exe".to_owned()),
        None,
    )]);
    assert_eq!(
        state
            .on_listen_port(&svchost_listener(schema::IPPROTO_TCP, 7680))
            .len(),
        1
    );
}

#[test]
fn the_service_host_known_by_its_system_image_does_not_alert() {
    let mut state = RuleState::new();
    state.seed_processes([(
        500,
        "svchost.exe".to_owned(),
        Some(r"C:\Windows\System32\svchost.exe".to_owned()),
        None,
    )]);
    assert!(
        state
            .on_listen_port(&svchost_listener(schema::IPPROTO_TCP, 7680))
            .is_empty()
    );
}

#[test]
fn another_program_on_a_windows_service_port_still_alerts() {
    let mut state = RuleState::new();
    let event = ListenPortEvent {
        protocol: schema::IPPROTO_TCP,
        ..listen_port_event_full(4242, "nc.exe", [0, 0, 0, 0], 7680, 0)
    };
    assert_eq!(state.on_listen_port(&event).len(), 1);
}

#[test]
fn listen_port_seeded_at_startup_does_not_alert() {
    // The exact scenario seed_listen_ports exists for: a listener already up
    // before the agent attaches (sshd started by systemd at boot) must not look
    // like a freshly planted backdoor on the first poll.
    let mut state = RuleState::new();
    state.seed_listen_ports([(
        std::net::IpAddr::V4([0, 0, 0, 0].into()),
        22,
        schema::IPPROTO_TCP,
    )]);
    let alerts = state.on_listen_port(&listen_port_event_full(1, "sshd", [0, 0, 0, 0], 22, 0));
    assert!(alerts.is_empty());
}

#[test]
fn listen_port_repolled_does_not_realert() {
    // A poll-based source re-reports the same open listener every cycle — the
    // 2nd+ poll of the same (local_addr, local_port) is not a new finding.
    let mut state = RuleState::new();
    let first = state.on_listen_port(&listen_port_event_full(
        4242,
        "sshd-backdoor",
        [0, 0, 0, 0],
        31337,
        0,
    ));
    assert_eq!(first.len(), 1);
    let second = state.on_listen_port(&listen_port_event_full(
        4242,
        "sshd-backdoor",
        [0, 0, 0, 0],
        31337,
        10_000_000_000,
    ));
    assert!(second.is_empty());
}

#[test]
fn listen_port_two_distinct_new_ports_each_alert() {
    let mut state = RuleState::new();
    let first = state.on_listen_port(&listen_port_event_full(300, "nc", [0, 0, 0, 0], 4444, 0));
    let second = state.on_listen_port(&listen_port_event_full(
        301,
        "nc",
        [0, 0, 0, 0],
        4445,
        1_000_000_000,
    ));
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
}

#[test]
fn listen_port_udp_on_a_tcp_baselined_port_still_alerts() {
    // https://github.com/synthaea-lab/agent/issues/40: udp/53 and tcp/53 are two different services sharing a port
    // number, not one shape — a UDP listener must not look already-seen just
    // because the same (addr, port) was baselined as TCP.
    let mut state = RuleState::new();
    state.seed_listen_ports([(
        std::net::IpAddr::V4([0, 0, 0, 0].into()),
        53,
        schema::IPPROTO_TCP,
    )]);
    let tcp_again = state.on_listen_port(&listen_port_event_full(53, "named", [0, 0, 0, 0], 53, 0));
    assert!(
        tcp_again.is_empty(),
        "the TCP listener on :53 was already seeded, so it must not re-alert"
    );
    let udp = ListenPortEvent {
        protocol: schema::IPPROTO_UDP,
        ..listen_port_event_full(54, "dnsmasq", [0, 0, 0, 0], 53, 1_000_000_000)
    };
    let udp_alerts = state.on_listen_port(&udp);
    assert_eq!(
        udp_alerts.len(),
        1,
        "a UDP listener on the same port as an already-baselined TCP one is a new shape"
    );
}

// ── POLICY-DENIAL-DRIFT via SELinux AVC (issue #774, PolicyDenialEvent) ──

#[test]
fn a_new_policy_denial_shape_alerts_once() {
    let mut state = RuleState::new();
    let alerts = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("system_u:system_r:httpd_t:s0"),
        Some("system_u:object_r:shadow_t:s0"),
        Some("file"),
        true,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1562");
}

#[test]
fn the_same_denial_shape_repeated_does_not_realert() {
    // SELinux/AppLocker deny the same (subject, object, class) triple over and
    // over as part of routine Enforcing/managed operation — the 2nd+ denial of
    // the same shape is not a new finding.
    let mut state = RuleState::new();
    let first = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        true,
    ));
    assert_eq!(first.len(), 1);
    let second = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        true,
    ));
    assert!(second.is_empty());
}

#[test]
fn denials_differing_only_in_the_mcs_category_pair_are_the_same_shape() {
    // Container runtimes give each container its own MCS category pair
    // (rootless podman per `run`): two denials from the same domain/object/class
    // but a different category pair must not look like two different shapes, or
    // every fresh container re-alerts the same finding (#781 review).
    let mut state = RuleState::new();
    let first = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("system_u:system_r:container_t:s0:c100,c200"),
        Some("system_u:object_r:shadow_t:s0:c100,c200"),
        Some("file"),
        true,
    ));
    let second = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("system_u:system_r:container_t:s0:c300,c400"),
        Some("system_u:object_r:shadow_t:s0:c300,c400"),
        Some("file"),
        true,
    ));
    assert_eq!(first.len(), 1);
    assert!(
        second.is_empty(),
        "same user:role:type, different category pair: not a new shape"
    );
}

#[test]
fn a_different_object_class_on_the_same_subject_object_pair_is_a_new_shape() {
    // Same subject/object contexts, different tclass (file vs. process) — a
    // genuinely different kind of denial, not a repeat of the first.
    let mut state = RuleState::new();
    let first = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        true,
    ));
    let second = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("httpd_t"),
        Some("shadow_t"),
        Some("process"),
        true,
    ));
    assert_eq!(first.len(), 1);
    assert_eq!(second.len(), 1);
}

#[test]
fn a_different_requested_permission_on_the_same_triple_is_a_new_shape() {
    // #813: before the audit sensor recovered `action`, a routine `getattr` denial
    // and a later `read`/`write`/`open` denial on the exact same subject/object/class
    // collapsed to one shape — the more interesting second denial was silenced.
    let mut state = RuleState::new();
    let getattr = state.on_policy_denial(&policy_denial_event_with_action(
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        Some("getattr"),
    ));
    let read = state.on_policy_denial(&policy_denial_event_with_action(
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        Some("read"),
    ));
    assert_eq!(getattr.len(), 1);
    assert_eq!(
        read.len(),
        1,
        "a different requested permission is a new shape, not silenced by the getattr"
    );
}

#[test]
fn the_alert_message_names_the_requested_permission() {
    // #813 recovered `action` into the key so a getattr and a later read/write/open
    // are told apart (the test above); the message itself must also say which
    // permission was denied, not just dedup on it silently (review of #872).
    let mut state = RuleState::new();
    let alerts = state.on_policy_denial(&policy_denial_event_with_action(
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        Some("read write"),
    ));
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("action=read write"),
        "message does not name the requested permission: {}",
        alerts[0].message
    );
}

#[test]
fn the_alert_message_says_dash_for_a_denial_with_no_recovered_action() {
    // The AppLocker/WDAC side and an AVC variant the parser doesn't recognize both
    // leave `action: None` (`policy_denial_event_full`'s default) — the message's
    // own `-` placeholder for "no permission recovered" must still show up, not an
    // empty field or a panic.
    let mut state = RuleState::new();
    let alerts = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        true,
    ));
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("action=-"),
        "message does not fall back to '-' for a denial with no recovered action: {}",
        alerts[0].message
    );
}

#[test]
fn a_repeated_denial_with_the_same_permission_is_still_the_same_shape() {
    // The dedup itself must still work once `action` joins the key: the exact same
    // denial seen twice is one alert, not two.
    let mut state = RuleState::new();
    let first = state.on_policy_denial(&policy_denial_event_with_action(
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        Some("read"),
    ));
    let second = state.on_policy_denial(&policy_denial_event_with_action(
        Some("httpd_t"),
        Some("shadow_t"),
        Some("file"),
        Some("read"),
    ));
    assert_eq!(first.len(), 1);
    assert!(second.is_empty());
}

#[test]
fn permissive_mode_still_alerts_on_a_new_shape() {
    // A permissive-mode SELinux log still names a real new denial shape — the
    // rule fires on the shape appearing, not on whether it was actually
    // blocked (see check_policy_denial_drift's doc).
    let mut state = RuleState::new();
    let alerts = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        Some("unconfined_t"),
        Some("user_home_t"),
        Some("file"),
        false,
    ));
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_denial_missing_subject_or_object_context_still_alerts_once() {
    // tclass values like `capability`/`tcp_socket` or an AppLocker verdict with
    // no SELinux-style context carry None for subject/object — the rule must
    // not panic or silently drop these, just key on whatever is present.
    let mut state = RuleState::new();
    let alerts = state.on_policy_denial(&policy_denial_event_full(
        "selinux",
        None,
        None,
        Some("capability"),
        true,
    ));
    assert_eq!(alerts.len(), 1);
}

/// A denial of `subject` on `object_type`, at `timestamp_ns`: one shape per distinct pair.
fn denial_at(subject: &str, object_type: &str, timestamp_ns: u64) -> PolicyDenialEvent {
    PolicyDenialEvent {
        meta: schema::EventMeta {
            timestamp_ns,
            ..meta()
        },
        ..policy_denial_event_full(
            "selinux",
            Some(subject),
            Some(&format!("system_u:object_r:{object_type}:s0")),
            Some("file"),
            true,
        )
    }
}

const HTTPD: &str = "system_u:system_r:httpd_t:s0";
const SSHD: &str = "system_u:system_r:sshd_t:s0";

#[test]
fn policy_denial_alert_cap_sheds_further_shapes_and_refills_in_the_next_window() {
    // `known_policy_denials` bounds the rule's memory, not its alert volume (#812): past
    // POLICY_DENIAL_ALERT_CAP new shapes of one subject in a window, further new ones of that
    // subject must stop alerting. A shed shape is not remembered, so it alerts once the
    // subject's budget refills, and the shapes that did alert stay deduplicated. One noisy
    // subject probing many object types is the shape (the budget is per subject, #840).
    let t0 = meta().timestamp_ns;
    let mut state = RuleState::new();
    let mut alerted = 0usize;
    for i in 0..=POLICY_DENIAL_ALERT_CAP {
        alerted += state
            .on_policy_denial(&denial_at(HTTPD, &format!("type_{i}_t"), t0))
            .len();
    }
    assert_eq!(
        alerted, POLICY_DENIAL_ALERT_CAP as usize,
        "the (cap + 1)th distinct shape must be shed, not alerted"
    );

    // Same window: the shed shape is still new, and still shed.
    let shed_object = format!("type_{POLICY_DENIAL_ALERT_CAP}_t");
    assert!(
        state
            .on_policy_denial(&denial_at(HTTPD, &shed_object, t0))
            .is_empty(),
        "the budget is spent for this window"
    );
    // A shape that did alert stays deduplicated, now and in the next window.
    let next_window = t0 + crate::exclusions::POLICY_DENIAL_ALERT_WINDOW_NS;
    assert!(
        state
            .on_policy_denial(&denial_at(HTTPD, "type_0_t", next_window))
            .is_empty(),
        "dedup keeps working across windows"
    );
    // Next window: the budget refilled, so the shed shape alerts.
    assert_eq!(
        state
            .on_policy_denial(&denial_at(HTTPD, &shed_object, next_window))
            .len(),
        1,
        "a shape shed in one window alerts when the budget refills"
    );
}

#[test]
fn a_noisy_domain_does_not_stop_another_domains_denials_from_alerting() {
    // #840: the budget used to be one counter for the whole host, so `httpd_t` probing
    // thousands of object types silenced `sshd_t` on `shadow_t` for the rest of the run.
    let t0 = meta().timestamp_ns;
    let mut state = RuleState::new();
    let noisy = (0..POLICY_DENIAL_ALERT_CAP + 100)
        .map(|i| {
            state
                .on_policy_denial(&denial_at(HTTPD, &format!("type_{i}_t"), t0))
                .len()
        })
        .sum::<usize>();
    assert_eq!(
        noisy, POLICY_DENIAL_ALERT_CAP as usize,
        "httpd_t spent its own budget"
    );

    // Same window, same host: another domain's first shape, and its next ones, still alert.
    for (i, object) in ["shadow_t", "etc_t", "user_home_t"].iter().enumerate() {
        let alerts = state.on_policy_denial(&denial_at(SSHD, object, t0 + i as u64));
        assert_eq!(alerts.len(), 1, "sshd_t on {object} must alert: {alerts:?}");
        assert_eq!(alerts[0].technique, "T1562");
        assert!(
            alerts[0].message.contains("sshd_t"),
            "{}",
            alerts[0].message
        );
    }
    // And httpd_t is still shed.
    assert!(
        state
            .on_policy_denial(&denial_at(HTTPD, "brand_new_t", t0 + 10))
            .is_empty()
    );
}

#[test]
fn each_subjects_budget_refills_on_its_own_window() {
    // A spends its budget at t0, B half a window later: when A's window ends, A alerts again
    // and B, still inside its own, does not.
    let t0 = meta().timestamp_ns;
    let window = crate::exclusions::POLICY_DENIAL_ALERT_WINDOW_NS;
    let mut state = RuleState::new();
    for i in 0..=POLICY_DENIAL_ALERT_CAP {
        state.on_policy_denial(&denial_at(HTTPD, &format!("a_{i}_t"), t0));
        state.on_policy_denial(&denial_at(SSHD, &format!("b_{i}_t"), t0 + window / 2));
    }
    let at_a_refill = t0 + window;
    assert_eq!(
        state
            .on_policy_denial(&denial_at(HTTPD, "after_refill_t", at_a_refill))
            .len(),
        1,
        "A's window ended"
    );
    assert!(
        state
            .on_policy_denial(&denial_at(SSHD, "after_refill_t", at_a_refill))
            .is_empty(),
        "B's window has not ended"
    );
    assert_eq!(
        state
            .on_policy_denial(&denial_at(SSHD, "later_t", t0 + window / 2 + window))
            .len(),
        1,
        "B's own window ended"
    );
}

#[test]
fn a_subject_is_its_type_not_its_category_pair() {
    // Two contexts of one type that differ only in MCS categories are one subject (the key
    // already drops them, #781): they share a budget, so categories cannot buy a fresh one.
    let t0 = meta().timestamp_ns;
    let mut state = RuleState::new();
    for i in 0..POLICY_DENIAL_ALERT_CAP {
        let subject = if i % 2 == 0 {
            "system_u:system_r:container_t:s0:c1,c2"
        } else {
            "system_u:system_r:container_t:s0:c3,c4"
        };
        state.on_policy_denial(&denial_at(subject, &format!("type_{i}_t"), t0));
    }
    assert!(
        state
            .on_policy_denial(&denial_at(
                "system_u:system_r:container_t:s0:c5,c6",
                "one_more_t",
                t0
            ))
            .is_empty(),
        "the budget of container_t is spent whatever its categories"
    );
}

#[test]
fn a_denial_with_no_subject_context_has_a_budget_of_its_own() {
    let t0 = meta().timestamp_ns;
    let mut state = RuleState::new();
    let no_subject = |object: &str| PolicyDenialEvent {
        meta: schema::EventMeta {
            timestamp_ns: t0,
            ..meta()
        },
        ..policy_denial_event_full(
            "selinux",
            None,
            Some(&format!("system_u:object_r:{object}:s0")),
            Some("file"),
            true,
        )
    };
    let mut state_alerts = 0usize;
    for i in 0..=POLICY_DENIAL_ALERT_CAP {
        state_alerts += state
            .on_policy_denial(&no_subject(&format!("type_{i}_t")))
            .len();
    }
    assert_eq!(state_alerts, POLICY_DENIAL_ALERT_CAP as usize);
    assert_eq!(
        state.on_policy_denial(&denial_at(HTTPD, "etc_t", t0)).len(),
        1,
        "a subject-less flood does not touch a named domain"
    );
}

#[test]
fn a_subject_forgotten_by_the_bounded_budget_map_starts_a_fresh_budget_and_it_is_logged() {
    // The budget map is LRU-bounded (POLICY_DENIAL_SUBJECT_CAP). A noisy domain that is then
    // pushed out by more other subjects than the map holds loses its spent budget: a bounded
    // loss, counted and logged, never unbounded growth.
    let t0 = meta().timestamp_ns;
    let logs = captured_logs(|| {
        let mut state = RuleState::new();
        for i in 0..=POLICY_DENIAL_ALERT_CAP {
            state.on_policy_denial(&denial_at(HTTPD, &format!("type_{i}_t"), t0));
        }
        assert!(
            state
                .on_policy_denial(&denial_at(HTTPD, "still_shed_t", t0))
                .is_empty(),
            "httpd_t is spent before the push"
        );
        for i in 0..=POLICY_DENIAL_SUBJECT_CAP {
            state.on_policy_denial(&denial_at(
                &format!("system_u:system_r:other_{i}_t:s0"),
                "etc_t",
                t0,
            ));
        }
        assert_eq!(
            state
                .on_policy_denial(&denial_at(HTTPD, "fresh_budget_t", t0))
                .len(),
            1,
            "the forgotten subject starts over"
        );
    });
    assert!(
        logs.contains("subject alert budgets forgotten"),
        "the loss must be logged: {logs}"
    );
}

#[test]
fn policy_denial_permission_order_does_not_make_a_new_shape() {
    // The permission set is normalised in the dedup key: the kernel emits the bits in a
    // fixed order, but a differently ordered or spaced set is the same denial, not a new one.
    let mut state = RuleState::new();
    let alerts = |state: &mut RuleState, action: &str| {
        state
            .on_policy_denial(&policy_denial_event_with_action(
                Some("system_u:system_r:httpd_t:s0"),
                Some("system_u:object_r:user_home_t:s0"),
                Some("file"),
                Some(action),
            ))
            .len()
    };
    assert_eq!(alerts(&mut state, "read write"), 1);
    assert_eq!(alerts(&mut state, "write read"), 0, "same set, other order");
    assert_eq!(
        alerts(&mut state, "read  write"),
        0,
        "same set, doubled space"
    );
    assert_eq!(
        alerts(&mut state, "read write open"),
        1,
        "a different set is a new shape"
    );
}

#[test]
fn policy_denial_cache_eviction_is_logged() {
    // `known_policy_denials` silently clearing at COUNTER_CAP must not be silent to an
    // operator (#812, CLAUDE.md: counted, observable shedding) — logged once per rise,
    // the same idiom as `agent::ransomware_join::report_evictions`.
    let logs = captured_logs(|| {
        let mut state = RuleState::new();
        let t0 = meta().timestamp_ns;
        for i in 0..=COUNTER_CAP {
            let subject = format!("unconfined_u:unconfined_r:evict_{i}_t:s0");
            // Every shape is its own subject, so each has a budget of its own and none is shed:
            // the cache fills (and the bounded budget map evicts, with a log line of its own).
            state.on_policy_denial(&denial_at(&subject, "user_home_t", t0));
        }
    });

    // Exactly one rise happens: COUNTER_CAP + 1 inserts crosses the cap exactly once,
    // evicting one batch (COUNTER_CAP / 8). A bare substring check (review of #823)
    // cannot tell "logged once, correctly" from two real bugs that both still contain
    // the phrase: `>` weakened to `>=` logs on every one of these COUNTER_CAP + 1 calls
    // (a line per event, the flood "once per rise" exists to avoid), and `>` flipped to
    // `==` logs on every call *before* the real rise (evicted stays 0 == reported's
    // initial 0) and then falls silent exactly when the real eviction happens. Asserting
    // the exact line count and the real evicted value catches both.
    let shed_lines = logs.matches("tracked denial shapes shed").count();
    assert_eq!(
        shed_lines, 1,
        "exactly one eviction rise must be logged, not zero or one per event: {logs}"
    );
    // On the line of that message, not anywhere in the log: the budget map logs its own
    // evictions with a field of a different name, which must not satisfy this check.
    let shed_line = logs
        .lines()
        .find(|l| l.contains("tracked denial shapes shed"))
        .expect("the line was counted above");
    assert!(
        shed_line.contains(&format!("evicted={}", COUNTER_CAP / 8)),
        "the logged count must be the real evicted total, not 0: {shed_line}"
    );
}

#[test]
fn policy_denial_alert_cap_reached_is_logged_exactly_once_per_subject() {
    // The "alert cap reached" warning is gated on the subject's own `shed == 0` (its very first
    // shed in the window) so it fires once per subject, not once per shed shape — otherwise a
    // sustained flood past the cap would spam one warning per new shape instead of one notice
    // that the cap was hit (review of #823: `== 0` flipped to `!= 0`, or the counter's own `+= 1`
    // flipped to `*= 1`, both leave the other tests green because nothing asserted on this
    // message's own line count).
    let t0 = meta().timestamp_ns;
    let logs = captured_logs(|| {
        let mut state = RuleState::new();
        // Well past POLICY_DENIAL_ALERT_CAP (2048) for two subjects: enough further shapes that a
        // once-per-shed bug would produce many lines, not just a second one.
        for i in 0..POLICY_DENIAL_ALERT_CAP * 3 {
            state.on_policy_denial(&denial_at(HTTPD, &format!("cap_{i}_t"), t0));
            state.on_policy_denial(&denial_at(SSHD, &format!("cap_{i}_t"), t0));
        }
    });

    let cap_lines: Vec<&str> = logs
        .lines()
        .filter(|l| l.contains("alert cap reached"))
        .collect();
    assert_eq!(
        cap_lines.len(),
        2,
        "the cap-reached warning must fire once per noisy subject, not once per shed shape: {logs}"
    );
    assert!(cap_lines.iter().any(|l| l.contains("httpd_t")), "{logs}");
    assert!(cap_lines.iter().any(|l| l.contains("sshd_t")), "{logs}");
}

#[test]
fn the_cap_warning_comes_again_when_a_subject_hits_its_cap_in_a_later_window() {
    // Once per subject per window: a subject that is noisy again after its budget refilled is a
    // new notice, not a silent continuation of the old one.
    let t0 = meta().timestamp_ns;
    let window = crate::exclusions::POLICY_DENIAL_ALERT_WINDOW_NS;
    let logs = captured_logs(|| {
        let mut state = RuleState::new();
        for round in 0..2u64 {
            for i in 0..=POLICY_DENIAL_ALERT_CAP {
                state.on_policy_denial(&denial_at(
                    HTTPD,
                    &format!("round_{round}_{i}_t"),
                    t0 + round * window,
                ));
            }
        }
    });
    assert_eq!(logs.matches("alert cap reached").count(), 2, "{logs}");
}

#[test]
fn mass_rename_with_appended_suffix_triggers_at_threshold() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9000,
            "encryptor",
            &format!("/home/u/file{i}.docx"),
            &format!("/home/u/file{i}.docx.locked"),
            u64::from(i) * 100_000_000, // 100ms apart, well inside the 5s window
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

/// The damage manifest of a ransomware detection (issue #82): what the rule state
/// remembers of the files a process renamed or deleted.
#[test]
fn touched_files_remembers_a_pids_renames_and_deletes_oldest_first() {
    let mut state = RuleState::new();
    state.on_file_rename(&file_rename_event_full(7, "enc", "/h/a", "/h/a.locked", 1));
    state.on_file_delete(&schema::FileDeleteEvent {
        meta: schema::EventMeta {
            pid: 7,
            timestamp_ns: 2,
            ..schema::fixtures::meta()
        },
        path: "/h/b".into(),
    });
    state.on_file_rename(&file_rename_event_full(8, "other", "/h/c", "/h/c.x", 3));

    let touched = state.touched_files(7, None);
    let kinds: Vec<&str> = touched
        .iter()
        .map(|e| match e {
            schema::Event::FileRename(_) => "rename",
            schema::Event::FileDelete(_) => "delete",
            _ => "other",
        })
        .collect();
    assert_eq!(kinds, ["rename", "delete"]);
    assert!(state.touched_files(99, None).is_empty());
}

#[test]
fn touched_files_keeps_only_the_newest_per_pid() {
    let mut state = RuleState::new();
    for i in 0..(TOUCHED_FILES_PER_PID as u64 + 25) {
        state.on_file_rename(&file_rename_event_full(
            7,
            "enc",
            &format!("/h/{i}"),
            &format!("/h/{i}.x"),
            i,
        ));
    }
    let touched = state.touched_files(7, None);
    assert_eq!(touched.len(), TOUCHED_FILES_PER_PID);
    assert_eq!(
        touched[0].meta().timestamp_ns,
        25,
        "the oldest 25 were dropped"
    );
    assert_eq!(
        touched.last().unwrap().meta().timestamp_ns,
        TOUCHED_FILES_PER_PID as u64 + 24
    );
}

#[test]
fn touched_files_bounds_the_pids_it_tracks() {
    let mut state = RuleState::new();
    let total = TOUCHED_FILES_PID_CAP as u32 + 10;
    for pid in 0..total {
        state.on_file_rename(&file_rename_event_full(
            1000 + pid,
            "enc",
            "/h/a",
            "/h/a.x",
            u64::from(pid),
        ));
    }
    // The map sheds in batches, so the exact count is its business; what matters is that
    // it never exceeds the cap and that the least recent pids go first.
    let tracked = (0..total)
        .filter(|pid| !state.touched_files(1000 + pid, None).is_empty())
        .count();
    assert!(tracked <= TOUCHED_FILES_PID_CAP, "tracked {tracked}");
    assert!(tracked > TOUCHED_FILES_PID_CAP / 2, "tracked {tracked}");
    assert!(
        state.touched_files(1000, None).is_empty(),
        "the oldest pid was shed"
    );
    assert!(
        !state.touched_files(1000 + total - 1, None).is_empty(),
        "the newest is kept"
    );
}

#[test]
fn touched_files_never_mixes_two_incarnations_of_a_recycled_pid() {
    let mut state = RuleState::new();
    let mut first = file_rename_event_full(7, "enc", "/h/old", "/h/old.x", 1);
    first.meta.process_generation = Some(1);
    let mut second = file_rename_event_full(7, "enc", "/h/new", "/h/new.x", 2);
    second.meta.process_generation = Some(2);
    state.on_file_rename(&first);
    state.on_file_rename(&second);

    let of_second = state.touched_files(7, Some(2));
    assert_eq!(of_second.len(), 1);
    assert_eq!(of_second[0].meta().process_generation, Some(2));
    assert_eq!(
        state.touched_files(7, None).len(),
        2,
        "no stamp: pid-only, as everywhere else"
    );
}

#[test]
fn mass_rename_below_threshold_does_not_alert() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD - 1 {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9001,
            "encryptor",
            &format!("/home/u/file{i}.docx"),
            &format!("/home/u/file{i}.docx.locked"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn mass_rename_does_not_realert_within_the_same_window() {
    let mut state = RuleState::new();
    let mut first_batch = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        first_batch.extend(state.on_file_rename(&file_rename_event_full(
            9002,
            "encryptor",
            &format!("/home/u/a{i}.docx"),
            &format!("/home/u/a{i}.docx.locked"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(first_batch.len(), 1);
    // One more rename immediately after, still inside the 5s window — the alert
    // already fired for this window, so no second one.
    let again = state.on_file_rename(&file_rename_event_full(
        9002,
        "encryptor",
        "/home/u/more.docx",
        "/home/u/more.docx.locked",
        RANSOMWARE_RENAME_WINDOW_NS - 1,
    ));
    assert!(again.is_empty());
}

#[test]
fn rename_without_a_preserved_prefix_is_never_counted() {
    // A normal `mv a b` — new_path bears no relation to old_path — must never
    // contribute to the ransomware counter, no matter how many happen in a burst.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9003,
            "mv",
            &format!("/home/u/src{i}.txt"),
            &format!("/home/u/dst{i}.txt"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn rename_outside_the_window_does_not_accumulate() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        // 2s apart: any 5s window holds at most 3 renames, far under threshold.
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9004,
            "encryptor",
            &format!("/home/u/b{i}.docx"),
            &format!("/home/u/b{i}.docx.locked"),
            u64::from(i) * 2_000_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn log_rotation_burst_does_not_alert() {
    // logrotate renames every log it handles within the same second, with a
    // numeric (`app.log.1`) or dateext (`app.log-20260924`) suffix — the exact
    // prefix-preserving shape, but no letter in the suffix.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        let suffix = if i % 2 == 0 { ".1" } else { "-20260924" };
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9005,
            "logrotate",
            &format!("/var/log/app{i}.log"),
            &format!("/var/log/app{i}.log{suffix}"),
            u64::from(i) * 10_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn mass_rename_with_random_hex_suffix_triggers() {
    // Families that append a per-victim id rather than a fixed word still match.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9006,
            "encryptor",
            &format!("/srv/share/r{i}.xlsx"),
            &format!("/srv/share/r{i}.xlsx.id-3fa9c1e0"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn shell_loop_rename_across_distinct_pids_triggers_via_ppid() {
    // `for f in *; do mv "$f" "$f.locked"; done`: each `mv` is its own short-lived
    // pid, so the per-pid counter never climbs — but every child shares the loop's
    // shell as ppid. The per-ppid counter catches it (issue #262 review, old-dov).
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let mut ev = file_rename_event_full(
            20_000 + i, // a fresh mv pid each iteration
            "mv",
            &format!("/home/u/doc{i}.pdf"),
            &format!("/home/u/doc{i}.pdf.locked"),
            u64::from(i) * 100_000_000,
        );
        ev.meta.ppid = 4242; // the loop's shell
        alerts.extend(state.on_file_rename(&ev));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
    assert!(alerts[0].message.contains("ppid=4242"));
}

#[test]
fn distinct_pids_with_unknown_or_init_parent_do_not_alert_via_ppid() {
    // ppid 0 = "unknown" (a PROC_LINEAGE miss on the sensor) and ppid 1 = init are
    // shared buckets: unrelated single-rename processes must not be lumped into a
    // false shell-loop alert (#455 review, old-dov). Each rename is a distinct pid
    // (so the per-pid counter never climbs) sharing ppid 0, then ppid 1.
    for shared_ppid in [0u32, 1u32] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
            let mut ev = file_rename_event_full(
                30_000 + i, // a distinct pid each time
                "daemon",
                &format!("/var/lib/app/x{i}.dat"),
                &format!("/var/lib/app/x{i}.dat.bak"),
                u64::from(i) * 100_000_000,
            );
            ev.meta.ppid = shared_ppid;
            alerts.extend(state.on_file_rename(&ev));
        }
        assert!(
            alerts.is_empty(),
            "ppid={shared_ppid} must not trigger a shell-loop alert"
        );
    }
}

#[test]
fn single_process_burst_yields_exactly_one_alert_not_two() {
    // Regression for the double-count seam: one encryptor pid's renames also land in
    // the shared per-ppid counter. Without the RANSOMWARE_LOOP_CHILD_MAX gate, a
    // rename after the per-pid alert would push the per-ppid counter over threshold
    // and fire a spurious second alert. Drive 2 * threshold renames from one pid and
    // assert exactly one alert total.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        let mut ev = file_rename_event_full(
            9100,
            "encryptor",
            &format!("/home/u/c{i}.docx"),
            &format!("/home/u/c{i}.docx.locked"),
            u64::from(i) * 100_000_000, // all inside one 5s window
        );
        ev.meta.ppid = 7000;
        alerts.extend(state.on_file_rename(&ev));
    }
    assert_eq!(alerts.len(), 1);
}

/// Runs the `sed -i.bak`-shaped rename burst (20+ files, one pid) through
/// `on_file_rename`, with `executable_path` set to `exe_path` on every event.
fn in_place_edit_burst(exe_path: Option<&str>) -> Vec<crate::Alert> {
    in_place_edit_burst_after_exec(None, exe_path)
}

/// Same burst, preceded by an `ExecEvent` for the pid with `exec_image`
/// (`None` = no exec seen), and `executable_path` = `exe_path` on every rename.
fn in_place_edit_burst_after_exec(
    exec_image: Option<&str>,
    exe_path: Option<&str>,
) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    if let Some(image) = exec_image {
        state.on_exec(&memfd_exec_event(9200, "sed", image, 0));
    }
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let mut event = file_rename_event_full(
            9200,
            "sed",
            &format!("/etc/nginx/sites-enabled/s{i}.conf"),
            &format!("/etc/nginx/sites-enabled/s{i}.conf.bak"),
            u64::from(i) * 100_000_000,
        );
        event.executable_path = exe_path.map(str::to_string);
        alerts.extend(state.on_file_rename(&event));
    }
    alerts
}

#[test]
fn in_place_edit_backup_from_a_trusted_path_does_not_alert() {
    // Regression for #459 part 1: `sed -i.bak 's/old/new/' *.conf` across 20+
    // files rename(2)s each original to `f.conf.bak` from one pid — the exact
    // prefix-preserving, lettered-suffix shape check_mass_rename_pattern
    // otherwise flags. A real `/usr/bin/sed` must not alert.
    assert!(in_place_edit_burst(Some("/usr/bin/sed")).is_empty());
}

#[test]
fn in_place_edit_backup_with_a_trusted_exec_path_is_excluded_even_when_the_rename_time_path_raced()
{
    // Real `sed -i.bak` exits right after its renames, so the sensor's rename-time
    // /proc/<pid>/exe read is None (#513 review, live case C). The exec-time
    // image_path the kernel handed us is what proves it is /usr/bin/sed.
    assert!(in_place_edit_burst_after_exec(Some("/usr/bin/sed"), None).is_empty());
}

#[test]
fn in_place_edit_backup_from_an_untrusted_exec_path_alerts_even_when_the_rename_time_path_raced() {
    // #513 review, live case B: a binary under an attacker-chosen path sets
    // comm=sed, renames with a .bak suffix and exits promptly, so the rename-time
    // executable_path is None. The exec-time path is untrusted → must alert.
    let alerts = in_place_edit_burst_after_exec(Some("/root/fs513/A/sed"), None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn in_place_edit_backup_exec_path_wins_over_a_rename_time_path() {
    // The exec-time path is authoritative: a trusted-looking rename-time value
    // must not launder an untrusted exec.
    let alerts = in_place_edit_burst_after_exec(Some("/home/attacker/sed"), Some("/usr/bin/sed"));
    assert_eq!(alerts.len(), 1);
}

#[test]
fn in_place_edit_backup_with_no_known_path_at_all_fails_closed() {
    // No exec seen for the pid (e.g. a forked child that only set comm=sed) and
    // no rename-time path: "unknown" is not evidence of /usr/bin/sed, and the
    // process controls it. Unlike the other name-keyed exclusions, this one alerts.
    let alerts = in_place_edit_burst(None);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_trusted_binary_that_renames_its_comm_to_sed_still_alerts() {
    // The system python3 (trusted path) calling prctl(PR_SET_NAME, "sed") passes the
    // path gate but is not a binary named sed, at exec time or via the rename-time path.
    for (exec_image, exe_path) in [
        (Some("/usr/bin/python3"), None),
        (None, Some("/usr/bin/python3")),
    ] {
        let alerts = in_place_edit_burst_after_exec(exec_image, exe_path);
        assert_eq!(alerts.len(), 1, "{exec_image:?} / {exe_path:?}");
        assert_eq!(alerts[0].technique, "T1486");
    }
}

// ── pid reuse (#519): the pid-keyed caches must not outlive their process ──────

/// A real `/usr/bin/sed` exec stamped `exec_generation`, then the `sed -i.bak`-shaped
/// burst from the same pid stamped `burst_generation`, with no rename-time path (the
/// process has already exited by the time the sensor would read it).
fn in_place_edit_burst_with_generations(
    exec_generation: Option<u64>,
    burst_generation: Option<u64>,
) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let mut exec = memfd_exec_event(9200, "sed", "/usr/bin/sed", 0);
    exec.meta.process_generation = exec_generation;
    state.on_exec(&exec);
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let mut event = file_rename_event_full(
            9200,
            "sed",
            &format!("/etc/nginx/sites-enabled/s{i}.conf"),
            &format!("/etc/nginx/sites-enabled/s{i}.conf.bak"),
            u64::from(i) * 100_000_000,
        );
        event.executable_path = None;
        event.meta.process_generation = burst_generation;
        alerts.extend(state.on_file_rename(&event));
    }
    alerts
}

#[test]
fn a_recycled_pid_does_not_inherit_a_real_seds_exclusion() {
    // The reproduction from #519: a real `sed` exits, the kernel hands its pid to a
    // forked child that only sets `comm=sed` and renames 20+ files. Same pid, but a
    // different incarnation: the cached exec-time `/usr/bin/sed` is not its own.
    let alerts = in_place_edit_burst_with_generations(Some(1_000), Some(2_000));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn the_same_incarnation_keeps_the_in_place_edit_exclusion() {
    // The stamp must not break the legitimate case it sits next to.
    assert!(in_place_edit_burst_with_generations(Some(1_000), Some(1_000)).is_empty());
}

#[test]
fn a_missing_stamp_on_either_side_reads_as_the_same_process() {
    // Entries seeded at startup, and events from a platform with no stamp, behave as
    // they did before the stamp existed.
    assert!(in_place_edit_burst_with_generations(None, Some(2_000)).is_empty());
    assert!(in_place_edit_burst_with_generations(Some(1_000), None).is_empty());
    assert!(in_place_edit_burst_with_generations(None, None).is_empty());
}

/// An exec of `comm` at `pid` with its stamp, then a `sh` child of `pid` whose event
/// names `parent_generation` as its parent's incarnation.
fn shell_under_a_service(
    service_comm: &str,
    parent_pid: u32,
    parent_exec_generation: Option<u64>,
    parent_generation_seen_by_child: Option<u64>,
) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let mut parent = exec_event_full(parent_pid, 1, service_comm, "", 0);
    parent.meta.process_generation = parent_exec_generation;
    state.on_exec(&parent);
    let mut shell = exec_event_full(parent_pid + 1, parent_pid, "sh", "sh -c id", 1);
    shell.meta.parent_process_generation = parent_generation_seen_by_child;
    state.on_exec(&shell)
}

#[test]
fn a_shell_under_the_same_service_incarnation_still_matches() {
    // Pid far above any real `pid_max`, so the `/proc` fallback finds nothing and the
    // verdict comes from the cache alone.
    let alerts = shell_under_a_service("nginx", 4_000_000_000, Some(7), Some(7));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn a_recycled_parent_pid_is_not_credited_with_the_services_name() {
    // `nginx` exited, its pid was recycled by something else that then forked a
    // shell: the cache must not say the parent is nginx. (`/proc` has no such pid,
    // so with the stale entry rejected the parent is unknown, and nothing matches.)
    let alerts = shell_under_a_service("nginx", 4_000_000_000, Some(7), Some(8));
    assert!(alerts.is_empty(), "{alerts:?}");
}

/// The `sed -i.bak`-shaped burst for an arbitrary tool: `comm` and the exec-time image.
fn in_place_edit_burst_as(comm: &str, exec_image: &str, suffix: &str) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    state.on_exec(&memfd_exec_event(9210, comm, exec_image, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9210,
            comm,
            &format!("/home/u/docs/f{i}.docx"),
            &format!("/home/u/docs/f{i}.docx{suffix}"),
            u64::from(i) * 100_000_000,
        )));
    }
    alerts
}

#[test]
fn the_real_perl_interpreter_is_not_excluded() {
    // #528 review, live on Alpine: `/usr/bin/perl` at a trusted path, `comm=perl`,
    // renaming in bulk to `.locked`. perl runs any script, so the tool's name is no
    // evidence of what it is doing; sed's `-i` can only write a backup copy.
    let alerts = in_place_edit_burst_as("perl", "/usr/bin/perl", ".locked");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
    // The rename-to-`.bak` shape (perl older than 5.28) alerts too now: the accepted cost
    // of not trusting an interpreter. Current perl never produces it.
    assert_eq!(
        in_place_edit_burst_as("perl", "/usr/bin/perl", ".bak").len(),
        1
    );
}

#[test]
fn the_real_sed_stays_excluded_for_a_backup_suffix() {
    assert!(in_place_edit_burst_as("sed", "/usr/bin/sed", ".bak").is_empty());
}

#[test]
fn in_place_edit_backup_from_an_untrusted_path_still_alerts() {
    // The evidence gate's actual job: an encryptor can set comm="sed" for
    // free, but not make its own binary live under a trusted system prefix.
    let alerts = in_place_edit_burst(Some("/home/attacker/sed"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn maildir_flag_change_does_not_alert() {
    // Regression for #459 part 1: "mark all read" on a large Maildir folder —
    // one IMAP pid renaming every message's info marker (`:2,S` -> `:2,ST`),
    // prefix-preserving, lettered suffix. Deliberately not comm-gated (see
    // is_maildir_flag_change's doc) — an arbitrary comm here proves that.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9201,
            "imap-flags-tool",
            &format!("/home/u/Maildir/cur/171{i}.eml:2,S"),
            &format!("/home/u/Maildir/cur/171{i}.eml:2,ST"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn maildir_delivery_with_dovecot_keywords_does_not_alert() {
    // #526 review, live on Alpine: Dovecot keeps IMAP keywords as lowercase letters after
    // the standard flags (`:2,Sa`, `:2,RSab`); delivering or tagging 20+ messages must
    // not look like an encryptor, cross-directory or in place.
    for (from, to) in [
        ("new/{i}", "cur/{i}:2,Sa"),
        ("new/{i}", "cur/{i}:2,RSab"),
        ("cur/{i}:2,S", "cur/{i}:2,Sa"),
        ("cur/{i}:2,S", "cur/{i}:2,Sab"),
    ] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for n in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
            let id = format!("171{n}.eml");
            alerts.extend(state.on_file_rename(&file_rename_event_full(
                9203,
                "imap",
                &format!("/home/u/Maildir/{}", from.replace("{i}", &id)),
                &format!("/home/u/Maildir/{}", to.replace("{i}", &id)),
                u64::from(n) * 100_000_000,
            )));
        }
        assert!(alerts.is_empty(), "{from} -> {to}");
    }
}

#[test]
fn a_maildir_shaped_suffix_outside_a_new_to_cur_move_still_alerts() {
    // #526 review: `:2,` plus lowercase letters is a free extension for an encryptor, so
    // the suffix alone must not exclude a rename; only a `new/` -> `cur/` move does.
    for (from, to) in [
        ("/home/u/docs/{i}.docx", "/home/u/docs/{i}.docx:2,locked"),
        ("/home/u/docs/{i}.docx", "/home/u/stash/{i}.docx:2,locked"),
        ("/home/u/Maildir/cur/{i}", "/home/u/Maildir/new/{i}:2,Sa"),
        ("/home/u/Maildir/new/{i}", "/home/u/Maildir/tmp/{i}:2,Sa"),
        ("/home/u/A/new/{i}", "/home/u/B/cur/{i}:2,Sa"),
    ] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for n in 0..RANSOMWARE_RENAME_THRESHOLD {
            let id = format!("f{n}");
            alerts.extend(state.on_file_rename(&file_rename_event_full(
                9206,
                "evil",
                &from.replace("{i}", &id),
                &to.replace("{i}", &id),
                u64::from(n) * 100_000_000,
            )));
        }
        assert_eq!(alerts.len(), 1, "{from} -> {to}");
    }
}

#[test]
fn a_keyword_before_a_standard_flag_is_not_a_maildir_suffix() {
    // The order keeps the gate tight: keywords never precede a standard flag.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for n in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9204,
            "evil",
            &format!("/home/u/Maildir/new/171{n}.eml"),
            &format!("/home/u/Maildir/cur/171{n}.eml:2,aS"),
            u64::from(n) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_same_directory_rename_with_mixed_separators_is_still_seen() {
    // Windows sensors can report one directory with `/` and `\` mixed (#526 review).
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for n in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9205,
            "enc.exe",
            &format!(r"C:\Users\u\Documents/f{n}.docx"),
            &format!(r"C:\Users\u\Documents\f{n}.docx.locked"),
            u64::from(n) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn maildir_shaped_rename_with_an_invalid_flag_letter_still_alerts() {
    // The structural gate must be tight: "X" is not a Maildir flag letter, so
    // this must not be mistaken for the benign shape.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9202,
            "evil",
            &format!("/home/u/Maildir/cur/171{i}.eml:2,S"),
            &format!("/home/u/Maildir/cur/171{i}.eml:2,SX"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

// ── T1486 cross-directory moves (#512) ──

/// `RANSOMWARE_RENAME_THRESHOLD` renames from one pid, each `old_dir/f{i}<old_ext>` →
/// `new_dir/f{i}<old_ext><suffix>`, inside one window.
fn cross_dir_burst(
    comm: &str,
    old_dir: &str,
    new_dir: &str,
    old_ext: &str,
    suffix: &str,
) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9300,
            comm,
            &format!("{old_dir}/f{i}{old_ext}"),
            &format!("{new_dir}/f{i}{old_ext}{suffix}"),
            u64::from(i) * 100_000_000,
        )));
    }
    alerts
}

#[test]
fn cross_directory_move_with_an_appended_suffix_alerts() {
    // ~/docs/a.docx -> ~/.stash/a.docx.locked: the full-path prefix test can never
    // hold here, the file-name relation does.
    let alerts = cross_dir_burst(
        "encryptor",
        "/home/u/docs",
        "/home/u/.stash",
        ".docx",
        ".locked",
    );
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn cross_directory_move_between_relative_paths_alerts() {
    // Raw, unresolved paths (the sensor reports the syscall argument as given):
    // both sides are relative to the same cwd/dirfd, so the names still compare.
    let alerts = cross_dir_burst("encryptor", "docs", "stash", ".docx", ".locked");
    assert_eq!(alerts.len(), 1);
}

#[test]
fn cross_directory_move_from_a_bare_name_to_a_path_alerts() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9301,
            "encryptor",
            &format!("f{i}.docx"),
            &format!("/mnt/stash/f{i}.docx.locked"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn cross_directory_move_with_windows_separators_alerts() {
    // Windows sensors feed this rule too: the file-name split must honour `\`.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9302,
            "encryptor",
            &format!(r"C:\Users\u\Documents\f{i}.docx"),
            &format!(r"C:\Users\u\AppData\stash\f{i}.docx.locked"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn plain_cross_directory_move_without_a_suffix_does_not_alert() {
    // `mv *.docx /backup/`: same name, different directory, nothing appended.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9303,
            "mv",
            &format!("/home/u/docs/f{i}.docx"),
            &format!("/backup/f{i}.docx"),
            u64::from(i) * 50_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn cross_directory_move_to_a_different_name_does_not_alert() {
    // The file name is not preserved: no appended-suffix relation at all.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9304,
            "mv",
            &format!("/home/u/docs/f{i}.docx"),
            &format!("/backup/g{i}.pdf"),
            u64::from(i) * 50_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn cross_directory_log_rotation_does_not_alert() {
    // /var/log/app.log -> /var/log/archive/app.log.1: an all-digit suffix is the
    // one rotation shape a shape signal can settle, cross-directory or not.
    let alerts = cross_dir_burst("logrotate", "/var/log", "/var/log/archive", ".log", ".1");
    assert!(alerts.is_empty());
}

#[test]
fn maildir_delivery_from_new_to_cur_does_not_alert() {
    // new/<msg> -> cur/<msg>:2,S: a cross-directory rename appending exactly the
    // Maildir info marker, once per message a client opens. "Mark all read" on a
    // large folder is 20+ of them from one IMAP pid.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            9305,
            "dovecot-imapd",
            &format!("/home/u/Maildir/new/171{i}.host"),
            &format!("/home/u/Maildir/cur/171{i}.host:2,S"),
            u64::from(i) * 50_000_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn maildir_info_marker_with_an_invalid_flag_letter_still_alerts() {
    // The structural gate stays tight: "X" is not a Maildir flag letter.
    let alerts = cross_dir_burst(
        "evil",
        "/home/u/Maildir/new",
        "/home/u/Maildir/cur",
        "",
        ":2,SX",
    );
    assert_eq!(alerts.len(), 1);
}

// ── T1486 write-new-then-unlink (#512 part B) ──────────────────────────────

const O_NEW_FILE: u32 = O_WRONLY | O_CREAT;

/// One file of an encryptor-shaped pass: create `dir/f{i}.docx.locked`, then unlink
/// `dir/f{i}.docx`, both from `pid`. `unlink_first` feeds the unlink before the
/// creation, the arrival order the two independently drained ring buffers allow.
fn create_then_unlink(
    state: &mut RuleState,
    pid: u32,
    comm: &str,
    i: u32,
    unlink_first: bool,
) -> Vec<crate::Alert> {
    let ts = u64::from(i) * 100_000_000;
    let created = file_open_event_full(
        pid,
        comm,
        &format!("/home/u/docs/f{i}.docx.locked"),
        O_NEW_FILE,
        ts,
    );
    let deleted = file_delete_event_full(pid, comm, &format!("/home/u/docs/f{i}.docx"), ts + 1_000);
    let mut alerts = Vec::new();
    if unlink_first {
        alerts.extend(state.on_file_delete(&deleted));
        alerts.extend(state.on_file_open(&created));
    } else {
        alerts.extend(state.on_file_open(&created));
        alerts.extend(state.on_file_delete(&deleted));
    }
    alerts
}

fn write_new_then_unlink_burst(
    state: &mut RuleState,
    pid: u32,
    comm: &str,
    unlink_first: bool,
) -> Vec<crate::Alert> {
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(create_then_unlink(state, pid, comm, i, unlink_first));
    }
    alerts
}

#[test]
fn write_new_then_unlink_burst_alerts() {
    let mut state = RuleState::new();
    let alerts = write_new_then_unlink_burst(&mut state, 9400, "encryptor", false);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
    assert!(alerts[0].message.contains("write-new-then-unlink"));
}

#[test]
fn write_new_then_unlink_alerts_when_the_unlink_is_processed_first() {
    // The open and delete ring buffers are drained independently: the unlink can be
    // processed before the creation the kernel made first (the #503 ordering hazard).
    let mut state = RuleState::new();
    let alerts = write_new_then_unlink_burst(&mut state, 9401, "encryptor", true);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

/// A whole burst of one kind drained before the other, as the two ring buffers do live
/// (#512 part B, found on the Hyper-V lab: 30 unlinks were processed before their
/// creations, and a 16-entry history could never reach the threshold of 20).
fn batched_write_new_then_unlink(pid: u32, unlinks_first: bool) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let n = RANSOMWARE_RENAME_THRESHOLD * 3 / 2;
    let mut alerts = Vec::new();
    let creates = |state: &mut RuleState, alerts: &mut Vec<crate::Alert>| {
        for i in 0..n {
            let ts = u64::from(i) * 100_000_000;
            let path = format!("/home/u/docs/f{i}.docx.locked");
            alerts.extend(state.on_file_open(&file_open_event_full(
                pid,
                "encryptor",
                &path,
                O_NEW_FILE,
                ts,
            )));
        }
    };
    let unlinks = |state: &mut RuleState, alerts: &mut Vec<crate::Alert>| {
        for i in 0..n {
            let ts = u64::from(i) * 100_000_000 + 1_000;
            let path = format!("/home/u/docs/f{i}.docx");
            alerts.extend(state.on_file_delete(&file_delete_event_full(
                pid,
                "encryptor",
                &path,
                ts,
            )));
        }
    };
    if unlinks_first {
        unlinks(&mut state, &mut alerts);
        creates(&mut state, &mut alerts);
    } else {
        creates(&mut state, &mut alerts);
        unlinks(&mut state, &mut alerts);
    }
    alerts
}

#[test]
fn a_batch_of_creations_then_a_batch_of_unlinks_alerts() {
    let alerts = batched_write_new_then_unlink(9410, false);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_batch_of_unlinks_then_a_batch_of_creations_alerts() {
    let alerts = batched_write_new_then_unlink(9411, true);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_long_burst_yields_exactly_one_alert() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        alerts.extend(create_then_unlink(&mut state, 9402, "encryptor", i, false));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn write_new_then_unlink_across_directories_alerts() {
    // create ~/.stash/f.docx.locked, unlink ~/docs/f.docx
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let ts = u64::from(i) * 100_000_000;
        alerts.extend(state.on_file_open(&file_open_event_full(
            9403,
            "encryptor",
            &format!("/home/u/.stash/f{i}.docx.locked"),
            O_NEW_FILE,
            ts,
        )));
        alerts.extend(state.on_file_delete(&file_delete_event_full(
            9403,
            "encryptor",
            &format!("/home/u/docs/f{i}.docx"),
            ts + 1_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

/// Runs the burst as a compression tool would, after `exec_image` (`None` = no exec
/// seen for the pid).
fn compressor_burst(comm: &str, exec_image: Option<&str>) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    if let Some(image) = exec_image {
        state.on_exec(&memfd_exec_event(9410, comm, image, 0));
    }
    write_new_then_unlink_burst(&mut state, 9410, comm, false)
}

/// The same burst with a chosen output suffix, `.log.1` → `.log.1<suffix>`: what
/// `logrotate` with `compress` produces when it opens the output and unlinks the input
/// itself (both under `comm=logrotate`, #527 review).
fn logrotate_burst(image: Option<&str>, suffix: &str) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    if let Some(image) = image {
        state.on_exec(&memfd_exec_event(9420, "logrotate", image, 0));
    }
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let ts = u64::from(i) * 100_000_000;
        alerts.extend(state.on_file_open(&file_open_event_full(
            9420,
            "logrotate",
            &format!("/var/log/app{i}.log.1{suffix}"),
            O_NEW_FILE,
            ts,
        )));
        alerts.extend(state.on_file_delete(&file_delete_event_full(
            9420,
            "logrotate",
            &format!("/var/log/app{i}.log.1"),
            ts + 1_000,
        )));
    }
    alerts
}

#[test]
fn logrotate_compressing_its_logs_does_not_alert() {
    for suffix in [".gz", ".xz", ".bz2", ".zst"] {
        assert!(
            logrotate_burst(Some("/usr/sbin/logrotate"), suffix).is_empty(),
            "{suffix}"
        );
    }
}

#[test]
fn logrotate_writing_a_non_compression_suffix_still_alerts() {
    // The suffix gate: a trusted logrotate does not make `.locked` benign.
    let alerts = logrotate_burst(Some("/usr/sbin/logrotate"), ".locked");
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_logrotate_comm_from_an_untrusted_or_unknown_path_still_alerts() {
    for image in [Some("/tmp/logrotate"), Some("/usr/bin/python3"), None] {
        let alerts = logrotate_burst(image, ".gz");
        assert_eq!(alerts.len(), 1, "{image:?}");
    }
}

#[test]
fn a_real_compressor_does_not_alert() {
    // Measured live: gzip/xz/bzip2/zstd each did 30 create-X.ext-then-unlink-X in 5s.
    for (comm, image) in [
        ("gzip", "/usr/bin/gzip"),
        ("xz", "/usr/bin/xz"),
        ("bzip2", "/usr/bin/bzip2"),
        ("zstd", "/usr/bin/zstd"),
    ] {
        assert!(compressor_burst(comm, Some(image)).is_empty(), "{comm}");
    }
}

#[test]
fn a_compressor_comm_from_an_untrusted_path_still_alerts() {
    // The evidence gate's actual job: an encryptor can set comm="gzip" for free, but
    // not make its own binary live under a trusted system prefix.
    let alerts = compressor_burst("gzip", Some("/tmp/gzip"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_trusted_binary_that_renames_its_comm_to_a_compressor_still_alerts() {
    // A process running the system python3 can prctl(PR_SET_NAME) itself to "gzip":
    // the exec-time path is trusted, but it is not a binary *named* gzip.
    let alerts = compressor_burst("gzip", Some("/usr/bin/python3"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_compressor_comm_with_no_known_exec_path_fails_closed() {
    // No exec seen (a forked child that only set comm=gzip): unknown is not evidence
    // of /usr/bin/gzip, and the process controls it. Unlike most name-keyed exclusions
    // this one alerts, same reasoning as the sed/perl exclusion.
    let alerts = compressor_burst("gzip", None);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn semodule_rebuilding_the_selinux_policy_store_does_not_alert() {
    // Measured live (Fedora Cloud Base 43, SELinux Enforcing, #1013): `semodule -B` staged
    // and replaced 20 modules in one pid within 5s, the exact write-new-then-unlink shape,
    // and alerted at Critical with RESPONSE-ESCALATE before this exclusion.
    assert!(compressor_burst("semodule", Some("/usr/sbin/semodule")).is_empty());
}

#[test]
fn a_semodule_comm_from_an_untrusted_path_still_alerts() {
    let alerts = compressor_burst("semodule", Some("/tmp/semodule"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn a_semodule_comm_with_no_known_exec_path_fails_closed() {
    let alerts = compressor_burst("semodule", None);
    assert_eq!(alerts.len(), 1);
}

#[test]
fn an_encryptor_that_names_its_output_dot_gz_still_alerts() {
    // A suffix allowlist would be free to copy: the exclusion is on the process, not
    // on the `.gz` shape.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        let ts = u64::from(i) * 100_000_000;
        alerts.extend(state.on_file_open(&file_open_event_full(
            9411,
            "encryptor",
            &format!("/home/u/docs/f{i}.docx.gz"),
            O_NEW_FILE,
            ts,
        )));
        alerts.extend(state.on_file_delete(&file_delete_event_full(
            9411,
            "encryptor",
            &format!("/home/u/docs/f{i}.docx"),
            ts + 1_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_rotation_suffix_or_a_maildir_delivery_does_not_pair() {
    // (deleted path, created path): a rotation suffix anywhere, and a Maildir delivery,
    // which is a move from `new/` into the `cur/` beside it.
    for (dir_old, dir_new, suffix) in [
        ("/home/u", "/home/u", ".1"),
        ("/home/u", "/home/u", "-20260929"),
        ("/home/u/Maildir/new", "/home/u/Maildir/cur", ":2,S"),
        ("/home/u/Maildir/new", "/home/u/Maildir/cur", ":2,Sa"),
    ] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
            let ts = u64::from(i) * 50_000_000;
            alerts.extend(state.on_file_open(&file_open_event_full(
                9420,
                "app",
                &format!("{dir_new}/f{i}.log{suffix}"),
                O_NEW_FILE,
                ts,
            )));
            alerts.extend(state.on_file_delete(&file_delete_event_full(
                9420,
                "app",
                &format!("{dir_old}/f{i}.log"),
                ts + 1_000,
            )));
        }
        assert!(alerts.is_empty(), "{dir_old} -> {dir_new} {suffix:?}");
    }
}

#[test]
fn a_maildir_shaped_suffix_outside_a_new_to_cur_move_still_pairs() {
    // #526 review, same hole on the create/unlink side: `:2,locked` is a free extension.
    for (dir_old, dir_new) in [
        ("/home/u/docs", "/home/u/docs"),
        ("/home/u/docs", "/home/u/stash"),
        ("/home/u/A/new", "/home/u/B/cur"),
    ] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for i in 0..RANSOMWARE_RENAME_THRESHOLD {
            let ts = u64::from(i) * 50_000_000;
            alerts.extend(state.on_file_open(&file_open_event_full(
                9421,
                "evil",
                &format!("{dir_new}/f{i}.docx:2,locked"),
                O_NEW_FILE,
                ts,
            )));
            alerts.extend(state.on_file_delete(&file_delete_event_full(
                9421,
                "evil",
                &format!("{dir_old}/f{i}.docx"),
                ts + 1_000,
            )));
        }
        assert_eq!(alerts.len(), 1, "{dir_old} -> {dir_new}");
    }
}

#[test]
fn a_new_file_that_does_not_extend_the_deleted_name_does_not_pair() {
    // `cp new old-name-different && rm old`: nothing in the names relates them.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        let ts = u64::from(i) * 50_000_000;
        alerts.extend(state.on_file_open(&file_open_event_full(
            9421,
            "tool",
            &format!("/home/u/out/g{i}.dat"),
            O_NEW_FILE,
            ts,
        )));
        alerts.extend(state.on_file_delete(&file_delete_event_full(
            9421,
            "tool",
            &format!("/home/u/in/f{i}.docx"),
            ts + 1_000,
        )));
    }
    assert!(alerts.is_empty());
}

#[test]
fn a_creation_and_unlink_too_far_apart_do_not_pair() {
    let mut state = RuleState::new();
    let created = file_open_event_full(9422, "tool", "/home/u/f.docx.locked", O_NEW_FILE, 0);
    assert!(state.on_file_open(&created).is_empty());
    let late = file_delete_event_full(9422, "tool", "/home/u/f.docx", 61_000_000_000);
    assert!(state.on_file_delete(&late).is_empty());
    // ...and the unlink was parked, not counted: nothing pairs it afterwards either.
    let mut alerts = Vec::new();
    for i in 1..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(create_then_unlink(&mut state, 9422, "tool", i + 700, false));
    }
    assert!(alerts.is_empty());
}

#[test]
fn opens_that_are_not_new_files_are_not_creations() {
    // A read-only open, or a write open without O_CREAT (appending to an existing
    // file): not the "new file" half, so an unlink of the original pairs with nothing.
    for flags in [O_RDONLY, O_WRONLY] {
        let mut state = RuleState::new();
        let mut alerts = Vec::new();
        for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
            let ts = u64::from(i) * 50_000_000;
            alerts.extend(state.on_file_open(&file_open_event_full(
                9423,
                "tool",
                &format!("/home/u/f{i}.docx.locked"),
                flags,
                ts,
            )));
            alerts.extend(state.on_file_delete(&file_delete_event_full(
                9423,
                "tool",
                &format!("/home/u/f{i}.docx"),
                ts + 1_000,
            )));
        }
        assert!(alerts.is_empty(), "flags {flags:#o}");
    }
}

#[test]
fn non_unix_events_are_not_tracked() {
    // Windows/macOS producers of this shape were not measured: Unix events only.
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD * 2 {
        let ts = u64::from(i) * 50_000_000;
        let mut created = file_open_event_full(
            9424,
            "tool.exe",
            &format!(r"C:\docs\f{i}.docx.locked"),
            O_NEW_FILE,
            ts,
        );
        created.meta.user = schema::User::Windows {
            sid: "S-1-5-21-0-0-0-1000".to_string(),
            integrity_level: Some(0x2000),
        };
        let mut deleted =
            file_delete_event_full(9424, "tool.exe", &format!(r"C:\docs\f{i}.docx"), ts + 1_000);
        deleted.meta.user = created.meta.user.clone();
        alerts.extend(state.on_file_open(&created));
        alerts.extend(state.on_file_delete(&deleted));
    }
    assert!(alerts.is_empty());
}

// ── T1486 write-volume corroboration (issue #82) ───────────────────────────
// Second, independent signal alongside check_mass_rename_pattern: heavy write
// volume + a rename burst, regardless of rename shape — catches a
// write-new-then-unlink encryptor that doesn't preserve the original name as a
// prefix (check_mass_rename_pattern's shape requirement). Renames below use an
// unrelated old/new path pair so check_mass_rename_pattern's own shape check never
// fires, isolating the volume signal under test.

#[test]
fn burst_write_and_rename_fires_without_matching_rename_shape() {
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7100, "evil", 60 * 1024 * 1024, 0));
    state.on_file_write(&file_write_event_full(
        7100,
        "evil",
        60 * 1024 * 1024,
        1_000_000_000,
    ));

    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7100,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            2_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn burst_write_alone_does_not_alert_without_mass_rename() {
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(
        7101,
        "evil",
        BURST_WRITE_BYTES_THRESHOLD * 2,
        0,
    ));
    let alerts = state.on_file_rename(&file_rename_event_full(
        7101,
        "evil",
        "/home/u/one_src.docx",
        "/home/u/one_dst.docx",
        1_000_000_000,
    ));
    assert!(
        alerts.is_empty(),
        "one rename is not a burst, even with heavy write volume"
    );
}

#[test]
fn mass_rename_without_write_volume_does_not_trigger_volume_signal() {
    let mut state = RuleState::new();
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7102,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            u64::from(i) * 100_000_000,
        )));
    }
    assert!(
        alerts.is_empty(),
        "a rename burst with no write volume, and no rename-shape match, must not alert"
    );
}

#[test]
fn burst_write_and_rename_excludes_tmp_path() {
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7103, "tar", 200 * 1024 * 1024, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7103,
            "tar",
            &format!("/tmp/src{i}.docx"),
            &format!("/tmp/dst{i}.docx"),
            1_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert!(
        alerts.is_empty(),
        "/tmp is excluded (compression temp files)"
    );
}

#[test]
fn burst_write_and_rename_fires_with_realistic_small_writes() {
    // Regression for #496: the old SlidingSum pushed one entry per
    // FileWriteEvent, so its 256-entry cap capped the tracked total at
    // 256 * (bytes per call) — ~16-32MB at real buffered-I/O sizes, never
    // reaching BURST_WRITE_BYTES_THRESHOLD (100MB) outside a test that (like
    // the ones above) feeds two unrealistic 60MB single writes. 1700 writes
    // of 64KB, 1ms apart, is the shape a real bulk-encrypting write loop
    // actually produces — should still cross the threshold once coalesced.
    let mut state = RuleState::new();
    let write_size: u64 = 64 * 1024;
    let write_count: u32 = 1700; // 1700 * 64KB ~= 106MB, safely over the 100MB threshold
    for i in 0..write_count {
        state.on_file_write(&file_write_event_full(
            7105,
            "evil",
            write_size,
            u64::from(i) * 1_000_000, // 1ms apart
        ));
    }
    let writes_end_ns = u64::from(write_count) * 1_000_000;
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7105,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            writes_end_ns + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(
        alerts.len(),
        1,
        "realistic small writes should still cross the byte threshold"
    );
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn burst_write_and_rename_fires_with_vectored_writes_that_sum_many_iovecs() {
    // The Linux sensor reports `pwrite64`, `writev`, `pwritev` and `pwritev2` as the same
    // `FileWrite` as `write`, a vectored call with the sum of its first 16 vector lengths. An
    // encryptor that flushes 16 chunks of 512 KiB per `writev` (8 MiB a call) crosses the 100 MiB
    // threshold in 13 calls, and before those were routed its write volume stayed empty, so the
    // rename burst alone never corroborated.
    let mut state = RuleState::new();
    let per_call: u64 = 16 * 512 * 1024;
    for i in 0..13u32 {
        state.on_file_write(&file_write_event_full(
            7107,
            "evil",
            per_call,
            u64::from(i) * 1_000_000,
        ));
    }
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7107,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            20_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn burst_write_volume_saturates_on_a_vectored_sum_at_the_top_of_the_range() {
    // A vectored write sums lengths the kernel would refuse past `isize::MAX`; the probe saturates
    // at `u64::MAX`, which must neither wrap the sliding sum nor panic it.
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7108, "evil", u64::MAX, 0));
    state.on_file_write(&file_write_event_full(7108, "evil", u64::MAX, 1_000_000));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7108,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            2_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn burst_write_and_rename_excludes_package_manager_temp_rename() {
    // Regression for #496: a package upgrade staging heavy writes under
    // `foo.dpkg-new` then renaming each one onto `foo` cleared both of this
    // rule's gates (rename count, byte volume) with no ransomware behavior at
    // all — confirmed live (30 files, 120MB).
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7106, "dpkg", 200 * 1024 * 1024, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7106,
            "dpkg",
            &format!("/usr/lib/libfoo{i}.so.dpkg-new"),
            &format!("/usr/lib/libfoo{i}.so"),
            1_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert!(
        alerts.is_empty(),
        "package-manager stage-then-rename-over-original is not ransomware"
    );
}

#[test]
fn burst_write_and_rename_still_fires_for_the_dpkg_new_shape_under_a_non_package_manager_comm() {
    // Regression for #500 (Nikolas's review): the filename convention alone
    // used to be a free pass — an encryptor naming its own staging files
    // `<target>.dpkg-new` and renaming onto `<target>` cleared this rule
    // exactly like a real package manager would. `comm` must also actually
    // be a package manager now.
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7107, "evil", 200 * 1024 * 1024, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7107,
            "evil",
            &format!("/home/u/doc{i}.docx.dpkg-new"),
            &format!("/home/u/doc{i}.docx"),
            1_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(
        alerts.len(),
        1,
        "the .dpkg-new naming convention alone must not suppress the alert \
         when comm isn't a real package manager"
    );
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn burst_write_and_rename_excludes_the_real_apk_staging_shape() {
    // Regression for #500 review (Jihair, real `apk fix` reinstall on
    // Alpine): apk doesn't use the `.apk-new` suffix — it stages each file as
    // a hidden `.apk.<hex>` name in the *same directory* as the final path
    // and renames that onto it. Paths are relative (renameat against a
    // directory fd), not absolute.
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7108, "apk", 200 * 1024 * 1024, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7108,
            "apk",
            &format!("usr/bin/.apk.e9a41015f8b7e04a3f02df6f500e89f18738758051d637{i:02}"),
            &format!("usr/bin/bin{i}"),
            1_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert!(
        alerts.is_empty(),
        "apk's real staging-file shape is not ransomware"
    );
}

#[test]
fn burst_write_and_rename_still_fires_for_the_apk_staging_shape_under_a_non_package_manager_comm() {
    // Same shape, arbitrary comm: the directory+prefix convention alone must
    // not be a free pass, same reasoning as the dpkg-new test above.
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7109, "evil", 200 * 1024 * 1024, 0));
    let mut alerts = Vec::new();
    for i in 0..RANSOMWARE_RENAME_THRESHOLD {
        alerts.extend(state.on_file_rename(&file_rename_event_full(
            7109,
            "evil",
            &format!("home/u/.apk.e9a41015f8b7e04a3f02df6f500e89f18738758051d637{i:02}"),
            &format!("home/u/doc{i}"),
            1_000_000_000 + u64::from(i) * 100_000_000,
        )));
    }
    assert_eq!(
        alerts.len(),
        1,
        "the .apk.<hex> staging convention alone must not suppress the alert \
         when comm isn't a real package manager"
    );
    assert_eq!(alerts[0].technique, "T1486");
}

#[test]
fn burst_write_and_rename_does_not_realert_within_window() {
    let mut state = RuleState::new();
    state.on_file_write(&file_write_event_full(7104, "evil", 60 * 1024 * 1024, 0));
    state.on_file_write(&file_write_event_full(
        7104,
        "evil",
        60 * 1024 * 1024,
        1_000_000_000,
    ));
    let mut fired = 0;
    for i in 0..RANSOMWARE_RENAME_THRESHOLD + 10 {
        let alerts = state.on_file_rename(&file_rename_event_full(
            7104,
            "evil",
            &format!("/home/u/src{i}.docx"),
            &format!("/home/u/dst{i}.docx"),
            2_000_000_000 + u64::from(i) * 100_000_000,
        ));
        fired += alerts.len();
    }
    assert_eq!(
        fired, 1,
        "one alert per window, not one per rename past threshold"
    );
}

// ── T1620 memfd fileless exec (stateful since #497, issue #85) ─────────────
// Strings below are what the kernel actually emits (traced on Alpine 6.18.50
// against a live memfd exec, #85 review) — NOT `/memfd:<name> (deleted)`, which is
// only what `readlink /proc/<pid>/exe` shows and the sensor never reads.

fn memfd_exec_event(pid: u32, comm: &str, image_path: &str, timestamp_ns: u64) -> ExecEvent {
    let mut event = exec_event_full(pid, 1, comm, "", timestamp_ns);
    event.image_path = image_path.to_string();
    event
}

#[test]
fn memfd_exec_matches_dev_fd_path_with_memfd_comm() {
    // execveat(fd, "", AT_EMPTY_PATH): bprm->filename is /dev/fd/<n>, and the
    // kernel names the task after the memfd dentry.
    let event = memfd_exec_event(100, "memfd:payload", "/dev/fd/3", 0);
    let alerts = RuleState::new().on_exec(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1620");
}

#[test]
fn dev_fd_path_without_memfd_comm_does_not_alert() {
    // Regression (#497): the first cut treated /dev/fd/<n> alone as
    // sufficient — a real on-disk binary exec'd via
    // open()+execveat(fd,"",AT_EMPTY_PATH) produces this exact path shape
    // too, with an ordinary comm, and isn't fileless.
    let event = memfd_exec_event(100, "busybox", "/dev/fd/3", 0);
    assert!(RuleState::new().on_exec(&event).is_empty());
}

#[test]
fn proc_self_fd_exec_with_prior_memfd_create_matches() {
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 0));
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000); // 10ms later
    let alerts = state.on_exec(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1620");
}

#[test]
fn proc_pid_fd_exec_with_prior_memfd_create_matches() {
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 0));
    let event = memfd_exec_event(100, "4", "/proc/100/fd/3", 10_000_000);
    let alerts = state.on_exec(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1620");
}

#[test]
fn runc_style_proc_self_fd_reexec_without_memfd_create_does_not_alert() {
    // Regression (#497, live on the lab VM): runc's own CVE-2019-5736
    // self-protection re-execs "runc init" via /proc/self/fd/<n> on every
    // container start — comm truncated to the fd number, parent_comm=runc,
    // no memfd_create anywhere in the picture. `docker run --rm alpine true`
    // x3 gave 3 false T1620 alerts before this fix.
    let event = memfd_exec_event(200, "6", "/proc/self/fd/6", 0);
    assert!(RuleState::new().on_exec(&event).is_empty());
}

#[test]
fn proc_fd_exec_past_the_correlation_window_does_not_alert() {
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 0));
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", MEMFD_EXEC_WINDOW_NS + 1);
    assert!(state.on_exec(&event).is_empty());
}

#[test]
fn proc_fd_exec_correlates_only_its_own_pid() {
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(999, 0)); // a different pid
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(state.on_exec(&event).is_empty());
}

#[test]
fn normal_exec_does_not_match_memfd() {
    let event = exec_event("/usr/bin/ls -la");
    assert!(RuleState::new().on_exec(&event).is_empty());
}

#[test]
fn path_with_fd_in_an_unrelated_location_does_not_false_positive() {
    // Contains "/fd/" but isn't rooted at /dev or /proc — a real user path.
    let event = memfd_exec_event(100, "notes", "/home/user/documents/fd/notes.txt", 0);
    assert!(RuleState::new().on_exec(&event).is_empty());
}

#[test]
fn proc_fd_path_with_non_numeric_pid_does_not_false_positive() {
    let event = memfd_exec_event(100, "x", "/proc/self/fd/notanumber", 0);
    assert!(RuleState::new().on_exec(&event).is_empty());
}

#[test]
fn memfd_create_arriving_after_a_pending_proc_fd_exec_alerts_retroactively() {
    // Regression (#503 review, Nikolas): the kernel always creates the memfd
    // before executing it, but userspace drains the two ring buffers
    // independently, so the exec event can be processed here first. The exec
    // must not be silently dropped just because its evidence hasn't arrived
    // yet.
    let mut state = RuleState::new();
    let exec = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(
        state.on_exec(&exec).is_empty(),
        "no corroborating evidence yet — held, not alerted, and not dropped"
    );
    let alerts = state.on_memfd_create(&memfd_create_event_full(100, 0)); // "before" the exec, kernel-time
    assert_eq!(
        alerts.len(),
        1,
        "the held exec must alert once its evidence arrives, even though \
         the exec was processed first"
    );
    assert_eq!(alerts[0].technique, "T1620");
}

#[test]
fn memfd_create_outside_the_window_does_not_retroactively_alert() {
    let mut state = RuleState::new();
    let exec = memfd_exec_event(100, "4", "/proc/self/fd/3", MEMFD_EXEC_WINDOW_NS + 1);
    assert!(state.on_exec(&exec).is_empty());
    let alerts = state.on_memfd_create(&memfd_create_event_full(100, 0));
    assert!(
        alerts.is_empty(),
        "a creation more than MEMFD_EXEC_WINDOW_NS before the held exec \
         must not retroactively alert"
    );
}

#[test]
fn pending_proc_fd_exec_is_consumed_and_does_not_double_alert() {
    let mut state = RuleState::new();
    let exec = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(state.on_exec(&exec).is_empty());
    let first = state.on_memfd_create(&memfd_create_event_full(100, 0));
    assert_eq!(first.len(), 1);
    // A second creation for the same pid must not re-match the same
    // already-consumed pending exec.
    let second = state.on_memfd_create(&memfd_create_event_full(100, 5_000_000));
    assert!(second.is_empty());
}

#[test]
fn a_memfd_created_after_the_exec_does_not_corroborate_it_via_the_retroactive_path() {
    // Regression (#503 review, Jihair, caught live on the lab VM): the kernel
    // always creates the memfd before the exec, so a memfd_create timestamped
    // *after* the held exec is a different, unrelated call — not late
    // evidence for it. `saturating_sub` alone can't distinguish "arrived
    // late but really was earlier" from "really did happen later": both
    // directions produce a small delta once one timestamp exceeds the other,
    // so the ordering itself must be checked, not just the window.
    let mut state = RuleState::new();
    let exec = memfd_exec_event(100, "3", "/proc/self/fd/3", 0);
    assert!(state.on_exec(&exec).is_empty());
    // This memfd_create is stamped 8s *after* the held exec — same shape as
    // the live false positive (an unrelated memfd_create long after an
    // on-disk /proc/self/fd re-exec, e.g. a payload using memfd for IPC).
    let alerts = state.on_memfd_create(&memfd_create_event_full(100, 8_000_000_000));
    assert!(
        alerts.is_empty(),
        "a memfd created after the held exec must not retroactively corroborate it"
    );
}

#[test]
fn a_memfd_created_after_the_exec_does_not_corroborate_it_via_the_forward_path() {
    // Same bug, other delivery order: the memfd_create is seen first (and
    // recorded), then an unrelated /proc/fd exec for the same pid arrives
    // stamped *before* that creation. The creation cannot be evidence for an
    // exec that (by wall-clock/kernel time) happened first.
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 8_000_000_000));
    let event = memfd_exec_event(100, "3", "/proc/self/fd/3", 0);
    assert!(
        state.on_exec(&event).is_empty(),
        "a memfd created after this exec must not corroborate it"
    );
}

#[test]
fn proc_fd_alert_names_the_descriptor_that_matched() {
    // #510: the alert can now say the executed fd *is* the created memfd, and
    // names it, instead of the pid+time hedge #503 had to settle for.
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 0));
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    let alerts = state.on_exec(&event);
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("file descriptor 3"),
        "the alert must name the matched descriptor: {}",
        alerts[0].message
    );
}

#[test]
fn proc_fd_exec_through_a_different_fd_than_the_memfd_does_not_alert() {
    // #510, the gap #503 left open: the process created a memfd (fd 5) for its own
    // reasons and then exec'd an ordinary on-disk binary through an unrelated
    // descriptor (fd 3) inside the window. Pid+time matched; the fd does not.
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_with_fd(100, 0, 5));
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(state.on_exec(&event).is_empty());
}

#[test]
fn proc_fd_exec_matches_any_of_the_processs_recent_memfds() {
    // A process can hold several memfds; the exec names one of them, not
    // necessarily the latest.
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_with_fd(100, 0, 3));
    state.on_memfd_create(&memfd_create_event_with_fd(100, 1_000_000, 4));
    let event = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    let alerts = state.on_exec(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1620");
}

#[test]
fn proc_fd_exec_through_another_pids_descriptor_does_not_corroborate() {
    // /proc/<other>/fd/3 is a descriptor in a different process's table: this pid's
    // own memfd 3 says nothing about it.
    let mut state = RuleState::new();
    state.on_memfd_create(&memfd_create_event_full(100, 0));
    let event = memfd_exec_event(100, "4", "/proc/999/fd/3", 10_000_000);
    assert!(state.on_exec(&event).is_empty());
}

#[test]
fn memfds_beyond_the_per_pid_cap_forget_the_oldest() {
    // Bounded per-pid history: the 9th creation pushes the 1st (fd 3) out, so an
    // exec through fd 3 no longer corroborates. Newer ones still do.
    let mut state = RuleState::new();
    for (i, fd) in (3..12).enumerate() {
        state.on_memfd_create(&memfd_create_event_with_fd(100, i as u64, fd));
    }
    let evicted = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(state.on_exec(&evicted).is_empty());
    let kept = memfd_exec_event(100, "4", "/proc/self/fd/11", 10_000_000);
    assert_eq!(state.on_exec(&kept).len(), 1);
}

#[test]
fn late_memfd_create_with_a_different_fd_does_not_retroactively_alert() {
    // Same #510 rule on the other delivery order (the exec is processed first and
    // held): a creation that arrives afterwards must carry the same fd.
    let mut state = RuleState::new();
    let exec = memfd_exec_event(100, "4", "/proc/self/fd/3", 10_000_000);
    assert!(state.on_exec(&exec).is_empty());
    let alerts = state.on_memfd_create(&memfd_create_event_with_fd(100, 0, 5));
    assert!(alerts.is_empty());
    // ...and the matching one still fires afterwards: the pending exec was kept.
    let alerts = state.on_memfd_create(&memfd_create_event_with_fd(100, 1_000_000, 3));
    assert_eq!(alerts.len(), 1);
}

// ── T1071 unusual outbound from a web/DB service (issue #478) ──────────────

#[test]
fn nginx_unusual_outbound_port_matches() {
    let event = connect_event_full(300, "nginx", [93, 184, 216, 34], 4444, 0);
    let alert = check_service_unusual_outbound(&event).unwrap();
    assert_eq!(alert.technique, "T1071");
}

#[test]
fn mysqld_any_outbound_to_unusual_port_matches() {
    // mysqld almost never has a legitimate reason to connect out at all.
    let event = connect_event_full(301, "mysqld", [93, 184, 216, 34], 1337, 0);
    assert!(check_service_unusual_outbound(&event).is_some());
}

#[test]
fn php_fpm_versioned_unusual_outbound_matches() {
    let event = connect_event_full(302, "php-fpm7.4", [93, 184, 216, 34], 4444, 0);
    assert!(check_service_unusual_outbound(&event).is_some());
}

#[test]
fn nginx_outbound_to_https_does_not_alert() {
    // A web app calling out to an HTTPS API/update endpoint — routine.
    let event = connect_event_full(300, "nginx", [93, 184, 216, 34], 443, 0);
    assert!(check_service_unusual_outbound(&event).is_none());
}

#[test]
fn php_fpm_outbound_to_redis_port_does_not_alert() {
    // Common multi-tier shape: php-fpm dialing a backend cache/DB on a
    // "non-standard" port that is nonetheless completely routine.
    let event = connect_event_full(302, "php-fpm7.4", [10, 0, 0, 5], 6379, 0);
    assert!(check_service_unusual_outbound(&event).is_none());
}

#[test]
fn nginx_outbound_to_loopback_unusual_port_does_not_alert() {
    // Same-host backend (a local API, Postgres, ...) — the overwhelming
    // majority of "unusual port" traffic from these processes in practice,
    // and never the real exfil/C2 path (loopback can't leave the host).
    let event = connect_event_full(300, "nginx", [127, 0, 0, 1], 9999, 0);
    assert!(check_service_unusual_outbound(&event).is_none());
}

#[test]
fn postgres_startup_connect_to_unspecified_address_does_not_alert() {
    // postgres's startup connect() to 0.0.0.0:65535 and :::65535 fired T1071 on a
    // bare container start (#498 review, live). Unspecified means "this host" on
    // Linux, same as loopback — not a destination that leaves the box.
    let v4 = connect_event_full(304, "postgres", [0, 0, 0, 0], 65535, 0);
    assert!(check_service_unusual_outbound(&v4).is_none());
    let mut v6 = connect_event_full(304, "postgres", [0, 0, 0, 0], 65535, 0);
    v6.daddr = std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED);
    assert!(check_service_unusual_outbound(&v6).is_none());
}

#[test]
fn unrelated_process_unusual_outbound_does_not_match_service_rule() {
    let event = connect_event_full(303, "curl", [93, 184, 216, 34], 4444, 0);
    assert!(check_service_unusual_outbound(&event).is_none());
}

// ── T1071.004 DoH/DoT from a non-browser, non-resolver process (issue #458) ─

#[test]
fn arbitrary_process_to_dot_port_alerts() {
    // Port 853 alone is already unusual — any destination, since it's reserved.
    let event = connect_event_full(400, "curl", [93, 184, 216, 34], 853, 0);
    let alert = check_doh_dot_connection(&event).unwrap();
    assert_eq!(alert.technique, "T1071.004");
    assert!(alert.message.contains("DNS-over-TLS"));
}

#[test]
fn arbitrary_process_to_known_doh_resolver_on_443_alerts() {
    let event = connect_event_full(401, "curl", [1, 1, 1, 1], 443, 0);
    let alert = check_doh_dot_connection(&event).unwrap();
    assert_eq!(alert.technique, "T1071.004");
    assert!(alert.message.contains("DNS-over-HTTPS"));
}

#[test]
fn arbitrary_process_to_known_doh_resolver_ipv6_on_443_alerts() {
    let mut event = connect_event_full(402, "curl", [0, 0, 0, 0], 443, 0);
    event.daddr = "2606:4700:4700::1111".parse().unwrap();
    assert!(check_doh_dot_connection(&event).is_some());
}

#[test]
fn arbitrary_process_to_443_on_an_unlisted_address_does_not_alert() {
    // Ordinary HTTPS — not one of the known public DoH resolvers.
    let event = connect_event_full(403, "curl", [93, 184, 216, 34], 443, 0);
    assert!(check_doh_dot_connection(&event).is_none());
}

#[test]
fn systemd_resolved_to_dot_port_does_not_alert() {
    // The host's own stub resolver may legitimately speak DoT upstream.
    let event = connect_event_full(404, "systemd-resolved", [1, 1, 1, 1], 853, 0);
    assert!(check_doh_dot_connection(&event).is_none());
}

#[test]
fn browser_to_known_doh_resolver_does_not_alert() {
    // Browsers increasingly dial DoH themselves rather than through the OS
    // resolver — routine, not a signal. Checked case-insensitively against the
    // Windows .exe form too.
    let firefox = connect_event_full(405, "firefox", [8, 8, 8, 8], 443, 0);
    assert!(check_doh_dot_connection(&firefox).is_none());
    let chrome_exe = connect_event_full(406, "Chrome.exe", [8, 8, 8, 8], 443, 0);
    assert!(check_doh_dot_connection(&chrome_exe).is_none());
}

#[test]
fn chromium_network_threads_to_known_doh_resolver_do_not_alert() {
    // `comm` is the thread's name: a headless render connects as `Chrome_ChildIOT`.
    for comm in ["Chrome_ChildIOT", "Chrome_IOThread"] {
        let event = connect_event_full(407, comm, [8, 8, 8, 8], 443, 0);
        assert!(check_doh_dot_connection(&event).is_none(), "{comm}");
    }
}

#[test]
fn a_comm_that_only_resembles_a_chromium_thread_still_alerts() {
    // The prefix is case-sensitive and anchored at the start of `comm`.
    for comm in ["chrome_", "XChrome_ChildIOT", "Chromex"] {
        let event = connect_event_full(408, comm, [8, 8, 8, 8], 443, 0);
        assert!(check_doh_dot_connection(&event).is_some(), "{comm}");
    }
}

// ── EGRESS-VOLUME via conntrack polling (#380, T1041/T1048) ─────────────────────

const MIB: u64 = 1024 * 1024;
const SEC: u64 = 1_000_000_000;

fn flow_sent(
    comm: &str,
    local_port: u16,
    daddr: [u8; 4],
    bytes_sent: Option<u64>,
    timestamp_ns: u64,
) -> NetworkFlowEvent {
    NetworkFlowEvent {
        bytes_sent,
        ..network_flow_event_full(300, comm, local_port, daddr, 8443, timestamp_ns)
    }
}

#[test]
fn egress_volume_crossing_the_threshold_alerts_once() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    // First poll: baseline only, however large the counter is.
    assert!(
        state
            .on_network_flow(&flow_sent("rsyncish", 50000, dst, Some(900 * MIB), 0))
            .is_empty()
    );
    // 300 MiB since the baseline: below the 512 MiB threshold.
    assert!(
        state
            .on_network_flow(&flow_sent(
                "rsyncish",
                50000,
                dst,
                Some(1200 * MIB),
                5 * SEC
            ))
            .is_empty()
    );
    // 300 MiB more: 600 MiB in the window, over it.
    let alerts = state.on_network_flow(&flow_sent(
        "rsyncish",
        50000,
        dst,
        Some(1500 * MIB),
        10 * SEC,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1041/T1048");
    assert!(alerts[0].message.contains("600MB"), "{}", alerts[0].message);
    // One alert per window.
    assert!(
        state
            .on_network_flow(&flow_sent(
                "rsyncish",
                50000,
                dst,
                Some(1800 * MIB),
                15 * SEC
            ))
            .is_empty()
    );
}

#[test]
fn egress_volume_sums_several_connections_to_one_address() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    for port in [50000, 50001, 50002] {
        state.on_network_flow(&flow_sent("uploader", port, dst, Some(0), 0));
    }
    let mut last = Vec::new();
    for (i, port) in [50000, 50001, 50002].into_iter().enumerate() {
        last = state.on_network_flow(&flow_sent(
            "uploader",
            port,
            dst,
            Some(200 * MIB),
            (i as u64 + 1) * SEC,
        ));
    }
    // 3 x 200 MiB = 600 MiB, no single flow reached 512 MiB.
    assert_eq!(last.len(), 1);
}

#[test]
fn egress_volume_spread_over_more_than_the_window_does_not_alert() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    state.on_network_flow(&flow_sent("backup", 50000, dst, Some(0), 0));
    // 100 MiB every 5 minutes: the window (10 min) never holds 512 MiB.
    for i in 1..=12u64 {
        let alerts = state.on_network_flow(&flow_sent(
            "backup",
            50000,
            dst,
            Some(i * 100 * MIB),
            i * 300 * SEC,
        ));
        assert!(alerts.is_empty(), "poll {i}: {alerts:?}");
    }
}

#[test]
fn egress_volume_ignores_a_flow_that_was_already_big_when_first_seen() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    // A long session open before the agent started, with a huge counter: baseline only.
    assert!(
        state
            .on_network_flow(&flow_sent("ssh", 50000, dst, Some(4096 * MIB), 0))
            .is_empty()
    );
    assert!(
        state
            .on_network_flow(&flow_sent(
                "ssh",
                50000,
                dst,
                Some(4096 * MIB + MIB),
                5 * SEC
            ))
            .is_empty()
    );
}

#[test]
fn egress_volume_ignores_private_loopback_and_overlay_peers() {
    for dst in [
        [10, 0, 0, 5],
        [192, 168, 1, 20],
        [127, 0, 0, 1],
        [100, 100, 1, 1],
    ] {
        let mut state = RuleState::new();
        state.on_network_flow(&flow_sent("backup", 50000, dst, Some(0), 0));
        let alerts =
            state.on_network_flow(&flow_sent("backup", 50000, dst, Some(2048 * MIB), 5 * SEC));
        assert!(alerts.is_empty(), "{dst:?}: {alerts:?}");
    }
}

#[test]
fn egress_volume_is_inert_without_conntrack_accounting() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    for t in 0..4 {
        assert!(
            state
                .on_network_flow(&flow_sent("uploader", 50000, dst, None, t * 5 * SEC))
                .is_empty()
        );
    }
}

#[test]
fn egress_volume_counts_a_reused_local_port_as_a_new_flow() {
    let mut state = RuleState::new();
    let dst = [203, 0, 113, 9];
    state.on_network_flow(&flow_sent("uploader", 50000, dst, Some(10 * MIB), 0));
    // The counter went down: a new flow on the same local port, its whole value is new.
    let alerts =
        state.on_network_flow(&flow_sent("uploader", 50000, dst, Some(600 * MIB), 5 * SEC));
    assert_eq!(alerts.len(), 1);
}

// ── ARCHIVE-EXFIL: an archive is staged, another pid reads it, then connects out (#380) ──

const ARCHIVE_PATH: &str = "/var/tmp/home-backup.tar.gz";
const WRITE_FLAGS: u32 = 0o1; // O_WRONLY on Linux

fn open_event(pid: u32, comm: &str, path: &str, flags: u32, ts: u64) -> FileOpenEvent {
    let mut event = schema::fixtures::file_open();
    event.meta.pid = pid;
    event.meta.comm = comm.to_string();
    event.meta.timestamp_ns = ts;
    event.path = path.to_string();
    event.flags = flags;
    event
}

fn write_event(pid: u32, bytes: u64, ts: u64) -> schema::FileWriteEvent {
    let mut event = schema::fixtures::file_write();
    event.meta.pid = pid;
    event.meta.timestamp_ns = ts;
    event.bytes_requested = bytes;
    event
}

fn connect_to(pid: u32, comm: &str, daddr: [u8; 4], ts: u64) -> ConnectEvent {
    connect_event_full(pid, comm, daddr, 443, ts)
}

/// Stages `ARCHIVE_PATH` by pid 100 (200 MiB written) at t = 0..2 s.
fn stage_archive(state: &mut RuleState) {
    state.on_file_open(&open_event(100, "tar", ARCHIVE_PATH, WRITE_FLAGS, 0));
    state.on_file_write(&write_event(100, 100 * MIB, SEC));
    state.on_file_write(&write_event(100, 100 * MIB, 2 * SEC));
}

#[test]
fn archive_exfil_staged_archive_read_then_connect_alerts_once() {
    let mut state = RuleState::new();
    stage_archive(&mut state);
    state.on_file_open(&open_event(200, "rclone", ARCHIVE_PATH, 0, 60 * SEC));
    let alerts = state.on_connect(&connect_to(200, "rclone", [203, 0, 113, 9], 62 * SEC));
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].technique, "T1560/T1041");
    assert!(alerts[0].message.contains(ARCHIVE_PATH));
    // One alert per reader.
    let again = state.on_connect(&connect_to(200, "rclone", [203, 0, 113, 10], 63 * SEC));
    assert!(again.is_empty());
}

#[test]
fn archive_exfil_a_small_archive_is_not_staged() {
    let mut state = RuleState::new();
    state.on_file_open(&open_event(100, "tar", ARCHIVE_PATH, WRITE_FLAGS, 0));
    state.on_file_write(&write_event(100, 10 * MIB, SEC));
    state.on_file_open(&open_event(200, "curl", ARCHIVE_PATH, 0, 60 * SEC));
    assert!(
        state
            .on_connect(&connect_to(200, "curl", [203, 0, 113, 9], 62 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_the_writer_extracting_its_own_archive_is_not_a_hand_off() {
    let mut state = RuleState::new();
    stage_archive(&mut state);
    // The same pid opens the file again to read it, then connects.
    state.on_file_open(&open_event(100, "tar", ARCHIVE_PATH, 0, 10 * SEC));
    assert!(
        state
            .on_connect(&connect_to(100, "tar", [203, 0, 113, 9], 11 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_a_connection_to_a_private_address_does_not_complete_it() {
    let mut state = RuleState::new();
    stage_archive(&mut state);
    state.on_file_open(&open_event(200, "rsync", ARCHIVE_PATH, 0, 60 * SEC));
    assert!(
        state
            .on_connect(&connect_to(200, "rsync", [192, 168, 1, 20], 62 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_a_late_read_or_a_late_connection_does_not_count() {
    let mut late_read = RuleState::new();
    stage_archive(&mut late_read);
    // Read two hours after staging: outside the one-hour read window.
    late_read.on_file_open(&open_event(200, "curl", ARCHIVE_PATH, 0, 7200 * SEC));
    assert!(
        late_read
            .on_connect(&connect_to(200, "curl", [203, 0, 113, 9], 7201 * SEC))
            .is_empty()
    );
    let mut late_connect = RuleState::new();
    stage_archive(&mut late_connect);
    late_connect.on_file_open(&open_event(200, "curl", ARCHIVE_PATH, 0, 60 * SEC));
    // Connects 11 minutes after the read: outside the 10-minute window.
    assert!(
        late_connect
            .on_connect(&connect_to(200, "curl", [203, 0, 113, 9], 720 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_another_pid_connecting_does_not_complete_it() {
    let mut state = RuleState::new();
    stage_archive(&mut state);
    state.on_file_open(&open_event(200, "cat", ARCHIVE_PATH, 0, 60 * SEC));
    assert!(
        state
            .on_connect(&connect_to(300, "curl", [203, 0, 113, 9], 62 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_a_file_without_an_archive_name_is_not_tracked() {
    let mut state = RuleState::new();
    state.on_file_open(&open_event(
        100,
        "tar",
        "/var/tmp/home-backup.dat",
        WRITE_FLAGS,
        0,
    ));
    state.on_file_write(&write_event(100, 200 * MIB, SEC));
    state.on_file_open(&open_event(
        200,
        "curl",
        "/var/tmp/home-backup.dat",
        0,
        60 * SEC,
    ));
    assert!(
        state
            .on_connect(&connect_to(200, "curl", [203, 0, 113, 9], 62 * SEC))
            .is_empty()
    );
}

#[test]
fn archive_exfil_a_flow_event_completes_it_as_well() {
    let mut state = RuleState::new();
    stage_archive(&mut state);
    state.on_file_open(&open_event(200, "scp", ARCHIVE_PATH, 0, 60 * SEC));
    let alerts = state.on_network_flow(&flow_sent("scp", 50000, [203, 0, 113, 9], None, 62 * SEC));
    // `flow_sent` builds pid 300; align it with the reader.
    assert!(alerts.is_empty());
    let mut flow = flow_sent("scp", 50000, [203, 0, 113, 9], None, 63 * SEC);
    flow.meta.pid = 200;
    assert_eq!(state.on_network_flow(&flow).len(), 1);
}

#[test]
fn archive_exfil_a_rewritten_archive_is_staged_again_the_next_night() {
    let mut state = RuleState::new();
    // Night 1: staged, never read.
    stage_archive(&mut state);
    // Night 2, a day later, the same job rewrites the same name.
    let day = 86_400 * SEC;
    state.on_file_open(&open_event(101, "tar", ARCHIVE_PATH, WRITE_FLAGS, day));
    state.on_file_write(&write_event(101, 100 * MIB, day + SEC));
    state.on_file_write(&write_event(101, 100 * MIB, day + 2 * SEC));
    state.on_file_open(&open_event(200, "rclone", ARCHIVE_PATH, 0, day + 60 * SEC));
    let alerts = state.on_connect(&connect_to(200, "rclone", [203, 0, 113, 9], day + 62 * SEC));
    assert_eq!(alerts.len(), 1, "the second night must alert: {alerts:?}");
}

#[test]
fn archive_exfil_the_read_window_counts_from_the_last_write_of_a_long_job() {
    let mut state = RuleState::new();
    state.on_file_open(&open_event(100, "tar", ARCHIVE_PATH, WRITE_FLAGS, 0));
    state.on_file_write(&write_event(100, 200 * MIB, SEC));
    // The job keeps writing for three hours, then a reader comes 30 minutes after it stopped.
    let end = 3 * 3600 * SEC;
    state.on_file_write(&write_event(100, MIB, end));
    state.on_file_open(&open_event(200, "curl", ARCHIVE_PATH, 0, end + 1800 * SEC));
    let alerts = state.on_connect(&connect_to(200, "curl", [203, 0, 113, 9], end + 1802 * SEC));
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn archive_exfil_a_recycled_pid_reading_the_archive_is_still_a_reader() {
    let mut state = RuleState::new();
    let mut writer_open = open_event(100, "tar", ARCHIVE_PATH, WRITE_FLAGS, 0);
    writer_open.meta.process_generation = Some(1);
    state.on_file_open(&writer_open);
    for t in [SEC, 2 * SEC] {
        let mut write = write_event(100, 100 * MIB, t);
        write.meta.process_generation = Some(1);
        state.on_file_write(&write);
    }
    // The same pid number, another process (generation 2), reads the archive and connects.
    let mut read = open_event(100, "curl", ARCHIVE_PATH, 0, 60 * SEC);
    read.meta.process_generation = Some(2);
    state.on_file_open(&read);
    let mut connect = connect_to(100, "curl", [203, 0, 113, 9], 62 * SEC);
    connect.meta.process_generation = Some(2);
    assert_eq!(state.on_connect(&connect).len(), 1);
    // And a reader of generation 2 does not inherit another incarnation's connection.
    let mut other = connect_to(100, "curl", [203, 0, 113, 10], 63 * SEC);
    other.meta.process_generation = Some(3);
    assert!(state.on_connect(&other).is_empty());
}

#[test]
fn archive_exfil_a_small_rewrite_does_not_inherit_the_earlier_staging() {
    let mut state = RuleState::new();
    stage_archive(&mut state); // staged at ~2 s
    // Ten minutes later the same name is reopened for writing and only 10 MiB are written:
    // the earlier 200 MiB staging describes a file that no longer exists.
    state.on_file_open(&open_event(
        101,
        "tar",
        ARCHIVE_PATH,
        WRITE_FLAGS,
        600 * SEC,
    ));
    state.on_file_write(&write_event(101, 10 * MIB, 601 * SEC));
    state.on_file_open(&open_event(200, "curl", ARCHIVE_PATH, 0, 1200 * SEC));
    assert!(
        state
            .on_connect(&connect_to(200, "curl", [203, 0, 113, 9], 1202 * SEC))
            .is_empty()
    );
}

// ── dracut's initramfs build (lab, Rocky 9.7, 2026-12-04) ──────────────────────────────────
//
// `dracut --force` raised 345 alerts for nothing installed: T1070.006 ×208 (`dracut-install`'s
// time requests), T1543.002 ×84 and T1546.017 ×12 (the units and udev rules it copies into
// `/var/tmp/dracut.<id>/initramfs/`), T1222.002 ×30 (a Sigma rule, in the rules repository) and
// T1027.010 ×5 (`dracut-install -a …` over a long module list).

const DRACUT_STAGING: &str = "/var/tmp/dracut.KsPpZz/initramfs";

/// The sensor's exec of `image` by `pid` under `ppid`, with the exec-time parent image.
fn exec_with_parent(
    pid: u32,
    ppid: u32,
    image: &str,
    parent_image: Option<&str>,
    cmdline: &str,
) -> ExecEvent {
    let comm = image.rsplit('/').next().unwrap_or(image);
    let mut exec = exec_with_image(pid, ppid, comm, image, cmdline);
    exec.parent_image_path = parent_image.map(str::to_string);
    exec
}

/// A long module list: crosses the capture budget and is read as head and tail.
fn cut_exec(pid: u32, ppid: u32, image: &str, parent_image: Option<&str>) -> ExecEvent {
    let mut exec = exec_with_parent(pid, ppid, image, parent_image, "");
    exec.argv = vec![
        image.to_string(),
        "-D".to_string(),
        DRACUT_STAGING.to_string(),
    ];
    exec.cmdline = exec.argv.join(" ");
    exec.cmdline_truncated = true;
    exec.argv_omitted_bytes = Some(7800);
    exec
}

#[test]
fn the_staging_tree_of_a_dracut_build_is_read_lexically() {
    use crate::stateless::is_initramfs_staging_path;
    for path in [
        "/var/tmp/dracut.KsPpZz/initramfs/usr/lib/systemd/system/debug-shell.service",
        // dracut-ng on Fedora 43 uses 7-character mktemp IDs.
        "/var/tmp/dracut.d3kWC0T/initramfs/usr/lib/systemd/system/debug-shell.service",
        "/var/tmp/dracut.d3kWC0T/initramfs/usr/lib/udev/rules.d/sedOVduva",
        "/tmp/dracut.a1B2c3/initramfs/usr/lib/udev/rules.d/99-systemd.rules",
        "/var/tmp/dracut.KsPpZz/initramfs",
        "/dev/shm/dracut.KsPpZz/initramfs/x",
        // dracut's relative links (lab, Rocky 9.7): the `..` stays in the tree.
        "/var/tmp/dracut.vrY9fI/initramfs/usr/lib/systemd/system/sockets.target.wants/../systemd-journald-dev-log.socket",
    ] {
        assert!(is_initramfs_staging_path(path), "{path}");
    }
    for path in [
        "/usr/lib/systemd/system/debug-shell.service",
        "/var/tmp/dracut.KsPpZz/usr/lib/systemd/system/x.service",
        "/var/tmp/dracut.short/initramfs/x",
        "/var/tmp/dracut.toolong1/initramfs/x",
        "/var/tmp/dracut.KsPp-z/initramfs/x",
        "/var/tmp/dracut.KsPpZz/initramfs/../../../../etc/systemd/system/x.service",
        "/var/tmp/dracut.KsPpZz/initramfs/usr/../../x.service",
        "/var/tmp/dracut.KsPpZz/../../etc/systemd/system/x.service",
        "/tmp/../etc/systemd/system/dracut.KsPpZz/initramfs/x",
        "/var/tmp/dracut.KsPpZz",
        // A directory of that name under a persistence location, or in a home: not a staging
        // tree. (Under /tmp anyone can make one: the writer's place in the build decides too.)
        "/etc/systemd/system/dracut.KsPpZz/initramfs/evil.service",
        "/home/user/dracut.KsPpZz/initramfs/x",
        "/var/tmp/x/dracut.KsPpZz/initramfs/x",
    ] {
        assert!(!is_initramfs_staging_path(path), "{path}");
    }
}

#[test]
fn dracut_install_writing_units_and_udev_rules_into_its_staging_tree_is_silent() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(
        100,
        1,
        "/usr/bin/dracut",
        None,
        "dracut --force",
    ));
    // Seen as `/bin/dracut` by the exec-time parent read, and a helper under /usr/lib/dracut.
    state.on_exec(&exec_with_parent(
        101,
        100,
        "/usr/lib/dracut/dracut-install",
        Some("/bin/dracut"),
        "dracut-install -D x -a systemd",
    ));
    for (pid, path) in [
        (101, "usr/lib/systemd/system/debug-shell.service"),
        (
            101,
            "usr/lib/systemd/system-generators/systemd-fstab-generator",
        ),
        (101, "usr/lib/udev/rules.d/99-systemd.rules"),
        (
            101,
            "usr/lib/systemd/system/sockets.target.wants/../systemd-journald-dev-log.socket",
        ),
        (100, "usr/lib/udev/rules.d/90-vconsole.rules"),
    ] {
        let alerts = state.on_file_open(&write_by(pid, &format!("{DRACUT_STAGING}/{path}")));
        assert!(
            !raised(&alerts, "T1543.002") && !raised(&alerts, "T1546.017"),
            "{path}: {alerts:?}"
        );
    }
}

#[test]
fn fedora43_usr_sbin_dracut_with_seven_char_staging_id_is_silent() {
    // Fedora 43 (lab, 2026-12-17): dracut runs as `/usr/sbin/dracut` and dracut-ng
    // creates 7-character staging directories (`/var/tmp/dracut.d3kWC0T/initramfs`).
    let staging = "/var/tmp/dracut.d3kWC0T/initramfs";
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(
        21948,
        21942,
        "/usr/sbin/dracut",
        Some("/usr/sbin/bash"),
        "/usr/bin/bash -p /usr/sbin/dracut --force",
    ));
    let cut_alerts = state.on_exec(&cut_exec(
        22518,
        21948,
        "/usr/bin/cp",
        Some("/usr/sbin/dracut"),
    ));
    assert!(!raised(&cut_alerts, "T1027.010"), "{cut_alerts:?}");

    state.on_exec(&exec_with_parent(
        22360,
        21948,
        "/usr/lib/dracut/dracut-install",
        Some("/usr/sbin/dracut"),
        "dracut-install -D /var/tmp/dracut.d3kWC0T/initramfs",
    ));
    for path in [
        format!("{staging}/usr/lib/systemd/system/debug-shell.service"),
        format!("{staging}/usr/lib/udev/rules.d/sedOVduva"),
    ] {
        let alerts = state.on_file_open(&write_by(22360, &path));
        assert!(
            !raised(&alerts, "T1543.002") && !raised(&alerts, "T1546.017"),
            "{path}: {alerts:?}"
        );
    }
    let mut meta = file_open_event("", 0).meta;
    meta.pid = 22518;
    meta.ppid = 21948;
    meta.comm = "cp".into();
    let stomp_alerts = state.on_file_set_time(&schema::FileSetTimeEvent {
        meta,
        path: format!("{staging}/usr/lib64/libply.so.5.0.0"),
        creation_time: None,
        last_access_time: Some(1_700_000_000),
        last_write_time: Some(1_700_000_000),
        change_time: None,
    });
    assert!(!raised(&stomp_alerts, "T1070.006"), "{stomp_alerts:?}");

    // Plymouth helper invoked by dracut with a double slash in parent_image_path.
    state.on_exec(&exec_with_parent(
        21341,
        21300,
        "/usr/bin/cp",
        Some("/usr/libexec/plymouth//plymouth-populate-initrd"),
        "cp -a /usr/lib64/libply.so.5.0.0 /var/tmp/dracut.d3kWC0T/initramfs/usr/lib64/",
    ));
    let mut ply_meta = file_open_event("", 0).meta;
    ply_meta.pid = 21341;
    ply_meta.ppid = 21300;
    ply_meta.comm = "cp".into();
    let ply_alerts = state.on_file_set_time(&schema::FileSetTimeEvent {
        meta: ply_meta,
        path: format!("{staging}/usr/lib64/libply.so.5.0.0"),
        creation_time: None,
        last_access_time: Some(1_700_000_000),
        last_write_time: Some(1_700_000_000),
        change_time: None,
    });
    assert!(!raised(&ply_alerts, "T1070.006"), "{ply_alerts:?}");
}

#[test]
fn duplicate_persistence_rename_from_mv_noreplace_probe_alerts_once() {
    // Fedora 43 (lab, 2026-12-17): GNU `mv` probes `renameat2(RENAME_NOREPLACE)` first and,
    // when `/usr/sbin` is symlinked to `/usr/bin` so the target already exists, immediately
    // retries `renameat2(0)` ~20 us later. Both hit `sys_enter_renameat2`.
    let mut state = RuleState::new();
    let mut first = rename_event("/var/tmp/synthaea-t1554", "/usr/sbin/synthaea-t1554");
    first.meta.pid = 11106;
    first.meta.process_generation = Some(557_111_141_750);
    first.meta.timestamp_ns = 1_797_496_851_083_360_663;

    let mut second = first.clone();
    second.meta.timestamp_ns += 18_764;

    assert!(raised(&state.on_file_rename(&first), "T1554"));
    assert!(
        !raised(&state.on_file_rename(&second), "T1554"),
        "identical rename 19 us later from same incarnation must be deduplicated"
    );

    // Different generation (recycled pid), different target, or >1s later still alerts.
    let mut next_gen = first.clone();
    next_gen.meta.process_generation = Some(557_111_141_999);
    next_gen.meta.timestamp_ns += 25_000;
    assert!(raised(&state.on_file_rename(&next_gen), "T1554"));

    let mut other_target = first.clone();
    other_target.new_path = "/usr/sbin/other-bin".into();
    other_target.meta.timestamp_ns += 30_000;
    assert!(raised(&state.on_file_rename(&other_target), "T1554"));

    let mut later = first.clone();
    later.meta.timestamp_ns += 2_000_000_000;
    assert!(raised(&state.on_file_rename(&later), "T1554"));
}

#[test]
fn a_write_into_the_staging_tree_by_a_process_outside_the_build_still_alerts() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(200, 1, "/usr/bin/bash", None, "bash"));
    state.on_exec(&exec_with_parent(
        201,
        200,
        "/usr/bin/cp",
        Some("/usr/bin/bash"),
        "cp x y",
    ));
    let alerts = state.on_file_open(&write_by(
        201,
        &format!("{DRACUT_STAGING}/usr/lib/systemd/system/evil.service"),
    ));
    assert!(raised(&alerts, "T1543.002"), "{alerts:?}");
}

#[test]
fn a_dracut_build_does_not_cover_a_write_to_the_system() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(
        100,
        1,
        "/usr/bin/dracut",
        None,
        "dracut --force",
    ));
    state.on_exec(&exec_with_parent(
        101,
        100,
        "/usr/bin/cp",
        Some("/bin/dracut"),
        "cp x /etc/systemd/system/evil.service",
    ));
    for path in [
        "/etc/systemd/system/evil.service",
        "/usr/lib/systemd/system/evil.service",
        "/etc/udev/rules.d/99-evil.rules",
        // A directory named like a staging tree, under the system's own location.
        "/etc/systemd/system/dracut.KsPpZz/initramfs/evil.service",
    ] {
        let alerts = state.on_file_open(&write_by(101, path));
        assert!(
            raised(&alerts, "T1543.002") || raised(&alerts, "T1546.017"),
            "{path}: {alerts:?}"
        );
    }
}

#[test]
fn a_fake_dracut_builder_covers_nothing() {
    for parent in [
        "/tmp/dracut",
        "/etc/dracut.conf.d/evil",
        "/usr/lib/dracut/../../../tmp/x",
        "/usr/bin/bash",
    ] {
        let mut state = RuleState::new();
        state.on_exec(&exec_with_parent(
            300,
            1,
            "/usr/bin/cp",
            Some(parent),
            "cp x y",
        ));
        let alerts = state.on_file_open(&write_by(
            300,
            &format!("{DRACUT_STAGING}/usr/lib/systemd/system/evil.service"),
        ));
        assert!(raised(&alerts, "T1543.002"), "{parent}: {alerts:?}");
        let cut = RuleState::new().on_exec(&cut_exec(
            301,
            1,
            "/usr/lib/dracut/dracut-install",
            Some(parent),
        ));
        assert!(raised(&cut, "T1027.010"), "{parent}: {cut:?}");
    }
}

#[test]
fn a_long_command_line_inside_a_dracut_build_raises_no_truncation_alert() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(
        100,
        1,
        "/usr/bin/dracut",
        None,
        "dracut --force",
    ));
    // A direct child, and a grandchild (`xargs touch -h -m -c -r …`) whose parent is not the
    // builder but sits in its tree.
    let direct = cut_exec(
        101,
        100,
        "/usr/lib/dracut/dracut-install",
        Some("/bin/dracut"),
    );
    assert!(!raised(&state.on_exec(&direct), "T1027.010"));
    state.on_exec(&exec_with_parent(
        102,
        100,
        "/usr/bin/xargs",
        Some("/bin/dracut"),
        "xargs",
    ));
    let grandchild = cut_exec(103, 102, "/usr/bin/touch", Some("/usr/bin/xargs"));
    assert!(!raised(&state.on_exec(&grandchild), "T1027.010"));
}

#[test]
fn a_long_command_line_outside_a_build_or_from_an_untrusted_image_still_alerts() {
    let mut state = RuleState::new();
    state.on_exec(&exec_with_parent(
        100,
        1,
        "/usr/bin/dracut",
        None,
        "dracut --force",
    ));
    // The same cut, from an image dropped in a temporary directory but run under the builder.
    let dropped = cut_exec(101, 100, "/tmp/payload", Some("/bin/dracut"));
    assert!(raised(&state.on_exec(&dropped), "T1027.010"));
    let outside = cut_exec(201, 200, "/usr/bin/touch", Some("/usr/bin/bash"));
    assert!(raised(&RuleState::new().on_exec(&outside), "T1027.010"));
}
