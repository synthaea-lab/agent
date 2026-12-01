//! The Windows-calibrated stateful rules: SELF-SPAWN (T1059), PARENT-SUSPECT
//! (T1204/T1059), LOLBIN (T1218/T1127), BEACON (T1071/T1041).

use super::*;

// ── T1558: Kerberos from a process other than LSASS (#364) ─────────────────────────

fn windows_connect(comm: &str, daddr: [u8; 4], dport: u16) -> ConnectEvent {
    let mut event = connect_event_full(4_321, comm, daddr, dport, 1);
    event.meta.user = schema::User::Windows {
        sid: "S-1-5-21-1-2-3-1001".into(),
        integrity_level: Some(0x2000),
    };
    event
}

#[test]
fn a_tool_talking_to_the_kdc_itself_is_flagged() {
    let alert =
        check_kerberos_from_non_lsass(&windows_connect("Rubeus.exe", [192, 168, 137, 10], 88))
            .expect("a non-LSASS process on port 88 must alert");
    assert_eq!(alert.technique, "T1558");
    assert_eq!(alert.severity, crate::Severity::Medium);
    assert!(alert.message.contains("Rubeus.exe"), "{}", alert.message);
    assert!(
        alert.message.contains("192.168.137.10:88"),
        "{}",
        alert.message
    );
    assert_eq!(
        crate::stateless::evaluate_connect(&windows_connect("python.exe", [10, 0, 0, 1], 88)).len(),
        1
    );
}

#[test]
fn lsass_talking_to_the_kdc_is_routine() {
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("lsass.exe", [10, 0, 0, 1], 88)).is_none()
    );
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("LSASS.EXE", [10, 0, 0, 1], 88)).is_none()
    );
}

#[test]
fn other_ports_and_local_destinations_are_not_kerberos_to_a_kdc() {
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("Rubeus.exe", [10, 0, 0, 1], 389)).is_none()
    );
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("Rubeus.exe", [10, 0, 0, 1], 8_888))
            .is_none()
    );
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("Rubeus.exe", [127, 0, 0, 1], 88)).is_none()
    );
    assert!(
        check_kerberos_from_non_lsass(&windows_connect("Rubeus.exe", [0, 0, 0, 0], 88)).is_none()
    );
}

#[test]
fn a_protected_process_without_a_token_user_is_still_recognised_by_its_exe_name() {
    // The sensor reports `User::Unknown` when the token cannot be read; the `.exe` image
    // name still marks the event as Windows.
    let mut event = windows_connect("tool.EXE", [10, 0, 0, 1], 88);
    event.meta.user = schema::User::Unknown;
    assert!(check_kerberos_from_non_lsass(&event).is_some());
}

#[test]
fn linux_kerberos_clients_are_routine() {
    // kinit, sssd and sshd with GSSAPI all talk to the KDC themselves on Linux.
    for comm in ["kinit", "sssd_be", "sshd", "curl", "e"] {
        let mut event = connect_event_full(77, comm, [10, 0, 0, 1], 88, 1);
        event.meta.user = schema::User::Unix { uid: 0, gid: 0 };
        assert!(check_kerberos_from_non_lsass(&event).is_none(), "{comm}");
    }
}

// ── SELF-SPAWN (T1059) ────────────────────────────────────────────────────
// Windows-only (the rule is gated on `User::Windows` — #159), so these build
// events with `exec_event_win`.

#[test]
fn self_spawn_stays_quiet_on_a_unix_shell_loop() {
    // #159: `for i in 1..N; do sh -c …; done` spawns `sh` from the same ppid
    // repeatedly. The rule is Windows-calibrated and must not fire on Linux —
    // `exec_event_full` builds a `User::Unix` event.
    let mut state = RuleState::new();
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD + 2 {
        alerts.extend(state.on_exec(&exec_event_full(
            200 + i,
            1,
            "sh",
            "sh -c true",
            u64::from(i) * sec,
        )));
    }
    assert!(
        alerts.iter().all(|a| a.technique != "T1059"),
        "SELF-SPAWN must not fire for a Unix shell loop (#159)"
    );
}

#[test]
fn self_spawn_below_threshold_does_not_alert() {
    let mut state = RuleState::new();
    for i in 0..SELF_SPAWN_THRESHOLD - 1 {
        let alerts = state.on_exec(&exec_event_win(200 + i, 1, "cmd.exe", "cmd.exe", i as u64));
        assert!(alerts.is_empty());
    }
}

#[test]
fn self_spawn_third_spawn_triggers_alert() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_win(200, 1, "cmd.exe", "cmd.exe", 0));
    state.on_exec(&exec_event_win(201, 1, "cmd.exe", "cmd.exe", 1_000_000_000));
    let alerts = state.on_exec(&exec_event_win(202, 1, "cmd.exe", "cmd.exe", 2_000_000_000));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059");
}

#[test]
fn excluded_name_from_untrusted_path_still_alerts() {
    // Name-based exclusion bypass: a payload renamed to an excluded name
    // (wermgr.exe) running from /tmp must NOT inherit the exclusion.
    let mut state = RuleState::new();
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD {
        let mut e = exec_event_win(300 + i, 1, "wermgr.exe", "wermgr.exe", u64::from(i) * sec);
        e.image_path = "/tmp/wermgr.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.iter().any(|a| a.technique == "T1059"),
        "masqueraded excluded name must still trigger self-spawn"
    );
}

#[test]
fn excluded_name_from_system_path_stays_excluded() {
    let mut state = RuleState::new();
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD + 2 {
        let mut e = exec_event_win(300 + i, 1, "wermgr.exe", "wermgr.exe", u64::from(i) * sec);
        e.image_path = "C:\\Windows\\System32\\wermgr.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.iter().all(|a| a.technique != "T1059"),
        "the real wermgr.exe must keep its exclusion"
    );
}

#[test]
fn self_spawn_window_slides_instead_of_resetting() {
    // Review finding: the reset-bucket scheme dropped in-window events at the
    // boundary — spawns at t=0s, 29s, 31s, 33s never alerted with a 30s window,
    // even though 29/31/33 are three spawns within 4 seconds.
    let mut state = RuleState::new();
    let sec = 1_000_000_000u64;
    state.on_exec(&exec_event_win(200, 1, "cmd.exe", "cmd.exe", 0));
    state.on_exec(&exec_event_win(201, 1, "cmd.exe", "cmd.exe", 29 * sec));
    state.on_exec(&exec_event_win(202, 1, "cmd.exe", "cmd.exe", 31 * sec));
    let alerts = state.on_exec(&exec_event_win(203, 1, "cmd.exe", "cmd.exe", 33 * sec));
    assert!(
        alerts.iter().any(|a| a.technique == "T1059"),
        "three spawns within 4s straddling the bucket boundary must alert"
    );
}

#[test]
fn self_spawn_does_not_realert_past_threshold() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_win(200, 1, "cmd.exe", "cmd.exe", 0));
    state.on_exec(&exec_event_win(201, 1, "cmd.exe", "cmd.exe", 1_000_000_000));
    state.on_exec(&exec_event_win(202, 1, "cmd.exe", "cmd.exe", 2_000_000_000)); // alerts here
    // 4th spawn, still within the window: already alerted (flag), no duplicate.
    let alerts = state.on_exec(&exec_event_win(203, 1, "cmd.exe", "cmd.exe", 3_000_000_000));
    assert!(alerts.is_empty());
}

#[test]
fn self_spawn_excluded_process_does_not_alert() {
    // MpCmdRun.exe: false positive documented in lab (2026-08-24), explicitly excluded.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_win(200, 1, "MpCmdRun.exe", "MpCmdRun.exe", 0));
    state.on_exec(&exec_event_win(
        201,
        1,
        "MpCmdRun.exe",
        "MpCmdRun.exe",
        1_000_000_000,
    ));
    let alerts = state.on_exec(&exec_event_win(
        202,
        1,
        "MpCmdRun.exe",
        "MpCmdRun.exe",
        2_000_000_000,
    ));
    assert!(alerts.is_empty());
}

// ── Agent's own children (issue #403) ─────────────────────────────────────

#[test]
fn agent_own_wevtutil_child_does_not_alert() {
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD + 2 {
        let mut e = exec_event_win(
            6000 + i,
            1084,
            "wevtutil.exe",
            "wevtutil.exe",
            u64::from(i) * sec,
        );
        e.image_path = "C:\\Windows\\System32\\wevtutil.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.is_empty(),
        "the agent's own wevtutil.exe poll children must not self-alert (#403)"
    );
}

#[test]
fn agent_own_logman_orphan_sweep_does_not_alert() {
    // #408's startup sweep: one `logman query -ets` + one `logman stop` per
    // orphan, all within milliseconds — two orphans already reach the threshold.
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD + 2 {
        let mut e = exec_event_win(7000 + i, 1084, "logman.exe", "logman.exe", u64::from(i));
        e.image_path = "C:\\Windows\\System32\\logman.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.is_empty(),
        "the agent's own logman.exe orphan-sweep children must not self-alert (#408)"
    );
}

#[test]
fn agent_own_auditpol_child_does_not_alert() {
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD + 2 {
        let mut e = exec_event_win(
            6100 + i,
            1084,
            "auditpol.exe",
            "auditpol.exe",
            u64::from(i) * sec,
        );
        e.image_path = "C:\\Windows\\System32\\auditpol.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.is_empty(),
        "the agent's own auditpol.exe startup child must not self-alert (#403)"
    );
}

#[test]
fn spoofed_own_pid_with_non_allowlisted_image_still_alerts() {
    // Done-when criterion from #403: a process spawned with a spoofed parent (the
    // agent's own pid) and a non-allowlisted image must still trigger SELF-SPAWN —
    // ppid alone must never become a blanket exclusion.
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD {
        let e = exec_event_win(6200 + i, 1084, "cmd.exe", "cmd.exe", u64::from(i) * sec);
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.iter().any(|a| a.technique == "T1059"),
        "spoofing the agent's pid as parent must not exempt an arbitrary child"
    );
}

#[test]
fn agent_child_name_from_untrusted_path_still_alerts() {
    // Same masquerade guard as SELF_SPAWN_EXCLUSIONS: a payload named wevtutil.exe
    // but not living at the real system path must not inherit the exclusion, even
    // with a matching (possibly spoofed) ppid.
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD {
        let mut e = exec_event_win(
            6300 + i,
            1084,
            "wevtutil.exe",
            "wevtutil.exe",
            u64::from(i) * sec,
        );
        e.image_path = "C:\\Windows\\Temp\\wevtutil.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.iter().any(|a| a.technique == "T1059"),
        "a masqueraded wevtutil.exe outside System32 must still trigger self-spawn"
    );
}

#[test]
fn wevtutil_child_of_a_different_parent_still_alerts() {
    // The exclusion is keyed on the *agent's own* pid, not on the name alone —
    // wevtutil.exe spawned by anything else is not the agent's poll loop.
    let mut state = RuleState::new();
    state.seed_own_pid(1084);
    let sec = 1_000_000_000u64;
    let mut alerts = Vec::new();
    for i in 0..SELF_SPAWN_THRESHOLD {
        let mut e = exec_event_win(
            6400 + i,
            9999,
            "wevtutil.exe",
            "wevtutil.exe",
            u64::from(i) * sec,
        );
        e.image_path = "C:\\Windows\\System32\\wevtutil.exe".to_string();
        alerts.extend(state.on_exec(&e));
    }
    assert!(
        alerts.iter().any(|a| a.technique == "T1059"),
        "wevtutil.exe spawned by a pid other than the agent's own must still alert"
    );
}

#[test]
fn self_spawn_outside_window_resets_counter() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_win(200, 1, "cmd.exe", "cmd.exe", 0));
    state.on_exec(&exec_event_win(201, 1, "cmd.exe", "cmd.exe", 1_000_000_000));
    // 40s later, outside the 30s window: the counter restarts at 1, no 3rd spawn
    // reached.
    let alerts = state.on_exec(&exec_event_win(
        202,
        1,
        "cmd.exe",
        "cmd.exe",
        40_000_000_000,
    ));
    assert!(alerts.is_empty());
}

// ── SELF-SPAWN on system images (#432) ───────────────────────────────────

/// `n` spawns of `child` by pid 1, one second apart, with both image paths set.
fn spawn_burst(child_image: &str, parent_image: Option<&str>, n: u32) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let comm = child_image.rsplit('\\').next().unwrap_or(child_image);
    let mut alerts = Vec::new();
    for i in 0..n {
        let mut e = exec_event_win(500 + i, 1, comm, comm, u64::from(i) * 1_000_000_000);
        e.image_path = child_image.to_string();
        e.parent_image_path = parent_image.map(str::to_string);
        alerts.extend(state.on_exec(&e));
    }
    alerts
        .into_iter()
        .filter(|a| a.technique == "T1059")
        .collect()
}

const SYSTEM_POWERSHELL: &str = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

#[test]
fn three_system_children_of_a_system_parent_do_not_alert() {
    // #432: an operator running `schtasks` three times from PowerShell, and
    // svchost → taskhostw.exe, both read as self-spawn at the base threshold.
    assert!(
        spawn_burst(
            r"C:\Windows\System32\schtasks.exe",
            Some(SYSTEM_POWERSHELL),
            3
        )
        .is_empty()
    );
    assert!(
        spawn_burst(
            r"C:\Windows\System32\taskhostw.exe",
            Some(r"C:\Windows\System32\svchost.exe"),
            3
        )
        .is_empty()
    );
}

#[test]
fn an_installed_cli_run_from_a_shell_does_not_alert() {
    assert!(
        spawn_burst(
            r"C:\Program Files\Synthaea\cli.exe",
            Some(SYSTEM_POWERSHELL),
            3
        )
        .is_empty()
    );
}

#[test]
fn a_system_to_system_storm_still_alerts() {
    let taskhostw = r"C:\Windows\System32\taskhostw.exe";
    let svchost = Some(r"C:\Windows\System32\svchost.exe");
    assert!(spawn_burst(taskhostw, svchost, SELF_SPAWN_TRUSTED_THRESHOLD - 1).is_empty());
    assert_eq!(
        spawn_burst(taskhostw, svchost, SELF_SPAWN_TRUSTED_THRESHOLD).len(),
        1
    );
}

#[test]
fn a_system_shell_looping_a_script_host_alerts_at_the_base_threshold() {
    // #494 review: a malicious .ps1 respawning powershell.exe a few times
    // from a system shell, below SELF_SPAWN_TRUSTED_THRESHOLD.
    for child in [
        r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
        r"C:\Windows\System32\cmd.exe",
        r"C:\Windows\System32\wscript.exe",
    ] {
        let alerts = spawn_burst(child, Some(SYSTEM_POWERSHELL), SELF_SPAWN_THRESHOLD);
        assert_eq!(alerts.len(), 1, "{child}");
    }
}

#[test]
fn a_script_host_child_matches_case_insensitively() {
    let alerts = spawn_burst(
        r"C:\Windows\System32\WindowsPowerShell\v1.0\PowerShell.EXE",
        Some(r"C:\Windows\System32\svchost.exe"),
        SELF_SPAWN_THRESHOLD,
    );
    assert_eq!(alerts.len(), 1);
}

// ── SELF-SPAWN browser allowance (benign-browser-launch) ──────────────────

const EDGE: &str = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe";

#[test]
fn a_browser_forking_its_renderer_children_does_not_alert() {
    // msedge.exe forks ~10 same-named GPU/crashpad/utility/renderer children of its
    // own broker on an ordinary launch — past SELF_SPAWN_TRUSTED_THRESHOLD, but a
    // benign multi-process browser, not a self-spawn storm.
    assert!(spawn_burst(EDGE, Some(EDGE), SELF_SPAWN_TRUSTED_THRESHOLD + 2).is_empty());
}

#[test]
fn every_known_browser_at_its_install_path_is_allowed() {
    for browser in [
        r"C:\Program Files\Google\Chrome\Application\chrome.exe",
        r"C:\Program Files\Mozilla Firefox\firefox.exe",
        r"C:\Program Files\BraveSoftware\Brave-Browser\Application\brave.exe",
    ] {
        assert!(
            spawn_burst(browser, Some(browser), SELF_SPAWN_TRUSTED_THRESHOLD + 2).is_empty(),
            "{browser}"
        );
    }
}

#[test]
fn a_spoofed_browser_from_an_untrusted_path_still_alerts() {
    // Anti-spoof: a payload renamed msedge.exe in %TEMP% forking same-named children
    // must not inherit the browser allowance (untrusted path → base threshold).
    let spoof = r"C:\Windows\Temp\msedge.exe";
    assert_eq!(
        spawn_burst(spoof, Some(spoof), SELF_SPAWN_THRESHOLD).len(),
        1
    );
}

#[test]
fn a_browser_child_of_a_non_browser_parent_still_alerts() {
    // The allowance needs *both* sides to be a trusted-path browser: a real msedge.exe
    // driven in a loop by a non-browser parent is not the broker/renderer shape.
    let alerts = spawn_burst(
        EDGE,
        Some(r"C:\Windows\System32\cmd.exe"),
        SELF_SPAWN_TRUSTED_THRESHOLD,
    );
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_dropped_parent_spawning_a_system_child_alerts_at_the_base_threshold() {
    // The 2026-09-07 malware3 capture: malware3.exe → powershell.exe, 20 in 30s.
    let alerts = spawn_burst(
        r"C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe",
        Some(r"C:\Users\Public\malware3.exe"),
        SELF_SPAWN_THRESHOLD,
    );
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_dropped_child_of_a_system_shell_alerts_at_the_base_threshold() {
    let alerts = spawn_burst(
        r"C:\Users\victim\AppData\Local\Temp\payload.exe",
        Some(r"C:\Windows\System32\cmd.exe"),
        SELF_SPAWN_THRESHOLD,
    );
    assert_eq!(alerts.len(), 1);
}

#[test]
fn an_unknown_parent_image_keeps_the_base_threshold() {
    let alerts = spawn_burst(
        r"C:\Windows\System32\schtasks.exe",
        None,
        SELF_SPAWN_THRESHOLD,
    );
    assert_eq!(alerts.len(), 1);
}

// ── PARENT-SUSPECT (T1204/T1059) ──────────────────────────────────────────

#[test]
fn winword_spawning_powershell_matches_parent_suspect() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "winword.exe", "winword.exe", 0));
    let alerts = state.on_exec(&exec_event_full(
        101,
        100,
        "powershell.exe",
        "powershell.exe",
        1,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1204/T1059");
}

/// #725: Windows reuses pids quickly. An interpreter whose parent pid now
/// belongs to another incarnation than the cached `winword.exe` gets no Office
/// lineage; the same parent incarnation still alerts.
#[test]
fn a_recycled_windows_parent_pid_does_not_lend_office_lineage() {
    let mut state = RuleState::new();
    let mut word = exec_event_win(100, 1, "winword.exe", "winword.exe", 0);
    word.meta.process_generation = Some(7001);
    state.on_exec(&word);

    let mut child = exec_event_win(101, 100, "powershell.exe", "powershell.exe", 1);
    child.meta.parent_process_generation = Some(7002);
    assert!(state.on_exec(&child).is_empty());

    child.meta.parent_process_generation = Some(7001);
    let alerts = state.on_exec(&child);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1204/T1059");
}

#[test]
fn winword_spawning_notepad_does_not_match_parent_suspect() {
    // notepad.exe is not in SUSPECT_CHILDREN_WIN.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "winword.exe", "winword.exe", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "notepad.exe", "notepad.exe", 1));
    assert!(alerts.is_empty());
}

#[test]
fn explorer_spawning_powershell_does_not_match_parent_suspect() {
    // explorer.exe is not in SUSPECT_PARENTS_WIN — normal manual launch.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "explorer.exe", "explorer.exe", 0));
    let alerts = state.on_exec(&exec_event_full(
        101,
        100,
        "powershell.exe",
        "powershell.exe",
        1,
    ));
    assert!(alerts.is_empty());
}

// ── LOLBIN (T1218/T1127) ─────────────────────────────────────────────────

#[test]
fn cmd_spawning_msbuild_matches_lolbin() {
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "cmd.exe", "cmd.exe", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "msbuild.exe", "msbuild.exe", 1));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1218/T1127");
}

#[test]
fn devenv_spawning_msbuild_does_not_match_lolbin() {
    // devenv.exe: legitimate parent (dev environment), see LOLBIN_LEGIT_PARENTS.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "devenv.exe", "devenv.exe", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "msbuild.exe", "msbuild.exe", 1));
    assert!(alerts.is_empty());
}

#[test]
fn cmd_spawning_notepad_does_not_match_lolbin() {
    // notepad.exe is not in LOLBINS.
    let mut state = RuleState::new();
    state.on_exec(&exec_event_full(100, 1, "cmd.exe", "cmd.exe", 0));
    let alerts = state.on_exec(&exec_event_full(101, 100, "notepad.exe", "notepad.exe", 1));
    assert!(alerts.is_empty());
}

// ── BEACON (T1071/T1041) ──────────────────────────────────────────────────

#[test]
fn beacon_below_threshold_does_not_alert() {
    let mut state = RuleState::new();
    for i in 0..BEACON_THRESHOLD - 1 {
        let alerts = state.on_connect(&connect_event_full(
            300,
            "malware.exe",
            [10, 0, 0, 1],
            4444,
            i as u64,
        ));
        assert!(alerts.is_empty());
    }
}

#[test]
fn beacon_third_connection_triggers_alert() {
    let mut state = RuleState::new();
    state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        0,
    ));
    state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        1_000_000_000,
    ));
    let alerts = state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        2_000_000_000,
    ));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1071/T1041");
}

#[test]
fn beacon_standard_port_does_not_alert() {
    // Port 443 is in STANDARD_PORTS: expected legitimate HTTPS traffic, not beaconing.
    let mut state = RuleState::new();
    state.on_connect(&connect_event_full(300, "app.exe", [10, 0, 0, 1], 443, 0));
    state.on_connect(&connect_event_full(
        300,
        "app.exe",
        [10, 0, 0, 1],
        443,
        1_000_000_000,
    ));
    let alerts = state.on_connect(&connect_event_full(
        300,
        "app.exe",
        [10, 0, 0, 1],
        443,
        2_000_000_000,
    ));
    assert!(alerts.is_empty());
}

#[test]
fn beacon_browser_does_not_alert() {
    // chrome.exe is in BROWSERS: repeated outbound connections = normal behavior.
    let mut state = RuleState::new();
    state.on_connect(&connect_event_full(
        300,
        "chrome.exe",
        [10, 0, 0, 1],
        4444,
        0,
    ));
    state.on_connect(&connect_event_full(
        300,
        "chrome.exe",
        [10, 0, 0, 1],
        4444,
        1_000_000_000,
    ));
    let alerts = state.on_connect(&connect_event_full(
        300,
        "chrome.exe",
        [10, 0, 0, 1],
        4444,
        2_000_000_000,
    ));
    assert!(alerts.is_empty());
}

#[test]
fn beacon_outside_window_resets_counter() {
    let mut state = RuleState::new();
    state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        0,
    ));
    state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        1_000_000_000,
    ));
    // 90s later, outside the 60s window: the counter restarts at 1.
    let alerts = state.on_connect(&connect_event_full(
        300,
        "malware.exe",
        [10, 0, 0, 1],
        4444,
        90_000_000_000,
    ));
    assert!(alerts.is_empty());
}

// ── Download-then-exec (T1105) on Windows paths (#442) ──────────────────────

/// A Windows download by `downloader` of `path`, then an exec of `comm` 5s later.
fn windows_download_then_exec(downloader: &str, path: &str, comm: &str) -> Vec<crate::Alert> {
    let mut state = RuleState::new();
    let _ = state.on_file_open(&file_open_event_full(
        50,
        downloader,
        path,
        O_WRONLY | O_CREAT,
        0,
    ));
    state.on_exec(&exec_event_win(51, 1, comm, path, 5_000_000_000))
}

#[test]
fn curl_exe_download_then_exec_matches_on_windows() {
    // Regression (#442): the downloader list said `curl` (the ETW comm is
    // `curl.exe`) and the leaf was cut on `/`, so the rule never fired on Windows.
    let alerts = windows_download_then_exec(
        "curl.exe",
        r"C:\Users\victim\AppData\Local\Temp\payload.exe",
        "payload.exe",
    );
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert_eq!(alerts[0].technique, "T1105");
}

#[test]
fn certutil_download_then_exec_matches() {
    let alerts = windows_download_then_exec("certutil.exe", r"C:\ProgramData\p.exe", "p.exe");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn windows_leaf_match_ignores_case_like_ntfs() {
    let alerts = windows_download_then_exec("curl.exe", r"C:\Temp\PAYLOAD.EXE", "payload.exe");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn unc_path_download_then_exec_matches() {
    let alerts = windows_download_then_exec("curl.exe", r"\\share\drop\p.exe", "p.exe");
    assert_eq!(alerts.len(), 1, "{alerts:?}");
}

#[test]
fn powershell_writes_do_not_feed_the_download_join() {
    // Deliberately not a downloader: powershell.exe writes far too many files.
    let alerts = windows_download_then_exec("powershell.exe", r"C:\Temp\p.exe", "p.exe");
    assert!(alerts.iter().all(|a| a.technique != "T1105"), "{alerts:?}");
}

#[test]
fn a_linux_leaf_match_stays_case_sensitive() {
    let mut state = RuleState::new();
    let _ = state.on_file_open(&file_open_event_full(
        50,
        "curl",
        "/tmp/Payload",
        O_WRONLY | O_CREAT,
        0,
    ));
    let alerts = state.on_exec(&exec_event_full(
        51,
        1,
        "payload",
        "/tmp/payload",
        5_000_000_000,
    ));
    assert!(alerts.iter().all(|a| a.technique != "T1105"), "{alerts:?}");
}

// ── T1558: Kerberos delegation/TGT-export refusals (#364) ──────────────────────────

#[test]
fn an_unconstrained_delegation_denial_alerts_high_naming_server_and_target() {
    let event = schema::KerberosDelegationFailureEvent {
        meta: EventMeta {
            pid: 4120,
            comm: "fileserver.exe".into(),
            ..schema::fixtures::meta()
        },
        target_server: "cifs/dc01.lab.internal".into(),
        target_user: "analyst".into(),
        target_domain: "LAB".into(),
        caller_user: "svc_fileserver".into(),
        caller_domain: "LAB".into(),
        ..schema::fixtures::kerberos_delegation_failure()
    };
    let alerts = crate::stateless::evaluate_kerberos_delegation_failure(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1558");
    assert_eq!(alerts[0].severity, crate::Severity::High);
    assert!(
        alerts[0].message.contains("unconstrained delegation"),
        "{}",
        alerts[0].message
    );
    assert!(
        alerts[0]
            .message
            .contains(r"cifs/dc01.lab.internal, supplied credentials LAB\analyst"),
        "{}",
        alerts[0].message
    );
    assert!(
        alerts[0].message.contains(r"owner=LAB\svc_fileserver"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn a_tgt_session_key_export_denial_names_the_right_operation() {
    let event = schema::KerberosDelegationFailureEvent {
        kind: schema::KerberosDelegationFailureKind::TgtSessionKeyExportDenied,
        target_server: "HTTP/app01.lab.internal".into(),
        ..schema::fixtures::kerberos_delegation_failure()
    };
    let alerts = crate::stateless::evaluate_kerberos_delegation_failure(&event);
    assert_eq!(alerts.len(), 1);
    assert!(
        alerts[0].message.contains("asked for its TGT session key"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn with_no_supplied_credentials_or_owner_only_the_server_is_named() {
    let event = schema::KerberosDelegationFailureEvent {
        target_server: "cifs/dc01.lab.internal".into(),
        ..schema::fixtures::kerberos_delegation_failure()
    };
    let alerts = crate::stateless::evaluate_kerberos_delegation_failure(&event);
    assert_eq!(
        alerts[0].message.matches("cifs/dc01.lab.internal").count(),
        1
    );
    assert!(
        alerts[0].message.ends_with("— denied"),
        "{}",
        alerts[0].message
    );
    assert!(
        !alerts[0].message.contains("supplied credentials"),
        "{}",
        alerts[0].message
    );
    assert!(
        !alerts[0].message.contains("owner="),
        "{}",
        alerts[0].message
    );
}

// ── T1134.004: parent-PID spoofing, legitimate reparenting excluded (#91) ──────────
// `RuleState::check_parent_pid_spoof` suppresses the sensor's claimed-vs-creator
// mismatch only when the TRUE creator (never the spoofable claim) is a known
// reparenting Windows service at a trusted system path. The sensor side (how
// `spoofed_parent_pid` is set) is covered in the etw crate's `ParentLineage` tests.

const DEFENDER_ENGINE: &str =
    r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe";
const APPINFO_HOST: &str = r"C:\Windows\System32\svchost.exe";

/// A reparented child: the sensor attributed `meta.ppid` to the true creator (pid
/// 5000) and carried the claimed parent pid 1234 as the spoof. `true_creator_image`
/// is what the sensor read for the creator (`ExecEvent::parent_image_path`).
fn reparented_child(child_comm: &str, true_creator_image: Option<&str>) -> ExecEvent {
    let mut event = exec_event_win(6000, 5000, child_comm, child_comm, 1_000_000_000);
    event.spoofed_parent_pid = Some(1234);
    event.parent_image_path = true_creator_image.map(str::to_string);
    event
}

fn parent_pid_spoof_alerts(state: &mut RuleState, event: &ExecEvent) -> usize {
    state
        .on_exec(event)
        .into_iter()
        .filter(|a| a.technique == "T1134.004")
        .count()
}

#[test]
fn a_defender_platform_reparent_does_not_raise_parent_pid_spoofing() {
    // Windows/Defender update: MsMpEng.exe reparents MpSigStub.exe under a new platform
    // version directory. The true creator is Defender's engine at its platform path.
    let mut state = RuleState::new();
    let child = reparented_child("MpSigStub.exe", Some(DEFENDER_ENGINE));
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 0);
}

#[test]
fn a_uac_appinfo_reparent_does_not_raise_parent_pid_spoofing() {
    // UAC elevation: the AppInfo service (svchost) creates the elevated process
    // reparented to the requester. The true creator is svchost.exe in System32.
    let mut state = RuleState::new();
    let child = reparented_child("mmc.exe", Some(APPINFO_HOST));
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 0);
}

#[test]
fn a_real_parent_pid_spoof_still_raises_t1134_004() {
    // The ppid-spoof scenario: the attacker's own process is the true creator, at an
    // untrusted path. The exclusion must not reach it.
    let mut state = RuleState::new();
    let child = reparented_child(
        "rundll32.exe",
        Some(r"C:\Users\bob\AppData\Local\Temp\spoofer.exe"),
    );
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 1);
}

#[test]
fn a_renamed_defender_engine_in_a_user_directory_still_raises_t1134_004() {
    // Masquerade: a copy of MsMpEng.exe under a user profile has the service name but
    // not its trusted path, so the name buys no exclusion.
    let mut state = RuleState::new();
    let child = reparented_child("MpSigStub.exe", Some(r"C:\Users\bob\Downloads\MsMpEng.exe"));
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 1);
}

#[test]
fn a_reparent_whose_true_creator_image_is_unknown_still_raises_t1134_004() {
    // No image for the creator and nothing in the pid→image table: trust suppresses the
    // alert, so the absence of evidence must not buy it.
    let mut state = RuleState::new();
    let child = reparented_child("rundll32.exe", None);
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 1);
}

#[test]
fn the_true_creator_image_falls_back_to_the_pid_table_when_the_event_omits_it() {
    // The creator's own exec was seen (pid 5000 = the Defender engine), so the pid→image
    // table carries it; a later child whose event omits `parent_image_path` still resolves
    // the true creator and is excluded.
    let mut state = RuleState::new();
    let mut creator = exec_event_win(5000, 1, "MsMpEng.exe", "MsMpEng.exe", 500_000_000);
    creator.image_path = DEFENDER_ENGINE.to_string();
    state.on_exec(&creator);

    let child = reparented_child("MpSigStub.exe", None);
    assert_eq!(parent_pid_spoof_alerts(&mut state, &child), 0);
}
