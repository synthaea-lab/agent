//! The variable-length exec record (<https://github.com/synthaea-lab/agent/issues/48>). Its lengths
//! describe bytes a process
//! chose, so `parse_exec_record` accepts exactly the shapes the probe writes and never reads past
//! the record: a refused record is an `Err`, never a panic (a panic on the drain path kills the
//! sensor).

use core::mem::{offset_of, size_of};

use sensor_linux_wire::{
    ARGV_HEAD_BYTES, ARGV_TAIL_BYTES, ARGV_WINDOW_BYTES, ENV_FLAG_INCOMPLETE,
    ENV_FLAG_REPEATED_SHIFT, ENV_FLAG_SCANNED, ENV_SECURITY_NAMES, ENV_SLOT_BYTES, ENV_SLOT_COUNT,
    ExecEvent, ExecRecordError, parse_exec_record,
};

const FIXED: usize = size_of::<ExecEvent>();

/// A record whose fixed part is zero except for the three argv fields, followed by `body`.
fn record(total: u32, head: u16, tail: u16, body: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0u8; FIXED];
    let at = offset_of!(ExecEvent, argv_total);
    bytes[at..at + 4].copy_from_slice(&total.to_ne_bytes());
    let at = offset_of!(ExecEvent, argv_head_len);
    bytes[at..at + 2].copy_from_slice(&head.to_ne_bytes());
    let at = offset_of!(ExecEvent, argv_tail_len);
    bytes[at..at + 2].copy_from_slice(&tail.to_ne_bytes());
    bytes.extend_from_slice(body);
    bytes
}

fn len(n: usize) -> u16 {
    u16::try_from(n).unwrap()
}

#[test]
fn a_record_with_no_argv_is_the_proc_fallback() {
    let rec = record(0, 0, 0, b"");
    let (_, argv, _) = parse_exec_record(&rec).unwrap();
    assert_eq!((argv.total, argv.head, argv.tail), (0, &b""[..], &b""[..]));
    // A block the probe measured but could not read (a failed head read) is the same fallback.
    let rec = record(5000, 0, 0, b"");
    let (_, argv, _) = parse_exec_record(&rec).unwrap();
    assert!(argv.head.is_empty() && argv.tail.is_empty());
}

#[test]
fn a_block_that_fits_is_read_whole() {
    let body = b"ls\0-la\0";
    let rec = record(7, 7, 0, body);
    let (_, argv, _) = parse_exec_record(&rec).unwrap();
    assert_eq!((argv.head, argv.tail), (&body[..], &b""[..]));
}

#[test]
fn a_block_over_the_window_is_a_head_and_a_tail() {
    let body: Vec<u8> = (0..ARGV_WINDOW_BYTES).map(|i| (i % 251) as u8).collect();
    let rec = record(9000, len(ARGV_HEAD_BYTES), len(ARGV_TAIL_BYTES), &body);
    let (_, argv, _) = parse_exec_record(&rec).unwrap();
    assert_eq!(argv.head, &body[..ARGV_HEAD_BYTES]);
    assert_eq!(argv.tail, &body[ARGV_HEAD_BYTES..]);
    // The tail read failed: the head alone.
    let rec = record(9000, len(ARGV_HEAD_BYTES), 0, &body[..ARGV_HEAD_BYTES]);
    assert!(parse_exec_record(&rec).unwrap().1.tail.is_empty());
}

#[test]
fn bytes_after_the_announced_windows_are_ignored() {
    let rec = record(3, 3, 0, b"ab\0trailing");
    assert_eq!(parse_exec_record(&rec).unwrap().1.head, b"ab\0");
}

#[test]
fn lengths_the_probe_never_writes_are_refused() {
    let full = vec![b'x'; ARGV_WINDOW_BYTES + 64];
    for (total, head, tail) in [
        (10, 9, 0),                                        // head disagrees with a block that fits
        (10, 0, 4),                                        // a tail without a head
        (2000, 900, 0),                                    // over the window but not a head window
        (2000, len(ARGV_HEAD_BYTES), 100),                 // a tail that is not the tail window
        (900, len(ARGV_HEAD_BYTES), len(ARGV_TAIL_BYTES)), // two windows for a block that fits
        (u32::MAX, u16::MAX, u16::MAX),                    // everything at its maximum
    ] {
        assert_eq!(
            parse_exec_record(&record(total, head, tail, &full)).err(),
            Some(ExecRecordError::BadLengths),
            "total={total} head={head} tail={tail}"
        );
    }
}

#[test]
fn a_record_shorter_than_its_lengths_is_refused_not_read_past() {
    let rec = record(
        9000,
        len(ARGV_HEAD_BYTES),
        len(ARGV_TAIL_BYTES),
        &[b'x'; 100],
    );
    assert_eq!(
        parse_exec_record(&rec).err(),
        Some(ExecRecordError::Truncated)
    );
    assert_eq!(
        parse_exec_record(&rec[..FIXED - 1]).err(),
        Some(ExecRecordError::Short)
    );
    assert_eq!(parse_exec_record(&[]).err(), Some(ExecRecordError::Short));
}

/// Minimal deterministic PRNG (Knuth LCG): a reproducible corpus, no dependency.
fn lcg(state: &mut u64) -> u64 {
    *state = state
        .wrapping_mul(6_364_136_223_846_793_005)
        .wrapping_add(1_442_695_040_888_963_407);
    *state
}

#[test]
fn arbitrary_bytes_never_panic() {
    let mut state = 0xE8EC_u64;
    for _ in 0..3_000 {
        let n = (lcg(&mut state) as usize) % (FIXED + ARGV_WINDOW_BYTES + 64);
        let buf: Vec<u8> = (0..n).map(|_| (lcg(&mut state) >> 33) as u8).collect();
        let _ = parse_exec_record(&buf);
    }
}

#[test]
fn arbitrary_lengths_over_a_valid_fixed_part_never_panic_and_stay_in_bounds() {
    let mut state = 0x1118_u64;
    for _ in 0..5_000 {
        let total = (lcg(&mut state) >> 32) as u32;
        let head = (lcg(&mut state) >> 48) as u16;
        let tail = (lcg(&mut state) >> 48) as u16;
        let body_len = (lcg(&mut state) as usize) % (ARGV_WINDOW_BYTES + 64);
        let mut rec = record(total, head, tail, &vec![0xA5; body_len]);
        // Random environment fields too: a count and ids a process-chosen record could hold.
        rec[offset_of!(ExecEvent, env_count)] = (lcg(&mut state) >> 56) as u8 % 8;
        for k in 0..ENV_SLOT_COUNT {
            rec[offset_of!(ExecEvent, env_ids) + k] = (lcg(&mut state) >> 56) as u8 % 8;
        }
        if let Ok((_, argv, env)) = parse_exec_record(&rec) {
            assert!(env.values().count() <= ENV_SLOT_COUNT);
            assert!(argv.head.len() + argv.tail.len() <= ARGV_WINDOW_BYTES);
            let used = argv.head.len() + argv.tail.len() + env.values().count() * ENV_SLOT_BYTES;
            assert!(FIXED + used <= rec.len());
        }
    }
}

/// One environment entry as the probe writes it: the NUL-terminated `NAME=value` in a slot.
fn slot(entry: &[u8]) -> Vec<u8> {
    let mut bytes = vec![0xAA; ENV_SLOT_BYTES]; // stale scratch after the NUL is not the value
    bytes[..entry.len()].copy_from_slice(entry);
    bytes[entry.len()] = 0;
    bytes
}

/// A record with `argv` (that fits the window) and the environment fields set, followed by the
/// argv bytes and then `slots`, as the probe writes them.
fn record_with_env(argv: &[u8], flags: u8, trunc: u8, ids: &[u8], slots: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = record(argv.len() as u32, argv.len() as u16, 0, argv);
    bytes[offset_of!(ExecEvent, env_count)] = ids.len() as u8;
    bytes[offset_of!(ExecEvent, env_flags)] = flags;
    bytes[offset_of!(ExecEvent, env_trunc)] = trunc;
    let at = offset_of!(ExecEvent, env_ids);
    let kept = ids.len().min(ENV_SLOT_COUNT); // `env_ids` holds no more than one id per name
    bytes[at..at + kept].copy_from_slice(&ids[..kept]);
    for s in slots {
        bytes.extend_from_slice(s);
    }
    bytes
}

#[test]
fn a_record_without_environment_values_is_not_scanned() {
    let rec = record(0, 0, 0, b"");
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    assert!(!env.scanned() && !env.incomplete());
    assert_eq!(env.values().count(), 0);
}

#[test]
fn the_environment_values_follow_the_argv_bytes_in_the_record() {
    let argv = b"ls\0-la\0";
    let rec = record_with_env(
        argv,
        ENV_FLAG_SCANNED,
        0,
        &[0, 2],
        &[
            slot(b"LD_PRELOAD=/tmp/x.so"),
            slot(b"LD_AUDIT=/tmp/a.so:/tmp/b.so"),
        ],
    );
    let (_, argv_out, env) = parse_exec_record(&rec).unwrap();
    assert_eq!(argv_out.head, &argv[..]);
    assert!(env.scanned() && !env.incomplete());
    let got: Vec<_> = env.values().collect();
    assert_eq!(
        got,
        vec![
            ("LD_PRELOAD", &b"/tmp/x.so"[..], false),
            ("LD_AUDIT", &b"/tmp/a.so:/tmp/b.so"[..], false),
        ]
    );
}

#[test]
fn the_flags_and_the_cut_marks_are_reported() {
    let mut long = b"LD_PRELOAD=".to_vec();
    long.resize(ENV_SLOT_BYTES - 1, b'p');
    let rec = record_with_env(
        b"x\0",
        ENV_FLAG_SCANNED | ENV_FLAG_INCOMPLETE,
        0b10,
        &[1, 0],
        &[slot(b"LD_LIBRARY_PATH=/a"), slot(&long)],
    );
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    assert!(env.scanned() && env.incomplete());
    let got: Vec<_> = env.values().map(|(n, v, t)| (n, v.len(), t)).collect();
    assert_eq!(
        got,
        vec![
            ("LD_LIBRARY_PATH", 2, false),
            ("LD_PRELOAD", ENV_SLOT_BYTES - 1 - "LD_PRELOAD=".len(), true)
        ]
    );
}

#[test]
fn the_repeated_bits_name_the_variables_set_more_than_once() {
    // Bit `ENV_FLAG_REPEATED_SHIFT + id` of `env_flags`, one per name, next to the other flags.
    let flags = ENV_FLAG_SCANNED
        | (1 << ENV_FLAG_REPEATED_SHIFT)
        | (1 << (ENV_FLAG_REPEATED_SHIFT + 2))
        | (1 << (ENV_FLAG_REPEATED_SHIFT + 4));
    let rec = record_with_env(b"", flags, 0, &[0], &[slot(b"LD_PRELOAD=/a")]);
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    assert!(env.scanned() && !env.incomplete());
    let got: Vec<_> = env.repeated_names().collect();
    assert_eq!(
        got,
        vec![
            ENV_SECURITY_NAMES[0],
            ENV_SECURITY_NAMES[2],
            ENV_SECURITY_NAMES[4]
        ]
    );
    // None set: nothing is reported.
    let rec = record_with_env(b"", ENV_FLAG_SCANNED, 0, &[], &[]);
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    assert_eq!(env.repeated_names().count(), 0);
}

#[test]
fn every_name_has_a_slot_and_fits_two_words() {
    assert_eq!(ENV_SLOT_COUNT, ENV_SECURITY_NAMES.len());
    for name in ENV_SECURITY_NAMES {
        assert!(name.len() < 16, "{name}: `NAME=` must fit two 64-bit words");
    }
    let ids: Vec<u8> = (0..ENV_SLOT_COUNT as u8).collect();
    let slots: Vec<_> = ENV_SECURITY_NAMES
        .iter()
        .map(|n| slot(n.as_bytes()))
        .collect();
    let rec = record_with_env(b"", ENV_FLAG_SCANNED, 0, &ids, &slots);
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    for ((name, value, _), expected) in env.values().zip(ENV_SECURITY_NAMES) {
        assert_eq!((name, value), (expected, expected.as_bytes()));
    }
}

#[test]
fn environment_fields_the_probe_never_writes_are_refused() {
    // A name id past the table, the same name twice, more values than names.
    for (ids, slots) in [
        (vec![ENV_SLOT_COUNT as u8], vec![slot(b"LD_PRELOAD=v")]),
        (vec![1, 1], vec![slot(b"LD_AUDIT=a"), slot(b"LD_AUDIT=b")]),
        (vec![0, 1, 2, 3, 4, 0], vec![slot(b"LD_PRELOAD=v"); 6]),
    ] {
        let rec = record_with_env(b"", ENV_FLAG_SCANNED, 0, &ids, &slots);
        assert_eq!(
            parse_exec_record(&rec).err(),
            Some(ExecRecordError::BadLengths),
            "ids {ids:?}"
        );
    }
}

#[test]
fn an_environment_shorter_than_its_count_is_refused_not_read_past() {
    let mut rec = record_with_env(b"", ENV_FLAG_SCANNED, 0, &[0, 1], &[slot(b"LD_PRELOAD=v")]);
    assert_eq!(
        parse_exec_record(&rec).err(),
        Some(ExecRecordError::Truncated)
    );
    rec.truncate(rec.len() - 1);
    assert_eq!(
        parse_exec_record(&rec).err(),
        Some(ExecRecordError::Truncated)
    );
}

#[test]
fn a_slot_that_does_not_start_with_its_name_is_skipped_not_misread() {
    // The probe writes `NAME=value`; a slot holding anything else (a corrupt record) gives nothing.
    let rec = record_with_env(
        b"",
        ENV_FLAG_SCANNED,
        0,
        &[0, 2],
        &[slot(b"LD_AUDIT=/x"), slot(b"LD_AUDIT=/y")],
    );
    let (_, _, env) = parse_exec_record(&rec).unwrap();
    assert_eq!(env.values().count(), 1);
    assert_eq!(env.values().next().unwrap().0, "LD_AUDIT");
}
