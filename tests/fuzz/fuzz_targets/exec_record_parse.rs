//! Coverage-guided fuzzing for the variable-length exec record
//! (<https://github.com/synthaea-lab/agent/issues/48>): the lengths
//! it carries describe bytes a process chose. Same contract as the deterministic suite in
//! `crates/sensors/linux/wire/tests/exec_record.rs` (argv windows, then the environment entries
//! the probe kept): an `Err` is fine, a panic is a bug, and an
//! accepted record never reaches past its end.
#![no_main]

use libfuzzer_sys::fuzz_target;
use sensor_linux_wire::{
    ARGV_WINDOW_BYTES, ENV_SLOT_BYTES, ENV_SLOT_COUNT, ExecEvent, parse_exec_record,
};

fuzz_target!(|data: &[u8]| {
    if let Ok((_, argv, env)) = parse_exec_record(data) {
        let values = env.values().count();
        assert!(values <= ENV_SLOT_COUNT);
        let used = argv.head.len() + argv.tail.len();
        assert!(used <= ARGV_WINDOW_BYTES);
        // The environment entries follow the argv bytes: the record reaches past all of them.
        assert!(core::mem::size_of::<ExecEvent>() + used + values * ENV_SLOT_BYTES <= data.len());
    }
});
