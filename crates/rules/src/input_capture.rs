//! INPUT-DEVICE-READ (T1056.001, Keylogging): a process outside the input stack opens a
//! keyboard's evdev node.
//!
//! A Linux keylogger needs no X server: it opens `/dev/input/event<N>` and reads every key
//! press of every session. In normal operation only the input stack opens those nodes: the
//! login manager that hands them to a compositor or an X server, the X server itself, udev
//! probing a new device, and a few daemons that act on keys (power buttons, braille, the
//! console mouse). Anything else opening one is the shape of a keylogger, or of an input tool
//! an administrator runs (`evtest`, `libinput debug-events`), which alerts too: the
//! accepted cost, and why the alert is Medium.
//!
//! The list is a choice, not a measurement: the lab machines are headless, so no capture of a
//! desktop's openers exists yet. A desktop daemon missing from it alerts once per window,
//! which is where it gets added.

use schema::{FileOpenEvent, detection::Severity};
use store::BoundedMap;

use crate::{
    Alert,
    credfiles::{can_read, is_listed_program, reader_image},
    exclusions::INPUT_DEVICE_READ_ALERT_WINDOW_NS,
    lexical_path::absolute_segments,
    sliding::SlidingCounter,
    state::{COUNTER_CAP, PidFact},
};

const KEYLOGGING_TECHNIQUE: &str = "T1056.001";

/// The input stack: programs that open evdev nodes as their job. Matched like the
/// authentication stack of the credential rule ([`is_listed_program`]): by the basename of an
/// image at a trusted system path, by name only when the sensor gave no image.
const INPUT_STACK: &[&str] = &[
    "systemd-logind",
    "elogind",
    "systemd-udevd",
    "udevadm",
    "Xorg",
    "Xorg.wrap",
    "acpid",
    "thd",
    "gpm",
    "brltty",
];

/// One alert per pid per [`INPUT_DEVICE_READ_ALERT_WINDOW_NS`], not one per node: a keylogger
/// opens every keyboard it finds.
pub(crate) struct InputDeviceReads {
    alerts: BoundedMap<u32, SlidingCounter>,
}

impl InputDeviceReads {
    pub(crate) fn new() -> Self {
        Self {
            alerts: BoundedMap::new(COUNTER_CAP),
        }
    }

    /// T1056.001 for a read open of `/dev/input/event<N>` by a process outside
    /// [`INPUT_STACK`]. A write-only open (injecting events, as `ydotool` does) is not a read
    /// and is not this technique. The sensor reports the open at syscall entry, so a refused
    /// attempt alerts too.
    pub(crate) fn check(
        &mut self,
        event: &FileOpenEvent,
        pid_image_path: &BoundedMap<u32, PidFact>,
    ) -> Option<Alert> {
        if !can_read(event.flags) || !is_input_event_node(&event.path) {
            return None;
        }
        let image = reader_image(pid_image_path, &event.meta);
        if is_listed_program(INPUT_STACK, &event.meta.comm, image) {
            return None;
        }
        let counter = self
            .alerts
            .get_or_insert_with(event.meta.pid, SlidingCounter::default);
        if !counter.try_alert(event.meta.timestamp_ns, INPUT_DEVICE_READ_ALERT_WINDOW_NS) {
            return None;
        }
        Some(Alert {
            technique: KEYLOGGING_TECHNIQUE,
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={}: opened the input device {} for reading, outside the input stack",
                event.meta.pid, event.meta.comm, event.path,
            ),
        })
    }
}

/// Whether `path` is an evdev node, `/dev/input/event<N>`. The `by-id` and `by-path` links
/// are not: the kernel resolves them before the open, but the sensor reports the path as the
/// caller spelled it, and passes only this form through its filter.
fn is_input_event_node(path: &str) -> bool {
    let Some(segments) = absolute_segments(path) else {
        return false;
    };
    matches!(
        segments.as_slice(),
        ["dev", "input", node]
            if node.strip_prefix("event").is_some_and(|number| {
                !number.is_empty() && number.bytes().all(|b| b.is_ascii_digit())
            })
    )
}

#[cfg(test)]
mod tests {
    use super::is_input_event_node;

    #[test]
    fn evdev_nodes_are_input_event_nodes() {
        for path in [
            "/dev/input/event0",
            "/dev/input/event17",
            "//dev/./input/event3",
        ] {
            assert!(is_input_event_node(path), "{path}");
        }
    }

    #[test]
    fn other_input_paths_are_not_input_event_nodes() {
        for path in [
            "/dev/input/mice",
            "/dev/input/event",
            "/dev/input/eventX",
            "/dev/input/by-id/usb-kbd-event-kbd",
            "/dev/input/event0/x",
            "input/event0",
        ] {
            assert!(!is_input_event_node(path), "{path}");
        }
    }
}
