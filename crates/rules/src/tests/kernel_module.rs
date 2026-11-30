//! T1547.006: a kernel module loaded from a file outside the module tree
//! (`evaluate_kernel_module`).

use schema::{KernelModuleAction, KernelModuleEvent, detection::Severity};

use crate::evaluate_kernel_module;

fn load_from_file(path: Option<&str>) -> KernelModuleEvent {
    KernelModuleEvent {
        action: KernelModuleAction::LoadFd,
        fd: Some(3),
        path: path.map(str::to_string),
        ..schema::fixtures::kernel_module()
    }
}

#[test]
fn a_module_loaded_from_a_staging_directory_alerts_high_with_its_path() {
    let event = load_from_file(Some(
        "/tmp/synthaea-scenario-kernel-module-load-a1/dummy.ko",
    ));
    let alerts = evaluate_kernel_module(&event);
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1547.006");
    assert_eq!(alerts[0].severity, Severity::High);
    assert!(
        alerts[0]
            .message
            .contains("/tmp/synthaea-scenario-kernel-module-load-a1/dummy.ko")
    );
}

#[test]
fn a_module_loaded_from_the_module_tree_stays_silent() {
    for path in [
        "/lib/modules/6.1.0-17-amd64/kernel/drivers/net/dummy.ko",
        "/usr/lib/modules/6.12.0-1-amd64/kernel/drivers/net/dummy.ko.xz",
        "/lib/modules/6.1.0-17-amd64/updates/dkms/vboxguest.ko",
    ] {
        assert!(
            evaluate_kernel_module(&load_from_file(Some(path))).is_empty(),
            "{path} is in the module tree"
        );
    }
}

#[test]
fn a_directory_named_like_the_module_tree_elsewhere_alerts() {
    let event = load_from_file(Some("/home/user/lib/modules/rootkit.ko"));
    assert_eq!(evaluate_kernel_module(&event).len(), 1);
}

#[test]
fn an_unload_stays_silent() {
    let event = KernelModuleEvent {
        action: KernelModuleAction::Unload,
        name: Some("dummy".to_string()),
        ..schema::fixtures::kernel_module()
    };
    assert!(evaluate_kernel_module(&event).is_empty());
}
