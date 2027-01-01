//! The SSH login shell shipped for containers must not let scp start a program.
#![cfg(target_os = "linux")]

use std::process::Command;

#[test]
fn docker_ssh_shell_refuses_legacy_scp() {
    let shell = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../contrib/docker/openrosd-ssh-shell"
    );
    for command in ["scp -S /bin/true a@b:c d", "/usr/bin/scp -t /tmp"] {
        let out = Command::new("sh")
            .args([shell, "-c", command])
            .output()
            .expect("run login shell");
        assert!(!out.status.success(), "{command} was accepted");
        assert!(
            String::from_utf8_lossy(&out.stderr).contains("legacy scp is disabled"),
            "{command}"
        );
    }
}
