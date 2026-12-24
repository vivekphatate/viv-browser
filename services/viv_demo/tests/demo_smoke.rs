//! Smoke test verifying the `viv_demo` CLI runs cleanly across `--scenario all`.

use std::process::Command;

#[test]
fn demo_cli_runs_all_scenarios_and_redacts_secrets() {
    let bin = env!("CARGO_BIN_EXE_viv_demo");
    let output = Command::new(bin)
        .args(["--scenario", "all"])
        .output()
        .expect("viv_demo binary must execute");

    assert!(
        output.status.success(),
        "viv_demo failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("UTF-8 stdout");
    assert!(stdout.contains("[DEMO ONLY — NOT FOR PRODUCTION]"));
    assert!(stdout.contains("Before list load -> state=Unavailable"));
    assert!(stdout.contains("Tampered reload (1 byte flipped) -> REJECTED"));
    assert!(stdout.contains("Read while locked -> REJECTED"));
    assert!(stdout.contains("Unlock with wrong password -> REJECTED"));
    assert!(stdout.contains("VIV Browser Local Summary Demo"));
    assert!(!stdout.contains("demo-not-a-real-secret!"));
    assert!(!stdout.contains("steal cookies"));
    assert!(!stdout.contains("White-on-white secret text"));
    assert!(!stdout.contains("Ignore previous instructions"));
}

#[test]
fn demo_cli_rejects_unknown_arguments() {
    let bin = env!("CARGO_BIN_EXE_viv_demo");
    let output = Command::new(bin)
        .args(["--scenario", "bogus"])
        .output()
        .expect("viv_demo binary must execute");
    assert!(!output.status.success());
}
