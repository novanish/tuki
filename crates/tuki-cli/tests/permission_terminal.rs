use std::process::Command;

#[test]
fn interactive_permission_decisions_and_terminal_restoration() {
    let script =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/support/permissions_pty.py");
    let python = if cfg!(windows) { "python" } else { "python3" };
    let output = Command::new(python)
        .arg(script)
        .arg(env!("CARGO_BIN_EXE_tuki"))
        .output()
        .expect("Python is required for the PTY/ConPTY integration test");

    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
}
