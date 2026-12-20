//! Whether Seatbelt runs here: `sandbox-exec` must run a command under an allow-all profile. Only macOS has it.

/// `Ok` when `sandbox-exec` ran `/usr/bin/true` under `(version 1)(allow default)`, else why not.
#[cfg(target_os = "macos")]
pub(crate) fn sandbox_exec_runs() -> Result<(), String> {
    use std::process::{Command, Stdio};

    use crate::macos::render::SANDBOX_EXEC;

    let status = Command::new(SANDBOX_EXEC)
        .args(["-p", "(version 1)(allow default)", "/usr/bin/true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    match status {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!(
            "{SANDBOX_EXEC} failed an allow-all profile: {status}"
        )),
        Err(error) => Err(format!("{SANDBOX_EXEC} didn't start: {error}")),
    }
}

/// Seatbelt is macOS's: on any other system it never runs.
#[cfg(not(target_os = "macos"))]
pub(crate) fn sandbox_exec_runs() -> Result<(), String> {
    Err(format!(
        "Seatbelt runs only on macOS, and this is {}",
        std::env::consts::OS
    ))
}
