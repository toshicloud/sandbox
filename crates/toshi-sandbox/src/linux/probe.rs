//! Whether the mechanism runs here, and for which network modes.
//!
//! bwrap being installed isn't enough: a host's AppArmor can refuse the user namespace it makes. So the probe runs
//! the whole chain once, as a spawn would: bwrap with its own network, process and mount namespaces, out-of-band
//! `--json-status-fd` and `--status-fd` pipes, an unreadable tmpfs, the helper inside it entering a Landlock domain
//! with a read rule and loading the filter, then `true`. `proxied` needs `socat` and `full` needs `pasta` beside it.

use serde_json::{Value, json};

use crate::linux::landlock::NegotiatedAbi;

/// Hard floor for distro-backported bubblewrap builds (`0.8.0`); live `probe()` also verifies
/// `--ro-bind-fd` (`CVE-2024-42472`) end-to-end when checking sandbox availability.
#[cfg(any(target_os = "linux", test))]
pub(crate) const MIN_BWRAP_VERSION: (u32, u32, u32) = (0, 8, 0);

/// Upstream bubblewrap version that fixed `CVE-2026-87766` (CVSS 8.8: `/oldroot` traversal via `--dir`).
/// Distro LTS packages (e.g. Ubuntu 24.04 `0.9.0`, Ubuntu 26.04 `0.11.1`) backport fixes without bumping.
pub(crate) const RECOMMENDED_BWRAP_VERSION: (u32, u32, u32) = (0, 12, 0);

/// Parses `bwrap --version` stdout (`bubblewrap MAJOR.MINOR[.PATCH][suffix]`) into
/// `((major, minor, patch), is_prerelease)`.
///
/// Fails closed on missing prefix, non-numeric segments, or garbage output. A `~` suffix (e.g.
/// `0.12.0~rc1`) or a hyphen followed by an ASCII letter (e.g. `0.12.0-rc1`, `0.12.0-alpha`) marks a
/// pre-release that sorts strictly below the final release, whereas packaging revisions like
/// `0.12.0-1ubuntu1` or `0.12.0+deb13u1` are treated as the released version.
pub(crate) fn parse_bwrap_version(output: &str) -> Result<((u32, u32, u32), bool), String> {
    let trimmed = output.trim();
    let mut parts = trimmed.split_whitespace();
    let Some(program) = parts.next() else {
        return Err("bwrap --version produced empty output".to_string());
    };
    if !program.eq_ignore_ascii_case("bubblewrap") {
        return Err(format!(
            "unparseable bwrap --version output (expected 'bubblewrap <version>'): {trimmed:?}"
        ));
    }
    let Some(raw_ver) = parts.next() else {
        return Err(format!(
            "bwrap --version output missing version number: {trimmed:?}"
        ));
    };
    let (core, suffix) = match raw_ver.find(['-', '+', '~']) {
        Some(idx) => raw_ver.split_at(idx),
        None => (raw_ver, ""),
    };
    let is_prerelease = suffix.starts_with('~')
        || suffix
            .strip_prefix('-')
            .is_some_and(|rest| rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic));
    let nums: Vec<&str> = core.split('.').collect();
    if !(2..=3).contains(&nums.len()) {
        return Err(format!(
            "unparseable bwrap version {raw_ver:?} in {trimmed:?}"
        ));
    }
    let parse_part = |s: &str| -> Result<u32, String> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!(
                "unparseable bwrap version {raw_ver:?} in {trimmed:?}"
            ));
        }
        s.parse::<u32>()
            .map_err(|_| format!("bwrap version number overflow in {raw_ver:?}"))
    };
    let major = parse_part(nums[0])?;
    let minor = parse_part(nums[1])?;
    let patch = match nums.get(2) {
        Some(p) => parse_part(p)?,
        None => 0,
    };
    Ok(((major, minor, patch), is_prerelease))
}

/// Returns an advisory message when `bwrap --version` is below [`RECOMMENDED_BWRAP_VERSION`] (`0.12.0`)
/// or is a `0.12.0` prerelease (`CVE-2026-87766`). Returns `None` for unparseable output or `>= 0.12.0` final.
pub(crate) fn bwrap_version_advisory(output: &str) -> Option<String> {
    let (ver, is_prerelease) = parse_bwrap_version(output).ok()?;
    if ver < RECOMMENDED_BWRAP_VERSION || (ver == RECOMMENDED_BWRAP_VERSION && is_prerelease) {
        return Some(format!(
            "bwrap {}.{}.{} is older than upstream {}.{}.{} (CVE-2026-87766): verify distro security backports or upgrade to >= {}.{}.{}",
            ver.0,
            ver.1,
            ver.2,
            RECOMMENDED_BWRAP_VERSION.0,
            RECOMMENDED_BWRAP_VERSION.1,
            RECOMMENDED_BWRAP_VERSION.2,
            RECOMMENDED_BWRAP_VERSION.0,
            RECOMMENDED_BWRAP_VERSION.1,
            RECOMMENDED_BWRAP_VERSION.2,
        ));
    }
    None
}

/// Verifies `bwrap --version` stdout parses cleanly and is `>= 0.8.0` final release (allowing distro-backported
/// `0.8.x`–`0.11.x` builds; `probe()` verifies `--ro-bind-fd` directly).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn verify_bwrap_version(output: &str) -> Result<String, String> {
    let trimmed = output.trim();
    let (ver, is_prerelease) = parse_bwrap_version(trimmed)?;
    if ver < MIN_BWRAP_VERSION || (ver == MIN_BWRAP_VERSION && is_prerelease) {
        return Err(format!(
            "bwrap version {}.{}.{} is below minimum required {}.{}.{} (--bind-fd / CVE-2024-42472): {trimmed}",
            ver.0, ver.1, ver.2, MIN_BWRAP_VERSION.0, MIN_BWRAP_VERSION.1, MIN_BWRAP_VERSION.2
        ));
    }
    Ok(trimmed.to_string())
}

/// Refuses setuid (`0o4000`) or setgid (`0o2000`) mode bits on the resolved `bwrap` binary (`CVE-2026-41163`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn check_bwrap_mode(path: &str, mode: u32) -> Result<(), String> {
    if mode & 0o4000 != 0 || mode & 0o2000 != 0 {
        return Err(format!(
            "refusing setuid/setgid bwrap binary {path} (mode {:04o}; CVE-2026-41163)",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// Stats the resolved `bwrap` binary (following symlinks) and fails closed if SUID/SGID bits are set (`CVE-2026-41163`).
#[cfg(any(target_os = "linux", all(unix, test)))]
pub(crate) fn check_bwrap_not_setuid(path: &str) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path)
        .map_err(|error| format!("could not stat bwrap binary {path}: {error}"))?;
    check_bwrap_mode(path, meta.permissions().mode())
}

/// Verifies that `bwrap` at `path` is neither setuid/setgid (`CVE-2026-41163`) nor older than `0.8.0`
/// before executing it for either probe or spawn (`probe()` checks `--ro-bind-fd` support directly).
#[cfg(target_os = "linux")]
pub(crate) fn verify_bwrap_binary(path: &str) -> Result<String, String> {
    use std::process::{Command, Stdio};
    check_bwrap_not_setuid(path)?;
    let out = Command::new(path)
        .arg("--version")
        .stdin(Stdio::null())
        .output();
    match out {
        Ok(out) if out.status.success() => {
            let raw = String::from_utf8_lossy(&out.stdout);
            verify_bwrap_version(&raw)
        }
        Ok(out) => Err(format!("{path} --version failed ({})", out.status)),
        Err(error) => Err(format!("{path} didn't start: {error}")),
    }
}

/// What the probe found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Found {
    /// `bwrap --version`'s words, or why there is none.
    pub bwrap: Result<String, String>,
    /// The kernel's Landlock ABI, or why there is none.
    pub landlock: Result<i64, String>,
    /// The negotiated Landlock ABI telemetry (effective ABI and scoping posture).
    pub landlock_negotiated: Option<NegotiatedAbi>,
    /// Whether the whole chain ran, or why not.
    pub chain: Result<(), String>,
    /// Whether each mode's own program is installed.
    pub socat: bool,
    pub pasta: bool,
}

impl Found {
    /// The report `Probe` answers.
    pub(crate) fn report(&self, mechanism: &str) -> Value {
        let supported = self.chain.is_ok();
        let mut report = json!({
            "supported": supported,
            "mechanism": mechanism,
            "platform": std::env::consts::OS,
            "networks": {
                "none": supported,
                "proxied": supported && self.socat,
                "full": supported && self.pasta,
            },
        });
        if let Ok(version) = &self.bwrap {
            report["bwrap"] = Value::String(version.clone());
            if let Some(advisory) = bwrap_version_advisory(version) {
                report["bwrap_advisory"] = Value::String(advisory);
            }
        }
        if let Ok(abi) = self.landlock {
            report["landlock_abi"] = Value::from(abi);
        }
        if let Some(negotiated) = self.landlock_negotiated {
            report["landlock_effective_abi"] = Value::from(negotiated.effective_abi);
            report["landlock_scoped"] = Value::Bool(negotiated.is_scoped());
        }
        if let Err(reason) = &self.chain {
            report["reason"] = Value::String(reason.clone());
        }
        report
    }
}

/// Runs the probe with `helper`, the helper's program and leading words.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub(crate) fn probe(helper: Option<&[String]>) -> Found {
    use std::os::unix::process::CommandExt;
    use std::process::{Command, Stdio};

    use crate::linux::argv::Inner;
    use crate::linux::landlock::{CompatLevel, abi, negotiate};
    use crate::linux::spawn::{Folder, find};
    use crate::linux::status_fd::SandboxStartOutcome;
    use crate::linux::status_fd::linux::{
        StatusPipe, clear_cloexec_in_child, collect_start_outcome,
    };

    let bwrap = find("bwrap");
    let version = bwrap.clone().and_then(|bwrap| verify_bwrap_binary(&bwrap));
    let landlock = abi();
    let landlock_negotiated = landlock
        .as_ref()
        .ok()
        .and_then(|&kernel_abi| negotiate(kernel_abi, true, CompatLevel::BestEffort).ok());
    let chain = (|| {
        let bwrap = bwrap.clone()?;
        version.clone()?;
        let kernel_abi = landlock.clone()?;
        let _negotiated = negotiate(kernel_abi, true, CompatLevel::BestEffort)?;
        if crate::linux::seccomp::arch().is_none() {
            return Err(format!(
                "no seccomp filter is written for {}",
                std::env::consts::ARCH
            ));
        }
        let helper = helper
            .filter(|words| !words.is_empty())
            .ok_or("this build has no spawn helper")?;
        let folder = Folder::make()?;
        folder.write(&Inner {
            reads: Some(vec!["/".to_string()]),
            bridge: None,
        })?;
        let private = &folder.0.folder;
        let parent = folder.0.parent();
        let parent_fd = crate::linux::bind_fd::open_path_nofollow(&parent)?;
        let private_fd = crate::linux::bind_fd::open_path_nofollow(private)?;
        let mut bwrap_pipe =
            StatusPipe::new_cloexec().map_err(|error| format!("bwrap status pipe: {error}"))?;
        let mut helper_pipe =
            StatusPipe::new_cloexec().map_err(|error| format!("helper status pipe: {error}"))?;
        let bwrap_wfd = bwrap_pipe.write_raw_fd();
        let helper_wfd = helper_pipe.write_raw_fd();
        let parent_raw_fd = std::os::fd::AsRawFd::as_raw_fd(&parent_fd);
        let private_raw_fd = std::os::fd::AsRawFd::as_raw_fd(&private_fd);
        let bwrap_fd_arg = bwrap_wfd.to_string();
        let helper_fd_arg = helper_wfd.to_string();
        let parent_fd_arg = parent_raw_fd.to_string();
        let private_fd_arg = private_raw_fd.to_string();

        let mut cmd = Command::new(&bwrap);
        cmd.args([
            "--ro-bind",
            "/",
            "/",
            "--dev",
            "/dev",
            "--proc",
            "/proc",
            "--die-with-parent",
            "--new-session",
            "--json-status-fd",
            &bwrap_fd_arg,
        ])
        .args([
            "--unshare-ipc",
            "--unshare-pid",
            "--unshare-net",
            // Searchable but not listable: with no capability left, a /tmp of mode 000 hides the plan bound
            // below it from the helper that has to read it.
            "--perms",
            "0711",
            "--tmpfs",
            "/tmp",
        ])
        .args(["--ro-bind-fd", &parent_fd_arg, parent.as_str()])
        .args([
            "--ro-bind-fd",
            &private_fd_arg,
            private,
            "--cap-drop",
            "ALL",
            "--",
        ])
        .args(helper)
        .args([
            "inner",
            "--status-fd",
            &helper_fd_arg,
            &folder.0.inner(),
            "--",
            "true",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
        // SAFETY: fcntl is async-signal-safe and clears FD_CLOEXEC only on the child's status and bind FDs.
        unsafe {
            cmd.pre_exec(move || {
                clear_cloexec_in_child(bwrap_wfd)?;
                clear_cloexec_in_child(helper_wfd)?;
                clear_cloexec_in_child(parent_raw_fd)?;
                clear_cloexec_in_child(private_raw_fd)?;
                Ok(())
            });
        }
        let mut child = cmd
            .spawn()
            .map_err(|error| format!("{bwrap} didn't start: {error}"))?;
        drop(parent_fd);
        drop(private_fd);
        bwrap_pipe.close_write_end();
        helper_pipe.close_write_end();
        let (outcome, drain) = collect_start_outcome(&mut bwrap_pipe, &mut helper_pipe);
        let status = child
            .wait()
            .map_err(|error| format!("{bwrap} wait failed: {error}"))?;
        drain.finish();
        match outcome {
            SandboxStartOutcome::Started { .. } if status.success() => Ok(()),
            SandboxStartOutcome::Started { .. } => {
                Err(format!("probe command exited with {status}"))
            }
            SandboxStartOutcome::SetupFailed {
                phase,
                errno,
                abi,
                detail,
            } => Err(format!(
                "bwrap couldn't run a command in its box (phase={phase}, errno={errno:?}, abi={abi:?}): {detail}"
            )),
        }
    })();
    Found {
        bwrap: version,
        landlock,
        landlock_negotiated,
        chain,
        socat: find("socat").is_ok(),
        pasta: find("pasta").is_ok(),
    }
}

/// bwrap is Linux's: on any other system it never runs.
#[cfg(not(target_os = "linux"))]
pub(crate) fn probe(_helper: Option<&[String]>) -> Found {
    let why = format!(
        "bwrap runs only on Linux, and this is {}",
        std::env::consts::OS
    );
    Found {
        bwrap: Err(why.clone()),
        landlock: Err(why.clone()),
        landlock_negotiated: None,
        chain: Err(why),
        socat: false,
        pasta: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bwrap_version_accepts_0_8_0_and_newer_distro_versions() {
        for (raw, expected) in [
            ("bubblewrap 0.8.0\n", ((0, 8, 0), false)),
            ("bubblewrap 0.9.0", ((0, 9, 0), false)),
            ("bubblewrap 0.11.1", ((0, 11, 1), false)),
            ("bubblewrap 0.12.0\n", ((0, 12, 0), false)),
            ("bubblewrap 0.12.1", ((0, 12, 1), false)),
            ("bubblewrap 1.0.0", ((1, 0, 0), false)),
            ("bubblewrap 0.12", ((0, 12, 0), false)),
            ("bubblewrap 0.12.0-1ubuntu1", ((0, 12, 0), false)),
            ("bubblewrap 0.12.0+deb13u1", ((0, 12, 0), false)),
            ("bubblewrap 0.12.0~rc1", ((0, 12, 0), true)),
            ("bubblewrap 0.13.0~rc1", ((0, 13, 0), true)),
        ] {
            assert_eq!(parse_bwrap_version(raw).expect(raw), expected);
            assert!(verify_bwrap_version(raw).is_ok(), "should accept {raw:?}");
        }
    }

    #[test]
    fn bwrap_version_rejects_below_0_8_0_prereleases_and_garbage() {
        for old in [
            "bubblewrap 0.7.0",
            "bubblewrap 0.7.9",
            "bubblewrap 0.7",
            "bubblewrap 0.7.0-1",
            "bubblewrap 0.8.0~rc1",
            "bubblewrap 0.8.0-rc1",
            "bubblewrap 0.8.0-alpha",
        ] {
            let err = verify_bwrap_version(old).expect_err(old);
            assert!(err.contains("0.8.0"), "{old}: {err}");
        }
        for garbage in [
            "",
            "garbage",
            "bubblewrap",
            "bubblewrap abc",
            "bubblewrap 0.12.0.1",
            "bubblewrap +0.12.0",
            "othertool 1.0.0",
            "0.12.0",
        ] {
            assert!(
                verify_bwrap_version(garbage).is_err(),
                "should reject garbage {garbage:?}"
            );
        }
    }

    #[test]
    fn bwrap_version_advisory_flags_below_0_12_0_and_clears_on_recommended() {
        for older in [
            "bubblewrap 0.8.0",
            "bubblewrap 0.9.0",
            "bubblewrap 0.11.1",
            "bubblewrap 0.12.0~rc1",
            "bubblewrap 0.12.0-rc1",
        ] {
            let advisory = bwrap_version_advisory(older).expect(older);
            assert!(advisory.contains("CVE-2026-87766"), "{older}: {advisory}");
        }
        for current in [
            "bubblewrap 0.12.0",
            "bubblewrap 0.12.0-1ubuntu1",
            "bubblewrap 0.12.0+deb13u1",
            "bubblewrap 0.12.1",
            "bubblewrap 1.0.0",
        ] {
            assert_eq!(bwrap_version_advisory(current), None, "{current}");
        }

        let lts_report = Found {
            bwrap: Ok("bubblewrap 0.11.1".to_string()),
            landlock: Ok(5),
            landlock_negotiated: None,
            chain: Ok(()),
            socat: false,
            pasta: false,
        }
        .report("bwrap");
        assert!(
            lts_report["bwrap_advisory"]
                .as_str()
                .is_some_and(|s| s.contains("CVE-2026-87766"))
        );

        let rec_report = Found {
            bwrap: Ok("bubblewrap 0.12.0".to_string()),
            landlock: Ok(5),
            landlock_negotiated: None,
            chain: Ok(()),
            socat: false,
            pasta: false,
        }
        .report("bwrap");
        assert!(rec_report.get("bwrap_advisory").is_none());
    }

    #[test]
    fn bwrap_mode_rejects_setuid_and_setgid_bits() {
        assert!(check_bwrap_mode("/usr/bin/bwrap", 0o100755).is_ok());
        assert!(check_bwrap_mode("/usr/bin/bwrap", 0o100555).is_ok());

        for bad_mode in [0o104755, 0o102755, 0o106755, 0o4755, 0o2755] {
            let err = check_bwrap_mode("/usr/bin/bwrap", bad_mode).expect_err("must reject");
            assert!(err.contains("CVE-2026-41163"), "{bad_mode:o}: {err}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn bwrap_not_setuid_follows_symlinks_and_accepts_regular_binary() {
        let dir = crate::scratch::ScratchDir::canonical("bwrap-suid");
        dir.write("real-bwrap", "#!/bin/sh\n");
        let real = dir.join("real-bwrap");
        let link = dir.join("bwrap-link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        check_bwrap_not_setuid(link.to_str().expect("utf8")).expect("normal file passes");

        let missing = dir.join("does-not-exist");
        assert!(check_bwrap_not_setuid(missing.to_str().expect("utf8")).is_err());
    }
}
