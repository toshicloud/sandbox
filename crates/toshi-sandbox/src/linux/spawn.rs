//! The spawn helper: what the local shell runs each sandboxed command through, `<helper> outer <plan> -- <command>`.
//!
//! The outer half runs outside the box. At each spawn it finds what the plan covers on disk, makes the spawn's own
//! folder, in `proxied` starts the bridge's outer half (`socat` from a socket file in that folder to the proxy's
//! loopback port), then runs bwrap, inside pasta in `full`, and waits. Inside the box bwrap runs the helper again,
//! `inner`: it starts the bridge's inner half while it may still open a unix socket, enters the Landlock domain,
//! then runs the command under the seccomp filter. A failed step stops the command: the helper says why on
//! stderr and exits 126 (127: not found).

use std::ffi::OsString;

/// The exit code of a spawn the sandbox stopped, and of a command that isn't there.
pub const FAILED: i32 = 126;
pub const NOT_FOUND: i32 = 127;

/// Runs the helper on its words, those after its leading ones, and returns the exit code.
pub fn helper(words: &[OsString]) -> i32 {
    let mode = words.first().and_then(|word| word.to_str());
    let outcome = match mode {
        Some("inner") => parse_inner_args(&words[1..])
            .and_then(|parsed| run_inner(parsed.status_fd, parsed.plan, parsed.command)),
        Some(mode) => {
            let plan = words.get(1).and_then(|word| word.to_str());
            let split = words.get(2).and_then(|word| word.to_str());
            let command = words.get(3..).unwrap_or_default();
            match (plan, split) {
                (Some(plan), Some("--")) if !command.is_empty() => run(mode, plan, command),
                _ => Err((
                    FAILED,
                    "the helper runs as `outer <plan> -- <command>`, and in the box `inner [--status-fd <fd>] <file> -- <command>`".to_string(),
                )),
            }
        }
        None => Err((
            FAILED,
            "the helper runs as `outer <plan> -- <command>`, and in the box `inner [--status-fd <fd>] <file> -- <command>`".to_string(),
        )),
    };
    outcome.unwrap_or_else(|(code, why)| {
        eprintln!("sandbox: {why}");
        code
    })
}

struct InnerArgs<'a> {
    status_fd: Option<i32>,
    plan: &'a str,
    command: &'a [OsString],
}

/// Parses `inner` arguments: `[--status-fd <fd>] <plan_file> -- <command...>`.
fn parse_inner_args(words: &[OsString]) -> Result<InnerArgs<'_>, (i32, String)> {
    let usage = || {
        (
            FAILED,
            "the helper runs as `inner [--status-fd <fd>] <file> -- <command>`".to_string(),
        )
    };
    let (status_fd, rest) = match words.first().and_then(|w| w.to_str()) {
        Some("--status-fd") => {
            let fd_str = words.get(1).and_then(|w| w.to_str()).ok_or_else(usage)?;
            let fd = fd_str
                .parse::<i32>()
                .ok()
                .filter(|fd| *fd > 2)
                .ok_or_else(|| (FAILED, format!("invalid --status-fd value {fd_str:?}")))?;
            (Some(fd), words.get(2..).unwrap_or_default())
        }
        _ => (None, words),
    };
    let plan = rest.first().and_then(|w| w.to_str()).ok_or_else(usage)?;
    let split = rest.get(1).and_then(|w| w.to_str()).ok_or_else(usage)?;
    let command = rest.get(2..).unwrap_or_default();
    if split != "--" || command.is_empty() {
        return Err(usage());
    }
    Ok(InnerArgs {
        status_fd,
        plan,
        command,
    })
}

#[cfg(not(target_os = "linux"))]
fn run(_mode: &str, _plan: &str, _command: &[OsString]) -> Result<i32, (i32, String)> {
    Err((
        FAILED,
        format!(
            "bwrap runs only on Linux, and this is {}",
            std::env::consts::OS
        ),
    ))
}

#[cfg(not(target_os = "linux"))]
fn run_inner(
    _status_fd: Option<i32>,
    _plan: &str,
    _command: &[OsString],
) -> Result<i32, (i32, String)> {
    run("inner", _plan, _command)
}

#[cfg(target_os = "linux")]
fn run(mode: &str, plan: &str, command: &[OsString]) -> Result<i32, (i32, String)> {
    let failed = |why: String| (FAILED, why);
    match mode {
        "outer" => linux::outer(
            &crate::linux::plan::Plan::parse(plan).map_err(failed)?,
            command,
        )
        .map_err(failed),
        "netns" => netns::netns(plan, command),
        other => Err(failed(format!(
            "{other:?} isn't a helper mode: outer or inner"
        ))),
    }
}

#[cfg(target_os = "linux")]
fn run_inner(
    status_fd: Option<i32>,
    plan: &str,
    command: &[OsString],
) -> Result<i32, (i32, String)> {
    let (code, why) = linux::inner(status_fd, plan, command);
    why.is_empty().then_some(code).ok_or((code, why))
}

/// Whether `table`, a `/proc/net/tcp`, has a listener on `127.0.0.1:port`.
#[cfg(any(target_os = "linux", test))]
pub fn listening(table: &str, port: u16) -> bool {
    let local = format!("0100007F:{port:04X}");
    table.lines().skip(1).any(|line| {
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.get(1) == Some(&local.as_str()) && fields.get(3) == Some(&"0A")
    })
}

#[cfg(target_os = "linux")]
mod folder;
#[cfg(target_os = "linux")]
mod netns;

#[cfg(target_os = "linux")]
mod linux {
    use std::ffi::OsString;
    use std::fs;
    use std::os::unix::process::CommandExt;
    use std::path::Path;
    use std::process::Command;

    use super::NOT_FOUND;
    use super::folder::{Folder, programs};
    use super::netns::{code, host_addresses, inner_bridge, outer_bridge};
    use crate::linux::argv::{self, Inner, check_bwrap_args_limit};
    use crate::linux::plan::{Network, Plan, overlaps};
    use crate::linux::spawn_ctrl::{
        CtrlWatcher, clear_child, dies_with_us, dies_with_us_and_inherit_fds, forward_signals,
        prepare_mounts, set_child,
    };
    use crate::linux::status_fd::linux::{
        StatusPipe, collect_start_outcome, set_cloexec, write_helper_status,
    };
    use crate::linux::status_fd::{HelperStatus, SandboxStartOutcome};
    use crate::linux::{landlock, seccomp};

    #[allow(unsafe_code)]
    pub(super) fn outer(plan: &Plan, command: &[OsString]) -> Result<i32, String> {
        let ctrl = CtrlWatcher::from_env();
        let programs = programs(plan)?;
        let (mounts, _placeholders) = prepare_mounts(plan, &ctrl)?;
        let private = Folder::make()?;
        // The spawn folder is bound over the mask, and would show what it covers again.
        if let Some((parent, _)) = &mounts.session_tmp_parent
            && overlaps(parent, &private.0.parent())
        {
            return Err(format!(
                "the session's temp folder can't be isolated: {parent} overlaps the spawn folder"
            ));
        }
        private.write(&Inner::of(plan, &mounts, &private.0))?;
        let _bridge = match (&plan.network, &programs.socat) {
            (Network::Proxied { port }, Some(socat)) => {
                Some(outer_bridge(socat, &private.0.socket(), *port)?)
            }
            _ => None,
        };
        // SAFETY: plain reads of this process's ids.
        let ids = unsafe { (libc::getuid(), libc::getgid()) };
        let addresses = match plan.network {
            Network::Full { .. } => host_addresses()?,
            _ => Vec::new(),
        };
        let words = |bwrap_fd, helper_fd| {
            argv::spawn_with_status_fds(
                plan, &mounts, &programs, &private.0, ids, &addresses, bwrap_fd, helper_fd,
            )
        };
        if matches!(plan.network, Network::Full { .. }) {
            // pasta closes inherited fds, so netns creates both status pipes instead.
            let words = words(None, None);
            check_bwrap_args_limit(&words)?;
            let (program, args) = words.split_first().ok_or("the spawn has no program")?;
            let mut box_command = Command::new(program);
            box_command.args(args).args(command);
            dies_with_us(&mut box_command);
            forward_signals();
            let mut child = box_command
                .spawn()
                .map_err(|error| format!("{program} didn't start: {error}"))?;
            set_child(child.id());
            let status = child
                .wait()
                .map_err(|error| format!("{program}: {error}"))?;
            clear_child();
            return Ok(code(status));
        }
        let mut bwrap_pipe =
            StatusPipe::new_cloexec().map_err(|error| format!("bwrap status pipe: {error}"))?;
        let mut helper_pipe =
            StatusPipe::new_cloexec().map_err(|error| format!("helper status pipe: {error}"))?;
        let bwrap_wfd = bwrap_pipe.write_raw_fd();
        let helper_wfd = helper_pipe.write_raw_fd();
        let words = words(Some(bwrap_wfd), Some(helper_wfd));
        let (program, args) = words.split_first().ok_or("the spawn has no program")?;
        let prepared_bwrap =
            crate::linux::bind_fd::prepare_bwrap_args(args, &[bwrap_wfd, helper_wfd])?;
        let mut box_command = Command::new(program);
        box_command.args(&prepared_bwrap.args).args(command);
        dies_with_us_and_inherit_fds(&mut box_command, prepared_bwrap.inherit_fds);
        forward_signals();
        let mut child = box_command
            .spawn()
            .map_err(|error| format!("{program} didn't start: {error}"))?;
        drop(prepared_bwrap.held_fds);
        bwrap_pipe.close_write_end();
        helper_pipe.close_write_end();
        set_child(child.id());
        let (outcome, drain) = collect_start_outcome(&mut bwrap_pipe, &mut helper_pipe);
        let status = child
            .wait()
            .map_err(|error| format!("{program}: {error}"))?;
        clear_child();
        drain.finish();
        match outcome {
            SandboxStartOutcome::Started { .. } => Ok(code(status)),
            SandboxStartOutcome::SetupFailed {
                phase,
                errno,
                abi,
                detail,
            } => {
                if phase == "exec" && errno == Some(libc::ENOENT) {
                    return Ok(NOT_FOUND);
                }
                Err(format_setup_failed(&phase, errno, abi, &detail))
            }
        }
    }

    fn format_setup_failed(
        phase: &str,
        errno: Option<i32>,
        abi: Option<i64>,
        detail: &str,
    ) -> String {
        let mut parts = vec![format!("phase={phase}")];
        if let Some(errno) = errno {
            parts.push(format!("errno={errno}"));
        }
        if let Some(abi) = abi {
            parts.push(format!("abi={abi}"));
        }
        format!("setup failed ({}): {detail}", parts.join(", "))
    }

    /// The inner plan the file at `path` holds.
    pub(super) fn read_inner(path: &str) -> Result<Inner, String> {
        let text =
            fs::read_to_string(path).map_err(|error| format!("the inner plan {path}: {error}"))?;
        Inner::parse(&text)
    }

    /// Runs the command inside the box, or says why it can't, reporting structured status over `status_fd`.
    pub(super) fn inner(
        status_fd: Option<i32>,
        plan_path: &str,
        command: &[OsString],
    ) -> (i32, String) {
        let report_and_fail =
            |code: i32, phase: &str, errno: Option<i32>, abi: Option<i64>, detail: String| {
                if let Some(fd) = status_fd {
                    write_helper_status(
                        fd,
                        &HelperStatus {
                            phase: phase.to_string(),
                            errno,
                            abi,
                            detail: detail.clone(),
                        },
                    );
                }
                (code, detail)
            };
        if let Some(fd) = status_fd
            && let Err(error) = set_cloexec(fd)
        {
            let msg = format!("status fd {fd} cloexec: {error}");
            return report_and_fail(super::FAILED, "status_fd", error.raw_os_error(), None, msg);
        }
        // Close inherited fds >= 3 (e.g. `--bind-fd` / `--ro-bind-fd` leaked by `bwrap < 0.12.0`).
        if let Err(error) = crate::linux::bind_fd::close_inherited_fds_except(status_fd) {
            let msg = format!("close inherited fds: {error}");
            return report_and_fail(super::FAILED, "close_fds", error.raw_os_error(), None, msg);
        }
        let inner = match read_inner(plan_path) {
            Ok(inner) => inner,
            Err(why) => return report_and_fail(super::FAILED, "inner_plan", None, None, why),
        };
        if let Some(bridge) = &inner.bridge
            && let Err(why) = inner_bridge(bridge)
        {
            return report_and_fail(super::FAILED, "bridge", None, None, why);
        }
        let negotiated = match landlock::enter(inner.reads.as_deref()) {
            Ok(negotiated) => negotiated,
            Err(err) => {
                return report_and_fail(super::FAILED, "landlock", err.errno, err.abi, err.detail);
            }
        };
        let (program, args) = command
            .split_first()
            .unwrap_or_else(|| unreachable!("the caller checked"));
        if let Err(why) = seccomp::load() {
            let errno = std::io::Error::last_os_error().raw_os_error();
            return report_and_fail(
                super::FAILED,
                "seccomp",
                errno,
                Some(negotiated.effective_abi),
                why,
            );
        }
        // On success, `exec` closes `status_fd` (`FD_CLOEXEC`): the parent reads EOF, and the command never has it.
        let error = Command::new(program).args(args).exec();
        let errno = error.raw_os_error();
        let code = match error.kind() {
            std::io::ErrorKind::NotFound => NOT_FOUND,
            _ => super::FAILED,
        };
        report_and_fail(
            code,
            "exec",
            errno,
            Some(negotiated.effective_abi),
            format!("{}: {error}", program.to_string_lossy()),
        )
    }

    /// When `program` is `bwrap` launching our `inner` helper, injects `--json-status-fd` and `--status-fd`
    /// and classifies startup via out-of-band pipes before waiting for exit.
    pub(super) fn inject_status_fds_for_bwrap(
        program: &OsString,
        args: &[OsString],
    ) -> Result<Option<i32>, (i32, String)> {
        let is_bwrap = Path::new(program)
            .file_name()
            .is_some_and(|name| name == "bwrap");
        let Some(bwrap_split) = args.iter().position(|arg| arg == "--") else {
            return Ok(None);
        };
        let Some(inner_rel) = args[bwrap_split + 1..]
            .iter()
            .position(|arg| arg == "inner")
        else {
            return Ok(None);
        };
        if !is_bwrap {
            return Ok(None);
        }
        let inner_idx = bwrap_split + 1 + inner_rel;
        let mut bwrap_pipe = StatusPipe::new_cloexec()
            .map_err(|error| (super::FAILED, format!("bwrap status pipe: {error}")))?;
        let mut helper_pipe = StatusPipe::new_cloexec()
            .map_err(|error| (super::FAILED, format!("helper status pipe: {error}")))?;
        let bwrap_wfd = bwrap_pipe.write_raw_fd();
        let helper_wfd = helper_pipe.write_raw_fd();

        let mut patched: Vec<OsString> = Vec::with_capacity(args.len() + 4);
        patched.extend_from_slice(&args[..bwrap_split]);
        patched.push(OsString::from("--json-status-fd"));
        patched.push(OsString::from(bwrap_wfd.to_string()));
        patched.extend_from_slice(&args[bwrap_split..=inner_idx]);
        patched.push(OsString::from("--status-fd"));
        patched.push(OsString::from(helper_wfd.to_string()));
        patched.extend_from_slice(&args[inner_idx + 1..]);

        let prepared_bwrap =
            crate::linux::bind_fd::prepare_bwrap_args(&patched, &[bwrap_wfd, helper_wfd])
                .map_err(|why| (super::FAILED, why))?;
        let mut cmd = Command::new(program);
        cmd.args(&prepared_bwrap.args);
        dies_with_us_and_inherit_fds(&mut cmd, prepared_bwrap.inherit_fds);
        forward_signals();
        let mut child = cmd.spawn().map_err(|error| {
            (
                super::FAILED,
                format!("{}: {error}", program.to_string_lossy()),
            )
        })?;
        drop(prepared_bwrap.held_fds);
        bwrap_pipe.close_write_end();
        helper_pipe.close_write_end();
        set_child(child.id());
        let (outcome, drain) = collect_start_outcome(&mut bwrap_pipe, &mut helper_pipe);
        let status = child.wait().map_err(|error| {
            (
                super::FAILED,
                format!("{}: {error}", program.to_string_lossy()),
            )
        })?;
        clear_child();
        drain.finish();
        match outcome {
            SandboxStartOutcome::Started { .. } => Ok(Some(code(status))),
            SandboxStartOutcome::SetupFailed {
                phase,
                errno,
                abi,
                detail,
            } => {
                if phase == "exec" && errno == Some(libc::ENOENT) {
                    return Ok(Some(NOT_FOUND));
                }
                Err((
                    super::FAILED,
                    format_setup_failed(&phase, errno, abi, &detail),
                ))
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub(crate) use folder::{Folder, find, parent};
#[cfg(all(target_os = "linux", test))]
pub(crate) use folder::{ensure, parent_path, resolves_in_system_bins, runner};
#[cfg(all(target_os = "linux", test))]
pub(crate) use netns::own;
