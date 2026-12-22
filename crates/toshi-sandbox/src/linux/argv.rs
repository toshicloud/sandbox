//! The argv one spawn runs: bwrap's, around the inner helper and the command, and in `full` pasta's around bwrap.
//! Each is made from the plan, what it covers on disk now and the programs the helper found; nothing here reads a
//! file.

#[cfg(any(target_os = "linux", test))]
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

#[cfg(any(target_os = "linux", test))]
use crate::linux::mounts::{Mounts, below, in_roots};
#[cfg(any(target_os = "linux", test))]
use crate::linux::plan::{Network, Plan, at_or_under};

/// The folders the helper looks for its programs in, in order. Never `PATH`: a sandboxed command can write its
/// roots, and a `bwrap`, `pasta` or `socat` it left there would run outside the box at the next spawn.
pub const SYSTEM_BINS: &[&str] = &["/usr/bin", "/bin", "/usr/sbin", "/sbin"];

/// The programs one spawn runs outside the box, each at the path the helper found it at.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Programs {
    pub bwrap: String,
    /// For `full`: the words that start the stage, its program first. The program must resolve inside `/bin` or
    /// `/usr/bin`, the folders pasta's AppArmor profile in distro packaging runs a program from, and this helper
    /// is wherever it was installed.
    pub runner: Option<Vec<String>>,
    /// For `full`.
    pub pasta: Option<String>,
    /// For `proxied`: both halves of the bridge.
    pub socat: Option<String>,
}

/// One spawn's own folder, made by the helper outside the box, read-only inside it: the helper's mount point, the
/// inner plan, and in `proxied` the bridge's socket file.
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Private {
    pub folder: String,
}

#[cfg(any(target_os = "linux", test))]
impl Private {
    /// Where the box sees the helper: its executable is bound here, last, so no root and no hidden folder can put
    /// anything else in its place.
    pub(crate) fn helper(&self) -> String {
        format!("{}/helper", self.folder)
    }

    /// The bridge's socket file.
    pub(crate) fn socket(&self) -> String {
        format!("{}/proxy.sock", self.folder)
    }

    /// The file the inner helper reads its [`Inner`] plan from.
    pub(crate) fn inner(&self) -> String {
        format!("{}/inner", self.folder)
    }

    /// The folder every spawn folder goes in, bound read-only inside the box after the roots: a root that covers it
    /// cannot write another spawn's plan, socket or mount point.
    pub(crate) fn parent(&self) -> String {
        match self.folder.rsplit_once('/') {
            Some((parent, _)) if !parent.is_empty() => parent.to_string(),
            _ => self.folder.clone(),
        }
    }
}

/// What the inner helper does inside the box before it runs the command. The outer half writes it to a file in the
/// spawn's own folder rather than an argv word: a strict read list names every sibling on the way down to HOME,
/// more than the 128 KiB the kernel lets one argv word hold.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inner {
    /// With strict reads, the Landlock read list; without, a domain that only scopes.
    pub reads: Option<Vec<String>>,
    /// In `proxied`, the bridge's inner half.
    pub bridge: Option<Bridge>,
}

/// The bridge's inner half: `socat` listens on the proxy's port on the box's loopback and relays to the socket file.
/// The plan names no program: the inner helper finds `socat` among [`SYSTEM_BINS`], so a rewritten plan can't name
/// one of its own to run before Landlock.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bridge {
    pub socket: String,
    pub port: u16,
}

impl Inner {
    /// What `mounts` and `plan` leave to the inner helper.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn of(plan: &Plan, mounts: &Mounts, private: &Private) -> Inner {
        let bridge = match plan.network {
            Network::Proxied { port } => Some(Bridge {
                socket: private.socket(),
                port,
            }),
            _ => None,
        };
        Inner {
            reads: mounts.reads.clone(),
            bridge,
        }
    }

    /// The text the inner helper reads.
    pub fn word(&self) -> String {
        serde_json::to_string(self).unwrap_or_default()
    }

    /// The inner plan `word` holds.
    pub fn parse(word: &str) -> Result<Inner, String> {
        serde_json::from_str(word)
            .map_err(|error| format!("the inner plan isn't one this helper reads: {error}"))
    }
}

/// The words one spawn runs before the command: pasta's in `full`, then the runner and this helper's `netns` stage
/// with the host addresses the box must not reach, then bwrap's, then the inner helper's up to its `--`, naming the
/// file its plan is in. `ids` are this user's, whom pasta runs the stage as.
#[cfg(test)]
pub(crate) fn spawn(
    plan: &Plan,
    mounts: &Mounts,
    programs: &Programs,
    private: &Private,
    ids: (u32, u32),
    addresses: &[String],
) -> Vec<String> {
    spawn_with_status_fds(plan, mounts, programs, private, ids, addresses, None, None)
}

/// Like [`spawn`], wiring optional out-of-band status descriptors: `--json-status-fd` on `bwrap` and
/// `--status-fd` on the `inner` helper.
#[cfg(any(target_os = "linux", test))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn spawn_with_status_fds(
    plan: &Plan,
    mounts: &Mounts,
    programs: &Programs,
    private: &Private,
    ids: (u32, u32),
    addresses: &[String],
    bwrap_status_fd: Option<i32>,
    helper_status_fd: Option<i32>,
) -> Vec<String> {
    let mut argv = Vec::new();
    if let (Network::Full { ports }, Some(runner), Some(pasta)) =
        (&plan.network, &programs.runner, &programs.pasta)
    {
        argv.extend(pasta_args(pasta, ports, ids));
        // pasta runs only a program its AppArmor profile names, in a system folder, so the runner starts the stage
        // and the helper follows it. Inside pasta's namespace, before bwrap drops every capability, the stage makes
        // each of this machine's own addresses local, so a connection to one is refused the way loopback is.
        argv.extend(runner.iter().cloned());
        argv.extend(plan.helper.iter().cloned());
        argv.push("netns".to_string());
        argv.push(match addresses.is_empty() {
            true => "-".to_string(),
            false => addresses.join(","),
        });
        argv.push("--".to_string());
    }
    argv.extend(bwrap_args_with_status_fd(
        plan,
        mounts,
        &programs.bwrap,
        private,
        bwrap_status_fd,
    ));
    argv.push(private.helper());
    argv.extend(plan.helper.iter().skip(1).cloned());
    argv.push("inner".to_string());
    if let Some(fd) = helper_status_fd {
        argv.push("--status-fd".to_string());
        argv.push(fd.to_string());
    }
    argv.push(private.inner());
    argv.push("--".to_string());
    argv
}

/// The most words a spawn hands bwrap: a box whose walk found more mounts than this, each one a few words, fails
/// closed instead of running against the kernel's argument limit or bwrap's own.
#[cfg(any(target_os = "linux", test))]
pub(crate) const MAX_BWRAP_ARGS: usize = 8_000;

/// Whether `args`, a spawn's words, fit in [`MAX_BWRAP_ARGS`]; when they don't, why the spawn fails closed.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn check_bwrap_args_limit<S>(args: &[S]) -> Result<(), String> {
    match args.len() > MAX_BWRAP_ARGS {
        false => Ok(()),
        true => Err(format!(
            "the sandbox needs {} bwrap arguments, more than its limit of {MAX_BWRAP_ARGS}; start the session \
             inside a project directory",
            args.len()
        )),
    }
}

/// pasta's words up to its `--`: a user-mode stack that copies no port of the box's out and forwards none in but
/// `ports`. pasta maps no gateway to this host, and the `netns` stage after it makes this machine's own addresses
/// local to the namespace, so neither loopback nor a LAN address is reachable unless `ports` names the port. That
/// stage is started through a runner whose program resolves inside `/bin` or `/usr/bin`, the folders pasta's
/// AppArmor profile in distro packaging runs a program from, this helper being wherever it was installed. pasta
/// reads no resolver file and advertises none: the box reads the one bwrap binds.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn pasta_args(pasta: &str, ports: &[u16], (uid, gid): (u32, u32)) -> Vec<String> {
    let mut argv: Vec<String> = [
        pasta,
        "-q",
        "--config-net",
        "--no-map-gw",
        "-D",
        "none",
        "--runas",
    ]
    .iter()
    .map(|word| (*word).to_string())
    .collect();
    argv.push(format!("{uid}:{gid}"));
    for flag in ["-t", "-u", "-U"] {
        argv.extend([flag.to_string(), "none".to_string()]);
    }
    match ports.is_empty() {
        true => argv.extend(["-T".to_string(), "none".to_string()]),
        false => {
            for port in ports {
                argv.extend(["-T".to_string(), port.to_string()]);
            }
        }
    }
    argv.push("--".to_string());
    argv
}

/// bwrap's words up to its `--`, mounts in the order each must win: the writable roots, the empty folder over every
/// session's temp folder with this session's own back in it, each `.git` on itself, the frozen paths, the hidden
/// ones, the resolver file, then this spawn's own folder and the helper in it; and in every mode, every capability
/// dropped.
#[cfg(test)]
pub(crate) fn bwrap_args(
    plan: &Plan,
    mounts: &Mounts,
    bwrap: &str,
    private: &Private,
) -> Vec<String> {
    bwrap_args_with_status_fd(plan, mounts, bwrap, private, None)
}

/// Like [`bwrap_args`], optionally adding `--json-status-fd <FD>` for out-of-band startup status.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn bwrap_args_with_status_fd(
    plan: &Plan,
    mounts: &Mounts,
    bwrap: &str,
    private: &Private,
    json_status_fd: Option<i32>,
) -> Vec<String> {
    let mut argv = mounted(plan, mounts, bwrap, private, json_status_fd);
    seal(&mut argv, mounts, private);
    close(&mut argv);
    argv
}

/// One file a spawn mounts read-only in its box from a descriptor bwrap inherits: bwrap copies what the descriptor
/// holds into the box's own mount namespace, so the file exists only there and only while the box runs, and no
/// path outside the box ever names it.
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the spawn path passes its bindings here in a later step"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EphemeralBind {
    /// The descriptor, open in bwrap's process, that bwrap reads the content from.
    pub fd: i32,
    /// Where the box sees the file: absolute.
    pub dest: PathBuf,
}

/// Like [`bwrap_args_with_status_fd`], with each of `binds` mounted after every other mount, so no root, frozen
/// path or hidden one covers it. A bind with a negative descriptor or a destination that isn't absolute UTF-8
/// refuses the whole argv.
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(test),
    expect(
        dead_code,
        reason = "the spawn path passes its bindings here in a later step"
    )
)]
pub(crate) fn bwrap_args_with_ephemeral(
    plan: &Plan,
    mounts: &Mounts,
    bwrap: &str,
    private: &Private,
    json_status_fd: Option<i32>,
    binds: &[EphemeralBind],
) -> Result<Vec<String>, String> {
    let mut argv = mounted(plan, mounts, bwrap, private, json_status_fd);
    append_ephemeral_binds(&mut argv, binds)?;
    seal(&mut argv, mounts, private);
    close(&mut argv);
    Ok(argv)
}

/// Appends `--ro-bind-data <fd> <dest>` for each of `binds`, or, when one is refused, nothing at all.
#[cfg(any(target_os = "linux", test))]
#[cfg_attr(
    not(test),
    allow(
        dead_code,
        reason = "the spawn path passes its bindings here in a later step"
    )
)]
pub(crate) fn append_ephemeral_binds(
    argv: &mut Vec<String>,
    binds: &[EphemeralBind],
) -> Result<(), String> {
    let mut words = Vec::with_capacity(binds.len() * 3);
    for bind in binds {
        if bind.fd < 0 {
            return Err(format!(
                "an ephemeral bind for {} names no descriptor: {}",
                bind.dest.display(),
                bind.fd
            ));
        }
        if !bind.dest.is_absolute() {
            return Err(format!(
                "an ephemeral bind's destination {} isn't absolute",
                bind.dest.display()
            ));
        }
        let dest = bind.dest.to_str().ok_or_else(|| {
            format!(
                "an ephemeral bind's destination {} isn't UTF-8",
                bind.dest.display()
            )
        })?;
        words.extend([
            "--ro-bind-data".to_string(),
            bind.fd.to_string(),
            dest.to_string(),
        ]);
    }
    argv.extend(words);
    Ok(())
}

/// bwrap's words up to the last mount.
#[cfg(any(target_os = "linux", test))]
fn mounted(
    plan: &Plan,
    mounts: &Mounts,
    bwrap: &str,
    private: &Private,
    json_status_fd: Option<i32>,
) -> Vec<String> {
    let mut argv: Vec<String> = [
        bwrap,
        "--ro-bind",
        "/",
        "/",
        "--dev",
        "/dev",
        "--proc",
        "/proc",
        "--die-with-parent",
        "--new-session",
        "--unshare-ipc",
        "--unshare-pid",
    ]
    .iter()
    .map(|word| (*word).to_string())
    .collect();
    if let Some(fd) = json_status_fd {
        argv.push("--json-status-fd".to_string());
        argv.push(fd.to_string());
    }
    let full = matches!(plan.network, Network::Full { .. });
    if !full {
        argv.push("--unshare-net".to_string());
    }
    // The agent's home over the backend goes down before the roots as an empty tmpfs, with each folder between it
    // and what is mounted in it later: `700` while bwrap mounts, since a setuid bwrap makes each mount point with
    // no capability over a folder it can't write; `seal` makes them `111`, passed through but never listed.
    for ancestor in &mounts.ancestor_hidden {
        argv.extend(["--perms", "700", "--tmpfs", ancestor].map(str::to_string));
        for folder in between(ancestor, mounts, private) {
            assert!(
                is_safe_bwrap_dir_target(&folder),
                "refusing unsafe bwrap --dir target: {folder:?}"
            );
            argv.extend([
                "--perms".to_string(),
                "700".to_string(),
                "--dir".to_string(),
                folder,
            ]);
        }
    }
    let mut bind = |flag: &str, from: &str, to: &str| {
        argv.extend([flag.to_string(), from.to_string(), to.to_string()])
    };
    let session = mounts.session_tmp_parent.as_ref();
    for root in &mounts.roots {
        if session.is_none_or(|(_, own)| root != own) {
            bind("--bind", root, root);
        }
    }
    // Other sessions' temp folders go under an empty tmpfs after every root, since one may hold them, and this
    // session's own is bound back. A `.git` or frozen folder that holds them all is bound before that, or its bind
    // would show them again; what is frozen that way stays read-only in the session's own folder too.
    let holds = |path: &str| session.is_some_and(|(parent, _)| at_or_under(parent, path));
    let frozen_whole = mounts.frozen.iter().any(|frozen| holds(frozen));
    if let Some((parent, own)) = session {
        for git in mounts.git.iter().filter(|git| holds(git)) {
            bind("--bind", git, git);
        }
        for frozen in mounts.frozen.iter().filter(|frozen| holds(frozen)) {
            bind("--ro-bind", frozen, frozen);
        }
        assert!(
            is_safe_bwrap_dir_target(parent),
            "refusing unsafe bwrap --tmpfs target: {parent:?}"
        );
        argv.extend(["--perms", "700", "--tmpfs", parent].map(str::to_string));
        let flag = if frozen_whole { "--ro-bind" } else { "--bind" };
        argv.extend([flag, own, own].map(str::to_string));
    }
    let mut bind = |flag: &str, from: &str, to: &str| {
        argv.extend([flag.to_string(), from.to_string(), to.to_string()])
    };
    for git in &mounts.git {
        let in_frozen = frozen_whole && session.is_some_and(|(parent, _)| below(git, parent));
        if !holds(git) && !in_frozen {
            bind("--bind", git, git);
        }
    }
    for frozen in mounts.frozen.iter().filter(|frozen| !holds(frozen)) {
        bind("--ro-bind", frozen, frozen);
    }
    // An absent frozen folder gets an empty tmpfs, read-only, so a path inside it reads as missing, not as a file's
    // child; an absent frozen file gets `/dev/null`.
    for absent in &mounts.absent_frozen {
        match absent.folder {
            true => argv.extend(
                [
                    "--perms",
                    "555",
                    "--tmpfs",
                    &absent.path,
                    "--remount-ro",
                    &absent.path,
                ]
                .map(str::to_string),
            ),
            false => argv.extend(["--ro-bind", "/dev/null", &absent.path].map(str::to_string)),
        }
    }
    for writable in &mounts.write_rebinds {
        argv.extend(["--bind".to_string(), writable.clone(), writable.clone()]);
    }
    for hidden in &mounts.hidden {
        match hidden.folder {
            true => argv.extend(["--perms", "000", "--tmpfs", &hidden.path].map(str::to_string)),
            false => argv.extend(["--ro-bind", "/dev/null", &hidden.path].map(str::to_string)),
        }
    }
    if let Some((upstream, resolv)) = &mounts.resolv {
        argv.extend(["--ro-bind", upstream, resolv].map(str::to_string));
    }
    // The folder every spawn folder goes in, after the roots and whatever else is written: a root that covers it
    // cannot write another spawn's plan, its socket or its helper mount point while this box runs.
    argv.extend(["--ro-bind", &private.parent(), &private.parent()].map(str::to_string));
    argv.extend(["--ro-bind", &private.folder, &private.folder].map(str::to_string));
    if let Some(exe) = plan.helper.first() {
        argv.extend(["--ro-bind".to_string(), exe.clone(), private.helper()]);
    }
    argv
}

/// Defense-in-depth for `CVE-2026-87766`: a `--dir` target must be an absolute non-root path
/// with no NUL bytes, no `..` parent-directory components, and never `/oldroot` (or under `/oldroot`).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn is_safe_bwrap_dir_target(path: &str) -> bool {
    if !path.starts_with('/') || path.contains('\0') {
        return false;
    }
    let mut normals = Vec::new();
    for comp in Path::new(path).components() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => normals.push(seg),
            Component::ParentDir | Component::Prefix(_) => return false,
        }
    }
    !normals.is_empty() && normals[0] != "oldroot"
}

/// Each folder strictly between `ancestor` and a root or the spawn parent mounted inside it, outside every root,
/// shortest first.
#[cfg(any(target_os = "linux", test))]
fn between(ancestor: &str, mounts: &Mounts, private: &Private) -> Vec<String> {
    let mut folders: Vec<String> = Vec::new();
    // The session's own temp folder is mounted in its parent's tmpfs, which `seal` closes itself.
    let session = mounts.session_tmp_parent.as_ref();
    let roots = (mounts.roots.iter()).filter(|root| session.is_none_or(|(_, own)| *root != own));
    let targets = roots
        .chain(session.map(|(parent, _)| parent))
        .cloned()
        .chain([private.parent()]);
    for target in targets {
        let mut at = Path::new(&target).parent();
        while let Some(folder) = at.and_then(Path::to_str) {
            if !below(folder, ancestor) {
                break;
            }
            if is_safe_bwrap_dir_target(folder)
                && !in_roots(folder, &mounts.roots)
                && !folders.iter().any(|f| f == folder)
            {
                folders.push(folder.to_string());
            }
            at = Path::new(folder).parent();
        }
    }
    folders.sort_by_key(String::len);
    folders
}

/// After every mount, ephemeral ones too, the folder of session temp folders, then the agent's home over the backend
/// and each folder on the way down made `111`, deepest first, then the home read-only: nothing new can be made in
/// either, nor a mode changed back. A remount reaches no mount below it, so the roots stay writable.
#[cfg(any(target_os = "linux", test))]
fn seal(argv: &mut Vec<String>, mounts: &Mounts, private: &Private) {
    if let Some((parent, _)) = &mounts.session_tmp_parent {
        argv.extend(["--chmod", "111", parent, "--remount-ro", parent].map(str::to_string));
    }
    for ancestor in &mounts.ancestor_hidden {
        for folder in between(ancestor, mounts, private).into_iter().rev() {
            argv.extend(["--chmod".to_string(), "111".to_string(), folder]);
        }
        argv.extend(["--chmod", "111", ancestor, "--remount-ro", ancestor].map(str::to_string));
    }
}

/// bwrap's last words, after every mount: every capability dropped, then its `--`.
#[cfg(any(target_os = "linux", test))]
fn close(argv: &mut Vec<String>) {
    // Run by root, in a root container or on a CI runner, bwrap makes no user namespace and leaves the command every
    // capability root holds: loading a module, making a device node, raw I/O. In `full` pasta's namespace maps this
    // user to root, so the command would hold them over every file this user owns, frozen ones included. So every
    // mode drops them all.
    argv.extend(["--cap-drop", "ALL"].map(str::to_string));
    argv.push("--".to_string());
}

#[cfg(test)]
mod dir_guard_tests {
    use super::is_safe_bwrap_dir_target;

    #[test]
    fn bwrap_dir_target_guard_accepts_absolute_and_rejects_traversal() {
        assert!(is_safe_bwrap_dir_target("/h/ada/.toshi/worktree"));
        assert!(is_safe_bwrap_dir_target("/var/tmp/box"));

        for bad in [
            "",
            "relative/path",
            "./sub",
            "/",
            "//",
            "/.",
            "/h/ada/../escape",
            "/..",
            "/oldroot",
            "//oldroot",
            "/./oldroot/etc",
            "/oldroot/etc",
            "/h/ada/dir\0evil",
        ] {
            assert!(
                !is_safe_bwrap_dir_target(bad),
                "should reject unsafe --dir target {bad:?}"
            );
        }
    }
}
