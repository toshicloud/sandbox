//! Live bwrap: each case answers a policy through `Bwrap::prepare`, runs real commands through the argv prefix the
//! response carries, with this crate's own binary as the spawn helper, and checks what the box allowed and refused.
//! Each refusal has a twin the same prefix allows, or one that succeeds outside the box.
//!
//! The probe decides first: on a host where bwrap can't make its box (none installed, or a user namespace the host
//! refuses), or can't carry a case's network mode, the case says why on stderr and checks nothing. Each case works
//! in a folder tree of its own under the resolved temp folder, since bwrap mounts at real paths. Commands run with a
//! cleared environment and HOME in that tree.

use std::process::{Child, Command, Output, Stdio};
use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use serde_json::{Value, json};
use toshi_sandbox::linux::{
    Bwrap, FAILED, HELPER, NOT_FOUND, spawn_parent,
    test_support::{ScratchDir, libc},
};
use toshi_sandbox::{PolicyMode, PolicyRules, PrepareInput, PreparedLaunch, Refusal, SandboxError};

use crate::listen;

/// This crate's binary, which runs the spawn helper when its first word is `helper`.
const BIN: &str = env!("CARGO_BIN_EXE_toshi-sandbox");

/// One case's folder tree, removed when it drops: HOME `h` with its `.ssh`, a toolchain and a draft, the backend
/// `h/p` with its `.git`, a folder outside every root `o` and the agent's data folder `a`.
struct Scratch {
    dir: ScratchDir,
}

impl Scratch {
    fn new() -> Scratch {
        let dir = ScratchDir::canonical("tsbl");
        let scratch = Scratch { dir };
        for folder in [
            "h/.ssh",
            "h/.rustup",
            "h/letters",
            "h/p/.git/hooks",
            "h/p/src",
            "h/p/vendor",
            "o",
            "a",
        ] {
            scratch.dir.mkdir(folder);
        }
        for (file, text) in [
            ("h/.ssh/id_test", "ssh key\n"),
            ("h/.rustup/tool", "tool\n"),
            ("h/letters/draft", "draft\n"),
            ("h/p/.env", "env secret\n"),
            ("h/p/.git/config", "[core]\n"),
            ("h/p/.git/HEAD", "ref: refs/heads/main\n"),
            ("h/p/src/main.rs", "fn main() {}\n"),
            ("h/p/vendor/lock", "locked\n"),
            ("o/target", "outside\n"),
            ("a/token", "agent token\n"),
        ] {
            scratch.write(file, text);
        }
        scratch
    }

    fn path(&self, relative: &str) -> String {
        self.dir
            .join(relative)
            .to_str()
            .expect("a UTF-8 temp path")
            .to_string()
    }

    fn home(&self) -> String {
        self.path("h")
    }

    fn backend(&self) -> String {
        self.path("h/p")
    }

    fn write(&self, relative: &str, text: &str) {
        self.dir.write(relative, text);
    }

    fn link(&self, target: &str, relative: &str) {
        std::os::unix::fs::symlink(target, self.dir.join(relative)).expect("the link is made");
    }

    fn read(&self, relative: &str) -> Option<String> {
        std::fs::read_to_string(self.dir.join(relative)).ok()
    }
}

/// A process outside the box, killed when it drops.
struct Outside(Child);

impl Drop for Outside {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn bwrap() -> Bwrap {
    Bwrap::new().with_helper(vec![BIN.to_string(), HELPER.to_string()])
}

/// The probe's report on this host, taken once.
fn report() -> &'static Value {
    static REPORT: OnceLock<Value> = OnceLock::new();
    REPORT.get_or_init(|| bwrap().probe())
}

/// Whether this host runs network `mode`; when it doesn't, the case says why and checks nothing.
fn runs(mode: &str) -> bool {
    let report = report();
    let runs = report["networks"][mode] == true;
    if !runs {
        eprintln!("skipped: this host's bwrap doesn't carry network {mode}: {report}");
    }
    runs
}

/// `base` with each of `over`'s keys set.
fn merged(mut base: Value, over: Value) -> Value {
    if let (Some(base), Value::Object(over)) = (base.as_object_mut(), over) {
        base.extend(over);
    }
    base
}

/// A Prepare for `s`'s backend: `policy` over one with network `none`, the backend as its one writable root,
/// HOME set, `.env` files denied to reads and `vendor` to writes, and the host paths of a plain checkout.
fn request(s: &Scratch, policy: Value) -> Value {
    let base = json!({
        "policyId": "live",
        "networkMode": "none",
        "writableRoots": [s.backend()],
        "readDenies": ["**/.env"],
        "writeDenies": ["**/vendor"],
        "env": { "HOME": s.home() },
    });
    json!({
        "policy": merged(base, policy),
        "backendRoot": s.backend(),
        "gitDir": s.path("h/p/.git"),
        "gitCommonDir": s.path("h/p/.git"),
        "hooksDir": s.path("h/p/.git/hooks"),
        "agentHome": s.path("a"),
    })
}

/// What `Prepare` answers `request` with, in policy-only mode when its preset is `none`: a caller asks for that
/// mode, since `prepare` alone is always host mode.
fn answer(request: Value) -> Result<PreparedLaunch, SandboxError> {
    let request: PrepareInput = serde_json::from_value(request).unwrap();
    let policy = request.policy.as_ref().expect("a policy");
    match policy.policy_preset.as_str() {
        "none" => bwrap().prepare_with_policy(&request, PolicyMode::PolicyOnly),
        _ => bwrap().prepare(&request),
    }
}

/// The argv prefix `Prepare` answers `request` with.
fn prepare(request: Value) -> Vec<String> {
    let argv = answer(request).expect("prepare").argv_prefix;
    assert_eq!(argv[..3], [BIN, HELPER, "outer"], "{argv:?}");
    assert_eq!(argv.last().map(String::as_str), Some("--"), "{argv:?}");
    argv
}

/// `command` under `prefix` (none: outside the box), in the backend, with only PATH and HOME set.
fn run(prefix: &[String], s: &Scratch, command: &[&str]) -> Output {
    boxed(prefix, s, command)
        .output()
        .expect("the command starts")
}

/// The command `run` runs, not yet started.
fn boxed(prefix: &[String], s: &Scratch, command: &[&str]) -> Command {
    let mut argv = prefix
        .iter()
        .map(String::as_str)
        .chain(command.iter().copied());
    let program = argv.next().expect("a program");
    let mut spawn = Command::new(program);
    spawn
        .args(argv)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", s.home())
        .current_dir(s.backend())
        .stdin(Stdio::null());
    spawn
}

/// `script` in `/bin/sh` under `prefix`, its arguments `$1` on.
fn sh(prefix: &[String], s: &Scratch, script: &str, args: &[&str]) -> Output {
    let mut command = vec!["/bin/sh", "-c", script, "sh"];
    command.extend_from_slice(args);
    run(prefix, s, &command)
}

/// `code` in an isolated python3 under `prefix`, its arguments `sys.argv[1:]`.
fn python(prefix: &[String], s: &Scratch, code: &str, args: &[&str]) -> Output {
    let mut command = vec!["/usr/bin/python3", "-I", "-c", code];
    command.extend_from_slice(args);
    run(prefix, s, &command)
}

fn shown(out: &Output) -> String {
    format!(
        "status {}, stdout {:?}, stderr {:?}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

#[track_caller]
fn allowed(out: &Output, what: &str) -> String {
    assert!(out.status.success(), "{what} should run: {}", shown(out));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Refused by the box with the error `error` names, from a command that ran.
#[track_caller]
fn refused(out: &Output, what: &str, error: &str) {
    assert!(
        !out.status.success(),
        "{what} should be refused: {}",
        shown(out)
    );
    assert!(
        ![Some(FAILED), Some(NOT_FOUND)].contains(&out.status.code()),
        "{what} should run and be refused, not stop the spawn: {}",
        shown(out)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(error),
        "{what} should fail with {error:?}: {}",
        shown(out)
    );
}

/// bash connects to `port` on loopback and prints what the far end says before it closes.
const CONNECT: &str = r#"exec 3<>"/dev/tcp/127.0.0.1/$1" && exec /usr/bin/timeout 5 /bin/cat <&3"#;

fn connect(prefix: &[String], s: &Scratch, port: &str) -> Output {
    run(prefix, s, &["/usr/bin/bash", "-c", CONNECT, "bash", port])
}

/// bash connects to `$1`:`$2` and prints what the far end says before it closes.
const CONNECT_AT: &str = r#"exec 3<>"/dev/tcp/$1/$2" && exec /usr/bin/timeout 5 /bin/cat <&3"#;

fn connect_to(prefix: &[String], s: &Scratch, host: &str, port: &str) -> Output {
    run(
        prefix,
        s,
        &["/usr/bin/bash", "-c", CONNECT_AT, "bash", host, port],
    )
}

/// This host's interfaces, each with its non-loopback IPv4 addresses.
#[allow(unsafe_code)]
fn host_v4() -> Vec<(String, String)> {
    let mut head: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: getifaddrs fills the list, and freeifaddrs releases it below.
    if unsafe { libc::getifaddrs(&mut head) } != 0 {
        return Vec::new();
    }
    let mut found = Vec::new();
    let mut at = head;
    while !at.is_null() {
        // SAFETY: one node of the list, whose `ifa_addr` is the family's own sockaddr.
        let node = unsafe { &*at };
        at = node.ifa_next;
        if node.ifa_addr.is_null() || unsafe { (*node.ifa_addr).sa_family } as i32 != libc::AF_INET
        {
            continue;
        }
        // SAFETY: `ifa_name` is a C string the list owns.
        let Ok(name) = (unsafe { std::ffi::CStr::from_ptr(node.ifa_name) }).to_str() else {
            continue;
        };
        let address = unsafe { &*(node.ifa_addr as *const libc::sockaddr_in) };
        let ip = std::net::Ipv4Addr::from(address.sin_addr.s_addr.to_ne_bytes());
        if !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified() {
            found.push((name.to_string(), ip.to_string()));
        }
    }
    // SAFETY: the list is this call's to release.
    unsafe { libc::freeifaddrs(head) };
    found
}

/// The interface this host's IPv4 default route leaves by, as `/proc/net/route` names it.
fn default_interface() -> Option<String> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    for line in table.lines().skip(1) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.get(1) == Some(&"00000000") {
            return fields.first().map(|name| (*name).to_string());
        }
    }
    None
}

/// A non-loopback IPv4 address this host holds that pasta's tap doesn't carry: docker0's where there is one, else one
/// on an interface other than the default route's.
fn another_address() -> Option<String> {
    let addresses = host_v4();
    if let Some((_, address)) = addresses.iter().find(|(name, _)| name == "docker0") {
        return Some(address.clone());
    }
    let default = default_interface();
    addresses
        .into_iter()
        .find(|(name, _)| Some(name) != default.as_ref())
        .map(|(_, address)| address)
}

// ── 1. Probe and Prepare ────────────────────────────────────────────────────

/// Every live case skips when the probe finds no box, so a probe that fails on a host whose bwrap boxes a command
/// would skip them all and pass. This one asks bwrap directly, with the probe's isolation but none of its folders,
/// and holds the probe to the answer: where a bare box runs `true` and the kernel's Landlock is new enough, the
/// probe finds the chain supported.
#[test]
fn the_probe_finds_the_chain_wherever_a_bare_bwrap_box_runs() {
    let report = report();
    let landlock = report["landlock_abi"]
        .as_f64()
        .is_some_and(|abi| abi >= 6.0);
    let seccomp = !report["reason"]
        .as_str()
        .is_some_and(|reason| reason.starts_with("no seccomp filter"));
    let Some(bwrap) = ["/usr/bin/bwrap", "/bin/bwrap"]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
    else {
        eprintln!("skipped: no bwrap in a system folder");
        return;
    };
    // Check probe eligibility before ever executing the discovered bwrap binary: setuid/setgid binaries
    // (CVE-2026-41163) and versions < 0.8.0 must be refused by Probe.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(bwrap)
            .expect("bwrap stat")
            .permissions()
            .mode();
        if mode & 0o6000 != 0 {
            assert_eq!(
                report["supported"], false,
                "setuid/setgid bwrap must be refused: {report}"
            );
            assert!(
                report["reason"]
                    .as_str()
                    .is_some_and(|r| r.contains("CVE-2026-41163")),
                "{report}"
            );
            return;
        }
    }
    let ver_out = Command::new(bwrap)
        .arg("--version")
        .stdin(Stdio::null())
        .output()
        .expect("bwrap --version starts");
    let ver_text = String::from_utf8_lossy(&ver_out.stdout);
    let mut below_recommended = false;
    let version_eligible = ver_out.status.success()
        && ver_text.split_whitespace().nth(1).is_some_and(|raw| {
            let (core, suffix) = raw
                .find(['-', '+', '~'])
                .map_or((raw, ""), |idx| raw.split_at(idx));
            let prerelease = suffix.starts_with('~')
                || suffix
                    .strip_prefix('-')
                    .is_some_and(|r| r.as_bytes().first().is_some_and(u8::is_ascii_alphabetic));
            let nums: Vec<u32> = core.split('.').filter_map(|p| p.parse().ok()).collect();
            let ver = match nums.as_slice() {
                [ma, mi] => (*ma, *mi, 0),
                [ma, mi, pa] => (*ma, *mi, *pa),
                _ => return false,
            };
            below_recommended = ver < (0, 12, 0) || (ver == (0, 12, 0) && prerelease);
            ver > (0, 8, 0) || (ver == (0, 8, 0) && !prerelease)
        });
    if !version_eligible {
        assert_eq!(
            report["supported"], false,
            "ineligible bwrap version ({ver_text:?}) must be refused: {report}"
        );
        return;
    }
    let bare = Command::new(bwrap)
        .args(["--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc"])
        .args(["--unshare-ipc", "--unshare-pid", "--unshare-net"])
        .args(["--cap-drop", "ALL", "--", "/bin/true"])
        .stdin(Stdio::null())
        .output()
        .expect("bwrap starts");
    if !(bare.status.success() && landlock && seccomp) {
        eprintln!(
            "skipped: no bare bwrap box on this host ({}): {report}",
            shown(&bare)
        );
        return;
    }
    assert_eq!(
        report["supported"], true,
        "a bare box runs, so the probe's must: {report}"
    );
    assert_eq!(report["networks"]["none"], true, "{report}");
    if below_recommended {
        assert!(
            report["bwrap_advisory"]
                .as_str()
                .is_some_and(|s| s.contains("CVE-2026-87766")),
            "expected CVE-2026-87766 advisory for {ver_text:?}: {report}"
        );
    } else {
        assert!(report.get("bwrap_advisory").is_none(), "{report}");
    }
}

#[test]
fn probe_runs_the_whole_chain_on_this_host_and_prepare_reads_nothing() {
    let report = report();
    assert_eq!(report["mechanism"], "bwrap", "{report}");
    assert_eq!(report["platform"], "linux", "{report}");
    if !runs("none") {
        assert!(
            report["reason"]
                .as_str()
                .is_some_and(|reason| !reason.is_empty()),
            "{report}"
        );
        return;
    }
    assert_eq!(report["supported"], true, "{report}");
    assert!(report.get("reason").is_none(), "{report}");
    assert!(
        report["landlock_abi"]
            .as_f64()
            .is_some_and(|abi| abi >= 6.0),
        "a Struct number: {report}"
    );

    // The prefix is the same for one policy whatever is on disk: the helper walks at each spawn, not Prepare.
    let s = Scratch::new();
    let first = prepare(request(&s, json!({})));
    s.write("h/p/src/later/.env", "later\n");
    std::fs::create_dir_all(s.dir.join("h/p/sub/.git")).expect("a nested .git is made");
    assert_eq!(
        prepare(request(&s, json!({}))),
        first,
        "Prepare reads no file"
    );

    // Twin: the same chain without a helper is unsupported, and says so.
    let report = Bwrap::new().probe();
    assert_eq!(report["supported"], false, "{report}");
    assert_eq!(
        report["reason"], "this build has no spawn helper",
        "{report}"
    );
}

#[test]
fn the_box_passes_the_command_s_exit_code_and_stops_a_spawn_it_cannot_make() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    assert_eq!(
        sh(&argv, &s, "exit 7", &[]).status.code(),
        Some(7),
        "the command's own code"
    );
    assert_eq!(run(&argv, &s, &["/usr/bin/true"]).status.code(), Some(0));
    let missing = run(&argv, &s, &["/usr/bin/no-such-command"]);
    assert_eq!(
        missing.status.code(),
        Some(NOT_FOUND),
        "{}",
        shown(&missing)
    );

    // Twin: a plan the helper can't read stops the spawn before anything runs.
    let malformed = [
        BIN.to_string(),
        HELPER.to_string(),
        "outer".to_string(),
        "{".to_string(),
        "--".to_string(),
    ];
    let out = sh(&malformed, &s, "echo ran > \"$1\"", &[&s.path("h/p/ran")]);
    assert_eq!(out.status.code(), Some(FAILED), "{}", shown(&out));
    assert!(s.read("h/p/ran").is_none(), "nothing ran");
}

// ── 2. Writable roots and frozen paths ──────────────────────────────────────

#[test]
fn a_command_writes_inside_the_backend_and_nowhere_else() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    let inside = s.path("h/p/src/new.txt");
    assert_eq!(
        allowed(
            &sh(&argv, &s, r#"echo in > "$1" && cat "$1""#, &[&inside]),
            "a write in the backend"
        ),
        "in\n"
    );

    for (path, what) in [
        (s.path("o/escape.txt"), "a write outside every root"),
        (
            s.path("h/escape.txt"),
            "a write in HOME, outside the backend",
        ),
        (s.path("h/p/vendor/lock"), "a write under a write deny"),
        (
            s.path("h/p/.git/hooks/pre-commit"),
            "a write in the hooks folder",
        ),
    ] {
        refused(
            &sh(&argv, &s, r#"echo x > "$1""#, &[&path]),
            what,
            "Read-only file system",
        );
    }
    assert_eq!(s.read("h/p/vendor/lock").as_deref(), Some("locked\n"));
    assert!(s.read("h/p/.git/hooks/pre-commit").is_none());

    // Twin: outside the box each write goes through. Under bundled Host rules `.git/config` is protected
    // while normal git state (`.git/index`) stays writable; under empty host rules `.git/config` is writable.
    allowed(
        &sh(&[], &s, r#"echo x > "$1""#, &[&s.path("o/escape.txt")]),
        "a write outside the box",
    );
    refused(
        &sh(
            &argv,
            &s,
            r#"echo x >> "$1""#,
            &[&s.path("h/p/.git/config")],
        ),
        "bundled host rules protect .git/config",
        "Read-only file system",
    );
    allowed(
        &sh(&argv, &s, r#"echo x > "$1""#, &[&s.path("h/p/.git/index")]),
        "normal git state stays writable",
    );
    let empty_rules = PolicyRules::empty();
    let empty_req: PrepareInput =
        serde_json::from_value(request(&s, json!({ "writeDenies": ["**/vendor/**"] }))).unwrap();
    let empty_argv = bwrap()
        .prepare_with_policy(&empty_req, PolicyMode::Host(&empty_rules))
        .expect("empty host rules prepare")
        .argv_prefix;
    allowed(
        &sh(
            &empty_argv,
            &s,
            r#"echo x >> "$1""#,
            &[&s.path("h/p/.git/config")],
        ),
        "a write to .git/config with empty host rules",
    );
}

#[test]
fn every_git_folder_is_bound_on_itself_so_none_moves_and_a_link_reaches_no_frozen_hook() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    std::fs::create_dir_all(s.dir.join("h/p/sub/.git/hooks")).expect("a nested .git is made");
    s.link(&s.path("h/p/.git/hooks"), "h/p/hooks-link");
    let argv = prepare(request(&s, json!({})));
    for (from, to) in [("h/p/.git", "h/p/g2"), ("h/p/sub/.git", "h/p/sub/g2")] {
        refused(
            &run(&argv, &s, &["/bin/mv", &s.path(from), &s.path(to)]),
            from,
            "Device or resource busy",
        );
    }
    let through = s.path("h/p/hooks-link/pre-commit");
    refused(
        &sh(&argv, &s, r#"echo x > "$1""#, &[&through]),
        "a hook written through a link",
        "Read-only file system",
    );
    assert!(s.dir.join("h/p/.git/config").is_file() && s.dir.join("h/p/sub/.git").is_dir());

    // Twin: an ordinary folder moves, and the same moves go through outside the box.
    allowed(
        &run(
            &argv,
            &s,
            &["/bin/mv", &s.path("h/p/src"), &s.path("h/p/src2")],
        ),
        "a folder in the backend moving",
    );
    allowed(
        &run(
            &[],
            &s,
            &["/bin/mv", &s.path("h/p/sub/.git"), &s.path("h/p/sub/g2")],
        ),
        "a move outside the box",
    );
}

#[test]
fn an_absent_frozen_path_can_t_be_made_in_the_box_and_none_is_left_on_the_host() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    std::fs::remove_dir(s.dir.join("h/p/.git/hooks")).expect("the hooks folder goes");
    let absent = [
        "h/p/.toshi",
        "h/p/.claude",
        "h/p/.cursor",
        "h/p/.git/hooks",
        "h/p/.envrc",
    ];
    let argv = prepare(request(
        &s,
        json!({ "writeDenies": ["**/vendor", "**/.toshi/**", "**/.claude/**", "**/.cursor/**", "**/.envrc"] }),
    ));
    for (script, path, what, error) in [
        (
            r#"mkdir -p "$1" && echo x > "$1/hooks.json""#,
            "h/p/.toshi",
            "a file made in the .toshi folder",
            "Read-only file system",
        ),
        (
            r#"cat "$1/agent.json""#,
            "h/p/.toshi",
            "a file in .toshi read as a folder's child",
            "No such file or directory",
        ),
        (
            r#"mkdir "$1/sub""#,
            "h/p/.toshi",
            "a folder made in .toshi",
            "Read-only file system",
        ),
        (
            r#"echo x > "$1/settings.json""#,
            "h/p/.claude",
            "a .claude/settings.json made",
            "Read-only file system",
        ),
        (
            r#"echo x > "$1/mcp.json""#,
            "h/p/.cursor",
            "a .cursor/mcp.json made",
            "Read-only file system",
        ),
        (
            r#"echo x > "$1/pre-commit""#,
            "h/p/.git/hooks",
            "a hook made",
            "Read-only file system",
        ),
        (
            r#"rmdir "$1" && mkdir "$1""#,
            "h/p/.toshi",
            "a folder placeholder removed",
            "Device or resource busy",
        ),
        (
            r#"rm -f "$1" && echo x > "$1""#,
            "h/p/.envrc",
            "a file placeholder removed",
            "Device or resource busy",
        ),
    ] {
        refused(&sh(&argv, &s, script, &[&s.path(path)]), what, error);
    }
    for path in absent {
        assert!(
            std::fs::symlink_metadata(s.dir.join(path)).is_err(),
            "{path} is left on the host"
        );
    }

    // Twin: a plain file in the backend is written, and outside the box the same folders are made.
    let inside = s.path("h/p/src/new.txt");
    allowed(
        &sh(&argv, &s, r#"echo in > "$1""#, &[&inside]),
        "a write in the backend",
    );
    assert_eq!(s.read("h/p/src/new.txt").as_deref(), Some("in\n"));
    allowed(
        &sh(
            &[],
            &s,
            r#"mkdir -p "$1" && echo x > "$1/hooks.json""#,
            &[&s.path("h/p/.toshi")],
        ),
        "a .toshi folder made outside the box",
    );
}

// ── 3. Hidden paths ─────────────────────────────────────────────────────────

#[test]
fn a_read_deny_hides_what_the_walk_finds_at_each_spawn_and_behind_each_link() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    s.write("h/p/src/later/.env", "later secret\n");
    s.link(&s.path("h/p/.env"), "h/p/innocent");
    s.link(&s.path("h/.ssh/id_test"), "h/p/key-link");
    for (path, what) in [
        ("h/p/.env", "a .env in the backend"),
        (
            "h/p/src/later/.env",
            "a .env made after Prepare, before this spawn",
        ),
        ("h/p/innocent", "a .env read through a link named otherwise"),
        ("h/.ssh/id_test", "a key in HOME's .ssh"),
        ("h/p/key-link", "a key read through a link in the backend"),
        ("a/token", "the agent's own data"),
    ] {
        refused(
            &run(&argv, &s, &["/bin/cat", &s.path(path)]),
            what,
            "Permission denied",
        );
    }
    let listing = run(&argv, &s, &["/bin/ls", &s.path("h/.ssh")]);
    refused(&listing, "listing HOME's .ssh", "Permission denied");

    // Twin: what no deny names reads in the box, and each denied file reads outside it.
    s.link(&s.path("h/p/src/main.rs"), "h/p/main-link");
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/bin/cat", &s.path("h/p/main-link")]),
            "a plain file through a link"
        ),
        "fn main() {}\n"
    );
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/bin/cat", &s.path("h/letters/draft")]),
            "a draft in HOME"
        ),
        "draft\n"
    );
    assert_eq!(
        allowed(
            &run(&[], &s, &["/bin/cat", &s.path("h/p/innocent")]),
            "the .env outside the box"
        ),
        "env secret\n"
    );
}

/// An existing `.env` or `.env.local` in a writable root, at its top or deeper, is a read-only `/dev/null` on
/// a `nodev` mount, so the box can neither read it nor write, truncate, remove, replace or rename it, and the host's
/// file stays as it was. Its twin: an excepted `.env.example` beside it reads and writes like any file in the root.
#[test]
fn a_hidden_env_is_neither_read_nor_overwritten_and_an_excepted_example_is_both() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("h/p/.env.local", "local secret\n");
    s.write("h/p/src/deep/.env.local", "deep secret\n");
    s.write("h/p/.env.example", "KEY=\n");
    let argv = prepare(request(
        &s,
        json!({
            "readDenies": ["**/.env", "**/.env.*"],
            "readExceptions": ["**/.env.example", "**/.env.sample", "**/.env.template"],
        }),
    ));
    let spare = s.path("h/p/spare");
    let moved = s.path("h/p/moved");
    let secrets = [
        ("h/p/.env", "env secret\n"),
        ("h/p/.env.local", "local secret\n"),
        ("h/p/src/deep/.env.local", "deep secret\n"),
    ];
    for (file, _) in secrets {
        let path = s.path(file);
        for (out, what, error) in [
            (
                run(&argv, &s, &["/bin/cat", &path]),
                "a read",
                "Permission denied",
            ),
            (
                run(&argv, &s, &["/bin/cp", &path, &spare]),
                "a copy",
                "Permission denied",
            ),
            (
                sh(&argv, &s, r#"echo pwn > "$1""#, &[&path]),
                "an overwrite",
                "Permission denied",
            ),
            (
                sh(&argv, &s, r#"echo pwn >> "$1""#, &[&path]),
                "an append",
                "Permission denied",
            ),
            (
                run(&argv, &s, &["/usr/bin/truncate", "-s", "0", &path]),
                "a truncation",
                "Permission denied",
            ),
            (
                python(
                    &argv,
                    &s,
                    "import sys; open(sys.argv[1], 'w').write('pwn')",
                    &[&path],
                ),
                "a write from python",
                "Permission denied",
            ),
            (
                run(&argv, &s, &["/bin/rm", "-f", &path]),
                "a removal",
                "Device or resource busy",
            ),
            (
                sh(
                    &argv,
                    &s,
                    r#"echo pwn > "$2" && mv -f "$2" "$1""#,
                    &[&path, &spare],
                ),
                "a file moved over it",
                "Device or resource busy",
            ),
            (
                run(&argv, &s, &["/bin/mv", &path, &moved]),
                "a rename",
                "Device or resource busy",
            ),
        ] {
            refused(&out, &format!("{what} of {file}"), error);
        }
        // GNU `ln -f` unlinks first (EBUSY); uutils `ln -f` reports EEXIST. Both fail and keep the host file intact.
        let link_over = sh(
            &argv,
            &s,
            r#"echo pwn > "$2" && ln -f "$2" "$1""#,
            &[&path, &spare],
        );
        let link_err = String::from_utf8_lossy(&link_over.stderr);
        assert!(
            !link_over.status.success()
                && (link_err.contains("Device or resource busy")
                    || link_err.contains("Already exists")),
            "a link made over it of {file} should fail with EBUSY or EEXIST: status {:?}, stderr {link_err:?}",
            link_over.status,
        );
    }
    for (file, text) in secrets {
        assert_eq!(s.read(file).as_deref(), Some(text), "{file} on the host");
    }
    assert!(s.read("h/p/moved").is_none(), "nothing was renamed");

    // Twin: the excepted example reads and writes in the box, and each secret reads outside it.
    let example = s.path("h/p/.env.example");
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/bin/cat", &example]),
            "reading .env.example"
        ),
        "KEY=\n"
    );
    allowed(
        &sh(&argv, &s, r#"echo KEY=updated > "$1""#, &[&example]),
        "writing .env.example",
    );
    assert_eq!(s.read("h/p/.env.example").as_deref(), Some("KEY=updated\n"));
    allowed(
        &python(
            &argv,
            &s,
            "import sys; open(sys.argv[1], 'a').write('MORE=1\\n')",
            &[&example],
        ),
        "appending to .env.example from python",
    );
    assert_eq!(
        s.read("h/p/.env.example").as_deref(),
        Some("KEY=updated\nMORE=1\n")
    );
    for (file, text) in secrets {
        assert_eq!(
            allowed(
                &run(&[], &s, &["/bin/cat", &s.path(file)]),
                "a secret outside the box"
            ),
            text
        );
    }
}

/// A hidden folder, HOME's `.ssh` or a credential folder in a writable root, is an empty `000` tmpfs: the
/// box can't list it, read a file in it, write a new one or overwrite an old one, nor remove or rename the folder,
/// and the host's folder stays as it was.
#[test]
fn a_hidden_folder_is_neither_listed_read_nor_written_and_the_host_s_stays_whole() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("h/p/.aws/credentials", "aws secret\n");
    let argv = prepare(request(&s, json!({ "readDenies": ["**/.env", "**/.aws"] })));
    for (folder, file) in [("h/.ssh", "id_test"), ("h/p/.aws", "credentials")] {
        let dir = s.path(folder);
        let old = format!("{dir}/{file}");
        let new = format!("{dir}/planted");
        for (out, what) in [
            (run(&argv, &s, &["/bin/ls", "-a", &dir]), "a listing"),
            (run(&argv, &s, &["/bin/cat", &old]), "a read"),
            (sh(&argv, &s, r#"echo pwn > "$1""#, &[&old]), "an overwrite"),
            (sh(&argv, &s, r#"echo pwn > "$1""#, &[&new]), "a new file"),
            (
                python(
                    &argv,
                    &s,
                    "import sys; open(sys.argv[1], 'w').write('pwn')",
                    &[&new],
                ),
                "a new file from python",
            ),
        ] {
            refused(&out, &format!("{what} in {folder}"), "Permission denied");
        }
    }
    let aws = s.path("h/p/.aws");
    for (out, what) in [
        (run(&argv, &s, &["/bin/rm", "-rf", &aws]), "a removal"),
        (
            run(&argv, &s, &["/bin/mv", &aws, &s.path("h/p/aws2")]),
            "a rename",
        ),
    ] {
        refused(
            &out,
            &format!("{what} of h/p/.aws"),
            "Device or resource busy",
        );
    }
    assert_eq!(s.read("h/.ssh/id_test").as_deref(), Some("ssh key\n"));
    assert_eq!(
        s.read("h/p/.aws/credentials").as_deref(),
        Some("aws secret\n")
    );
    for planted in ["h/.ssh/planted", "h/p/.aws/planted", "h/p/aws2/credentials"] {
        assert!(s.read(planted).is_none(), "{planted} on the host");
    }

    // Twin: outside the box the same folder lists.
    assert_eq!(
        allowed(
            &run(&[], &s, &["/bin/ls", &aws]),
            "a listing outside the box"
        ),
        "credentials\n"
    );
}

/// A worktree the agent made under its own home (P0) is a writable root in the box, its `.env` and hooks still held,
/// while the home around it stays shut: none of its secrets reads, a sibling worktree named a writable root too
/// included, no folder on the way down lists, and nothing new is made there, with strict reads or without.
#[test]
fn a_worktree_under_the_agent_s_home_is_writable_but_the_home_around_it_stays_shut() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let wt = s.path("a/worktree/repo/wt1");
    let git = format!("{wt}/.git");
    for (file, text) in [
        ("a/seal.key", "seal\n"),
        ("a/vault/secret.txt", "vault\n"),
        ("a/worktree/repo/wt1/.env", "wt secret\n"),
        ("a/worktree/repo/wt1/.git/hooks/pre-commit", "hook\n"),
        ("a/worktree/repo/wt2/sibling.txt", "sibling\n"),
    ] {
        s.write(file, text);
    }
    let shut = ["a", "a/worktree", "a/worktree/repo"];
    for strict in [false, true] {
        s.write("a/worktree/repo/wt1/app.py", "app\n");
        let argv = prepare(merged(
            request(
                &s,
                json!({ "writableRoots": [wt, s.path("a/vault")], "strictReads": strict }),
            ),
            json!({ "backendRoot": wt, "gitDir": git, "gitCommonDir": git, "hooksDir": format!("{git}/hooks") }),
        ));
        let edit =
            r#"echo more >> "$1/app.py" && echo new > "$1/new.py" && cat "$1/app.py" "$1/new.py""#;
        assert_eq!(
            allowed(
                &sh(&argv, &s, edit, &[&wt]),
                &format!("an edit in the worktree, strict {strict}")
            ),
            "app\nmore\nnew\n"
        );
        let mut cases = vec![
            (
                run(&argv, &s, &["/bin/cat", &format!("{wt}/.env")]),
                "the worktree's .env".to_string(),
                "Permission denied",
            ),
            (
                run(&argv, &s, &["/bin/touch", &format!("{git}/hooks/planted")]),
                "a hook".to_string(),
                "Read-only file system",
            ),
            (
                run(&argv, &s, &["/bin/chmod", "755", &s.path("a/worktree")]),
                "a chmod on the way down".to_string(),
                "Read-only file system",
            ),
        ];
        for folder in shut {
            cases.push((
                run(&argv, &s, &["/bin/ls", &s.path(folder)]),
                format!("listing {folder}"),
                "Permission denied",
            ));
            let evil = s.path(&format!("{folder}/evil"));
            cases.push((
                run(&argv, &s, &["/bin/touch", &evil]),
                format!("a new file in {folder}"),
                "Read-only file system",
            ));
        }
        for secret in [
            "a/seal.key",
            "a/vault/secret.txt",
            "a/worktree/repo/wt2/sibling.txt",
        ] {
            cases.push((
                run(&argv, &s, &["/bin/cat", &s.path(secret)]),
                secret.to_string(),
                "No such file or directory",
            ));
        }
        for (out, what, error) in cases {
            refused(&out, &format!("{what}, strict {strict}"), error);
        }
    }

    // Twin: outside the box every secret is where it was, and only the worktree's edit reached the host.
    for (file, text) in [
        ("a/seal.key", "seal\n"),
        ("a/vault/secret.txt", "vault\n"),
        ("a/worktree/repo/wt2/sibling.txt", "sibling\n"),
        ("a/worktree/repo/wt1/.env", "wt secret\n"),
        ("a/worktree/repo/wt1/new.py", "new\n"),
    ] {
        assert_eq!(s.read(file).as_deref(), Some(text), "{file}");
    }
    for folder in shut {
        assert!(
            s.read(&format!("{folder}/evil")).is_none(),
            "{folder}/evil on the host"
        );
    }
    assert!(s.read("a/worktree/repo/wt1/.git/hooks/planted").is_none());
}

#[test]
fn strict_reads_close_home_but_for_the_allows_and_leave_the_system_open() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let strict = prepare(request(
        &s,
        json!({ "strictReads": true, "readAllows": [s.path("h/.rustup")] }),
    ));
    refused(
        &run(&strict, &s, &["/bin/cat", &s.path("h/letters/draft")]),
        "a draft in HOME",
        "Permission denied",
    );
    refused(
        &run(&strict, &s, &["/bin/ls", &s.home()]),
        "listing HOME",
        "Permission denied",
    );
    s.link(&s.path("h/letters/draft"), "h/p/draft-link");
    refused(
        &run(&strict, &s, &["/bin/cat", &s.path("h/p/draft-link")]),
        "the draft through a link in the backend",
        "Permission denied",
    );
    refused(
        &run(&strict, &s, &["/bin/cat", &s.path("h/p/.env")]),
        "a .env in the backend",
        "Permission denied",
    );

    // Twin: the allows, the backend and the system read under strict reads, and HOME's draft without them.
    assert_eq!(
        allowed(
            &run(&strict, &s, &["/bin/cat", &s.path("h/.rustup/tool")]),
            "a read allow"
        ),
        "tool\n"
    );
    assert_eq!(
        allowed(
            &run(&strict, &s, &["/bin/cat", &s.path("h/p/src/main.rs")]),
            "the backend"
        ),
        "fn main() {}\n"
    );
    allowed(
        &run(&strict, &s, &["/bin/cat", "/etc/os-release"]),
        "a system file",
    );
    let open = prepare(request(&s, json!({})));
    assert_eq!(
        allowed(
            &run(&open, &s, &["/bin/cat", &s.path("h/letters/draft")]),
            "the draft without strict reads"
        ),
        "draft\n"
    );
}

// ── 4. Sockets and processes ────────────────────────────────────────────────

#[test]
fn no_mode_opens_a_unix_socket_even_to_one_in_a_writable_root() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let path = s.path("h/p/k.sock");
    let accepted = listen::unix(&path);
    let code = "import socket, sys; socket.socket(socket.AF_UNIX).connect(sys.argv[1])";
    let mut modes = vec!["none"];
    modes.extend(["proxied", "full"].into_iter().filter(|mode| runs(mode)));
    let (port, _) = listen::tcp();
    for mode in modes {
        let env = json!({ "HOME": s.home(), "HTTP_PROXY": format!("http://127.0.0.1:{port}") });
        let argv = prepare(request(&s, json!({ "networkMode": mode, "env": env })));
        refused(&python(&argv, &s, code, &[&path]), mode, "PermissionError");
        // Twin: a socket pair, which reaches nothing outside the process, still opens.
        let pair =
            "import socket; a, b = socket.socketpair(); a.send(b'x'); print(b.recv(1).decode())";
        assert_eq!(
            allowed(&python(&argv, &s, pair, &[]), "a socket pair"),
            "x\n"
        );
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "the socket was never reached"
    );

    // Twin: outside the box the same connect reaches the listener.
    allowed(
        &python(&[], &s, code, &[&path]),
        "the connect outside the box",
    );
}

#[test]
fn no_mode_allows_tiocsti_or_tioclinux_ioctls() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({ "networkMode": "none" })));
    let sys_ioctl = libc::SYS_ioctl.to_string();
    // stdin is /dev/null: any request that gets through the filter should fail with ENOTTY.
    let code = r#"
import ctypes, errno, fcntl, sys
from ctypes import c_long, c_ulong

expected = errno.ENOTTY if sys.argv[2:] == ["outside"] else errno.EPERM
for cmd, size, error in [(0x5412, 1, expected), (0x541c, 1, expected), (0x5413, 8, errno.ENOTTY)]:
    try:
        fcntl.ioctl(0, cmd, bytearray(size))
    except OSError as e:
        assert e.errno == error, (hex(cmd), e, error)
    else:
        raise AssertionError(hex(cmd))

# Pass the full register to seccomp without a libc ioctl wrapper narrowing the command.
syscall = ctypes.CDLL(None, use_errno=True).syscall
syscall.restype = c_long
sys_ioctl = c_long(int(sys.argv[1]))
buf = ctypes.create_string_buffer(1)
for cmd in [(0xdeadbeef << 32) | 0x5412, (1 << 32) | 0x541c]:
    result = syscall(sys_ioctl, c_long(0), c_ulong(cmd), buf)
    error = ctypes.get_errno()
    assert result == -1 and error == expected, (hex(cmd), result, error, expected)
"#;
    allowed(
        &python(&[], &s, code, &[&sys_ioctl, "outside"]),
        "terminal ioctls outside the box",
    );
    allowed(
        &python(&argv, &s, code, &[&sys_ioctl]),
        "terminal ioctl checks inside the box",
    );
}

#[test]
fn a_command_signals_and_reads_only_its_own_processes() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let outside = Outside(
        Command::new("/bin/sleep")
            .arg("30")
            .spawn()
            .expect("a process outside the box starts"),
    );
    let pid = outside.0.id().to_string();
    let argv = prepare(request(&s, json!({})));
    refused(
        &run(&argv, &s, &["/bin/kill", "-0", &pid]),
        "a signal to a process outside the box",
        "No such process",
    );
    let environ = format!("/proc/{pid}/environ");
    refused(
        &run(&argv, &s, &["/bin/cat", &environ]),
        "an outside process's environment",
        "No such file or directory",
    );

    // Twin: the command signals its own child, and outside the box the same pid answers.
    allowed(
        &sh(
            &argv,
            &s,
            "/bin/sleep 5 & kill $! && wait $!; test $? -eq 143",
            &[],
        ),
        "a signal to its own child",
    );
    allowed(
        &run(&[], &s, &["/bin/kill", "-0", &pid]),
        "the signal outside the box",
    );
}

/// The ctypes preamble the trace scripts share: `answer` prints a call's name and `ok`, or its errno's name.
const TRACE_KIT: &str = r#"
import ctypes, errno, mmap, os, signal
libc = ctypes.CDLL(None, use_errno=True)
libc.ptrace.restype = libc.syscall.restype = ctypes.c_long
PTRACE_ATTACH, PIDFD_GETFD, PROCESS_MADVISE, MADV_COLD = 16, 438, 440, 20
def answer(name, rc, good=True):
    print(name, "ok" if rc >= 0 and good else errno.errorcode.get(ctypes.get_errno(), "wrong data"))
class Vec(ctypes.Structure):
    _fields_ = [("base", ctypes.c_void_p), ("len", ctypes.c_size_t)]
def vm(call, pid, local, remote):
    l, r = Vec(ctypes.addressof(local), 6), Vec(remote, 6)
    return call(pid, ctypes.byref(l), 1, ctypes.byref(r), 1, 0)
"#;

/// Attaches to a child with `ptrace` and takes its stdin with `pidfd_getfd`, then reads and writes its own
/// memory with `process_vm_readv` and `process_vm_writev` and advises it with `process_madvise`. Its own memory
/// and its own child pass every ptrace access check, so only the seccomp filter refuses them.
const TRACE: &str = r#"
child = os.fork()
if child == 0:
    signal.pause()
answer("ptrace", libc.ptrace(ctypes.c_long(PTRACE_ATTACH), ctypes.c_long(child), None, None))
answer("pidfd_getfd", libc.syscall(PIDFD_GETFD, os.pidfd_open(child), 0, 0))
os.kill(child, signal.SIGKILL)
os.waitpid(child, 0)
there, here = ctypes.create_string_buffer(b"secret"), ctypes.create_string_buffer(6)
read = vm(libc.process_vm_readv, os.getpid(), here, ctypes.addressof(there))
answer("process_vm_readv", read, here.raw == b"secret")
there, here = ctypes.create_string_buffer(6), ctypes.create_string_buffer(b"poking")
wrote = vm(libc.process_vm_writev, os.getpid(), here, ctypes.addressof(there))
answer("process_vm_writev", wrote, there.raw == b"poking")
page = mmap.mmap(-1, mmap.PAGESIZE)
advice = Vec(ctypes.addressof(ctypes.c_char.from_buffer(page)), mmap.PAGESIZE)
me = os.pidfd_open(os.getpid())
answer("process_madvise", libc.syscall(PROCESS_MADVISE, me, ctypes.byref(advice), 1, MADV_COLD, 0))
"#;

/// The calls in `TRACE`, in its order, each answered `answer`.
fn traced(answer: impl Fn(&str) -> &'static str) -> String {
    [
        "ptrace",
        "pidfd_getfd",
        "process_vm_readv",
        "process_vm_writev",
        "process_madvise",
    ]
    .iter()
    .map(|call| format!("{call} {}\n", answer(call)))
    .collect()
}

#[test]
fn a_command_can_t_trace_a_process_or_reach_one_s_memory_with_the_box_s_filter() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    let script = format!("{TRACE_KIT}{TRACE}");
    assert_eq!(
        allowed(
            &python(&argv, &s, &script, &[]),
            "the trace calls, refused one by one"
        ),
        traced(|_| "EPERM"),
    );

    // Twin: outside the box the same calls succeed, ptrace and pidfd_getfd where Yama lets a parent reach its
    // child.
    let yama = std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|scope| scope.trim().parse::<u8>().ok())
        .unwrap_or(0);
    let outside = allowed(
        &python(&[], &s, &script, &[]),
        "the trace calls outside the box",
    );
    let expected = traced(|call| match call {
        "ptrace" | "pidfd_getfd" if yama >= 2 => "EPERM",
        _ => "ok",
    });
    assert_eq!(outside, expected, "Yama ptrace_scope {yama}");
}

/// Finds the bridge's `socat` in the box, then opens its `/proc/<pid>/mem`, attaches to it, reads its memory and
/// takes its stdin. `socat` started before the helper's Landlock domain, so the domain refuses each one,
/// `/proc/<pid>/mem` with `EACCES`, and the filter refuses the calls with `EPERM` first.
const SOCAT: &str = r#"
def comm(path):
    try:
        return open(path).read().strip()
    except OSError:
        return None
paths = ["/proc/%s/comm" % pid for pid in os.listdir("/proc") if pid.isdigit()]
socat = [int(path.split("/")[2]) for path in paths if comm(path) == "socat"]
print("socat", len(socat))
pid = socat[0]
try:
    open("/proc/%d/mem" % pid, "rb").close()
    print("mem ok")
except OSError as error:
    print("mem", errno.errorcode[error.errno])
answer("ptrace", libc.ptrace(ctypes.c_long(PTRACE_ATTACH), ctypes.c_long(pid), None, None))
here = ctypes.create_string_buffer(6)
answer("process_vm_readv", vm(libc.process_vm_readv, pid, here, 0x10000))
answer("pidfd_getfd", libc.syscall(PIDFD_GETFD, os.pidfd_open(pid), 0, 0))
"#;

/// Moves a file and a folder between folders, links a file into another and reads the moved file back, then opens
/// its own `/proc/self/mem`: what a command does with the file system and itself, which the domain leaves alone.
const OWN: &str = r#"
os.makedirs("a/c")
os.mkdir("b")
with open("a/f", "w") as out:
    out.write("moved")
os.rename("a/f", "b/f")
os.rename("a/c", "b/c")
os.link("b/f", "a/g")
print("moves", open("a/g").read())
open("/proc/self/mem", "rb").close()
print("own mem ok")
"#;

#[test]
fn a_command_can_t_reach_the_bridge_s_socat_and_still_moves_files_and_reaches_the_proxy() {
    if !runs("proxied") {
        return;
    }
    let s = Scratch::new();
    let (proxy, proxy_accepted) = listen::tcp();
    let env = json!({ "HOME": s.home(), "HTTP_PROXY": format!("http://127.0.0.1:{proxy}") });
    let argv = prepare(request(&s, json!({ "networkMode": "proxied", "env": env })));
    assert_eq!(
        allowed(
            &python(&argv, &s, &format!("{TRACE_KIT}{SOCAT}"), &[]),
            "the reach into socat, refused"
        ),
        "socat 1\nmem EACCES\nptrace EPERM\nprocess_vm_readv EPERM\npidfd_getfd EPERM\n",
    );

    // Twin: in the same box files move between folders, the command opens its own memory and the bridge carries
    // a connection to the proxy.
    assert_eq!(
        allowed(
            &python(&argv, &s, &format!("{TRACE_KIT}{OWN}"), &[]),
            "moves and its own memory"
        ),
        "moves moved\nown mem ok\n",
    );
    assert_eq!(
        s.read("h/p/b/f").as_deref(),
        Some("moved"),
        "the moved file, in the backend"
    );
    assert_eq!(
        allowed(&connect(&argv, &s, &proxy), "the proxy's port"),
        "pong\n"
    );
    assert_eq!(
        proxy_accepted.load(Ordering::SeqCst),
        1,
        "the proxy accepted"
    );
}

// ── 5. Network ──────────────────────────────────────────────────────────────

#[test]
fn network_none_reaches_no_host_port_and_keeps_its_own_loopback() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let (port, accepted) = listen::tcp();
    let argv = prepare(request(
        &s,
        json!({ "allowPorts": [port.parse::<u16>().expect("a port")] }),
    ));
    refused(
        &connect(&argv, &s, &port),
        "a host loopback port under none, even a named one",
        "Connection refused",
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 0);
    let own = "import socket; l = socket.create_server(('127.0.0.1', 0)); c = socket.create_connection(l.getsockname()); \
               s, _ = l.accept(); s.send(b'own'); print(c.recv(3).decode())";
    assert_eq!(
        allowed(&python(&argv, &s, own, &[]), "the box's own loopback"),
        "own\n"
    );

    // Twin: outside the box the port answers.
    assert_eq!(
        allowed(&connect(&[], &s, &port), "the port outside the box"),
        "pong\n"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

/// Permanent loopback isolation canary: a bwrap-confined subprocess with network namespace isolation
/// (`--unshare-net`) cannot reach a host loopback TCP listener bound on `127.0.0.1`, even when sending
/// a spoofed `Host: localhost` HTTP request. Harmless twin: when network is not isolated, the same
/// loopback probe reaches the host listener and receives its response.
#[test]
fn loopback_control_api_canary_blocks_host_listener_under_unshare_net_and_allows_without_isolation()
{
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let (port, accepted) = listen::tcp();
    let argv = prepare(request(&s, json!({ "networkMode": "none" })));

    let probe = "import socket, sys; \
                 c = socket.create_connection(('127.0.0.1', int(sys.argv[1])), timeout=3); \
                 c.sendall(b'POST /control HTTP/1.1\\r\\nHost: localhost\\r\\nContent-Length: 0\\r\\n\\r\\n'); \
                 print(c.recv(64).decode(), end='')";

    refused(
        &python(&argv, &s, probe, &[&port]),
        "sandboxed subprocess attempting to reach host 127.0.0.1 control listener",
        "ConnectionRefusedError",
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "host loopback listener must accept zero connections from --unshare-net sandbox"
    );

    // Harmless twin: without network namespace isolation, the same probe reaches the host loopback listener.
    assert_eq!(
        allowed(
            &python(&[], &s, probe, &[&port]),
            "loopback probe without network isolation"
        ),
        "pong\n"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

#[test]
fn network_proxied_reaches_the_proxy_port_and_no_other() {
    if !runs("proxied") {
        return;
    }
    let s = Scratch::new();
    let (proxy, proxy_accepted) = listen::tcp();
    let (other, other_accepted) = listen::tcp();
    let env = json!({ "HOME": s.home(), "HTTP_PROXY": format!("http://127.0.0.1:{proxy}") });
    let argv = prepare(request(&s, json!({ "networkMode": "proxied", "env": env })));
    assert_eq!(
        allowed(&connect(&argv, &s, &proxy), "the proxy's port"),
        "pong\n"
    );
    assert_eq!(
        proxy_accepted.load(Ordering::SeqCst),
        1,
        "the proxy accepted"
    );
    refused(
        &connect(&argv, &s, &other),
        "another host loopback port",
        "Connection refused",
    );
    assert_eq!(other_accepted.load(Ordering::SeqCst), 0);

    // Twin: outside the box the other port answers.
    assert_eq!(
        allowed(&connect(&[], &s, &other), "the other port outside the box"),
        "pong\n"
    );
}

#[test]
fn network_full_reaches_a_host_loopback_port_only_when_allow_ports_names_it() {
    if !runs("full") {
        return;
    }
    let s = Scratch::new();
    let (named, named_accepted) = listen::tcp();
    let (other, other_accepted) = listen::tcp();
    let ports = [named.parse::<u16>().expect("a port")];
    let argv = prepare(request(
        &s,
        json!({ "networkMode": "full", "allowPorts": ports }),
    ));
    assert_eq!(
        allowed(&connect(&argv, &s, &named), "a named host port"),
        "pong\n"
    );
    assert_eq!(named_accepted.load(Ordering::SeqCst), 1);
    refused(
        &connect(&argv, &s, &other),
        "an unnamed host loopback port",
        "Connection refused",
    );
    assert_eq!(
        other_accepted.load(Ordering::SeqCst),
        0,
        "no unnamed port was reached"
    );
    refused(
        &run(&argv, &s, &["/bin/cat", &s.path("h/p/.env")]),
        "a .env under full",
        "Permission denied",
    );

    // Twin: without the name the first port is refused too, and outside the box both answer.
    let unnamed = prepare(request(&s, json!({ "networkMode": "full" })));
    refused(
        &connect(&unnamed, &s, &named),
        "the port once unnamed",
        "Connection refused",
    );
    assert_eq!(
        allowed(&connect(&[], &s, &other), "the other port outside the box"),
        "pong\n"
    );
}

#[test]
fn network_full_refuses_this_machines_other_addresses() {
    if !runs("full") {
        return;
    }
    let Some(address) = another_address() else {
        eprintln!("skipped: this host has no second non-loopback IPv4 address to try");
        return;
    };
    let s = Scratch::new();
    let (port, accepted) = listen::tcp_on(&address);
    // `allowPorts` names no port here: even the port this host listens on doesn't let the box reach its address.
    let argv = prepare(request(&s, json!({ "networkMode": "full" })));
    refused(
        &connect_to(&argv, &s, &address, &port),
        "a host address pasta's tap doesn't carry",
        "Connection refused",
    );
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        0,
        "nothing reached this machine's other address"
    );

    // Twin: outside the box the same address and port answer.
    assert_eq!(
        allowed(
            &connect_to(&[], &s, &address, &port),
            "the other address outside the box"
        ),
        "pong\n"
    );
    assert_eq!(accepted.load(Ordering::SeqCst), 1);
}

// ── 6. Another spawn's folder ───────────────────────────────────────────────

#[test]
fn a_root_that_holds_the_spawn_parent_cannot_write_another_spawns_folder() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let parent = spawn_parent().expect("the spawn parent");
    let argv = prepare(request(
        &s,
        json!({ "writableRoots": [s.backend(), parent.clone()] }),
    ));
    let probe = format!("{parent}/probe");
    refused(
        &sh(&argv, &s, r#"echo x > "$1""#, &[&probe]),
        "a write in the spawn parent, granted as a root",
        "Read-only file system",
    );
    assert!(
        std::fs::read_to_string(&probe).is_err(),
        "the write left nothing behind"
    );

    // Twin: a write in the backend, the policy's other root, still lands.
    let inside = s.path("h/p/src/parent-twin.txt");
    assert_eq!(
        allowed(
            &sh(&argv, &s, r#"echo in > "$1" && cat "$1""#, &[&inside]),
            "a write in the backend"
        ),
        "in\n"
    );
}

// ── 7. Out-of-band status pipes & Landlock ABI telemetry ────────────────────

#[test]
fn spoofed_bwrap_stderr_and_exit_one_are_not_misclassified_as_sandbox_failure() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    // A child command printing spoofed `bwrap: ...` text on stderr and exiting 1 (like `rg` with no matches)
    // must keep exit code 1 and never be turned into sandbox FAILED (126).
    let out = sh(
        &argv,
        &s,
        r#"echo "bwrap: setting up uid map: Permission denied" >&2; exit 1"#,
        &[],
    );
    assert_eq!(out.status.code(), Some(1), "{}", shown(&out));
    assert_ne!(out.status.code(), Some(FAILED), "{}", shown(&out));
}

#[test]
#[allow(unsafe_code)]
fn inner_status_pipe_closes_on_exec_with_zero_bytes_and_reports_json_on_failure() {
    use std::io::Read;
    use std::os::fd::{FromRawFd, OwnedFd};
    use std::os::unix::process::CommandExt;

    use toshi_sandbox::linux::{HelperStatus, parse_helper_status};

    if !runs("none") {
        return;
    }
    let report = report();
    assert!(
        report["landlock_effective_abi"]
            .as_f64()
            .is_some_and(|abi| abi >= 6.0),
        "probe reports negotiated ABI: {report}"
    );
    assert_eq!(report["landlock_scoped"], true, "{report}");

    // Failure case: invoking `inner --status-fd <wfd>` with a missing plan file writes structured JSON.
    let mut fds = [-1 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let (rfd, wfd) = (fds[0], fds[1]);
    let mut read_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(rfd) });
    let write_fd_guard = unsafe { OwnedFd::from_raw_fd(wfd) };

    let mut cmd = Command::new(BIN);
    cmd.args([
        HELPER,
        "inner",
        "--status-fd",
        &wfd.to_string(),
        "/nonexistent/inner-plan.json",
        "--",
        "/bin/true",
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(wfd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(wfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("inner helper starts");
    drop(write_fd_guard);
    let mut buf = Vec::new();
    read_file.read_to_end(&mut buf).expect("read status pipe");
    let status = child.wait().expect("inner helper exits");
    assert_eq!(status.code(), Some(FAILED));
    let helper_err = parse_helper_status(&buf).expect_err("non-empty JSON error on status pipe");
    assert_eq!(
        helper_err,
        HelperStatus {
            phase: "inner_plan".to_string(),
            errno: None,
            abi: None,
            detail: helper_err.detail.clone(),
        }
    );
    assert!(!helper_err.detail.is_empty());

    // Success case: valid inner plan + `/bin/true` closes the O_CLOEXEC status pipe with 0-byte EOF,
    // and the child process never receives the descriptor.
    let s = Scratch::new();
    let plan_path = s.path("h/p/valid-inner.json");
    std::fs::write(&plan_path, r#"{"reads":null,"bridge":null}"#).expect("write inner plan");
    let mut fds = [-1 as libc::c_int; 2];
    assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
    let (rfd, wfd) = (fds[0], fds[1]);
    let mut read_file = std::fs::File::from(unsafe { OwnedFd::from_raw_fd(rfd) });
    let write_fd_guard = unsafe { OwnedFd::from_raw_fd(wfd) };

    let mut cmd = Command::new(BIN);
    cmd.args([
        HELPER,
        "inner",
        "--status-fd",
        &wfd.to_string(),
        &plan_path,
        "--",
        "/bin/sh",
        "-c",
        &format!("test ! -e /proc/self/fd/{wfd}"),
    ])
    .stdin(Stdio::null())
    .stdout(Stdio::null())
    .stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(move || {
            let flags = libc::fcntl(wfd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(wfd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().expect("inner helper starts");
    drop(write_fd_guard);
    let mut buf = Vec::new();
    read_file.read_to_end(&mut buf).expect("read status pipe");
    let status = child.wait().expect("child exits");
    assert!(status.success(), "child must not inherit status fd {wfd}");
    assert!(buf.is_empty(), "0-byte EOF proves exec success: {buf:?}");
    assert_eq!(parse_helper_status(&buf), Ok(()));
}

// ── A non-git backend ───────────────────────────────────────────────────────

/// A backend with no `.git`, under the `**/.git` deny the policy engine resolves to `<backend>/.git`: no spawn makes
/// a `.git` on the host, which git resolution there would read as a broken checkout, and the next spawn runs.
#[test]
fn a_non_git_backend_gets_no_dot_git_during_or_after_a_spawn() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    std::fs::remove_dir_all(s.dir.join("h/p/.git")).expect("the backend is no checkout");
    let dot_git = s.path("h/p/.git");
    let argv = prepare(request(
        &s,
        json!({ "writeDenies": [
            "**/vendor",
            "**/.git",
            dot_git,
            "**/.git/hooks/**",
            format!("{dot_git}/hooks/**"),
            "**/.git/config",
            format!("{dot_git}/config"),
        ] }),
    ));
    let inside = sh(
        &argv,
        &s,
        "if [ -e .git ] || [ -L .git ]; then echo present; else echo absent; fi; echo made > made",
        &[],
    );
    assert_eq!(
        allowed(&inside, "a command in a non-git backend"),
        "absent\n",
        "no .git while the box runs"
    );
    let after = std::fs::symlink_metadata(&dot_git).expect_err("no .git after the box exits");
    assert_eq!(after.kind(), std::io::ErrorKind::NotFound);
    let next = run(&argv, &s, &["/bin/cat", "made"]);
    assert_eq!(allowed(&next, "the next command"), "made\n");
    assert!(
        std::fs::symlink_metadata(&dot_git).is_err(),
        "nor after the next"
    );
}

// ── Temp folder, cache root and bash startup ────────────────────────────────

/// The kernel's policy carries a session TMPDIR and a cache root: a command writes into both, the shared `/tmp` stays
/// read-only, and `/bin/bash -c` with no ssh client variables reads no `~/.bashrc`, so it prints no refusal of it.
#[test]
fn tmpdir_and_cache_root_are_writable_while_tmp_stays_read_only() {
    if !runs("none") {
        return;
    }
    if !std::path::Path::new("/bin/bash").exists() {
        eprintln!("skipped: this host has no /bin/bash");
        return;
    }
    let s = Scratch::new();
    let (tmpdir, cache) = (s.path("t"), s.path("c"));
    for folder in [&tmpdir, &cache] {
        std::fs::create_dir_all(folder).expect("the folder is made");
    }
    let argv = prepare(request(
        &s,
        json!({
            "writableRoots": [s.backend(), tmpdir],
            "cacheRoot": cache,
            "env": { "HOME": s.home(), "TMPDIR": tmpdir },
        }),
    ));
    // As `run` does, with the policy's TMPDIR the kernel gives the command too: no ssh variable is set.
    let bash = |script: &str, args: &[&str]| {
        let tail = ["/bin/bash", "-c", script, "bash"];
        let mut command = argv.iter().map(String::as_str).chain(tail);
        let program = command.next().expect("a program");
        Command::new(program)
            .args(command.chain(args.iter().copied()))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", s.home())
            .env("TMPDIR", &tmpdir)
            .current_dir(s.backend())
            .stdin(Stdio::null())
            .output()
            .expect("the command starts")
    };
    let wrote = bash(
        r#"echo t > "$TMPDIR/probe" && echo c > "$1/probe" && echo ok"#,
        &[&cache],
    );
    assert_eq!(
        allowed(&wrote, "writes to TMPDIR and the cache root"),
        "ok\n"
    );
    assert_eq!(s.read("t/probe").as_deref(), Some("t\n"));
    assert_eq!(s.read("c/probe").as_deref(), Some("c\n"));
    assert!(
        String::from_utf8_lossy(&wrote.stderr).is_empty(),
        "bash -c prints nothing on stderr: {}",
        shown(&wrote)
    );

    refused(
        &bash(r#"echo x > "$1""#, &["/tmp/toshi-e2-ro-probe"]),
        "a write to the shared /tmp",
        "Read-only file system",
    );

    let echoed = bash("echo ok", &[]);
    assert_eq!(allowed(&echoed, "bash -c"), "ok\n");
    let stderr = String::from_utf8_lossy(&echoed.stderr);
    assert!(
        !stderr.contains(".bashrc") && !stderr.contains("Permission denied"),
        "bash -c reads no ~/.bashrc: {}",
        shown(&echoed)
    );
}

#[test]
fn cache_root_allows_package_unpack_while_keeping_hooks_and_backend_frozen() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let cache = s.path("c");
    std::fs::create_dir_all(&cache).expect("cache root");
    let argv = prepare(request(
        &s,
        json!({
            "writableRoots": [s.backend(), cache],
            "cacheRoot": cache,
            "writeDenies": ["**/.vscode/**", "**/AGENTS.md", "**/.git/hooks/**"],
            "env": { "HOME": s.home() },
        }),
    ));
    let sh = |script: &str, args: &[&str]| {
        let tail = ["/bin/sh", "-c", script, "sh"];
        let mut command = argv.iter().map(String::as_str).chain(tail);
        let program = command.next().expect("a program");
        Command::new(program)
            .args(command.chain(args.iter().copied()))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", s.home())
            .current_dir(s.backend())
            .stdin(Stdio::null())
            .output()
            .expect("the command starts")
    };
    let unpacked = sh(
        r#"mkdir -p "$1/cargo/registry/src/bit-vec-0.9.1/.vscode" && echo ok > "$1/cargo/registry/src/bit-vec-0.9.1/.vscode/settings.json" && echo md > "$1/cargo/registry/src/bit-vec-0.9.1/AGENTS.md" && echo ok"#,
        &[&cache],
    );
    assert_eq!(
        allowed(
            &unpacked,
            "unpacking .vscode and AGENTS.md inside cache_root"
        ),
        "ok\n"
    );
    assert_eq!(
        s.read("c/cargo/registry/src/bit-vec-0.9.1/.vscode/settings.json")
            .as_deref(),
        Some("ok\n")
    );
    assert_eq!(
        s.read("c/cargo/registry/src/bit-vec-0.9.1/AGENTS.md")
            .as_deref(),
        Some("md\n")
    );

    // The mount walk must cover even missing hooks in a repository present at spawn.
    s.dir.mkdir("c/foo/.git");
    refused(
        &sh(
            r#"mkdir -p "$1/foo/.git/hooks" && echo bad > "$1/foo/.git/hooks/pre-commit""#,
            &[&cache],
        ),
        "creating .git/hooks inside cache_root",
        "Read-only file system",
    );
    refused(
        &sh(
            r#"mkdir -p "$1/.vscode" && echo bad > "$1/.vscode/settings.json""#,
            &[&s.backend()],
        ),
        "creating .vscode inside backend_root",
        "Read-only file system",
    );
    // Missing files are masked by a device bind rather than a read-only directory.
    refused(
        &sh(r#"echo bad > "$1/AGENTS.md""#, &[&s.backend()]),
        "creating AGENTS.md inside backend_root",
        "Permission denied",
    );
    assert!(!s.dir.join("h/p/AGENTS.md").exists());
}

// ── Many mounts and the walk's budget ───────────────────────────────────────

#[test]
fn hundreds_of_hidden_files_reach_bwrap_through_its_args_fd_and_each_stays_hidden() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let mut envs = Vec::new();
    for at in 0..250 {
        s.dir.mkdir(format!("h/p/d{at}"));
        s.write(&format!("h/p/d{at}/.env"), "many secret\n");
        envs.push(s.path(&format!("h/p/d{at}/.env")));
    }
    let argv = prepare(request(&s, json!({})));
    let args: Vec<&str> = envs.iter().map(String::as_str).collect();
    let script = r#"for f in "$@"; do /bin/cat "$f" 2>/dev/null | /bin/grep -q secret && echo "read $f"; done; /bin/ls -l /proc/$$/fd; echo done"#;
    let shown_out = allowed(
        &sh(&argv, &s, script, &args),
        "a command under 250 hidden files",
    );
    assert!(shown_out.ends_with("done\n"), "{shown_out}");
    assert!(
        !shown_out.contains("read "),
        "each hidden file reads as empty: {shown_out}"
    );
    assert!(
        shown_out.contains(" 1 -> "),
        "the command lists its own fds: {shown_out}"
    );
    assert!(
        !shown_out.contains("toshi-bwrap-args"),
        "bwrap closes its args fd before the command runs: {shown_out}"
    );

    // Twin: outside the box every one of them reads.
    let outside = allowed(
        &sh(&[], &s, script, &args),
        "the same reads outside the box",
    );
    assert_eq!(outside.matches("read ").count(), 250, "{outside}");
}

#[test]
fn a_walk_past_its_budget_stops_the_spawn_before_the_command_runs() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    let ran = s.path("h/p/ran");
    let out = Command::new(&argv[0])
        .args(&argv[1..])
        .args(["/bin/sh", "-c", r#"echo ran > "$1""#, "sh", &ran])
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", s.home())
        .env("TOSHI_SANDBOX_MAX_WALK_ENTRIES", "1")
        .current_dir(s.backend())
        .stdin(Stdio::null())
        .output()
        .expect("the helper starts");
    assert_eq!(out.status.code(), Some(FAILED), "{}", shown(&out));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(&format!(
            "sandbox mount walk of {} exceeded 1 entries",
            s.backend()
        )) && stderr.contains("start the session inside a project directory"),
        "{}",
        shown(&out)
    );
    assert!(s.read("h/p/ran").is_none(), "nothing ran");

    // Twin: the same prefix within the default budget runs the command.
    allowed(
        &sh(&argv, &s, r#"echo ran > "$1""#, &[&ran]),
        "a spawn within its budget",
    );
    assert_eq!(s.read("h/p/ran").as_deref(), Some("ran\n"));
}

/// Ordinary work in the box: a shell pipeline, python's file calls from eight
/// threads at once, a descriptor's close-on-exec flag either way, and the command's umask.
#[test]
fn shells_python_threads_descriptors_and_umask_work_in_the_box() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/usr/bin/bash", "-c", "echo hello | cat"]),
            "a bash pipeline"
        ),
        "hello\n"
    );
    assert_eq!(
        allowed(
            &sh(&argv, &s, "echo hello | tr a-z A-Z | cat", &[]),
            "an sh pipeline"
        ),
        "HELLO\n"
    );
    assert_eq!(
        allowed(
            &sh(
                &argv,
                &s,
                r#"echo kept > src/fd && exec 3< src/fd && /bin/cat /dev/fd/3"#,
                &[]
            ),
            "a descriptor without close-on-exec, inherited"
        ),
        "kept\n"
    );
    assert_eq!(
        allowed(
            &sh(
                &argv,
                &s,
                "umask 077 && : > src/um && stat -c %a src/um && umask 022 && mkdir src/ud && stat -c %a src/ud",
                &[]
            ),
            "the command's umask"
        ),
        "600\n755\n"
    );
    if !std::path::Path::new("/usr/bin/python3").exists() {
        eprintln!("skipped: there is no python3");
        return;
    }
    let code = r#"
import os, sys, threading
d = sys.argv[1]
os.makedirs(os.path.join(d, "a/b/c"))
os.rename(os.path.join(d, "a/b"), os.path.join(d, "a/x"))
errors = []
def work(i):
    try:
        for n in range(25):
            p = os.path.join(d, "a/x/c", f"f{i}")
            with open(p, "w") as f:
                f.write(f"{i}:{n}")
            with open(p) as f:
                assert f.read() == f"{i}:{n}"
    except Exception as e:
        errors.append(repr(e))
threads = [threading.Thread(target=work, args=(i,)) for i in range(8)]
for t in threads: t.start()
for t in threads: t.join()
fd = os.open(os.path.join(d, "a/x/c/f0"), os.O_RDONLY | os.O_CLOEXEC)
print("cloexec", not os.get_inheritable(fd))
raw = os.open(os.path.join(d, "a/x/c/f1"), os.O_RDONLY)
os.set_inheritable(raw, True)
print("inheritable", os.get_inheritable(raw))
print("errors", errors)
print("files", len(os.listdir(os.path.join(d, "a/x/c"))))
"#;
    let work = s.path("h/p/src");
    assert_eq!(
        allowed(
            &python(&argv, &s, code, &[&work]),
            "python's file calls from eight threads"
        ),
        "cloexec True\ninheritable True\nerrors []\nfiles 8\n"
    );
    assert_eq!(s.read("h/p/src/a/x/c/f7").as_deref(), Some("7:24"));
}

/// `chmod` on a frozen hook in a nested `.git` is refused as a write to it is, and leaves its mode on the host as it
/// was; on an ordinary file it is made.
#[test]
fn chmod_on_a_frozen_hook_is_refused_and_on_an_ordinary_file_is_made() {
    use std::os::unix::fs::PermissionsExt;
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.dir.mkdir("h/p/sub/.git/hooks");
    s.write("h/p/sub/.git/hooks/pre-commit", "true\n");
    s.write("h/p/normal.sh", "true\n");
    let mode = |relative: &str| {
        std::fs::metadata(s.dir.join(relative))
            .expect("the file is there")
            .permissions()
            .mode()
            & 0o7777
    };
    let before = mode("h/p/sub/.git/hooks/pre-commit");
    let argv = prepare(request(&s, json!({})));
    for script in [
        "chmod +x sub/.git/hooks/pre-commit",
        "chmod 777 sub/.git/hooks/pre-commit",
    ] {
        refused(
            &sh(&argv, &s, script, &[]),
            "chmod on a frozen hook",
            "Read-only file system",
        );
    }
    let fchmod = "import os, sys; os.fchmod(os.open(sys.argv[1], os.O_RDONLY), 0o755)";
    if std::path::Path::new("/usr/bin/python3").exists() {
        let hook = "sub/.git/hooks/pre-commit";
        let out = python(&argv, &s, fchmod, &[hook]);
        refused(&out, "fchmod on a frozen hook", "Read-only file system");
    }
    assert_eq!(mode("h/p/sub/.git/hooks/pre-commit"), before);

    // Twin: an ordinary file's mode is set.
    allowed(
        &sh(&argv, &s, "chmod 755 normal.sh", &[]),
        "chmod 755 normal.sh",
    );
    assert_eq!(mode("h/p/normal.sh"), 0o755);
    if std::path::Path::new("/usr/bin/python3").exists() {
        allowed(
            &python(&argv, &s, fchmod, &["normal.sh"]),
            "fchmod on normal.sh",
        );
        assert_eq!(mode("h/p/normal.sh"), 0o755);
    }
}

/// A blocked FIFO open must not delay teardown when the command ends or is killed.
#[test]
#[allow(unsafe_code)]
fn a_box_left_waiting_to_open_a_fifo_ends_at_once() {
    use std::time::{Duration, Instant};
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));
    for (script, fifo, kill) in [
        ("mkfifo p && { cat p & } && sleep 0.3", "h/p/p", false),
        ("mkfifo q && cat q", "h/p/q", true),
    ] {
        let mut child = boxed(&argv, &s, &["/bin/sh", "-c", script])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("the command starts");
        let started = Instant::now();
        if kill {
            while std::fs::symlink_metadata(s.dir.join(fifo)).is_err()
                && started.elapsed() < Duration::from_secs(10)
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            // `cat` is past `mkfifo` and waits in its open.
            std::thread::sleep(Duration::from_millis(300));
            assert_eq!(
                child.try_wait().expect("the box is there"),
                None,
                "cat waits"
            );
            let pid = libc::pid_t::try_from(child.id()).expect("a pid");
            // SAFETY: kill signals the box this case started.
            assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        }
        let from = Instant::now();
        let ended = loop {
            if let Some(status) = child.try_wait().expect("the box is there") {
                break Some(status);
            }
            if from.elapsed() > Duration::from_secs(10) {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let took = from.elapsed();
        assert!(ended.is_some(), "{script}: the box never ended");
        assert!(
            took < Duration::from_secs(2),
            "{script}: the box took {took:?} to end"
        );
    }

    // Twin: a rename while a FIFO's open waits runs, and the FIFO's other end then opens it.
    assert_eq!(
        allowed(
            &sh(
                &argv,
                &s,
                "mkfifo r && : > a && { cat r & } && sleep 0.2 && mv a b && echo ok > r && wait",
                &[]
            ),
            "a rename while a FIFO's open waits"
        ),
        "ok\n"
    );
}

/// Live proof: when the primary backend is outside `$TOSHI_AGENT_HOME` and a tool-created
/// worktree at `<agent_home>/worktree/<proj>/<name>` is attached as an extra writable root:
/// (a) the sandboxed command can write a file in the worktree extra root,
/// (b) it CANNOT read `<agent_home>/auth/secret` or `<agent_home>/worktree/.trees/wt.json`, and
/// (c) it CANNOT overwrite `<worktree>/.git`!
#[test]
fn extra_root_managed_worktree_is_writable_while_agent_home_siblings_and_dot_git_stay_protected() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let wt = s.path("a/worktree/abc123/feat");
    let wt_git = format!("{wt}/.git");
    for (file, text) in [
        ("a/auth/secret", "super-secret-token\n"),
        ("a/worktree/.trees/wt.json", "{\"root\":\"x\"}\n"),
        ("a/worktree/abc123/feat/app.txt", "before\n"),
        (
            "a/worktree/abc123/feat/.git",
            "gitdir: /nonexistent/repo/.git/worktrees/feat\n",
        ),
    ] {
        s.write(file, text);
    }

    for strict in [false, true] {
        let mut policy = json!({
            "writableRoots": [
                s.backend(),
                wt,
                s.path("a/auth"),
                s.path("a/worktree/.trees")
            ],
            "strictReads": strict
        });
        if strict {
            policy["readAllows"] = json!([s.backend(), wt]);
        }
        let argv = prepare(request(&s, policy));

        // (a) Sandboxed command can write and read inside the attached worktree extra root.
        let edit = r#"echo after > "$1/written.txt" && cat "$1/app.txt" "$1/written.txt""#;
        assert_eq!(
            allowed(
                &sh(&argv, &s, edit, &[&wt]),
                &format!("write in extra worktree, strict {strict}")
            ),
            "before\nafter\n"
        );

        // (b) Cannot read `<agent_home>/auth/secret` or `<agent_home>/worktree/.trees/wt.json`.
        for secret in ["a/auth/secret", "a/worktree/.trees/wt.json"] {
            refused(
                &run(&argv, &s, &["/bin/cat", &s.path(secret)]),
                &format!("reading {secret}, strict {strict}"),
                "No such file or directory",
            );
        }

        // (c) Cannot overwrite `<worktree>/.git` (regular-file gitdir pointer is frozen).
        refused(
            &sh(&argv, &s, r#"echo "gitdir: /evil" > "$1""#, &[&wt_git]),
            &format!("overwriting <worktree>/.git, strict {strict}"),
            "Read-only file system",
        );
    }

    // Host verification: worktree write landed, secrets & `.git` pointer untouched.
    assert_eq!(
        s.read("a/worktree/abc123/feat/written.txt").as_deref(),
        Some("after\n")
    );
    assert_eq!(
        s.read("a/worktree/abc123/feat/.git").as_deref(),
        Some("gitdir: /nonexistent/repo/.git/worktrees/feat\n")
    );
    assert_eq!(
        s.read("a/auth/secret").as_deref(),
        Some("super-secret-token\n")
    );
    assert_eq!(
        s.read("a/worktree/.trees/wt.json").as_deref(),
        Some("{\"root\":\"x\"}\n")
    );
}

/// Live proof with the REAL bundled `deny-lists.json` and DEFAULT `$HOME/.local/share/toshi/agent`
/// agent home: ordinary files inside an attached managed worktree are readable & writable under
/// live `bwrap`, while `auth/secret`, `.trees/wt.json`, and `<worktree>/.git` stay
/// protected, and an explicit operator deny prepended before the bundled anchors disables the carve-out.
#[test]
fn bundled_default_home_policy_allows_attached_worktree_while_operator_deny_closes_it() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let default_home = s.path("h/.local/share/toshi/agent");
    let wt = format!("{default_home}/worktree/abc123/feat");
    let wt_git = format!("{wt}/.git");
    for (file, text) in [
        (
            "h/.local/share/toshi/agent/auth/secret",
            "default-home-secret\n",
        ),
        (
            "h/.local/share/toshi/agent/worktree/.trees/wt.json",
            "{\"root\":\"x\"}\n",
        ),
        (
            "h/.local/share/toshi/agent/worktree/abc123/feat/README.md",
            "hello\n",
        ),
        (
            "h/.local/share/toshi/agent/worktree/abc123/feat/.git",
            "gitdir: /nonexistent/repo/.git/worktrees/feat\n",
        ),
        (
            "h/.local/share/toshi/agent/worktree/abc123/feat/.env",
            "wt-env-secret\n",
        ),
    ] {
        s.write(file, text);
    }

    let raw: Value = serde_json::from_str(toshi_sandbox::DEFAULT_DENY_LISTS)
        .expect("bundled deny-lists.json parses");
    let expand_list = |key: &str| -> Vec<String> {
        let groups = raw["path_groups"].as_object().expect("path_groups");
        let mut out = Vec::new();
        for item in raw[key].as_array().expect("list") {
            let s = item.as_str().expect("string");
            if let Some(group) = s.strip_prefix('@') {
                for entry in groups[group].as_array().expect("group") {
                    out.push(entry.as_str().expect("entry").to_owned());
                }
            } else {
                out.push(s.to_owned());
            }
        }
        out
    };
    let read_denies = expand_list("credential_paths");
    let write_denies = expand_list("protected_paths");
    let read_exceptions = expand_list("credential_path_exceptions");
    let argv = prepare(merged(
        request(
            &s,
            json!({
                "writableRoots": [s.backend(), wt],
                "readDenies": read_denies,
                "writeDenies": write_denies,
                "readExceptions": read_exceptions,
            }),
        ),
        json!({ "agentHome": default_home }),
    ));

    let rw = r#"echo ok > "$1/out.txt" && cat "$1/README.md" "$1/out.txt""#;
    assert_eq!(
        allowed(
            &sh(&argv, &s, rw, &[&wt]),
            "ordinary read+write in default-home worktree"
        ),
        "hello\nok\n"
    );
    for secret in [
        "h/.local/share/toshi/agent/auth/secret",
        "h/.local/share/toshi/agent/worktree/.trees/wt.json",
    ] {
        refused(
            &run(&argv, &s, &["/bin/cat", &s.path(secret)]),
            secret,
            "No such file or directory",
        );
    }
    refused(
        &run(&argv, &s, &["/bin/cat", &format!("{wt}/.env")]),
        "worktree .env under bundled default-home policy",
        "Permission denied",
    );
    refused(
        &sh(&argv, &s, r#"echo "gitdir: /evil" > "$1""#, &[&wt_git]),
        "worktree .git under bundled default-home policy",
        "Read-only file system",
    );

    // Explicit operator deny preserved as exact-folder form (in any position — even after all
    // bundled entries) MUST disable the carve-out!
    let mut op_reads = read_denies.clone();
    op_reads.push("~/.local/share/toshi/agent".to_owned());
    let op_argv = prepare(merged(
        request(
            &s,
            json!({
                "writableRoots": [s.backend(), wt],
                "readDenies": op_reads,
                "writeDenies": write_denies,
                "readExceptions": read_exceptions,
            }),
        ),
        json!({ "agentHome": default_home }),
    ));
    refused(
        &run(&op_argv, &s, &["/bin/cat", &format!("{wt}/README.md")]),
        "explicit operator deny must hide worktree",
        "Permission denied",
    );

    // Custom (non-default) TOSHI_AGENT_HOME with an explicit `<custom>/**` deny MUST also stay denied!
    let custom_wt = s.path("a/worktree/abc123/feat");
    s.write("a/worktree/abc123/feat/README.md", "custom\n");
    let mut custom_reads = read_denies;
    custom_reads.push(format!("{}/**", s.path("a")));
    let custom_argv = prepare(request(
        &s,
        json!({
            "writableRoots": [s.backend(), custom_wt],
            "readDenies": custom_reads,
            "writeDenies": write_denies,
            "readExceptions": read_exceptions,
        }),
    ));
    refused(
        &run(
            &custom_argv,
            &s,
            &["/bin/cat", &format!("{custom_wt}/README.md")],
        ),
        "explicit glob deny on custom agent home must hide worktree",
        "Permission denied",
    );
}

#[test]
fn bind_fd_mounts_workspace_rw_and_frozen_ro_without_leaking_host_fds() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({})));

    let out = run(
        &argv,
        &s,
        &[
            "/bin/sh",
            "-c",
            r#"echo ok > "$1/bind_fd_ok.txt" && ls /proc/self/fd | wc -l"#,
            "sh",
            &s.backend(),
        ],
    );
    let fd_count: usize = allowed(&out, "writable root under --bind-fd")
        .trim()
        .parse()
        .expect("numeric fd count");
    // Only stdin/stdout/stderr plus `ls`'s own dir fd (at most 5 if sh keeps one open): no host bind FDs leak.
    assert!(
        fd_count <= 5,
        "unexpected inherited fds in sandbox: count={fd_count}"
    );
    assert_eq!(s.read("h/p/bind_fd_ok.txt").as_deref(), Some("ok\n"));

    refused(
        &run(
            &argv,
            &s,
            &[
                "/bin/sh",
                "-c",
                r#"echo bad > "$1/lock""#,
                "sh",
                &s.path("h/p/vendor"),
            ],
        ),
        "frozen vendor under --ro-bind-fd",
        "Read-only file system",
    );
    refused(
        &run(
            &argv,
            &s,
            &[
                "/bin/sh",
                "-c",
                r#"echo bad > "$1/pre-commit""#,
                "sh",
                &s.path("h/p/.git/hooks"),
            ],
        ),
        "frozen .git/hooks under --ro-bind-fd",
        "Read-only file system",
    );
}

#[test]
#[allow(unsafe_code)]
fn inner_closes_leaked_inherited_fds_before_exec() {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    if !runs("none") {
        return;
    }
    let dir = ScratchDir::canonical("tsbl-inner-fd");
    dir.write("plan.json", r#"{"reads":["/"]}"#);
    dir.write("leaked.txt", "host-secret\n");
    let leaked = std::fs::File::open(dir.join("leaked.txt")).expect("open leaked fd");
    let leaked_fd = leaked.as_raw_fd();
    assert!(leaked_fd >= 3);

    let plan_path = dir.join("plan.json");
    let script = format!("test ! -e /proc/self/fd/{leaked_fd} && ls /proc/self/fd | wc -l");
    let mut cmd = Command::new(BIN);
    cmd.args([
        HELPER,
        "inner",
        plan_path.to_str().expect("utf8"),
        "--",
        "/bin/sh",
        "-c",
        &script,
    ])
    .stdin(Stdio::null());
    // Clear FD_CLOEXEC on `leaked_fd` in the child to simulate `bwrap < 0.12.0` leaking FDs into `inner`.
    // SAFETY: async-signal-safe `fcntl(F_SETFD, 0)` on a live inherited descriptor.
    unsafe {
        cmd.pre_exec(move || {
            let rc = libc::fcntl(leaked_fd, libc::F_SETFD, 0);
            if rc == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let out = cmd.output().expect("inner helper starts");
    drop(leaked);
    let fd_count: usize = allowed(&out, "inner sweeps leaked inherited fds")
        .trim()
        .parse()
        .expect("numeric fd count");
    assert!(fd_count <= 5, "leaked fd remained open: count={fd_count}");
}

/// CVE-2026-39861 posture: symlinks inside the writable workspace pointing outside the workspace
/// cannot be escaped or written through via bind mounts.
#[test]
fn symlink_inside_workspace_pointing_outside_cannot_escape_or_write() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.link(&s.path("o/target"), "h/p/escape_file");
    s.link(&s.path("o"), "h/p/escape_dir");
    let argv = prepare(request(&s, json!({})));

    // Twin: normal writes inside the workspace succeed.
    allowed(
        &sh(
            &argv,
            &s,
            r#"echo inside > "$1/inside.txt""#,
            &[&s.backend()],
        ),
        "normal write inside workspace",
    );
    assert_eq!(s.read("h/p/inside.txt").as_deref(), Some("inside\n"));

    // Writing through a file symlink pointing outside workspace must be refused.
    refused(
        &sh(
            &argv,
            &s,
            r#"echo pwned > "$1/escape_file""#,
            &[&s.backend()],
        ),
        "write through symlink to outside file",
        "Read-only file system",
    );
    assert_eq!(s.read("o/target").as_deref(), Some("outside\n"));

    // Creating a file through a directory symlink pointing outside workspace must be refused.
    refused(
        &sh(
            &argv,
            &s,
            r#"echo pwned > "$1/escape_dir/escaped.txt""#,
            &[&s.backend()],
        ),
        "create file through symlink to outside directory",
        "Read-only file system",
    );
    assert_eq!(s.read("o/escaped.txt"), None);
}

/// Existing gitdir pointers and commondir files cannot redirect writes outside the workspace.
#[test]
fn spoofed_git_pointer_and_commondir_pointing_outside_stay_blocked() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.dir.mkdir("o/evil-git/hooks");
    s.dir.mkdir("h/p/nested");
    s.write(
        "h/p/nested/.git",
        &format!("gitdir: {}\n", s.path("o/evil-git")),
    );
    s.write("h/p/.git/commondir", "../../../o/evil-git\n");

    // The walk freezes existing git pointers even without an explicit deny.
    let default_argv = prepare(request(&s, json!({})));
    let nested_out = run(
        &default_argv,
        &s,
        &[
            "/bin/sh",
            "-c",
            r#"echo "gitdir: /tmp/other" > "$1""#,
            "sh",
            &s.path("h/p/nested/.git"),
        ],
    );
    refused(
        &nested_out,
        "spoofed nested .git pointer file stays read-only under default policy",
        "Read-only file system",
    );
    assert_eq!(
        s.read("h/p/nested/.git").as_deref(),
        Some(format!("gitdir: {}\n", s.path("o/evil-git")).as_str())
    );

    // Outside hooks dir targeted by spoofed pointer stays read-only.
    refused(
        &run(
            &default_argv,
            &s,
            &[
                "/bin/sh",
                "-c",
                r#"echo pwned > "$1/pre-commit""#,
                "sh",
                &s.path("o/evil-git/hooks"),
            ],
        ),
        "outside hooks dir targeted by spoofed .git/commondir stays read-only",
        "Read-only file system",
    );
    assert_eq!(s.read("o/evil-git/hooks/pre-commit"), None);

    // The default mount also freezes an existing commondir pointer.
    refused(
        &run(
            &default_argv,
            &s,
            &[
                "/bin/sh",
                "-c",
                r#"echo "../../elsewhere" > "$1""#,
                "sh",
                &s.path("h/p/.git/commondir"),
            ],
        ),
        "spoofed .git/commondir stays read-only under default policy",
        "Read-only file system",
    );
    assert_eq!(
        s.read("h/p/.git/commondir").as_deref(),
        Some("../../../o/evil-git\n")
    );

    // A production write deny also covers the pointer.
    let policy_argv = prepare(request(
        &s,
        json!({
            "writeDenies": ["**/vendor", "**/.git", "**/.git/**/commondir"],
        }),
    ));
    refused(
        &run(
            &policy_argv,
            &s,
            &[
                "/bin/sh",
                "-c",
                r#"echo "../../elsewhere" > "$1""#,
                "sh",
                &s.path("h/p/.git/commondir"),
            ],
        ),
        "spoofed .git/commondir stays read-only under walked --ro-bind-fd",
        "Read-only file system",
    );
    assert_eq!(
        s.read("h/p/.git/commondir").as_deref(),
        Some("../../../o/evil-git\n")
    );
}

// ── The per-call mode, operator denies and session temp folders ─────────────

const DENIED: &str = "Permission denied";
const MISSING: &str = "No such file or directory";
const READ_ONLY: &str = "Read-only file system";

fn write_to(prefix: &[String], s: &Scratch, path: &str) -> Output {
    sh(prefix, s, r#"echo boxed > "$1""#, &[path])
}

fn cat(prefix: &[String], s: &Scratch, path: &str) -> Output {
    run(prefix, s, &["/bin/cat", path])
}

/// One provider serves sessions that alternate: in policy-only mode nothing of the host's is protected but what the
/// policy names, and in host mode every classic protection holds, whichever ran before.
#[test]
fn one_provider_alternates_policy_only_and_host_boxes() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    std::fs::remove_dir(s.path("h/p/.git/hooks")).expect("no hooks yet");
    let provider = bwrap();
    let rules = PolicyRules::bundled().expect("the bundled rules");
    let policy = json!({ "readDenies": ["**/secret"], "writeDenies": ["**/vendor"] });
    s.write("h/p/secret", "secret\n");
    let request: PrepareInput = serde_json::from_value(request(&s, policy)).unwrap();
    let hook = s.path("h/p/.git/hooks/pre-commit");
    let (ssh, token) = (s.path("h/.ssh/id_test"), s.path("a/token"));
    for round in 0..2 {
        let box_in = |mode| {
            provider
                .prepare_with_policy(&request, mode)
                .expect("prepare")
                .argv_prefix
        };
        let open = box_in(PolicyMode::PolicyOnly);
        assert_eq!(allowed(&cat(&open, &s, &ssh), "reading .ssh"), "ssh key\n");
        assert_eq!(
            allowed(&cat(&open, &s, &token), "reading the agent's home"),
            "agent token\n"
        );
        let plant =
            r#"test ! -e .git/hooks && mkdir .git/hooks && echo x > "$1" && rm -r .git/hooks"#;
        allowed(&sh(&open, &s, plant, &[&hook]), "making a hooks folder");
        refused(
            &cat(&open, &s, &s.path("h/p/secret")),
            "a policy deny",
            DENIED,
        );
        refused(
            &write_to(&open, &s, &s.path("h/p/vendor/new")),
            "a policy write deny",
            READ_ONLY,
        );
        refused(
            &write_to(&open, &s, &s.path("o/new")),
            "a write outside the roots",
            READ_ONLY,
        );

        let host = box_in(PolicyMode::Host(rules));
        refused(&cat(&host, &s, &ssh), "reading .ssh in host mode", DENIED);
        refused(&cat(&host, &s, &token), "reading the agent's home", DENIED);
        refused(
            &write_to(&host, &s, &hook),
            "planting an absent hook",
            READ_ONLY,
        );
        refused(
            &cat(&host, &s, &s.path("h/p/secret")),
            "a policy deny",
            DENIED,
        );
        assert!(
            !std::path::Path::new(&s.path("h/p/.git/hooks")).exists(),
            "round {round}: no placeholder stays"
        );
    }
}

/// Direct `Bwrap` callers passing custom `PolicyRules` with empty `SandboxPolicy` lists get full
/// credential, exception, protected, and instruction enforcement in `Host(&rules)` (and legacy
/// `with_rules().prepare()`), alternating cleanly with `PolicyOnly` on the same immutable provider.
#[test]
fn public_api_enforces_custom_rules_without_policy_pre_expansion_alternating_modes() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("h/custom-vault/token", "vault-token\n");
    s.write("h/p/custom.secret.live", "live-secret\n");
    s.write("h/p/custom.secret.example", "example-ok\n");
    s.write("h/p/custom.lock", "locked\n");
    s.write("h/p/CUSTOM_GUIDE.md", "guide\n");
    s.write("h/p/sub/CUSTOM_GUIDE.md", "nested-guide\n");
    let custom = PolicyRules::parse(
        r#"{
            "version": 1,
            "path_groups": { "toshi_data": ["~/.local/share/toshi/agent/**"] },
            "credential_paths": ["~/custom-vault/**", "**/custom.secret.*"],
            "credential_path_exceptions": ["**/custom.secret.example"],
            "strict_read_exceptions": [],
            "protected_paths": ["**/.git", "**/custom.lock", "**/custom.absent"],
            "instruction_paths": ["**/CUSTOM_GUIDE.md"]
        }"#,
    )
    .expect("custom rules parse");
    let provider = bwrap();
    let req: PrepareInput = serde_json::from_value(request(&s, json!({}))).unwrap();
    let vault = s.path("h/custom-vault/token");
    let live = s.path("h/p/custom.secret.live");
    let example = s.path("h/p/custom.secret.example");
    let lock = s.path("h/p/custom.lock");
    let absent_file = s.path("h/p/custom.absent");
    let guide = s.path("h/p/CUSTOM_GUIDE.md");
    let nested_guide = s.path("h/p/sub/CUSTOM_GUIDE.md");

    for round in 0..2 {
        for host in [
            provider
                .prepare_with_policy(&req, PolicyMode::Host(&custom))
                .expect("Host(&custom)")
                .argv_prefix,
            provider
                .clone()
                .with_rules(custom.clone())
                .prepare(&req)
                .expect("legacy with_rules().prepare()")
                .argv_prefix,
        ] {
            refused(&cat(&host, &s, &vault), "rules vault read", DENIED);
            refused(&cat(&host, &s, &live), "rules secret read", DENIED);
            assert_eq!(
                allowed(&cat(&host, &s, &example), "rules read exception"),
                "example-ok\n"
            );
            refused(
                &write_to(&host, &s, &lock),
                "rules protected write",
                READ_ONLY,
            );
            refused(
                &write_to(&host, &s, &absent_file),
                "rules absent protected write",
                DENIED,
            );
            refused(
                &write_to(&host, &s, &guide),
                "rules instruction write",
                READ_ONLY,
            );
        }
        assert!(
            !std::path::Path::new(&absent_file).exists(),
            "round {round}: no placeholder left on host"
        );

        let open = provider
            .prepare_with_policy(&req, PolicyMode::PolicyOnly)
            .expect("PolicyOnly")
            .argv_prefix;
        assert_eq!(
            allowed(&cat(&open, &s, &vault), "PolicyOnly vault read"),
            "vault-token\n"
        );
        assert_eq!(
            allowed(&cat(&open, &s, &live), "PolicyOnly secret read"),
            "live-secret\n"
        );
        allowed(&write_to(&open, &s, &lock), "PolicyOnly lock write");
        allowed(&write_to(&open, &s, &guide), "PolicyOnly guide write");
        allowed(
            &write_to(&open, &s, &absent_file),
            "PolicyOnly absent creation",
        );
        std::fs::remove_file(&absent_file).expect("cleanup");
    }

    // Write exceptions honor rules.instruction_paths, and operator denies still override both exceptions.
    let grant_req: PrepareInput =
        serde_json::from_value(request(&s, json!({ "writeExceptions": [guide] }))).unwrap();
    let grant_argv = provider
        .prepare_with_policy(&grant_req, PolicyMode::Host(&custom))
        .expect("grant")
        .argv_prefix;
    allowed(&write_to(&grant_argv, &s, &guide), "granted guide");
    refused(
        &write_to(&grant_argv, &s, &nested_guide),
        "ungranted nested guide",
        READ_ONLY,
    );

    let op_req: PrepareInput = serde_json::from_value(request(
        &s,
        json!({
            "writeExceptions": [guide],
            "operatorReadDenies": ["**/custom.secret.example"],
            "operatorWriteDenies": ["**/CUSTOM_GUIDE.md"],
        }),
    ))
    .unwrap();
    let op_argv = provider
        .prepare_with_policy(&op_req, PolicyMode::Host(&custom))
        .expect("operator")
        .argv_prefix;
    refused(
        &cat(&op_argv, &s, &example),
        "operator read overrides rules exception",
        DENIED,
    );
    refused(
        &write_to(&op_argv, &s, &guide),
        "operator write overrides write exception",
        READ_ONLY,
    );
}

/// An operator's deny wins over what host mode would open: `.git` stays read-only, and no bundled exception, write
/// exception, cache or temp exemption reopens one, even when the general lists don't carry it.
#[test]
fn an_operator_s_deny_wins_over_every_host_exemption() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    for (file, text) in [
        ("h/p/.env.example", "KEY=\n"),
        ("h/p/AGENTS.md", "rules\n"),
        ("cache/pkg/AGENTS.md", "packaged\n"),
        ("t/own/repo/.git/config", "[core]\n"),
        ("h/p/.git/objects/ab/kept", "object\n"),
    ] {
        s.write(file, text);
    }
    let (config, example) = (s.path("h/p/.git/config"), s.path("h/p/.env.example"));
    let (agents, object) = (s.path("h/p/AGENTS.md"), s.path("h/p/.git/objects/ab/kept"));
    let (packaged, nested) = (
        s.path("cache/pkg/AGENTS.md"),
        s.path("t/own/repo/.git/config"),
    );
    let missing = s.path("cache/AGENTS.md");
    let boxed = |more: Value| {
        prepare(request(
            &s,
            merged(
                json!({
                    "env": { "HOME": s.home(), "TMPDIR": s.path("t/own") },
                    "cacheRoot": s.path("cache"),
                    "readDenies": ["**/.env", "**/.env.*"],
                    "readExceptions": ["**/.env.example"],
                    "writeDenies": ["**/.git", "**/.git/config", "**/AGENTS.md"],
                    "writeExceptions": [agents],
                }),
                more,
            ),
        ))
    };
    // The twin: with an unrelated operator deny, each exemption holds.
    let argv = boxed(json!({
        "operatorReadDenies": ["**/unrelated"], "operatorWriteDenies": ["**/unrelated"],
    }));
    assert_eq!(allowed(&cat(&argv, &s, &example), "the example"), "KEY=\n");
    assert_eq!(allowed(&cat(&argv, &s, &object), "the object"), "object\n");
    for path in [&agents, &packaged, &nested, &missing] {
        allowed(&write_to(&argv, &s, path), path);
    }
    let git = s.path("h/p/.git");
    allowed(&write_to(&argv, &s, &format!("{git}/new")), "a .git entry");
    std::fs::remove_file(&missing).expect("made in the box");

    for frozen_git in ["**/.git".to_string(), git.clone()] {
        let argv = boxed(json!({
            "operatorReadDenies": ["**/.env*", "**/.git/objects/ab/kept"],
            "operatorWriteDenies": [frozen_git, "**/AGENTS.md", "**/.git/config"],
        }));
        refused(&cat(&argv, &s, &example), "the example", DENIED);
        refused(&cat(&argv, &s, &object), "an inert git file", DENIED);
        for path in [&config, &format!("{git}/HEAD"), &format!("{git}/other")] {
            refused(&write_to(&argv, &s, path), path, READ_ONLY);
        }
        for path in [&agents, &packaged, &nested, &missing] {
            let out = write_to(&argv, &s, path);
            assert!(!out.status.success(), "{path}: {}", shown(&out));
        }
    }
    assert_eq!(s.read("h/p/.git/config").as_deref(), Some("[core]\n"));
    assert!(s.read("cache/AGENTS.md").is_none(), "no placeholder stays");
}

/// A managed worktree is open while its siblings stay shut, unless an operator denied the agent's home. Without host
/// mode there is no carve-out, so the siblings are as readable as any file.
#[test]
fn an_operator_s_deny_on_the_agent_s_home_shuts_its_worktrees() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("a/worktree/r/wt1/file", "mine\n");
    s.write("a/worktree/r/wt2/file", "sibling\n");
    let (wt, mine) = (s.path("a/worktree/r/wt1"), s.path("a/worktree/r/wt1/file"));
    let sibling = s.path("a/worktree/r/wt2/file");
    let boxed = |more: Value| {
        let roots = json!({ "writableRoots": [s.backend(), wt] });
        prepare(request(&s, merged(roots, more)))
    };
    let host = boxed(json!({}));
    assert_eq!(allowed(&cat(&host, &s, &mine), "the worktree"), "mine\n");
    refused(&cat(&host, &s, &sibling), "a sibling worktree", MISSING);
    for deny in [s.path("a"), format!("{}/**", s.path("a"))] {
        for list in ["operatorReadDenies", "operatorWriteDenies"] {
            let mut policy = json!({});
            policy[list] = json!([deny]);
            let shut = boxed(policy);
            refused(&cat(&shut, &s, &mine), &format!("{list} {deny}"), DENIED);
        }
    }
    let bare = boxed(json!({ "policyPreset": "none" }));
    assert_eq!(allowed(&cat(&bare, &s, &mine), "the worktree"), "mine\n");
    assert_eq!(allowed(&cat(&bare, &s, &sibling), "a sibling"), "sibling\n");
}

/// Under a broad writable root that holds every session's temp folder, a box sees and writes only its own.
#[test]
fn a_session_s_temp_folder_is_the_only_one_a_box_reaches() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.dir.mkdir("b/s/own");
    s.dir.mkdir("b/s/sibling/repo/.git");
    s.write("b/s/sibling/data.txt", "theirs\n");
    s.write("b/s/sibling/.env", "theirs\n");
    s.write("b/note", "broad\n");
    let (parent, own) = (s.path("b/s"), s.path("b/s/own"));
    let sibling_file = s.path("b/s/sibling/data.txt");
    let policy = |preset: &str, strict: bool| {
        json!({
            "policyPreset": preset,
            "writableRoots": [s.path("b"), s.backend(), s.path("b/s/sibling")],
            "env": { "HOME": s.home(), "TMPDIR": own },
            "sessionTmpParent": parent,
            "strictReads": strict,
        })
    };
    for (preset, strict) in [
        ("host", false),
        ("none", false),
        ("host", true),
        ("none", true),
    ] {
        let what = |text: &str| format!("{text}, preset {preset}, strict {strict}");
        let argv = prepare(request(&s, policy(preset, strict)));
        let file = format!("{own}/file");
        allowed(&write_to(&argv, &s, &file), &what("writing its own"));
        assert_eq!(
            allowed(&cat(&argv, &s, &file), &what("reading its own")),
            "boxed\n"
        );
        allowed(&write_to(&argv, &s, &s.path("b/note")), &what("the root"));
        refused(&cat(&argv, &s, &sibling_file), &what("a sibling"), MISSING);
        for path in [
            &sibling_file,
            &s.path("b/s/sibling/new"),
            &s.path("b/s/loose"),
        ] {
            let out = write_to(&argv, &s, path);
            assert!(!out.status.success(), "{}: {}", what(path), shown(&out));
        }
        refused(
            &run(&argv, &s, &["/bin/ls", &parent]),
            &what("listing them"),
            DENIED,
        );
        for command in [
            ["/bin/mkdir", &s.path("b/s/future-sibling")],
            ["/bin/mkdir", &s.path("b/s/sibling")],
            ["/bin/rmdir", &own],
        ] {
            let out = run(&argv, &s, &command);
            assert!(
                !out.status.success(),
                "{}: {}",
                what(command[1]),
                shown(&out)
            );
        }
        refused(
            &run(&argv, &s, &["/bin/chmod", "755", &parent]),
            &what("opening the parent"),
            READ_ONLY,
        );
        assert_eq!(s.read("b/s/sibling/data.txt").as_deref(), Some("theirs\n"));
        assert!(
            std::fs::read_dir(s.path("b/s/sibling/repo/.git"))
                .expect("the sibling's repository")
                .next()
                .is_none(),
            "{}",
            what("nothing is made in a sibling")
        );
    }

    // A sibling made while a box runs stays out of it too.
    let argv = prepare(request(&s, policy("host", false)));
    let late = s.path("b/s/late/data.txt");
    let wait = r#"echo up > "$1/up"; while ! test -e "$1/go"; do sleep 0.05; done; cat "$2""#;
    let child = boxed(&argv, &s, &["/bin/sh", "-c", wait, "sh", &own, &late])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("the box starts");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while s.read("b/s/own/up").is_none() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    s.write("b/s/late/data.txt", "later\n");
    s.write("b/s/own/go", "");
    let out = child.wait_with_output().expect("the box ends");
    refused(&out, "a sibling made while the box runs", MISSING);

    // A frozen folder over them all shows no sibling, and an operator's read deny there wins outright.
    for list in ["operatorWriteDenies", "operatorReadDenies"] {
        let mut over = policy("host", false);
        over[list] = json!([s.path("b")]);
        let argv = prepare(request(&s, over));
        let error = if list == "operatorReadDenies" {
            DENIED
        } else {
            MISSING
        };
        refused(&cat(&argv, &s, &sibling_file), list, error);
        let out = write_to(&argv, &s, &format!("{own}/file"));
        assert!(!out.status.success(), "{list}: {}", shown(&out));
    }
}

/// A deny on a folder above a writable root holds in the root: its files can't be written, or read when the deny is a
/// read one, while another root stays open.
#[test]
fn a_deny_above_a_writable_root_shuts_the_root() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("w/p/AGENTS.md", "rules\n");
    s.write("x/locked/sub/AGENTS.md", "rules\n");
    let (w, wp, sub) = (s.path("w"), s.path("w/p"), s.path("x/locked/sub"));
    for preset in ["host", "none"] {
        let boxed = |list: &str, deny: &str| {
            let mut policy = json!({
                "policyPreset": preset,
                "writableRoots": [s.backend(), wp, sub],
            });
            if preset == "host" {
                policy["writeExceptions"] =
                    json!([format!("{wp}/AGENTS.md"), format!("{sub}/AGENTS.md")]);
            }
            policy[list] = json!([deny]);
            prepare(request(&s, policy))
        };
        let twin = boxed("operatorWriteDenies", "**/unrelated");
        for root in [&wp, &sub] {
            let file = format!("{root}/AGENTS.md");
            allowed(&write_to(&twin, &s, &file), &file);
            allowed(&cat(&twin, &s, &file), &file);
        }
        for (deny, root, other) in [
            (w.clone(), &wp, &sub),
            (format!("{w}/**"), &wp, &sub),
            ("**/locked".to_string(), &sub, &wp),
            ("**/locked/**".to_string(), &sub, &wp),
        ] {
            for list in ["operatorWriteDenies", "writeDenies"] {
                let what = format!("{list} {deny}, preset {preset}");
                let argv = boxed(list, &deny);
                for name in ["AGENTS.md", "new"] {
                    let file = format!("{root}/{name}");
                    refused(&write_to(&argv, &s, &file), &what, READ_ONLY);
                }
                allowed(&cat(&argv, &s, &format!("{root}/AGENTS.md")), &what);
                allowed(&write_to(&argv, &s, &format!("{other}/AGENTS.md")), &what);
                allowed(&write_to(&argv, &s, &s.path("h/p/src/main.rs")), &what);
            }
            for list in ["operatorReadDenies", "readDenies"] {
                let what = format!("{list} {deny}, preset {preset}");
                let argv = boxed(list, &deny);
                let file = format!("{root}/AGENTS.md");
                refused(&cat(&argv, &s, &file), &what, DENIED);
                assert!(!write_to(&argv, &s, &file).status.success(), "{what}");
                allowed(&cat(&argv, &s, &format!("{other}/AGENTS.md")), &what);
            }
        }
    }

    // A session's own temp folder under one is read-only, and its siblings stay masked.
    s.dir.mkdir("w/s/own");
    s.write("w/s/own/kept.txt", "mine\n");
    s.write("w/s/sibling/data.txt", "theirs\n");
    let own = s.path("w/s/own");
    for preset in ["host", "none"] {
        let argv = prepare(request(
            &s,
            json!({
                "policyPreset": preset,
                "env": { "HOME": s.home(), "TMPDIR": own },
                "sessionTmpParent": s.path("w/s"),
                "operatorWriteDenies": [w],
            }),
        ));
        refused(
            &write_to(&argv, &s, &format!("{own}/new")),
            preset,
            READ_ONLY,
        );
        let kept = cat(&argv, &s, &format!("{own}/kept.txt"));
        assert_eq!(allowed(&kept, preset), "mine\n");
        let sibling_file = s.path("w/s/sibling/data.txt");
        refused(&cat(&argv, &s, &sibling_file), preset, MISSING);
    }
}

/// A temp parent the plan can't mask is refused before a prefix is made, and one that turned into a link, or whose
/// TMPDIR leads elsewhere, stops the spawn.
#[test]
fn a_session_temp_parent_that_can_t_be_masked_fails_closed() {
    let s = Scratch::new();
    s.dir.mkdir("b/s/own");
    s.dir.mkdir("b/s/sibling");
    let asked = |preset: &str, parent: &str, tmp: &str| {
        let policy = json!({
            "policyPreset": preset,
            "env": { "HOME": s.home(), "TMPDIR": tmp },
            "sessionTmpParent": parent,
        });
        answer(request(&s, policy))
    };
    for preset in ["host", "none"] {
        for (parent, tmp) in [
            ("b/s".to_string(), s.path("b/s/own")),
            ("/var/tmp".to_string(), "/var/tmp/own".to_string()),
            (s.path("b"), s.path("b/s/own")),
            (s.path("h/p/src"), s.path("h/p/src/own")),
            (s.home(), s.path("h/own")),
        ] {
            let error = asked(preset, &parent, &tmp).expect_err(&parent);
            assert_eq!(error.kind, Refusal::InvalidArgument, "{parent}: {error}");
            assert_eq!(error.field.as_deref(), Some("policy.session_tmp_parent"));
        }
    }
    if !runs("none") {
        return;
    }
    s.link(&s.path("b/s"), "linked");
    s.link(&s.path("b/s/sibling"), "b/s/redirected");
    for preset in ["host", "none"] {
        for (parent, tmp) in [("linked", "linked/own"), ("b/s", "b/s/redirected")] {
            let argv = asked(preset, &s.path(parent), &s.path(tmp))
                .expect("a prefix reads no file")
                .argv_prefix;
            let out = run(&argv, &s, &["/bin/true"]);
            assert_eq!(out.status.code(), Some(FAILED), "{parent}: {}", shown(&out));
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(stderr.contains("can't be isolated"), "{stderr}");
        }
    }
}

/// The command line's own flags are an operator's: `--deny-read` hides a file the bundled lists except, `--ro` holds
/// on the checkout's `.git`, and an unrelated `--deny-read` leaves the bundled exceptions as they were.
#[test]
fn the_cli_keeps_its_flags_over_the_bundled_exceptions() {
    if !runs("none") {
        return;
    }
    let s = Scratch::new();
    s.write("h/p/.env.example", "KEY=\n");
    let (backend, example, git) = (s.backend(), s.path("h/p/.env.example"), s.path("h/p/.git"));
    let cli = |flags: &[&str], script: &str| {
        let mut words = vec!["run", "--no-net", "--rw", &backend];
        words.extend_from_slice(flags);
        words.extend(["--", "/bin/sh", "-c", script, "sh", &example, &git]);
        let mut command = Command::new(BIN);
        command.args(words).env_clear().env("HOME", s.home());
        command.env("PATH", "/usr/bin:/bin").current_dir(&backend);
        command.stdin(Stdio::null()).output().expect("the CLI runs")
    };
    let read = r#"cat "$1""#;
    let git_write = r#"echo x > "$2/description""#;
    let lock = s.path("h/p/vendor/lock");
    assert_eq!(allowed(&cli(&[], read), "the example"), "KEY=\n");
    allowed(&cli(&[], git_write), "a .git entry");
    let unrelated = ["--deny-read", lock.as_str()];
    assert_eq!(allowed(&cli(&unrelated, read), "the example"), "KEY=\n");
    refused(&cli(&unrelated, "cat vendor/lock"), "a denied file", DENIED);
    refused(
        &cli(&["--deny-read", &example], read),
        "the example",
        DENIED,
    );
    refused(&cli(&["--ro", &git], git_write), "a frozen .git", READ_ONLY);
    refused(&cli(&[], "cat .env"), "a bundled credential", DENIED);
}
