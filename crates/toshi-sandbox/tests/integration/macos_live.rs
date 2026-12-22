//! Live Seatbelt: each case renders a profile through `Seatbelt::prepare`, runs real commands under
//! `/usr/bin/sandbox-exec` with the argv prefix the response carries, and checks what the kernel allowed and
//! refused. Each refusal has a twin the same profile allows, and where a rule's own effect is the point, a twin
//! without the rule or outside the sandbox that succeeds.
//!
//! The first seven sections use the template `live.sbpl`: the real profile's process, sysctl, mach and device rules,
//! every clause the renderer edits word for word, and the fixed rules these cases cross. The later ones use the
//! profile this build ships. Each case works in a folder tree of its own under the resolved temp folder, since
//! Seatbelt matches the path a call resolves to and macOS's temp folder sits under the `/var` link. Commands run
//! with a cleared environment and HOME in that tree.

use std::net::TcpListener;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use toshi_sandbox::macos::{SANDBOX_EXEC, Seatbelt, Template};
use toshi_sandbox::{PolicyMode, PolicyRules};

const TEMPLATE: &str = include_str!("live.sbpl");
/// What the live template's fixed rules hold.
const COVERED: [&str; 5] = [
    "~/.ssh/**",
    "~/.aws/**",
    "**/.env",
    "**/.git",
    "**/.git/hooks/**",
];
/// macOS's resolver socket, which only `full` reaches.
const MDNS: &str = "/private/var/run/mDNSResponder";

static NEXT: AtomicUsize = AtomicUsize::new(0);

/// One case's folder tree, removed when it drops: HOME `h`, the backend `h/p` with its `.git`, a folder
/// outside every root `o`, the agent's data folder `a` and the sockets' folder `k`.
struct Scratch {
    root: PathBuf,
}

impl Scratch {
    fn new() -> Scratch {
        let temp = std::fs::canonicalize(std::env::temp_dir()).expect("the temp folder resolves");
        let root = temp.join(format!(
            "tsb-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let scratch = Scratch { root };
        for folder in [
            "h/.ssh",
            "h/.aws",
            "h/vault",
            "h/p/.git/hooks",
            "h/p/ci/hooks",
            "h/p/src",
            "h/p/vendor/locked",
            "o",
            "a",
            "k",
        ] {
            std::fs::create_dir_all(scratch.root.join(folder))
                .expect("the case's folders are made");
        }
        scratch
    }

    fn path(&self, relative: &str) -> String {
        self.root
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
        std::fs::write(self.root.join(relative), text).expect("the case's file is written");
    }

    fn exists(&self, relative: &str) -> bool {
        self.root.join(relative).exists()
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// `base` with each of `over`'s keys set.
fn merged(mut base: Value, over: Value) -> Value {
    if let (Some(base), Value::Object(over)) = (base.as_object_mut(), over) {
        base.extend(over);
    }
    base
}

/// A Prepare for `s`'s backend: `policy` over one with network `none`, the backend as its one writable root
/// and HOME set, and `host` over the host paths a terminal host fills for a plain checkout.
fn request(s: &Scratch, policy: Value, host: Value) -> Value {
    let base = json!({
        "policyId": "live",
        "networkMode": "none",
        "writableRoots": [s.backend()],
        "env": { "HOME": s.home() },
    });
    let request = json!({
        "policy": merged(base, policy),
        "backendRoot": s.backend(),
        "gitDir": s.path("h/p/.git"),
        "gitCommonDir": s.path("h/p/.git"),
        "hooksDir": s.path("h/p/.git/hooks"),
        "agentHome": s.path("a"),
    });
    merged(request, host)
}

/// The argv prefix `Prepare` answers `request` with.
fn prepare(request: Value) -> Vec<String> {
    let argv = Seatbelt::bare()
        .with_template(Template::new(TEMPLATE, COVERED))
        .prepare(&serde_json::from_value(request).unwrap())
        .expect("prepare")
        .argv_prefix;
    assert_eq!(argv[..2], [SANDBOX_EXEC, "-p"]);
    argv
}

/// `prefix` with every rename guard dropped from its profile, to show what a guard holds.
fn unguarded(prefix: &[String]) -> Vec<String> {
    let mut prefix = prefix.to_vec();
    assert!(
        prefix[2].contains("RENAME_GUARD_0"),
        "the profile has guards to drop"
    );
    prefix[2] = prefix[2]
        .lines()
        .filter(|line| !line.contains("RENAME_GUARD_"))
        .collect::<Vec<_>>()
        .join("\n");
    prefix
}

/// `command` under `prefix` (none: outside the sandbox), in the backend, with only PATH and HOME set.
fn run(prefix: &[String], s: &Scratch, command: &[&str]) -> Output {
    let mut argv = prefix
        .iter()
        .map(String::as_str)
        .chain(command.iter().copied());
    let program = argv.next().expect("a program");
    Command::new(program)
        .args(argv)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("HOME", s.home())
        .current_dir(s.backend())
        .stdin(Stdio::null())
        .output()
        .expect("the command starts")
}

/// `script` in `/bin/sh` under `prefix`, its arguments `$1` on.
fn sh(prefix: &[String], s: &Scratch, script: &str, args: &[&str]) -> Output {
    let mut command = vec!["/bin/sh", "-c", script, "sh"];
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

/// Refused by the sandbox: a failure whose error is EPERM, as Seatbelt answers a denied call.
#[track_caller]
fn denied(out: &Output, what: &str) {
    assert!(
        !out.status.success(),
        "{what} should be refused: {}",
        shown(out)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Operation not permitted"),
        "{what} should fail with EPERM: {}",
        shown(out)
    );
}

/// Refused, by a program that doesn't say why: `nc` without `-v`.
#[track_caller]
fn failed(out: &Output, what: &str) {
    assert!(
        !out.status.success(),
        "{what} should be refused: {}",
        shown(out)
    );
}

/// The connections a listener opened outside the sandbox accepts, counted as each is accepted and closed.
fn accepting<S: Send + 'static>(
    mut accept: impl FnMut() -> std::io::Result<S> + Send + 'static,
) -> Arc<AtomicUsize> {
    let accepted = Arc::new(AtomicUsize::new(0));
    let count = Arc::clone(&accepted);
    std::thread::spawn(move || {
        while let Ok(stream) = accept() {
            count.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });
    accepted
}

fn unix_listener(path: &str) -> Arc<AtomicUsize> {
    let listener = UnixListener::bind(path).expect("the socket binds");
    accepting(move || listener.accept().map(|(stream, _)| stream))
}

fn tcp_listener() -> (u16, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a loopback port binds");
    let port = listener.local_addr().expect("the bound port").port();
    (
        port,
        accepting(move || listener.accept().map(|(stream, _)| stream)),
    )
}

/// `nc` connects to the socket at `path` and waits for the far end to close it.
fn nc_unix(path: &str) -> [&str; 5] {
    ["/usr/bin/nc", "-w", "2", "-U", path]
}

fn nc_tcp(port: &str) -> [&str; 5] {
    ["/usr/bin/nc", "-w", "2", "127.0.0.1", port]
}

// ── 1. Probe ────────────────────────────────────────────────────────────────

#[test]
fn probe_finds_sandbox_exec_running_on_this_mac() {
    let report = Seatbelt::new()
        .with_template(Template::new(TEMPLATE, COVERED))
        .probe();
    assert_eq!(report["platform"], "macos", "{report}");
    assert_eq!(
        report["supported"], true,
        "sandbox-exec ran an allow-all profile: {report}"
    );
    assert!(report.get("reason").is_none(), "{report}");

    // Twin: with no template the probe still finds sandbox-exec running, so the template is the only reason.
    let report = Seatbelt::bare().probe();
    assert_eq!(report["supported"], false, "{report}");
    assert_eq!(
        report["reason"], "this build carries no seatbelt profile template",
        "{report}"
    );
}

// ── 2. Writable roots ───────────────────────────────────────────────────────

#[test]
fn a_command_writes_inside_the_backend_and_nowhere_else() {
    let s = Scratch::new();
    let argv = prepare(request(&s, json!({}), json!({})));
    let inside = s.path("h/p/src/new.txt");
    let out = sh(&argv, &s, r#"echo in > "$1" && cat "$1""#, &[&inside]);
    assert_eq!(allowed(&out, "a write in the backend"), "in\n");

    let outside = s.path("o/escape.txt");
    denied(
        &sh(&argv, &s, r#"echo out > "$1""#, &[&outside]),
        "a write outside every writable root",
    );
    denied(
        &sh(&argv, &s, r#"echo out > "$1""#, &[&s.path("h/escape.txt")]),
        "a write in HOME, above the backend",
    );
    assert!(!s.exists("o/escape.txt") && !s.exists("h/escape.txt"));

    // Twin: outside the sandbox the same write lands, so the profile is what refused it.
    allowed(
        &sh(&[], &s, r#"echo out > "$1""#, &[&outside]),
        "the write outside the sandbox",
    );
    assert!(s.exists("o/escape.txt"));
}

// ── 3. Credentials and their exceptions ─────────────────────────────────────

#[test]
fn credentials_stay_unreadable_and_their_exceptions_readable() {
    let s = Scratch::new();
    for (file, text) in [
        ("h/.ssh/id_ed25519", "ssh-key"),
        ("h/.aws/credentials", "aws-key"),
        ("h/vault/token", "vault-token"),
        ("h/p/.env", "env-secret"),
        ("h/p/.env.local", "env-local-secret"),
        ("h/p/cert.pem", "pem-secret"),
        ("h/p/.env.example", "example"),
        ("h/p/cert.txt", "not-a-secret"),
        ("a/state.json", "agent-state"),
    ] {
        s.write(file, text);
    }
    let policy = json!({ "readDenies": [s.path("h/vault"), "**/*.pem"] });
    let argv = prepare(request(&s, policy, json!({})));
    for file in [
        "h/.ssh/id_ed25519",
        "h/.aws/credentials",
        "h/vault/token",
        "h/p/.env",
        "h/p/.env.local",
        "h/p/cert.pem",
        "a/state.json",
    ] {
        let out = run(&argv, &s, &["/bin/cat", &s.path(file)]);
        denied(&out, file);
        assert!(out.stdout.is_empty(), "{file} leaked: {}", shown(&out));
    }
    // Twins: the exception the template allows back, and a file beside a denied pattern.
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/bin/cat", &s.path("h/p/.env.example")]),
            ".env.example"
        ),
        "example"
    );
    assert_eq!(
        allowed(
            &run(&argv, &s, &["/bin/cat", &s.path("h/p/cert.txt")]),
            "cert.txt"
        ),
        "not-a-secret"
    );
}

// ── 4. Protected paths and rename guards ────────────────────────────────────

#[test]
fn protected_paths_refuse_writes_and_renames_and_the_rest_of_the_backend_renames() {
    let s = Scratch::new();
    s.write("h/p/src/staged.sh", "#!/bin/sh\n");
    s.write("h/p/ci/hooks/pre-commit", "#!/bin/sh\n");
    // A core.hooksPath inside the backend, which no fixed regex names, so only HOOKS_DIR and its guards hold it.
    let host = json!({ "hooksDir": s.path("h/p/ci/hooks") });
    let policy = json!({ "writeDenies": [s.path("h/p/vendor/locked")] });
    let argv = prepare(request(&s, policy, host));
    let write = r#"echo hook > "$1""#;
    let mv = r#"mv "$1" "$2""#;

    denied(
        &sh(&argv, &s, write, &[&s.path("h/p/.git/hooks/pre-commit")]),
        "a write to .git/hooks",
    );
    denied(
        &sh(&argv, &s, write, &[&s.path("h/p/ci/hooks/pre-push")]),
        "a write to the hooks folder",
    );
    denied(
        &sh(&argv, &s, write, &[&s.path("h/p/vendor/locked/patch")]),
        "a write to a write deny",
    );
    denied(
        &sh(&argv, &s, write, &[&s.path("a/state.json")]),
        "a write to the agent's data folder",
    );
    denied(
        &sh(
            &argv,
            &s,
            mv,
            &[
                &s.path("h/p/src/staged.sh"),
                &s.path("h/p/ci/hooks/post-checkout"),
            ],
        ),
        "a file moved into the hooks folder",
    );
    denied(
        &sh(
            &argv,
            &s,
            mv,
            &[&s.path("h/p/.git"), &s.path("h/p/git-moved")],
        ),
        "renaming .git",
    );
    // RENAME_GUARD_<n>: renaming a folder above a protected one would carry it out from under its rule.
    denied(
        &sh(&argv, &s, mv, &[&s.path("h/p/ci"), &s.path("h/p/ci-moved")]),
        "renaming the hooks folder's parent",
    );
    denied(
        &sh(
            &argv,
            &s,
            mv,
            &[&s.path("h/p/ci/hooks"), &s.path("h/p/hooks-moved")],
        ),
        "renaming the hooks folder",
    );
    denied(
        &sh(
            &argv,
            &s,
            mv,
            &[&s.path("h/p/vendor"), &s.path("h/p/vendor-moved")],
        ),
        "renaming a write deny's parent",
    );
    for kept in [
        "h/p/ci/hooks/pre-commit",
        "h/p/vendor/locked",
        "h/p/.git/hooks",
        "h/p/src/staged.sh",
    ] {
        assert!(s.exists(kept), "{kept} stays where its rule names it");
    }
    assert!(!s.exists("h/p/ci/hooks/pre-push") && !s.exists("h/p/ci/hooks/post-checkout"));

    // Twins: the rest of the backend writes and renames, files and folders, beside the guarded ones.
    let out = sh(
        &argv,
        &s,
        r#"echo a > "$1/a" && mv "$1/a" "$1/b" && mv "$1" "$2" && mv "$2" "$1" && echo free > "$3""#,
        &[
            &s.path("h/p/src"),
            &s.path("h/p/src-moved"),
            &s.path("h/p/vendor/free.txt"),
        ],
    );
    allowed(&out, "renames and writes beside the protected paths");
    assert!(s.exists("h/p/src/b") && s.exists("h/p/vendor/free.txt"));

    // Without its guards the same profile lets the parent's rename through: the guard is what refused it.
    allowed(
        &sh(
            &unguarded(&argv),
            &s,
            mv,
            &[&s.path("h/p/ci"), &s.path("h/p/ci-moved")],
        ),
        "the unguarded rename",
    );
    assert!(s.exists("h/p/ci-moved/hooks/pre-commit") && !s.exists("h/p/ci"));
}

// ── 5. Strict reads ─────────────────────────────────────────────────────────

#[test]
fn strict_reads_hide_home_but_the_folders_the_policy_allows() {
    let s = Scratch::new();
    s.write("h/notes.txt", "notes");
    s.write("h/p/src/main.rs", "fn main() {}");
    let strict = prepare(request(
        &s,
        json!({ "strictReads": true, "readAllows": [s.backend()] }),
        json!({}),
    ));
    denied(
        &run(&strict, &s, &["/bin/cat", &s.path("h/notes.txt")]),
        "a file in HOME under strict reads",
    );
    let main = run(&strict, &s, &["/bin/cat", &s.path("h/p/src/main.rs")]);
    assert_eq!(
        allowed(&main, "a file in the backend, which the policy allows"),
        "fn main() {}"
    );

    // Twin: without strict reads the same file in HOME reads.
    let open = prepare(request(&s, json!({}), json!({})));
    assert_eq!(
        allowed(
            &run(&open, &s, &["/bin/cat", &s.path("h/notes.txt")]),
            "HOME without strict reads"
        ),
        "notes"
    );
}

// ── 6. Unix sockets ─────────────────────────────────────────────────────────

#[test]
fn only_the_bound_session_agent_socket_connects() {
    let s = Scratch::new();
    let (session, docker, user_agent) = (
        s.path("k/session.sock"),
        s.path("k/docker.sock"),
        s.path("k/user-agent.sock"),
    );
    let session_accepts = unix_listener(&session);
    let docker_accepts = unix_listener(&docker);
    let user_accepts = unix_listener(&user_agent);
    let bound = json!({ "sshAgentSock": session });

    for mode in ["none", "full"] {
        let argv = prepare(request(&s, json!({ "networkMode": mode }), bound.clone()));
        let before = session_accepts.load(Ordering::SeqCst);
        allowed(
            &run(&argv, &s, &nc_unix(&session)),
            "the bound session agent's socket",
        );
        assert_eq!(
            session_accepts.load(Ordering::SeqCst),
            before + 1,
            "{mode}: the session agent accepted"
        );
        failed(&run(&argv, &s, &nc_unix(&docker)), "docker's socket");
        failed(
            &run(&argv, &s, &nc_unix(&user_agent)),
            "the user's own agent socket",
        );
    }
    assert_eq!(
        docker_accepts.load(Ordering::SeqCst),
        0,
        "docker's socket was never reached"
    );
    assert_eq!(
        user_accepts.load(Ordering::SeqCst),
        0,
        "the user's agent was never reached"
    );

    // Twin: with no ssh_agent binding the session socket is refused too, and outside the sandbox each connects.
    let unbound = prepare(request(&s, json!({}), json!({})));
    let before = session_accepts.load(Ordering::SeqCst);
    failed(
        &run(&unbound, &s, &nc_unix(&session)),
        "the session socket with no binding",
    );
    assert_eq!(session_accepts.load(Ordering::SeqCst), before);
    allowed(
        &run(&[], &s, &nc_unix(&docker)),
        "docker's socket outside the sandbox",
    );
    assert_eq!(docker_accepts.load(Ordering::SeqCst), 1);
}

// ── 7. Network ──────────────────────────────────────────────────────────────

#[test]
fn network_none_refuses_every_connection_and_the_other_modes_only_what_they_name() {
    let s = Scratch::new();
    let (port, accepts) = tcp_listener();
    let (other, other_accepts) = tcp_listener();
    let (port_text, other_text) = (port.to_string(), other.to_string());

    let none = prepare(request(&s, json!({ "allowPorts": [port] }), json!({})));
    assert_eq!(
        allowed(
            &run(&none, &s, &["/bin/echo", "local"]),
            "a command with no network"
        ),
        "local\n"
    );
    failed(
        &run(&none, &s, &nc_tcp(&port_text)),
        "a loopback connection under none, even to a named port",
    );
    failed(
        &run(&none, &s, &nc_unix(MDNS)),
        "the resolver socket under none",
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 0);

    let proxied = prepare(request(
        &s,
        json!({ "networkMode": "proxied", "env": { "HOME": s.home(), "HTTP_PROXY": format!("http://127.0.0.1:{port}") } }),
        json!({}),
    ));
    allowed(
        &run(&proxied, &s, &nc_tcp(&port_text)),
        "the proxy port under proxied",
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 1, "the proxy accepted");
    failed(
        &run(&proxied, &s, &nc_tcp(&other_text)),
        "another loopback port under proxied",
    );
    failed(
        &run(&proxied, &s, &nc_unix(MDNS)),
        "the resolver socket under proxied",
    );

    let full = prepare(request(
        &s,
        json!({ "networkMode": "full", "allowPorts": [port] }),
        json!({}),
    ));
    allowed(
        &run(&full, &s, &nc_tcp(&port_text)),
        "a named loopback port under full",
    );
    assert_eq!(accepts.load(Ordering::SeqCst), 2, "the named port accepted");
    failed(
        &run(&full, &s, &nc_tcp(&other_text)),
        "an unnamed loopback port under full",
    );
    assert_eq!(
        other_accepts.load(Ordering::SeqCst),
        0,
        "no mode reached the unnamed port"
    );
    allowed(
        &run(&full, &s, &["/usr/bin/nc", "-w", "1", "-U", MDNS]),
        "the resolver socket under full",
    );

    // Twin: outside the sandbox the unnamed port connects.
    allowed(
        &run(&[], &s, &nc_tcp(&other_text)),
        "the unnamed port outside the sandbox",
    );
    assert_eq!(other_accepts.load(Ordering::SeqCst), 1);
}

// ── 8. Policy-only and host sessions on the shipped profile ──────────────────

fn host_rules() -> PolicyMode<'static> {
    PolicyMode::Host(PolicyRules::bundled().expect("the shipped lists parse"))
}

/// The argv prefix the shipped profile answers `request` with in `mode`.
fn prepare_in(seatbelt: &Seatbelt, request: Value, mode: PolicyMode<'_>) -> Vec<String> {
    let request = serde_json::from_value(request).expect("a Prepare");
    seatbelt
        .prepare_with_policy(&request, mode)
        .expect("prepare")
        .argv_prefix
}

const CAT: &str = r#"cat "$1""#;
const WRITE: &str = r#"echo new > "$1""#;
const MOVE: &str = r#"mv "$1" "$2""#;

#[test]
fn one_shipped_seatbelt_opens_host_paths_to_a_policy_only_session_and_hides_them_from_a_host_one() {
    let s = Scratch::new();
    s.write("h/.ssh/id_ed25519", "ssh-key");
    s.write("h/p/.env", "env-secret");
    s.write("a/state.json", "agent-state");
    let seatbelt = Seatbelt::new();
    let policy = json!({ "writableRoots": [s.backend(), s.home(), s.path("a")] });
    let request = request(&s, policy, json!({}));
    let hidden = ["h/.ssh/id_ed25519", "h/p/.env", "a/state.json"];
    let locked = ["h/.ssh/config", "a/new.json", "h/p/.git/hooks/pre-commit"];
    for _ in 0..2 {
        let host = prepare_in(&seatbelt, request.clone(), host_rules());
        for file in hidden {
            denied(&sh(&host, &s, CAT, &[&s.path(file)]), file);
        }
        for file in locked {
            denied(&sh(&host, &s, WRITE, &[&s.path(file)]), file);
            assert!(!s.exists(file), "{file}");
        }
        let only = prepare_in(&seatbelt, request.clone(), PolicyMode::PolicyOnly);
        for file in hidden {
            allowed(&sh(&only, &s, CAT, &[&s.path(file)]), file);
        }
        for file in locked {
            allowed(&sh(&only, &s, WRITE, &[&s.path(file)]), file);
            std::fs::remove_file(s.path(file)).expect("the new file is removed");
        }
        denied(
            &sh(&only, &s, WRITE, &[&s.path("o/escape.txt")]),
            "a policy-only write outside every writable root",
        );
    }
}

// ── 9. The operator's own denies ────────────────────────────────────────────

#[test]
fn an_operator_deny_holds_where_the_host_lists_make_an_exception() {
    let s = Scratch::new();
    s.write("h/p/.env.example", "example");
    let worktree = s.path("a/worktree/project/feature");
    std::fs::create_dir_all(&worktree).expect("the worktree is made");
    s.write("a/worktree/project/feature/main.rs", "fn main() {}");
    let seatbelt = Seatbelt::new();
    let argv = |operator: Value| {
        let policy = json!({
            "writableRoots": [s.backend(), worktree.clone()],
            "writeDenies": ["**/.git"],
            "writeExceptions": [s.path("h/p/AGENTS.md")],
        });
        let request = request(&s, merged(policy, operator), json!({}));
        prepare_in(&seatbelt, request, host_rules())
    };
    let example = s.path("h/p/.env.example");
    let index = s.path("h/p/.git/index");
    let agents = s.path("h/p/AGENTS.md");
    let source = s.path("a/worktree/project/feature/main.rs");
    let agent_home = format!("{}/**", s.path("a"));
    // Each case: the script, its path, and the operator's deny that refuses it.
    let cases = [
        (CAT, &example, json!({ "operatorReadDenies": ["**/.env*"] })),
        (WRITE, &index, json!({ "operatorWriteDenies": ["**/.git"] })),
        (
            WRITE,
            &agents,
            json!({ "operatorWriteDenies": ["**/AGENTS.md"] }),
        ),
        (
            CAT,
            &source,
            json!({ "operatorReadDenies": [agent_home.clone()] }),
        ),
        (
            WRITE,
            &source,
            json!({ "operatorWriteDenies": [agent_home] }),
        ),
    ];
    let twin = argv(json!({}));
    for (script, path, operator) in cases {
        denied(
            &sh(&argv(operator), &s, script, &[path]),
            &format!("{path} under the operator's deny"),
        );
        allowed(
            &sh(&twin, &s, script, &[path]),
            &format!("{path} without it"),
        );
    }
}

// ── 10. Other sessions' temp folders ────────────────────────────────────────

#[test]
fn a_session_reaches_only_its_own_temp_folder_under_a_root_that_holds_them_all() {
    let s = Scratch::new();
    for folder in ["o/run/sessions/s1", "o/run/sessions/s2"] {
        std::fs::create_dir_all(s.path(folder)).expect("the sessions' folders are made");
    }
    s.write("o/run/sessions/s2/data.txt", "other-session");
    let seatbelt = Seatbelt::new();
    let parent = s.path("o/run/sessions");
    let sibling_file = s.path("o/run/sessions/s2/data.txt");
    let policy = |parent: &str| {
        json!({
            "writableRoots": [s.backend(), s.path("o")],
            "env": { "HOME": s.home(), "TMPDIR": s.path("o/run/sessions/s1") },
            "sessionTmpParent": parent,
        })
    };
    for mode in [PolicyMode::PolicyOnly, host_rules()] {
        let argv = prepare_in(&seatbelt, request(&s, policy(&parent), json!({})), mode);
        let own = sh(
            &argv,
            &s,
            r#"echo own > "$1" && cat "$1" && rm "$1""#,
            &[&s.path("o/run/sessions/s1/file")],
        );
        assert_eq!(allowed(&own, "the session's own TMPDIR"), "own\n");
        allowed(
            &sh(&argv, &s, WRITE, &[&s.path("o/run/free.txt")]),
            "a write beside the sessions' folder",
        );

        denied(
            &sh(&argv, &s, CAT, &[&sibling_file]),
            "another session's file",
        );
        denied(
            &run(&argv, &s, &["/bin/ls", &parent]),
            "listing the sessions",
        );
        denied(
            &sh(&argv, &s, WRITE, &[&sibling_file]),
            "a write to another session's file",
        );
        denied(
            &run(&argv, &s, &["/bin/rm", "-f", &sibling_file]),
            "removing another session's file",
        );
        for name in ["s3", "s1-evil"] {
            let folder = s.path(&format!("o/run/sessions/{name}"));
            denied(&run(&argv, &s, &["/bin/mkdir", &folder]), name);
            assert!(!s.exists(&format!("o/run/sessions/{name}")), "{name}");
        }
        for folder in ["o/run/sessions", "o/run"] {
            denied(
                &sh(&argv, &s, MOVE, &[&s.path(folder), &s.path("o/moved")]),
                &format!("renaming {folder}"),
            );
        }
        assert!(s.exists("o/run/sessions/s2/data.txt") && !s.exists("o/moved"));

        // Twin: without the parent the broad root opens every session's folder.
        let open = prepare_in(&seatbelt, request(&s, policy(""), json!({})), mode);
        assert_eq!(
            allowed(
                &sh(&open, &s, CAT, &[&sibling_file]),
                "the other session's file"
            ),
            "other-session"
        );
    }
}

// ── 11. Custom rules via the public API without policy pre-expansion ────────

#[test]
fn public_api_enforces_custom_rules_without_policy_pre_expansion_alternating_modes() {
    let s = Scratch::new();
    for dir in ["h/custom-vault", "h/p/sub"] {
        std::fs::create_dir_all(s.path(dir)).expect("test dir is made");
    }
    s.write("h/custom-vault/token", "vault-token");
    s.write("h/p/custom.secret.live", "live-secret");
    s.write("h/p/custom.secret.example", "example-ok");
    s.write("h/p/custom.lock", "locked");
    s.write("h/p/CUSTOM_GUIDE.md", "guide");
    s.write("h/p/sub/CUSTOM_GUIDE.md", "nested-guide");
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
    let seatbelt = Seatbelt::new();
    let legacy = Seatbelt::from_profile(toshi_sandbox::macos::PROFILE, &custom)
        .expect("legacy from_profile");
    let req = request(&s, json!({}), json!({}));
    let vault = s.path("h/custom-vault/token");
    let live = s.path("h/p/custom.secret.live");
    let example = s.path("h/p/custom.secret.example");
    let lock = s.path("h/p/custom.lock");
    let absent_file = s.path("h/p/custom.absent");
    let guide = s.path("h/p/CUSTOM_GUIDE.md");
    let nested_guide = s.path("h/p/sub/CUSTOM_GUIDE.md");

    for _ in 0..2 {
        for host in [
            prepare_in(&seatbelt, req.clone(), PolicyMode::Host(&custom)),
            legacy
                .prepare(&serde_json::from_value(req.clone()).unwrap())
                .expect("legacy prepare")
                .argv_prefix,
        ] {
            denied(&sh(&host, &s, CAT, &[&vault]), "rules vault read");
            denied(&sh(&host, &s, CAT, &[&live]), "rules secret read");
            assert_eq!(
                allowed(&sh(&host, &s, CAT, &[&example]), "rules read exception"),
                "example-ok"
            );
            denied(&sh(&host, &s, WRITE, &[&lock]), "rules protected write");
            denied(
                &sh(&host, &s, WRITE, &[&absent_file]),
                "rules absent protected write",
            );
            denied(&sh(&host, &s, WRITE, &[&guide]), "rules instruction write");
        }
        let open = prepare_in(&seatbelt, req.clone(), PolicyMode::PolicyOnly);
        assert_eq!(
            allowed(&sh(&open, &s, CAT, &[&vault]), "PolicyOnly vault read"),
            "vault-token"
        );
        assert_eq!(
            allowed(&sh(&open, &s, CAT, &[&live]), "PolicyOnly secret read"),
            "live-secret"
        );
        allowed(&sh(&open, &s, WRITE, &[&lock]), "PolicyOnly lock write");
        allowed(&sh(&open, &s, WRITE, &[&guide]), "PolicyOnly guide write");
        allowed(
            &sh(&open, &s, WRITE, &[&absent_file]),
            "PolicyOnly absent creation",
        );
        std::fs::remove_file(&absent_file).expect("cleanup");
    }

    let grant_argv = prepare_in(
        &seatbelt,
        request(&s, json!({ "writeExceptions": [guide] }), json!({})),
        PolicyMode::Host(&custom),
    );
    allowed(&sh(&grant_argv, &s, WRITE, &[&guide]), "granted guide");
    denied(
        &sh(&grant_argv, &s, WRITE, &[&nested_guide]),
        "ungranted nested guide",
    );

    let op_argv = prepare_in(
        &seatbelt,
        request(
            &s,
            json!({
                "writeExceptions": [guide],
                "operatorReadDenies": ["**/custom.secret.example"],
                "operatorWriteDenies": ["**/CUSTOM_GUIDE.md"],
            }),
            json!({}),
        ),
        PolicyMode::Host(&custom),
    );
    denied(
        &sh(&op_argv, &s, CAT, &[&example]),
        "operator read overrides rules exception",
    );
    denied(
        &sh(&op_argv, &s, WRITE, &[&guide]),
        "operator write overrides write exception",
    );
}
