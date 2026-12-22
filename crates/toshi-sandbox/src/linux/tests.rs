//! Platform policy, launch and isolation tests.
use crate::Refusal;
use std::path::PathBuf;

use crate::PolicyMode;
use crate::PolicyRules;
use crate::PrepareInput;
use crate::SandboxError;
use crate::SandboxPolicy;
use crate::linux::argv::{EphemeralBind, append_ephemeral_binds, bwrap_args_with_ephemeral};
use crate::linux::argv::{Inner, Private, Programs, bwrap_args, pasta_args, spawn};
use crate::linux::glob::{Walked, name_matches};
use crate::linux::mounts::{
    Covered, Mounts, Search, WalkBudget, WalkError, below, excepted, nameservers, walk,
    walk_with_budget,
};
use crate::linux::plan::{Network, Plan, Strict};
use crate::linux::seccomp::{
    AARCH64, ALLOW, EPERM, Insn, JEQ, JGE, LD_ABS, PIDFD, RET, TIOCLINUX, TIOCSTI, X32, X86_64,
    program,
};
use crate::linux::spawn::listening;
#[cfg(target_os = "linux")]
use crate::linux::spawn::{ensure, own, parent_path, resolves_in_system_bins, runner};
use crate::linux::{Bwrap, FAILED, HELPER, entry, landlock};
use crate::scratch::ScratchDir;
use serde_json::{Value, json};

const HOME: &str = "/h/ada";
const BACKEND: &str = "/work/repo";
const EXE: &str = "/opt/toshi/bin/toshi-agent";

fn helper() -> Vec<String> {
    vec![EXE.to_string(), "helper".to_string()]
}

/// The plan in the mode the policy's preset names for a test: `Plan::of` itself is host mode alone.
fn plan_by_preset(policy: &SandboxPolicy, request: &PrepareInput) -> Result<Plan, SandboxError> {
    match policy.policy_preset.as_str() {
        "none" => Plan::with_policy(policy, request, &helper(), PolicyMode::PolicyOnly),
        _ => Plan::of(policy, request, &helper()),
    }
}

/// A policy for `mode` with the backend as its one writable root and HOME set.
fn policy(mode: &str) -> SandboxPolicy {
    SandboxPolicy {
        policy_id: "pol-1".to_string(),
        mechanism: "bwrap".to_string(),
        network_mode: mode.to_string(),
        writable_roots: vec![BACKEND.to_string()],
        env: [("HOME".to_string(), HOME.to_string())]
            .into_iter()
            .collect(),
        ..Default::default()
    }
}

/// A Prepare for `policy` with the paths a terminal host fills for a plain checkout.
fn request(policy: &SandboxPolicy) -> PrepareInput {
    PrepareInput {
        policy: Some(policy.clone()),
        backend_root: BACKEND.to_string(),
        git_dir: format!("{BACKEND}/.git"),
        git_common_dir: format!("{BACKEND}/.git"),
        hooks_dir: format!("{BACKEND}/.git/hooks"),
        agent_home: format!("{HOME}/.local/share/toshi/agent"),
        ..Default::default()
    }
}

fn plan(policy: &SandboxPolicy) -> Plan {
    Plan::of(policy, &request(policy), &helper()).expect("the policy plans")
}

fn refused(policy: &SandboxPolicy) -> SandboxError {
    Plan::of(policy, &request(policy), &helper()).expect_err("the policy is refused")
}

fn strings(list: &[&str]) -> Vec<String> {
    list.iter().map(|text| (*text).to_string()).collect()
}

fn wire_policy() -> Value {
    json!({ "policyId": "pol-1", "mechanism": "bwrap", "networkMode": "none", "writableRoots": [BACKEND], "env": { "HOME": HOME } })
}

fn wire_request() -> Value {
    json!({
        "policy": wire_policy(),
        "backendRoot": BACKEND,
        "gitDir": format!("{BACKEND}/.git"),
        "gitCommonDir": format!("{BACKEND}/.git"),
        "hooksDir": format!("{BACKEND}/.git/hooks"),
        "agentHome": format!("{HOME}/.local/share/toshi/agent"),
    })
}

fn prepare(bwrap: &Bwrap, request: Value) -> Result<Vec<String>, SandboxError> {
    bwrap
        .prepare(&serde_json::from_value(request).unwrap())
        .map(|p| p.argv_prefix)
}
#[test]
fn probe_without_a_helper_reports_the_mechanism_and_why_it_does_not_run() {
    let h = Bwrap::new();
    let report = h.probe();
    assert_eq!(report["mechanism"], "bwrap");
    assert_eq!(report["supported"], false, "{report}");
    assert_eq!(
        report["networks"],
        json!({ "none": false, "proxied": false, "full": false }),
        "{report}"
    );
    assert!(
        report["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{report}"
    );
}

#[test]
fn prepare_without_a_helper_or_host_paths_is_unavailable_in_the_response() {
    let relative = Bwrap::new().with_helper(strings(&["toshi-agent", "helper"]));
    for (bwrap, request) in [
        (Bwrap::new(), wire_request()),
        (relative, wire_request()),
        (
            Bwrap::new().with_helper(helper()),
            json!({ "policy": wire_policy() }),
        ),
    ] {
        let error = prepare(&bwrap, request).unwrap_err();
        assert_eq!(error.kind, Refusal::Unavailable);
    }
}
#[test]
fn prepare_answers_the_helper_and_its_plan() {
    let h = Bwrap::new().with_helper(helper());
    let argv = prepare(&h, wire_request()).unwrap();
    assert_eq!(argv.len(), 5, "{argv:?}");
    assert_eq!(argv[..3], [EXE, "helper", "outer"]);
    assert_eq!(argv[4], "--");
    assert_eq!(
        Plan::parse(&argv[3]).expect("the word is a plan"),
        plan(&policy("none"))
    );
}

/// A binary that links the crate is its own helper on Linux: `Prepare` answers the running executable, then
/// `helper`. Anywhere else it has none, and `Prepare` is unavailable rather than a prefix that can't run.
#[test]
fn in_this_binary_the_helper_is_the_running_executable_on_linux_alone() {
    let response = prepare(&Bwrap::in_this_binary(), wire_request());
    if cfg!(target_os = "linux") {
        let exe = std::env::current_exe().expect("this test's executable");
        let argv = response.unwrap();
        assert_eq!(argv[0], exe.to_str().expect("a UTF-8 path"), "{argv:?}");
        assert_eq!(argv[1..3], [HELPER, "outer"], "{argv:?}");
    } else {
        assert_eq!(response.unwrap_err().kind, Refusal::Unavailable);
    }
}

/// `entry` takes a command line for the helper's only when its whole first word is `helper`: no other command,
/// no word that merely starts with it, and no `helper` later on the line. One it takes but can't run, with no
/// mode, plan or command, fails closed with the helper's own exit code.
#[test]
fn entry_runs_the_helper_only_on_its_own_first_word_and_fails_closed() {
    let words = |list: &[&str]| {
        list.iter()
            .map(std::ffi::OsString::from)
            .collect::<Vec<_>>()
    };
    for theirs in [
        &[][..],
        &["serve"],
        &["helpers", "outer", "{}", "--", "/bin/true"],
        &["serve", "helper"],
        &["--helper"],
    ] {
        assert_eq!(entry(&words(theirs)), None, "{theirs:?}");
    }
    for malformed in [
        &["helper"][..],
        &["helper", "outer"],
        &["helper", "outer", "{}", "--"],
        &["helper", "outer", "{}", "-x", "/bin/true"],
    ] {
        assert_eq!(entry(&words(malformed)), Some(FAILED), "{malformed:?}");
    }
}

#[test]
fn prepare_reads_no_file_so_every_command_under_one_policy_gets_one_prefix() {
    // The paths don't exist here: a Prepare that looked at them would answer differently once they did.
    let h = Bwrap::new().with_helper(helper());
    let first = prepare(&h, wire_request()).unwrap();
    assert_eq!(first, prepare(&h, wire_request()).unwrap());
    let mut other = wire_request();
    other["policy"]["readDenies"] = json!(["**/.env"]);
    assert_ne!(
        prepare(&h, other).unwrap(),
        first,
        "a new policy, a new prefix"
    );
}

#[test]
fn prepare_refuses_a_request_without_a_policy_or_with_a_bad_one() {
    let h = Bwrap::new().with_helper(helper());
    assert_eq!(
        prepare(&h, json!({})).unwrap_err().kind,
        Refusal::InvalidArgument
    );
    let mut bad = wire_request();
    bad["policy"]["networkMode"] = json!("open");
    assert_eq!(prepare(&h, bad).unwrap_err().kind, Refusal::InvalidArgument);
}

// ── The plan ────────────────────────────────────────────────────────────────

#[test]
fn the_plan_hides_ssh_and_the_data_folder_and_freezes_every_hooks_folder() {
    let mut p = policy("none");
    p.read_denies = strings(&["**/.env", "/etc/shadow", "**/.env"]);
    p.write_denies = strings(&["**/.git", "**/.mcp.json"]);
    let mut r = request(&p);
    r.git_common_dir = "/work/main/.git".to_string();
    r.hooks_dir = format!("{BACKEND}/ci/hooks");
    let empty = PolicyRules::empty();
    let minimal = Plan::with_policy(&p, &r, &helper(), PolicyMode::Host(&empty)).unwrap();
    assert_eq!(minimal.roots, [BACKEND]);
    assert_eq!(
        minimal.hidden,
        [
            "**/.env",
            "/etc/shadow",
            "/h/ada/.ssh",
            "/h/ada/.local/share/toshi/agent"
        ]
    );
    assert_eq!(
        minimal.frozen,
        [
            "**/.mcp.json",
            "/work/repo/.git/hooks",
            "/work/main/.git/hooks",
            "/work/repo/ci/hooks"
        ],
        "every .git is bound writable on itself, so none is frozen whole",
    );
    assert_eq!(minimal.git, ["/work/repo/.git", "/work/main/.git"]);
    assert_eq!(minimal.strict, None);
    assert_eq!(minimal.helper, helper());

    // Legacy `Plan::of` runs in host mode with the bundled rules merged and deduplicated.
    let plan = Plan::of(&p, &r, &helper()).unwrap();
    assert_eq!(plan.roots, [BACKEND]);
    assert_eq!(&plan.hidden[..2], ["**/.env", "/etc/shadow"]);
    for expected in [
        "/h/ada/.aws/**",
        "/h/ada/.ssh",
        "/h/ada/.local/share/toshi/agent",
    ] {
        assert!(plan.hidden.iter().any(|h| h == expected), "{expected}");
    }
    assert_eq!(
        plan.hidden.iter().filter(|h| *h == "**/.env").count(),
        1,
        "already-present policy entries are not duplicated by bundled rules"
    );
    assert!(!plan.frozen.iter().any(|f| f == "**/.git"));
    for expected in [
        "**/.mcp.json",
        "**/.git/config",
        "/work/repo/.git/config",
        "/work/main/.git/config",
        "**/AGENTS.md",
        "/work/repo/.git/hooks",
        "/work/main/.git/hooks",
        "/work/repo/ci/hooks",
    ] {
        assert!(plan.frozen.iter().any(|f| f == expected), "{expected}");
    }
    assert_eq!(
        plan.frozen.iter().filter(|f| *f == "**/.mcp.json").count(),
        1
    );
    assert_eq!(plan.git, ["/work/repo/.git", "/work/main/.git"]);
    assert_eq!(plan.strict, None);
    assert_eq!(plan.helper, helper());
}

#[test]
fn tmpdir_and_the_cache_root_are_roots_and_strict_reads_carry_home_and_the_allows() {
    let mut p = policy("none");
    p.env.insert("TMPDIR".to_string(), "/work/tmp/".to_string());
    p.cache_root = "/h/ada/.cache/toshi".to_string();
    p.strict_reads = true;
    p.read_allows = strings(&["/work/repo/**", "/h/ada/.rustup", "/h/ada/.rustup/"]);
    let plan = plan(&p);
    assert_eq!(
        plan.roots,
        ["/work/repo", "/work/tmp", "/h/ada/.cache/toshi"]
    );
    assert_eq!(
        plan.strict,
        Some(Strict {
            home: HOME.to_string(),
            allows: strings(&["/work/repo", "/h/ada/.rustup"])
        })
    );
}

#[test]
fn each_network_mode_carries_what_linux_needs() {
    assert_eq!(plan(&policy("none")).network, Network::None);
    for proxy in [
        "http://127.0.0.1:4321",
        "http://localhost:4321/",
        "127.0.0.1:4321",
    ] {
        let mut p = policy("proxied");
        p.env.insert("HTTP_PROXY".to_string(), proxy.to_string());
        assert_eq!(plan(&p).network, Network::Proxied { port: 4321 }, "{proxy}");
    }
    let mut p = policy("full");
    p.allow_ports = vec![8080, 5432, 8080];
    assert_eq!(
        plan(&p).network,
        Network::Full {
            ports: vec![8080, 5432]
        }
    );
}

/// A change to a policy.
type Edit = Box<dyn Fn(&mut SandboxPolicy)>;

#[test]
fn a_policy_the_helper_cannot_carry_out_is_the_callers_error() {
    let cases: Vec<(&str, Edit)> = vec![
        (
            "a relative root",
            Box::new(|p| p.writable_roots.push("work/other".to_string())),
        ),
        (
            "a .. name",
            Box::new(|p| p.read_denies.push("/work/repo/../etc".to_string())),
        ),
        (
            "an empty name",
            Box::new(|p| p.write_denies.push("/work//repo".to_string())),
        ),
        (
            "a NUL",
            Box::new(|p| p.read_denies.push("/work/a\0b".to_string())),
        ),
        (
            "a pattern root",
            Box::new(|p| p.writable_roots.push("**/build".to_string())),
        ),
        (
            "a glob root",
            Box::new(|p| p.writable_roots.push("/work/*".to_string())),
        ),
        (
            "a relative pattern",
            Box::new(|p| p.read_denies.push(".env".to_string())),
        ),
        (
            "no backend root",
            Box::new(|p| p.writable_roots = vec!["/work/other".to_string()]),
        ),
        ("no HOME", Box::new(|p| drop(p.env.remove("HOME")))),
        (
            "a relative TMPDIR",
            Box::new(|p| drop(p.env.insert("TMPDIR".to_string(), "tmp".to_string()))),
        ),
        (
            "port 0",
            Box::new(|p| {
                p.network_mode = "full".to_string();
                p.allow_ports = vec![0];
            }),
        ),
        (
            "a port past u16",
            Box::new(|p| {
                p.network_mode = "full".to_string();
                p.allow_ports = vec![70000];
            }),
        ),
        (
            "proxied without a proxy",
            Box::new(|p| p.network_mode = "proxied".to_string()),
        ),
        (
            "a proxy off this machine",
            Box::new(|p| {
                p.network_mode = "proxied".to_string();
                p.env
                    .insert("HTTP_PROXY".to_string(), "http://10.0.0.2:3128".to_string());
            }),
        ),
        (
            "a proxy on IPv6",
            Box::new(|p| {
                p.network_mode = "proxied".to_string();
                p.env
                    .insert("HTTP_PROXY".to_string(), "http://[::1]:3128".to_string());
            }),
        ),
    ];
    for (name, edit) in cases {
        let mut p = policy("none");
        edit(&mut p);
        assert_eq!(refused(&p).kind, Refusal::InvalidArgument, "{name}");
    }
    // The harmless twins: the same shapes, written well, plan.
    let mut p = policy("full");
    p.writable_roots.push("/work/other/**".to_string());
    p.read_denies = strings(&["/work/repo/.env/", "**/secrets/**"]);
    p.allow_ports = vec![1, 65535];
    p.env.insert("TMPDIR".to_string(), "/work/tmp".to_string());
    assert_eq!(plan(&p).roots, ["/work/repo", "/work/other", "/work/tmp"]);
}

#[test]
fn a_tilde_spec_is_under_home_in_every_list_and_none_reaches_the_plan_as_written() {
    // The policy lists a deny as written and resolved: `~/.aws/**` beside where its link points.
    let mut p = policy("none");
    p.read_denies = strings(&["~/.ssh/**", "~/.aws/**", "/u/.aws/**", "**/.env"]);
    p.read_exceptions = strings(&["~/.ssh/config"]);
    p.write_denies = strings(&["~/.gitconfig", "~/.config/git/"]);
    p.strict_reads = true;
    p.read_allows = strings(&["~/.rustup/**", "~"]);
    let empty = PolicyRules::empty();
    let minimal = Plan::with_policy(&p, &request(&p), &helper(), PolicyMode::Host(&empty)).unwrap();
    assert_eq!(
        minimal.hidden,
        [
            "/h/ada/.ssh/**",
            "/h/ada/.aws/**",
            "/u/.aws/**",
            "**/.env",
            "/h/ada/.ssh",
            "/h/ada/.local/share/toshi/agent"
        ]
    );
    assert_eq!(minimal.exceptions, ["/h/ada/.ssh/config"]);
    assert_eq!(
        minimal.frozen,
        [
            "/h/ada/.gitconfig",
            "/h/ada/.config/git",
            "/work/repo/.git/hooks"
        ]
    );
    assert_eq!(
        minimal.strict,
        Some(Strict {
            home: HOME.to_string(),
            allows: strings(&["/h/ada/.rustup", "/h/ada"]),
        })
    );
    let plan = plan(&p);
    for spec in plan
        .hidden
        .iter()
        .chain(&plan.exceptions)
        .chain(&plan.frozen)
    {
        assert!(!spec.starts_with('~'), "unexpanded tilde: {spec}");
    }
    assert_eq!(
        plan.hidden
            .iter()
            .filter(|h| *h == "/h/ada/.aws/**")
            .count(),
        1
    );
    assert_eq!(
        plan.frozen
            .iter()
            .filter(|f| *f == "/h/ada/.gitconfig")
            .count(),
        1
    );
    // The twins: a `~` that isn't the user's own home, or that climbs out of it, is refused.
    for spec in ["~eve/.ssh/**", "~.ssh", "~/../etc/**"] {
        let mut p = policy("none");
        p.read_denies = strings(&[spec]);
        assert_eq!(refused(&p).kind, Refusal::InvalidArgument, "{spec}");
    }
}

#[test]
fn a_plan_and_an_inner_plan_survive_their_argv_word() {
    let mut p = policy("full");
    p.allow_ports = vec![8080];
    p.strict_reads = true;
    p.read_denies = strings(&["/path with \"quotes\" and spaces"]);
    let plan = plan(&p);
    assert_eq!(Plan::parse(&plan.word()).unwrap(), plan);
    let inner = Inner {
        reads: Some(strings(&["/", "/h/x y"])),
        bridge: None,
    };
    assert_eq!(Inner::parse(&inner.word()).unwrap(), inner);
    assert!(Plan::parse("{").is_err() && Inner::parse("[]").is_err());
}

// ── Patterns ────────────────────────────────────────────────────────────────

#[test]
fn a_name_glob_matches_within_one_name() {
    for (glob, name) in [
        ("*", ".env"),
        (".env*", ".env.local"),
        ("*.pem", "id.pem"),
        ("a?c", "abc"),
        ("*a*b", "xaxb"),
        ("**", "x"),
    ] {
        assert!(name_matches(glob, name), "{glob} {name}");
    }
    for (glob, name) in [
        (".env", ".env.local"),
        ("*.pem", "id.pem.bak"),
        ("a?c", "ac"),
        ("x*", "ax"),
        ("", "a"),
    ] {
        assert!(!name_matches(glob, name), "{glob} {name}");
    }
}

#[test]
fn a_walked_pattern_matches_a_paths_last_names_at_any_depth() {
    let names = |path: &str| -> Vec<String> { path.split('/').map(str::to_string).collect() };
    let matches = |spec: &str, path: &str| {
        let names = names(path);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        Walked::of(spec).expect("a walked pattern").matches(&names)
    };
    assert!(matches("**/.env", ".env") && matches("**/.env", "a/b/.env"));
    assert!(!matches("**/.env", "a/.env/b") && !matches("**/.env", "a/x.env"));
    assert!(
        matches("**/.git/hooks/**", "sub/.git/hooks"),
        "a trailing /** names the folder, mounted whole"
    );
    assert!(
        matches("**/a/**/b", "x/a/b")
            && matches("**/a/**/b", "a/y/z/b")
            && !matches("**/a/**/b", "a/y/c")
    );
    assert!(Walked::of("/abs/.env").is_none());
    assert!(
        Walked::of("**/.env").unwrap().may_end(".env")
            && !Walked::of("**/.env").unwrap().may_end("x")
    );
}

// ── The argv ────────────────────────────────────────────────────────────────

fn programs() -> Programs {
    Programs {
        bwrap: "/usr/bin/bwrap".to_string(),
        runner: Some(strings(&["/usr/bin/env"])),
        pasta: Some("/usr/bin/pasta".to_string()),
        socat: Some("/usr/bin/socat".to_string()),
    }
}

fn private() -> Private {
    Private {
        folder: "/run/user/7/toshi-sandbox/toshi-sandbox-1-0-0".to_string(),
    }
}

fn mounts() -> Mounts {
    Mounts {
        roots: strings(&["/work/repo", "/work/tmp"]),
        tmpdir: None,
        cache_root: None,
        git: strings(&["/work/repo/.git"]),
        frozen: strings(&["/work/repo/.git/hooks"]),
        write_rebinds: Vec::new(),
        write_exceptions: Vec::new(),
        absent_frozen: Vec::new(),
        hidden: vec![
            Covered {
                path: "/h/ada/.ssh".to_string(),
                folder: true,
            },
            Covered {
                path: "/work/repo/.env".to_string(),
                folder: false,
            },
        ],
        ancestor_hidden: Vec::new(),
        session_tmp_parent: None,
        reads: None,
        resolv: Some((
            "/run/systemd/resolve/resolv.conf".to_string(),
            "/run/systemd/resolve/stub-resolv.conf".to_string(),
        )),
    }
}

/// Where `words` appear in a row in `argv`.
fn at(argv: &[String], words: &[&str]) -> usize {
    argv.windows(words.len())
        .position(|w| w == words)
        .unwrap_or_else(|| panic!("{words:?} isn't in {argv:?}"))
}

#[test]
fn bwrap_mounts_in_the_order_each_must_win() {
    let argv = bwrap_args(
        &plan(&policy("none")),
        &mounts(),
        "/usr/bin/bwrap",
        &private(),
    );
    assert_eq!(argv[..4], ["/usr/bin/bwrap", "--ro-bind", "/", "/"]);
    for flag in [
        "--die-with-parent",
        "--new-session",
        "--unshare-ipc",
        "--unshare-pid",
        "--unshare-net",
    ] {
        assert!(argv.iter().any(|word| word == flag), "{flag}");
    }
    let order = [
        at(&argv, &["--bind", "/work/repo", "/work/repo"]),
        at(&argv, &["--bind", "/work/tmp", "/work/tmp"]),
        at(&argv, &["--bind", "/work/repo/.git", "/work/repo/.git"]),
        at(
            &argv,
            &[
                "--ro-bind",
                "/work/repo/.git/hooks",
                "/work/repo/.git/hooks",
            ],
        ),
        at(&argv, &["--perms", "000", "--tmpfs", "/h/ada/.ssh"]),
        at(&argv, &["--ro-bind", "/dev/null", "/work/repo/.env"]),
        at(
            &argv,
            &[
                "--ro-bind",
                "/run/systemd/resolve/resolv.conf",
                "/run/systemd/resolve/stub-resolv.conf",
            ],
        ),
        at(
            &argv,
            &[
                "--ro-bind",
                "/run/user/7/toshi-sandbox",
                "/run/user/7/toshi-sandbox",
            ],
        ),
        at(&argv, &["--ro-bind", &private().folder, &private().folder]),
        at(&argv, &["--ro-bind", EXE, &private().helper()]),
    ];
    assert!(order.is_sorted(), "{order:?} in {argv:?}");
    assert_eq!(argv.last().map(String::as_str), Some("--"));
}

/// A worktree the agent made under its own home (P0): the home's tmpfs goes down first, `700` like each folder on
/// the way to the worktree so a setuid bwrap can make its mount points, the worktree binds on it, its `.env` and
/// hooks still win over that bind, and only after every mount, ephemeral ones too, is each folder made `111`,
/// deepest first, and the home read-only.
#[test]
fn a_root_inside_a_hidden_folder_binds_on_its_tmpfs_and_what_hides_inside_the_root_still_wins() {
    let (home, wt) = ("/h/ada/.toshi", "/h/ada/.toshi/worktree/r/wt1");
    let mut m = mounts();
    m.roots = strings(&[wt]);
    m.git = vec![format!("{wt}/.git")];
    m.frozen = vec![format!("{wt}/.git/hooks")];
    m.hidden[1].path = format!("{wt}/.env");
    m.ancestor_hidden = strings(&[home]);
    let binds = [ephemeral(7, "/h/ada/.toshi/creds/token")];
    let argv = bwrap_args_with_ephemeral(
        &plan(&policy("none")),
        &m,
        "/usr/bin/bwrap",
        &private(),
        None,
        &binds,
    )
    .expect("the bind is one bwrap can carry out");
    let (hooks, env) = (format!("{wt}/.git/hooks"), format!("{wt}/.env"));
    let order = [
        at(&argv, &["--perms", "700", "--tmpfs", home]),
        at(
            &argv,
            &["--perms", "700", "--dir", "/h/ada/.toshi/worktree"],
        ),
        at(
            &argv,
            &["--perms", "700", "--dir", "/h/ada/.toshi/worktree/r"],
        ),
        at(&argv, &["--bind", wt, wt]),
        at(&argv, &["--ro-bind", &hooks, &hooks]),
        at(&argv, &["--ro-bind", "/dev/null", &env]),
        at(&argv, &["--ro-bind", EXE, &private().helper()]),
        at(&argv, &["--ro-bind-data", "7", "/h/ada/.toshi/creds/token"]),
        at(&argv, &["--chmod", "111", "/h/ada/.toshi/worktree/r"]),
        at(&argv, &["--chmod", "111", "/h/ada/.toshi/worktree"]),
        at(&argv, &["--chmod", "111", home, "--remount-ro", home]),
        at(&argv, &["--cap-drop", "ALL", "--"]),
    ];
    assert!(order.is_sorted(), "{order:?} in {argv:?}");
    assert!(
        !argv.windows(2).any(|w| w == ["--dir", wt]),
        "the root is bound, not made: {argv:?}"
    );
    assert_eq!(
        argv.iter().filter(|w| *w == "--tmpfs").count(),
        2,
        "{argv:?}"
    );

    // Twin: a hidden folder no root sits inside is a `000` tmpfs after the roots, and nothing is remounted.
    let argv = bwrap_args(
        &plan(&policy("none")),
        &mounts(),
        "/usr/bin/bwrap",
        &private(),
    );
    assert!(
        at(&argv, &["--bind", "/work/repo", "/work/repo"])
            < at(&argv, &["--perms", "000", "--tmpfs", "/h/ada/.ssh"]),
        "{argv:?}"
    );
    assert!(
        !argv
            .iter()
            .any(|w| ["--remount-ro", "--dir", "--chmod", "111", "700"].contains(&w.as_str())),
        "{argv:?}"
    );
}
fn ephemeral(fd: i32, dest: &str) -> EphemeralBind {
    EphemeralBind {
        fd,
        dest: PathBuf::from(dest),
    }
}

#[test]
fn an_ephemeral_bind_mounts_after_every_other_mount_and_before_the_capability_drop() {
    let binds = [
        ephemeral(7, "/run/creds/token"),
        ephemeral(9, "/h/ada/.pgpass"),
    ];
    let argv = bwrap_args_with_ephemeral(
        &plan(&policy("none")),
        &mounts(),
        "/usr/bin/bwrap",
        &private(),
        None,
        &binds,
    )
    .expect("every bind is one bwrap can carry out");
    let order = [
        at(&argv, &["--ro-bind", "/", "/"]),
        at(&argv, &["--bind", "/work/repo", "/work/repo"]),
        at(&argv, &["--perms", "000", "--tmpfs", "/h/ada/.ssh"]),
        at(&argv, &["--ro-bind", &private().folder, &private().folder]),
        at(&argv, &["--ro-bind", EXE, &private().helper()]),
        at(&argv, &["--ro-bind-data", "7", "/run/creds/token"]),
        at(&argv, &["--ro-bind-data", "9", "/h/ada/.pgpass"]),
        at(&argv, &["--cap-drop", "ALL", "--"]),
    ];
    assert!(order.is_sorted(), "{order:?} in {argv:?}");
    assert_eq!(order[0], 1, "{argv:?}");
    assert_eq!(order[7] + 3, argv.len(), "{argv:?}");
}

/// The harmless twin of an_ephemeral_bind_with_no_descriptor_or_a_relative_destination_refuses_the_argv.
#[test]
fn no_ephemeral_bind_leaves_the_argv_as_it_was() {
    for p in [policy("none"), policy("full")] {
        let argv = bwrap_args_with_ephemeral(
            &plan(&p),
            &mounts(),
            "/usr/bin/bwrap",
            &private(),
            None,
            &[],
        )
        .expect("no bind refuses nothing");
        assert_eq!(
            argv,
            bwrap_args(&plan(&p), &mounts(), "/usr/bin/bwrap", &private())
        );
        assert!(
            !argv.iter().any(|word| word == "--ro-bind-data"),
            "{argv:?}"
        );
    }
}

#[test]
fn an_ephemeral_bind_with_no_descriptor_or_a_relative_destination_refuses_the_argv() {
    for bad in [
        ephemeral(-1, "/run/creds/token"),
        ephemeral(5, "run/creds/token"),
        ephemeral(5, ""),
    ] {
        let binds = [ephemeral(4, "/run/creds/first"), bad.clone()];
        let refused = bwrap_args_with_ephemeral(
            &plan(&policy("none")),
            &mounts(),
            "/usr/bin/bwrap",
            &private(),
            None,
            &binds,
        );
        assert!(refused.is_err(), "{bad:?}: {refused:?}");
        let mut argv = strings(&["/usr/bin/bwrap", "--ro-bind", "/", "/"]);
        assert!(
            append_ephemeral_binds(&mut argv, &binds).is_err(),
            "{bad:?}"
        );
        assert_eq!(
            argv,
            strings(&["/usr/bin/bwrap", "--ro-bind", "/", "/"]),
            "a refused bind left words behind"
        );
    }
}

#[test]
fn every_mode_drops_every_capability_and_full_keeps_pastas_namespace() {
    // Run by root bwrap makes no user namespace and keeps root's capabilities, and in `full` pasta maps this user
    // to root: so none, proxied and full each drop them all, last before bwrap's `--`.
    let mut proxied = policy("proxied");
    proxied.env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:4321".to_string(),
    );
    for p in [policy("none"), proxied, policy("full")] {
        let argv = bwrap_args(&plan(&p), &mounts(), "/usr/bin/bwrap", &private());
        let dropped = at(&argv, &["--cap-drop", "ALL", "--"]);
        assert_eq!(dropped + 3, argv.len(), "{}: {argv:?}", p.network_mode);
        assert!(
            dropped > at(&argv, &["--ro-bind", EXE, &private().helper()]),
            "{}: {argv:?}",
            p.network_mode
        );
    }
    let full = bwrap_args(
        &plan(&policy("full")),
        &mounts(),
        "/usr/bin/bwrap",
        &private(),
    );
    assert!(!full.iter().any(|word| word == "--unshare-net"), "{full:?}");
}

#[test]
fn pasta_forwards_no_port_but_the_allowed_ones_and_unmaps_this_machine() {
    let argv = pasta_args("/usr/bin/pasta", &[], (1000, 1001));
    assert_eq!(
        argv,
        strings(&[
            "/usr/bin/pasta",
            "-q",
            "--config-net",
            "--no-map-gw",
            "-D",
            "none",
            "--runas",
            "1000:1001",
            "-t",
            "none",
            "-u",
            "none",
            "-U",
            "none",
            "-T",
            "none",
            "--",
        ])
    );
    let argv = pasta_args("/usr/bin/pasta", &[8080, 5432], (1, 1));
    at(&argv, &["-T", "8080", "-T", "5432", "--"]);
    assert!(!argv.windows(2).any(|w| w == ["-T", "none"]), "{argv:?}");
}

#[test]
fn a_spawn_runs_the_helper_inside_the_box_from_its_own_folder() {
    let mut p = policy("proxied");
    p.env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:4321".to_string(),
    );
    let plan = plan(&p);
    let mut m = mounts();
    m.reads = Some(strings(&["/work/repo", "/usr"]));
    let argv = spawn(&plan, &m, &programs(), &private(), (1000, 1000), &[]);
    assert_eq!(argv[0], "/usr/bin/bwrap", "proxied runs no pasta");
    let split = at(&argv, &["--", &private().helper(), "helper", "inner"]);
    assert_eq!(
        argv[split + 4..],
        [private().inner(), "--".to_string()],
        "the inner plan is a file in the spawn's folder"
    );
    let inner = Inner::of(&plan, &m, &private());
    assert_eq!(inner.reads, m.reads);
    let word = inner.word();
    assert!(!word.contains("socat"), "the plan names no program: {word}");
    let bridge = inner.bridge.expect("proxied bridges the proxy's port");
    assert_eq!(
        (bridge.socket.as_str(), bridge.port),
        (private().socket().as_str(), 4321)
    );

    let addresses = strings(&["198.51.100.7", "fd7a::1"]);
    let full = spawn(
        &self::plan(&policy("full")),
        &m,
        &programs(),
        &private(),
        (1000, 1000),
        &addresses,
    );
    assert_eq!(full[0], "/usr/bin/pasta");
    at(
        &full,
        &[
            "--",
            "/usr/bin/env",
            EXE,
            "helper",
            "netns",
            "198.51.100.7,fd7a::1",
            "--",
            "/usr/bin/bwrap",
        ],
    );
    assert!(
        at(&full, &["netns", "198.51.100.7,fd7a::1"]) < at(&full, &["--", &private().helper()])
    );
    // pasta runs only a program its AppArmor profile names, one resolving in a system folder, then the helper.
    // Which one is this host's to say, so only Linux, where the helper finds it, checks it.
    #[cfg(target_os = "linux")]
    {
        let runner = runner().expect("a program pasta may run");
        assert!(
            resolves_in_system_bins(&runner[0]),
            "the program pasta runs resolves in a system folder: {}",
            runner[0]
        );
        assert!(
            runner.len() == 1 || runner[1] == "-c",
            "a program that isn't env needs the words that make it run the ones after: {runner:?}"
        );
    }
    let bare = spawn(
        &self::plan(&policy("full")),
        &m,
        &programs(),
        &private(),
        (1000, 1000),
        &[],
    );
    at(
        &bare,
        &["--", "/usr/bin/env", EXE, "helper", "netns", "-", "--"],
    );
    let none = self::plan(&policy("none"));
    at(
        &spawn(&none, &m, &programs(), &private(), (1000, 1000), &[]),
        &["helper", "inner", &private().inner(), "--"],
    );
    assert_eq!(Inner::of(&none, &m, &private()).bridge, None);
}

#[cfg(target_os = "linux")]
#[test]
fn the_program_pasta_runs_is_one_that_resolves_in_a_system_folder() {
    // pasta runs only a program its AppArmor profile allows, by resolved path: a link out of /bin and /usr/bin,
    // as a distro's env can be, is one it can't start.
    assert!(resolves_in_system_bins(
        &crate::linux::spawn::find("bwrap").expect("bwrap")
    ));
    let t = Tree::new(&["link"]);
    t.write("link/command");
    t.link(&t.path("link/command"), "link/env");
    assert!(crate::linux::spawn::find("env").is_ok() || crate::linux::spawn::find("sh").is_ok());
    assert!(
        !resolves_in_system_bins(&t.path("link/env")),
        "a program outside /bin and /usr/bin is not one pasta may run"
    );
}

// ── The filter and the domain ───────────────────────────────────────────────

/// What a cBPF program answers for a call.
fn answer(program: &[Insn], arch: u32, nr: u32, arg0: u32) -> u32 {
    answer_args(program, arch, nr, u64::from(arg0), 0)
}

/// Lay out the kernel's little-endian `seccomp_data` independently of the filter's load offsets.
fn answer_args(program: &[Insn], arch: u32, nr: u32, arg0: u64, arg1: u64) -> u32 {
    let mut data = [0u8; 64];
    data[0..4].copy_from_slice(&nr.to_le_bytes());
    data[4..8].copy_from_slice(&arch.to_le_bytes());
    data[16..24].copy_from_slice(&arg0.to_le_bytes());
    data[24..32].copy_from_slice(&arg1.to_le_bytes());
    let (mut pc, mut acc) = (0usize, 0u32);
    loop {
        let insn = program[pc];
        let jump = |hit: bool| 1 + usize::from(if hit { insn.jt } else { insn.jf });
        match insn.code {
            LD_ABS => {
                let offset = usize::try_from(insn.k).expect("load offset fits");
                assert_eq!(offset % 4, 0, "unaligned load at {offset}");
                assert!(offset <= data.len() - 4, "out-of-bounds load at {offset}");
                acc = u32::from_le_bytes(data[offset..offset + 4].try_into().expect("one word"));
                pc += 1;
            }
            JEQ => pc += jump(acc == insn.k),
            JGE => pc += jump(acc >= insn.k),
            RET => return insn.k,
            other => panic!("no code {other:#x}"),
        }
    }
}

#[test]
fn the_filter_checks_only_the_low_word_of_terminal_ioctl_commands() {
    for arch in [X86_64, AARCH64] {
        let p = program(arch);
        let call = |nr, arg0, arg1| answer_args(&p, arch.audit, nr, arg0, arg1);
        for cmd in [
            u64::from(TIOCSTI),
            (0xdead_beef_u64 << 32) | u64::from(TIOCSTI),
            u64::from(TIOCLINUX),
            (1_u64 << 32) | u64::from(TIOCLINUX),
        ] {
            assert_eq!(call(arch.ioctl, 0, cmd), EPERM, "ioctl {cmd:#x}");
        }
        assert_eq!(call(arch.ioctl, 0, 0x5413), ALLOW, "TIOCGWINSZ");
        assert_eq!(call(arch.socket, 1, 0), EPERM, "AF_UNIX");
        assert_eq!(call(arch.socket, 2, 0), ALLOW, "AF_INET");
        assert_eq!(
            call(arch.socket, 16, u64::from(TIOCSTI)),
            ALLOW,
            "AF_NETLINK"
        );
        if arch.x32 {
            assert_eq!(call(X32 | arch.ioctl, 0, 0x5413), EPERM, "x32 ioctl");
        }
    }
}

#[test]
fn the_filter_refuses_unix_sockets_io_uring_x32_and_any_foreign_arch() {
    const X86: u32 = 0xc000_003e;
    let p = program(X86_64);
    assert_eq!(answer(&p, X86, 41, 1), EPERM, "socket(AF_UNIX)");
    assert_eq!(answer(&p, X86, 41, 2), ALLOW, "socket(AF_INET), the twin");
    assert_eq!(answer(&p, X86, 41, 10), ALLOW, "socket(AF_INET6)");
    for nr in [425, 426, 427] {
        assert_eq!(answer(&p, X86, nr, 0), EPERM, "io_uring {nr}");
    }
    assert_eq!(answer(&p, X86, X32 | 41, 1), EPERM, "socket on x32");
    assert_eq!(answer(&p, X86, X32, 0), EPERM, "any x32 number");
    assert_eq!(answer(&p, 0x4000_0003, 0, 0), EPERM, "i386, a foreign arch");
    assert_eq!(
        answer(&p, X86, 0, 1),
        ALLOW,
        "read, with a first argument of 1"
    );
    assert_eq!(answer(&p, X86, 424, 1), ALLOW);

    const ARM: u32 = 0xc000_00b7;
    let p = program(AARCH64);
    assert_eq!(answer(&p, ARM, 198, 1), EPERM);
    assert_eq!(answer(&p, ARM, 41, 1), ALLOW, "41 isn't socket on aarch64");
    assert_eq!(answer(&p, X86, 41, 2), EPERM, "x86_64 is foreign there");
    assert_eq!(answer(&p, ARM, 426, 0), EPERM);
}

#[test]
fn the_filter_refuses_calls_into_another_process_on_each_arch_and_allows_their_neighbours() {
    // x86_64: ptrace 101, process_vm_readv 310, process_vm_writev 311, pidfd_getfd 438, process_madvise 440.
    const X86: u32 = 0xc000_003e;
    let p = program(X86_64);
    for (nr, name) in [
        (101, "ptrace"),
        (310, "process_vm_readv"),
        (311, "process_vm_writev"),
        (438, "pidfd_getfd"),
        (440, "process_madvise"),
    ] {
        assert_eq!(answer(&p, X86, nr, 0), EPERM, "{name} on x86_64");
        assert_eq!(answer(&p, X86, X32 | nr, 0), EPERM, "{name} on x32");
    }
    // Twin: the numbers beside them, and aarch64's trace numbers, which are other calls on x86_64.
    for nr in [100, 102, 309, 312, 437, 439, 441, 117, 270, 271] {
        assert_eq!(answer(&p, X86, nr, 0), ALLOW, "x86_64 call {nr}");
    }

    // aarch64: ptrace 117, process_vm_readv 270, process_vm_writev 271, pidfd_getfd 438, process_madvise 440.
    const ARM: u32 = 0xc000_00b7;
    let p = program(AARCH64);
    for (nr, name) in [
        (117, "ptrace"),
        (270, "process_vm_readv"),
        (271, "process_vm_writev"),
        (438, "pidfd_getfd"),
        (440, "process_madvise"),
    ] {
        assert_eq!(answer(&p, ARM, nr, 0), EPERM, "{name} on aarch64");
        assert_eq!(answer(&p, X86, nr, 0), EPERM, "{name} from a foreign arch");
    }
    for nr in [116, 118, 269, 272, 437, 439, 441, 101, 310, 311] {
        assert_eq!(answer(&p, ARM, nr, 0), ALLOW, "aarch64 call {nr}");
    }
}

#[test]
fn this_architecture_has_a_filter() {
    if matches!(std::env::consts::ARCH, "x86_64" | "aarch64") {
        assert!(crate::linux::seccomp::arch().is_some());
    }
}

/// The table's numbers are the C library's for the architecture this builds for.
#[cfg(target_os = "linux")]
#[test]
fn this_architecture_s_numbers_are_libc_s() {
    let Some(arch) = crate::linux::seccomp::arch() else {
        return;
    };
    let number = |nr: libc::c_long| u32::try_from(nr).expect("a call number fits");
    assert_eq!(arch.socket, number(libc::SYS_socket));
    assert_eq!(arch.ioctl, number(libc::SYS_ioctl));
    assert_eq!(TIOCSTI, u32::try_from(libc::TIOCSTI).expect("TIOCSTI fits"));
    assert_eq!(
        TIOCLINUX,
        u32::try_from(libc::TIOCLINUX).expect("TIOCLINUX fits")
    );
    assert_eq!(
        arch.trace,
        [
            number(libc::SYS_ptrace),
            number(libc::SYS_process_vm_readv),
            number(libc::SYS_process_vm_writev),
        ]
    );
    assert_eq!(
        PIDFD,
        [
            number(libc::SYS_pidfd_getfd),
            number(libc::SYS_process_madvise),
        ]
    );
}

#[test]
fn a_domain_without_strict_reads_only_scopes_and_one_with_them_handles_refer() {
    assert_eq!(landlock::handled(None), 0);
    let handled = landlock::handled(Some(&[]));
    assert_eq!(
        handled,
        landlock::READ_FILE | landlock::READ_DIR | landlock::EXECUTE | landlock::REFER
    );
    assert_eq!(landlock::allowed(true), handled);
    assert_eq!(
        landlock::allowed(false),
        landlock::READ_FILE | landlock::EXECUTE,
        "a file's rule carries no folder right"
    );
}

#[test]
fn the_bridge_waits_for_a_loopback_listener_on_its_port() {
    let table = "  sl  local_address rem_address   st tx_queue rx_queue
   0: 0100007F:10E1 00000000:0000 0A 0:0
   1: 00000000:1F90 00000000:0000 0A 0:0
   2: 0100007F:1F91 0100007F:9C40 01 0:0
";
    assert!(listening(table, 4321));
    assert!(!listening(table, 8080), "on every address, not loopback");
    assert!(!listening(table, 8081), "established, not listening");
}

#[test]
fn a_resolver_file_names_its_servers_in_order() {
    let text = "# x
nameserver 127.0.0.53
options edns0
nameserver   1.1.1.1
nameserver ::1
nameserver bad
search x
";
    let servers: Vec<String> = nameservers(text).iter().map(ToString::to_string).collect();
    assert_eq!(servers, ["127.0.0.53", "1.1.1.1", "::1"]);
    assert!(below("/a/b", "/a") && below("/a", "/") && !below("/a", "/a") && !below("/ab", "/a"));
}

// ── What a plan covers on disk ──────────────────────────────────────────────

/// A test's own folder tree, removed when it drops.
struct Tree {
    dir: ScratchDir,
}

impl Tree {
    fn new(folders: &[&str]) -> Tree {
        let dir = ScratchDir::canonical("tsbw");
        for folder in folders {
            dir.mkdir(folder);
        }
        Tree { dir }
    }

    fn path(&self, relative: &str) -> String {
        self.dir
            .join(relative)
            .to_str()
            .expect("a UTF-8 temp path")
            .to_string()
    }

    fn write(&self, relative: &str) {
        self.dir.write(relative, b"x");
    }

    fn link(&self, target: &str, relative: &str) {
        std::os::unix::fs::symlink(target, self.dir.join(relative)).expect("the link is made");
    }

    /// A plan for this tree: `p` its backend, HOME `h`.
    fn plan(&self, edit: impl FnOnce(&mut SandboxPolicy)) -> Plan {
        self.plan_in("p", edit)
    }

    /// A host-mode plan for this tree with explicit `rules`, `p` its backend, HOME `h`.
    fn plan_with_rules(&self, rules: &PolicyRules, edit: impl FnOnce(&mut SandboxPolicy)) -> Plan {
        let mut policy = policy("none");
        policy.writable_roots = vec![self.path("p")];
        policy.env.insert("HOME".to_string(), self.path("h"));
        edit(&mut policy);
        let request = PrepareInput {
            policy: Some(policy.clone()),
            backend_root: self.path("p"),
            git_dir: self.path("p/.git"),
            git_common_dir: self.path("p/.git"),
            hooks_dir: self.path("p/.git/hooks"),
            agent_home: self.path("a"),
            ..Default::default()
        };
        Plan::with_policy(&policy, &request, &helper(), PolicyMode::Host(rules))
            .expect("the tree's policy plans")
    }

    /// A plan for this tree with `backend` its backend and first writable root, HOME `h`.
    fn plan_in(&self, backend: &str, edit: impl FnOnce(&mut SandboxPolicy)) -> Plan {
        let mut policy = policy("none");
        policy.writable_roots = vec![self.path(backend)];
        policy.env.insert("HOME".to_string(), self.path("h"));
        edit(&mut policy);
        let request = PrepareInput {
            policy: Some(policy.clone()),
            backend_root: self.path(backend),
            git_dir: self.path("p/.git"),
            git_common_dir: self.path("p/.git"),
            hooks_dir: self.path("p/.git/hooks"),
            agent_home: self.path("a"),
            ..Default::default()
        };
        plan_by_preset(&policy, &request).expect("the tree's policy plans")
    }
}

#[test]
fn custom_instruction_rules_survive_the_helper_boundary() {
    let tree = Tree::new(&["p", "h"]);
    let target = tree.path("p/local-instructions");
    tree.write("p/local-instructions");
    let mut p = policy("none");
    p.writable_roots = vec![tree.path("p")];
    p.write_denies = strings(&["**/local-instructions"]);
    p.write_exceptions = vec![target.clone()];
    let mut input = request(&p);
    input.backend_root = tree.path("p");
    let mut rules = crate::PolicyRules::bundled().unwrap().clone();
    rules.instruction_paths.clone_from(&p.write_denies);
    let launcher = Bwrap::new().with_helper(helper());
    let prefix = launcher
        .clone()
        .with_rules(rules.clone())
        .prepare(&input)
        .unwrap()
        .argv_prefix;
    let plan = Plan::parse(&prefix[3]).unwrap();
    assert_eq!(Mounts::find(&plan).write_exceptions, [target]);
    rules.protected_paths.extend(p.write_denies);
    let prefix = launcher
        .with_rules(rules)
        .prepare(&input)
        .unwrap()
        .argv_prefix;
    assert!(Plan::parse(&prefix[3]).unwrap().write_exceptions.is_empty());
}

fn paths(covered: &[Covered]) -> Vec<String> {
    covered.iter().map(|c| c.path.clone()).collect()
}

#[test]
fn session_temp_must_be_disjoint_before_and_after_resolving_roots() {
    let mut p = policy("none");
    for tmp in [
        BACKEND,
        "/work",
        "/work/repo/tmp",
        "/h/ada/.local/share/toshi",
    ] {
        p.env.insert("TMPDIR".into(), tmp.into());
        let plan = plan(&p);
        assert!(plan.roots.contains(&tmp.to_string()));
        assert_eq!(plan.tmpdir, None, "{tmp}");
    }
    p.env.insert("TMPDIR".into(), "/work/tmp".into());
    for cache in ["/work/tmp", "/work/tmp/cache", "/work"] {
        p.cache_root = cache.into();
        assert_eq!(plan(&p).tmpdir, None, "{cache}");
    }
    p.cache_root.clear();
    for i in 0..3 {
        let mut r = request(&p);
        match i {
            0 => r.git_dir = "/work/tmp/git".into(),
            1 => r.git_common_dir = "/work/tmp/common".into(),
            _ => r.hooks_dir = "/work/tmp/custom".into(),
        }
        assert_eq!(Plan::of(&p, &r, &helper()).expect("valid").tmpdir, None);
    }

    let t = Tree::new(&["p/sub", "h", "a", "tmp"]);
    for target in ["p", "p/sub", "a", "tmp"] {
        let alias = format!("alias-{}", target.replace('/', "-"));
        t.link(&t.path(target), &alias);
        let plan = t.plan(|p| {
            p.env.insert("TMPDIR".into(), t.path(&alias));
            p.cache_root = t.path("tmp");
        });
        assert_eq!(plan.tmpdir, Some(t.path(&alias)));
        assert_eq!(Mounts::find(&plan).tmpdir, None, "{target}");
    }
}

fn session_plan(t: &Tree) -> Plan {
    t.plan(|p| {
        p.env.insert("TMPDIR".into(), t.path("tmp"));
        p.read_denies = strings(&["**/.env"]);
        p.write_denies = strings(&[
            "**/.git",
            "**/.git/hooks/**",
            "**/.git/config",
            "**/.git/**/config",
            "**/.git/**/config.worktree",
            "**/.git/**/hooks/**",
            "**/.git/**/commondir",
            "**/.git/**/gitdir",
            "**/.envrc",
            "**/.toshi/**",
            &t.path("tmp/repo/.git/locked"),
        ]);
    })
}

#[test]
fn the_next_spawn_mounts_hooks_and_other_denies_but_not_disposable_config() {
    let t = Tree::new(&[
        "p/.git",
        "h",
        "tmp/repo/.git/hooks",
        "tmp/repo/.git/worktrees/w1/hooks",
        "tmp/other/.git",
        "tmp/repo/.git/.toshi",
    ]);
    for file in [
        "p/.git/config",
        "tmp/repo/.git/config",
        "tmp/repo/.git/locked",
        "tmp/repo/.git/.env",
        "tmp/repo/.envrc",
        "tmp/repo/.git/.envrc",
    ] {
        t.write(file);
    }
    let plan = session_plan(&t);
    let m = Mounts::find(&plan);
    assert_eq!(m.tmpdir, Some(t.path("tmp")));
    assert!(m.roots.contains(&t.path("tmp")));
    assert_eq!(m.git, [t.path("p/.git")]);
    assert!(!m.frozen.contains(&t.path("tmp/repo/.git/config")));
    for path in [
        "p/.git/config",
        "tmp/repo/.git/hooks",
        "tmp/repo/.git/worktrees/w1/hooks",
        "tmp/repo/.envrc",
        "tmp/repo/.git/.envrc",
        "tmp/repo/.git/locked",
        "tmp/repo/.git/.toshi",
    ] {
        assert!(m.frozen.contains(&t.path(path)), "{path}: {:?}", m.frozen);
    }
    assert!(paths(&m.hidden).contains(&t.path("tmp/repo/.git/.env")));
    assert!(paths(&m.absent_frozen).contains(&t.path("tmp/other/.git/hooks")));
    t.dir.mkdir("tmp/.git");
    t.write("tmp/.git/config");
    let m = Mounts::find(&plan);
    assert_eq!(m.tmpdir, None, "a bound root .git overlaps the session");
    assert!(m.git.contains(&t.path("tmp/.git")));
    assert!(m.frozen.contains(&t.path("tmp/.git/config")));
}

/// Re-enter this test binary in the box to run the real inner helper, without installing a server.
#[cfg(target_os = "linux")]
#[test]
fn disposable_git_in_live_bwrap() {
    use std::process::Command;

    const FIRST: &str = r#"
git init -q "$TMPDIR/source"
git -C "$TMPDIR/source" -c user.name=Test -c user.email=test commit -qm seed --allow-empty
git clone -q "$TMPDIR/source" "$TMPDIR/repo"
"#;
    const SECOND: &str = r#"
git -C "$TMPDIR/repo" config test.second yes
git -C "$TMPDIR/repo" checkout -qb second
test "$(git -C "$TMPDIR/repo" config test.second)" = yes
python3 -B - <<'PY'
import errno, os
from pathlib import Path
tmp = Path(os.environ["TMPDIR"])
git = tmp / "repo/.git"
workspace = Path.cwd() / ".git"
def refused(path):
    try:
        path.write_text("changed")
    except OSError as error:
        assert error.errno == errno.EROFS, (path, error)
    else:
        raise AssertionError(path)
refused(git / "hooks/pre-commit")
for name in ["config", "hooks/pre-commit", "worktrees/w1/gitdir", "modules/m/config"]:
    refused(workspace / name)
(git / "config").rename(git / "written-config")
(git / "config").symlink_to(workspace / "config")
refused(git / "config")
PY
"#;
    if let Ok(inner) = std::env::var("TOSHI_TEST_INNER_PLAN") {
        let script = if std::env::var_os("TOSHI_TEST_SECOND").is_some() {
            SECOND
        } else {
            FIRST
        };
        let code = crate::linux::spawn::helper(&[
            "inner".into(),
            inner.into(),
            "--".into(),
            "/bin/sh".into(),
            "-ec".into(),
            script.into(),
        ]);
        assert_eq!(code, 0, "inner command failed");
        return;
    }
    if landlock::abi().is_err() || !std::path::Path::new("/usr/bin/bwrap").exists() {
        eprintln!("skipped: bwrap and Landlock required");
        return;
    }
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/.git/worktrees/w1",
        "p/.git/modules/m",
        "tmp",
        "h",
        "run/box",
    ]);
    // Mounts freeze metadata present when the command starts.
    t.write("p/.git/config");
    t.write("p/.git/worktrees/w1/gitdir");
    t.write("p/.git/modules/m/config");
    t.write("run/box/helper");
    let private = Private {
        folder: t.path("run/box"),
    };
    let mut plan = session_plan(&t);
    plan.helper = vec![
        std::env::current_exe()
            .expect("test binary")
            .display()
            .to_string(),
    ];
    for second in [false, true] {
        if second {
            t.dir.mkdir("tmp/repo/.git/hooks");
        }
        let (mounts, _placeholders) =
            Mounts::prepare_in(&plan, std::path::Path::new(&t.path("run")));
        let inner = Inner::of(&plan, &mounts, &private);
        std::fs::write(private.inner(), inner.word()).expect("write inner plan");
        let argv = bwrap_args(&plan, &mounts, "/usr/bin/bwrap", &private);
        let mut command = Command::new(&argv[0]);
        command
            .args(&argv[1..])
            .arg(private.helper())
            .args([
                "--exact",
                "linux::tests::disposable_git_in_live_bwrap",
                "--nocapture",
            ])
            .current_dir(t.path("p"))
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", t.path("h"))
            .env("TMPDIR", t.path("tmp"))
            .env("GIT_TEMPLATE_DIR", "")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("TOSHI_TEST_INNER_PLAN", private.inner());
        if second {
            command.env("TOSHI_TEST_SECOND", "1");
        }
        let output = command.output().expect("start bwrap");
        assert!(output.status.success(), "{output:?}");
    }
    assert_eq!(
        std::fs::read(t.path("p/.git/config")).expect("workspace config"),
        b"x"
    );
    assert!(
        std::fs::read_to_string(t.path("tmp/repo/.git/written-config"))
            .expect("second command's config")
            .contains("second = yes")
    );
}

#[test]
fn a_walked_deny_reaches_every_match_in_the_roots_and_no_further() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/src/deep",
        "p/node_modules/x",
        "h/.ssh",
        "o",
        "a",
    ]);
    for file in [
        "p/.env",
        "p/src/deep/.env",
        "p/.env.example",
        "p/node_modules/x/.env",
        "o/.env",
    ] {
        t.write(file);
    }
    t.link(&t.path("o"), "p/out");
    let plan = t.plan(|p| {
        p.read_denies = strings(&["**/.env*"]);
        p.read_exceptions = strings(&["**/.env.example"]);
    });
    let m = Mounts::find(&plan);
    let mut hidden = paths(&m.hidden);
    hidden.sort();
    let mut want = vec![
        t.path("a"),
        t.path("h/.ssh"),
        t.path("p/.env"),
        t.path("p/node_modules/x/.env"),
        t.path("p/src/deep/.env"),
    ];
    want.sort();
    assert_eq!(
        hidden, want,
        "the exception stays readable, and the walk follows no link out of the root"
    );
    assert!(
        m.hidden
            .iter()
            .all(|c| c.folder != c.path.ends_with(".env"))
    );
    assert_eq!(m.roots, [t.path("p")]);
    assert_eq!(m.reads, None);
}

#[test]
fn an_exception_on_a_folder_leaves_it_readable_but_not_a_deny_inside_it() {
    // The walk stopped at every match, an excepted one too, so a `.env.template` folder hid nothing in it.
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/.env.template/deep",
        "p/.env.example",
        "h/.ssh",
        "a",
    ]);
    for file in [
        "p/.env.template/.env.production",
        "p/.env.template/readme",
        "p/.env.template/deep/.env",
        "p/.env.template/deep/.env.sample",
        "p/.env.example/.env.local",
    ] {
        t.write(file);
    }
    let plan = t.plan(|p| {
        p.read_denies = strings(&["**/.env", "**/.env.*"]);
        p.read_exceptions = strings(&["**/.env.example", "**/.env.sample", "**/.env.template"]);
    });
    let m = Mounts::find(&plan);
    let mut hidden = paths(&m.hidden);
    hidden.sort();
    let mut want = vec![
        t.path("a"),
        t.path("h/.ssh"),
        t.path("p/.env.example/.env.local"),
        t.path("p/.env.template/.env.production"),
        t.path("p/.env.template/deep/.env"),
    ];
    want.sort();
    assert_eq!(
        hidden, want,
        "each excepted folder and file stays readable, and every deny inside one is hidden"
    );
    assert!(
        m.hidden
            .iter()
            .all(|c| !c.folder || !c.path.contains(".env"))
    );
}

#[test]
fn a_deny_on_a_link_is_mounted_on_what_it_points_to_and_a_dangling_one_on_nothing() {
    let t = Tree::new(&["p/.git/hooks", "h/.ssh", "o", "a"]);
    t.write("o/secret");
    t.link(&t.path("o/secret"), "p/.env");
    t.link(&t.path("o/gone"), "p/sub.env");
    let plan = t.plan(|p| p.read_denies = strings(&["**/.env", "**/sub.env"]));
    let hidden = paths(&Mounts::find(&plan).hidden);
    assert!(hidden.contains(&t.path("o/secret")), "{hidden:?}");
    assert!(
        !hidden.iter().any(|path| path.ends_with(".env")),
        "no mount on a link: {hidden:?}"
    );
}

#[test]
fn a_tilde_deny_on_a_link_is_mounted_on_what_it_points_to_and_a_dangling_one_on_nothing() {
    let t = Tree::new(&["p/.git/hooks", "h/.ssh", "o/aws", "a"]);
    t.write("o/aws/credentials");
    t.link(&t.path("o/aws"), "h/.aws");
    t.link(&t.path("o/gone"), "h/.kube");
    // As the policy lists them: each as written, and the link's resolved form beside it.
    let resolved = format!("{}/**", t.path("o/aws"));
    let plan =
        t.plan(|p| p.read_denies = strings(&["~/.ssh/**", "~/.aws/**", &resolved, "~/.kube/**"]));
    let hidden = paths(&Mounts::find(&plan).hidden);
    assert!(hidden.contains(&t.path("h/.ssh")), "{hidden:?}");
    assert!(hidden.contains(&t.path("o/aws")), "{hidden:?}");
    assert!(
        !hidden
            .iter()
            .any(|path| path.contains('~') || path.ends_with(".aws") || path.ends_with(".kube")),
        "no mount on a link, a dangling link or a `~`: {hidden:?}"
    );
}

#[test]
fn a_hidden_folder_holds_what_is_under_it_and_frozen_paths_stay_in_the_roots() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/secrets/inner",
        "p/vendor/locked",
        "h/.ssh",
        "o",
        "a",
    ]);
    t.write("p/secrets/inner/.env");
    t.write("p/vendor/locked/f");
    t.write("o/f");
    let plan = t.plan(|p| {
        p.read_denies = strings(&["**/secrets", "**/.env"]);
        p.write_denies = strings(&[
            "**/vendor",
            "**/locked",
            &t.path("o/f"),
            "**/.git",
            "**/secrets",
        ]);
    });
    let m = Mounts::find(&plan);
    let hidden = paths(&m.hidden);
    assert!(
        hidden.contains(&t.path("p/secrets")) && !hidden.contains(&t.path("p/secrets/inner/.env")),
        "{hidden:?}"
    );
    assert!(
        hidden.windows(2).all(|w| w[0].len() <= w[1].len()),
        "shortest first: {hidden:?}"
    );
    assert_eq!(
        m.frozen,
        [t.path("p/vendor"), t.path("p/.git/hooks")],
        "one bind holds what's under it, one outside the roots is already read-only, a hidden one stays hidden",
    );
}

/// The agent's home is an ancestor mount over the backend or over strictly managed worktree extra roots
/// (`<agent_home>/worktree/<project>/<name>`), and only when no root is or holds the home and no other deny holds
/// the root: a deny over another root (`~/confidential` over `~/confidential/project`) still hides it. Non-worktree
/// paths and `.trees` inside the home are never bound or read, a deny and a frozen path inside a worktree still are,
/// and what the home's tmpfs wipes isn't mounted again.
#[test]
fn only_the_agent_s_home_over_the_backend_goes_down_first_and_no_other_root_inside_it_opens() {
    let t = Tree::new(&[
        "p",
        "h/.ssh",
        "h/confidential/project",
        "a/vault",
        "a/auth",
        "a/worktree/.trees/meta",
        "a/worktree/r/wt1/.git/hooks",
        "a/worktree/r/wt1/secrets",
        "a/worktree/r/wt2",
    ]);
    t.write("a/worktree/r/wt1/.env");
    let (wt, project) = (t.path("a/worktree/r/wt1"), t.path("h/confidential/project"));
    let deny = |p: &mut SandboxPolicy, more: &[String]| {
        p.read_denies = strings(&["**/.env", "**/secrets", &t.path("h/confidential")]);
        p.read_denies.extend_from_slice(more);
    };
    let m = Mounts::find(&t.plan_in("a/worktree/r/wt1", |p| {
        deny(p, &[t.path("a/vault")]);
        let extra = [
            project.clone(),
            t.path("a/vault"),
            t.path("a/auth"),
            t.path("a/worktree/.trees/meta"),
            t.path("a/worktree/r"),
        ];
        p.writable_roots.extend(extra);
        p.strict_reads = true;
    }));
    assert_eq!(m.ancestor_hidden, [t.path("a")]);
    assert_eq!(
        m.roots,
        [wt.clone(), project.clone()],
        "non-worktree and .trees roots under the home aren't bound"
    );
    let reads = m.reads.expect("strict reads");
    assert!(reads.contains(&wt), "{reads:?}");
    for unread in [
        t.path("a/vault"),
        t.path("a/auth"),
        t.path("a/worktree/.trees/meta"),
        t.path("a/worktree/r"),
        t.path("a/worktree/r/wt2"),
    ] {
        assert!(!reads.contains(&unread), "{unread} in {reads:?}");
    }
    let hidden = paths(&m.hidden);
    for kept in [
        format!("{wt}/.env"),
        format!("{wt}/secrets"),
        t.path("h/.ssh"),
        t.path("h/confidential"),
    ] {
        assert!(hidden.contains(&kept), "{kept} in {hidden:?}");
    }
    for wiped in [t.path("a"), t.path("a/vault")] {
        assert!(!hidden.contains(&wiped), "{wiped} in {hidden:?}");
    }
    assert!(
        m.frozen.contains(&format!("{wt}/.git/hooks")),
        "{:?}",
        m.frozen
    );

    // Extra managed worktree root alongside a backend outside the agent's home triggers ancestor_hidden,
    // freezes regular-file `<wt>/.git` pointers, and still refuses non-worktree / `.trees` paths.
    t.write("a/worktree/r/wt2/.git");
    let extra_wt = Mounts::find(&t.plan_in("p", |p| {
        deny(p, &[]);
        p.writable_roots.extend([
            t.path("a/worktree/r/wt2"),
            t.path("a/auth"),
            t.path("a/worktree/.trees/meta"),
        ]);
    }));
    assert_eq!(extra_wt.ancestor_hidden, [t.path("a")]);
    assert_eq!(extra_wt.roots, [t.path("p"), t.path("a/worktree/r/wt2")]);
    assert!(
        extra_wt.frozen.contains(&t.path("a/worktree/r/wt2/.git")),
        "linked worktree .git file must be frozen: {:?}",
        extra_wt.frozen
    );

    // Twins: each keeps the home, or the deny over the backend, a plain hidden mount after the roots.
    let over = t
        .dir
        .path()
        .to_str()
        .expect("a UTF-8 temp path")
        .to_string();
    for (what, backend, roots, denies) in [
        (
            "a backend outside the home with non-worktree root",
            "p",
            vec![t.path("a/auth")],
            vec![],
        ),
        (
            "a backend outside the home with .trees root",
            "p",
            vec![t.path("a/worktree/.trees/meta")],
            vec![],
        ),
        (
            "a root on the home",
            "a/worktree/r/wt1",
            vec![t.path("a")],
            vec![],
        ),
        (
            "a root over the home",
            "a/worktree/r/wt1",
            vec![over],
            vec![],
        ),
        (
            "a deny on the home",
            "a/worktree/r/wt1",
            vec![],
            vec![t.path("a")],
        ),
        (
            "a deny over the backend",
            "a/worktree/r/wt1",
            vec![],
            vec![t.path("a/worktree")],
        ),
        (
            "a deny over the worktree extra root",
            "p",
            vec![t.path("a/worktree/r/wt2")],
            vec![t.path("a/worktree")],
        ),
    ] {
        let m = Mounts::find(&t.plan_in(backend, |p| {
            deny(p, &denies);
            p.writable_roots.extend(roots);
        }));
        assert!(m.ancestor_hidden.is_empty(), "{what}: {m:?}");
        assert!(
            paths(&m.hidden).contains(&t.path("a")),
            "{what}: {:?}",
            m.hidden
        );
    }
}
#[test]
fn every_git_folder_in_a_root_is_bound_on_itself_but_a_git_file_or_link_is_not() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/sub/.git",
        "p/wt",
        "h/.ssh",
        "o/.git",
        "a",
    ]);
    t.write("p/wt/.git");
    t.link(&t.path("o/.git"), "p/linked.git");
    std::fs::create_dir_all(t.dir.join("p/l")).unwrap();
    t.link(&t.path("o/.git"), "p/l/.git");
    let plan = t.plan(|p| p.writable_roots.push(t.path("o/.git")));
    let mut m = Mounts::find(&plan);
    m.git.sort();
    assert_eq!(m.git, [t.path("p/.git"), t.path("p/sub/.git")]);
    assert!(
        m.roots.contains(&t.path("o/.git")),
        "a root that is a .git is already a bind on itself: {:?}",
        m.roots
    );
    let outside = t.plan(|_| {});
    assert_eq!(
        Mounts::find(&outside).git,
        [t.path("p/.git"), t.path("p/sub/.git")],
        "a link out reaches no .git"
    );
}

#[test]
fn missing_cache_root_is_dropped_until_created_and_agent_home_symlink_stays_guarded() {
    let t = Tree::new(&["p", "h", "a/auth", "a/worktree/r/wt1"]);
    let missing_cache = t.path("h/.cache/toshi");
    let before = t.plan(|p| p.cache_root = missing_cache.clone());
    assert!(
        !Mounts::find(&before).roots.contains(&missing_cache),
        "nonexistent cache_root cannot be canonicalized by bound_roots"
    );

    std::fs::create_dir_all(t.dir.join("h/.cache/toshi")).unwrap();
    let after = t.plan(|p| p.cache_root = missing_cache.clone());
    assert!(
        Mounts::find(&after).roots.contains(&missing_cache),
        "created cache_root is bound RW in mounts"
    );

    t.link(&t.path("a"), "h/cache-link");
    let linked = Mounts::find(&t.plan(|p| p.cache_root = t.path("h/cache-link")));
    assert!(
        paths(&linked.hidden).contains(&t.path("a")),
        "agent_home stays hidden when a symlink cache_root targets it: {:?}",
        linked.hidden
    );

    t.link(&t.path("a/auth"), "h/auth-link");
    let wt_linked = Mounts::find(&t.plan_in("a/worktree/r/wt1", |p| {
        p.cache_root = t.path("h/auth-link");
    }));
    assert_eq!(wt_linked.ancestor_hidden, [t.path("a")]);
    assert!(
        !wt_linked.roots.contains(&t.path("a/auth")),
        "symlink cache_root into agent_home subpath must not be bound RW: {:?}",
        wt_linked.roots
    );
}

#[test]
fn strict_reads_name_the_roots_the_allows_and_every_sibling_on_the_way_down_to_home() {
    let t = Tree::new(&["p/.git/hooks", "h/.ssh", "h/.rustup", "h/docs", "o", "a"]);
    let plan = t.plan(|p| {
        p.strict_reads = true;
        p.read_allows = vec![t.path("h/.rustup")];
    });
    let reads = Mounts::find(&plan).reads.expect("strict reads");
    assert_eq!(reads[..2], [t.path("p"), t.path("h/.rustup")]);
    for sibling in [t.path("p"), t.path("o"), t.path("a"), "/usr".to_string()] {
        assert!(reads.contains(&sibling), "{sibling} in {reads:?}");
    }
    for unread in [
        t.path("h"),
        t.path("h/docs"),
        t.path("h/.ssh"),
        t.dir.path().to_str().unwrap().to_string(),
    ] {
        assert!(
            !reads.contains(&unread),
            "{unread} isn't named, so Landlock refuses it"
        );
    }
}

#[test]
fn an_absolute_glob_names_what_exists_now() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "h/.ssh",
        "o/one/keys",
        "o/two/keys",
        "o/three",
        "a",
    ]);
    let plan = t.plan(|p| p.read_denies = vec![format!("{}/*/keys", t.path("o"))]);
    let mut hidden = paths(&Mounts::find(&plan).hidden);
    hidden.retain(|path| path.ends_with("keys"));
    hidden.sort();
    assert_eq!(hidden, [t.path("o/one/keys"), t.path("o/two/keys")]);
}

/// The walk as it was, one pass per search: what the one-pass walk must find for each, in the same order.
fn walk_alone(patterns: &[Walked], tops: &[String], exceptions: &[String]) -> Vec<String> {
    let mut found = Vec::new();
    if patterns.is_empty() {
        return found;
    }
    for top in tops {
        let mut pending: Vec<(PathBuf, Vec<String>)> = vec![(PathBuf::from(top), Vec::new())];
        while let Some((folder, rel)) = pending.pop() {
            let Ok(entries) = std::fs::read_dir(&folder) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let mut path_rel = rel.clone();
                path_rel.push(name.clone());
                let names: Vec<&str> = path_rel.iter().map(String::as_str).collect();
                let path = entry.path();
                let folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
                if patterns
                    .iter()
                    .any(|p| p.may_end(&name) && p.matches(&names))
                {
                    match path.to_str() {
                        Some(path) if excepted(path, exceptions) => {
                            if !folder {
                                continue;
                            }
                        }
                        Some(path) => {
                            found.push(path.to_string());
                            continue;
                        }
                        None => continue,
                    }
                }
                if folder {
                    pending.push((path, path_rel));
                }
            }
        }
    }
    found
}

#[test]
fn one_walk_finds_what_a_walk_per_search_found_in_the_same_order() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/sub/.git/hooks",
        "p/wt",
        "p/l",
        "p/secrets/r/.git/hooks",
        "p/.env.template/deep",
        "p/vendor/.git",
        "p/vendor/deep",
        "p/données/x",
        "p/ünï",
        "h/.ssh",
        "o/.git",
        "x/.git",
        "x/vendor",
        "a",
    ]);
    for file in [
        "p/wt/.git",
        "p/.env",
        "p/config.toml",
        "p/secrets/x.lock",
        "p/secrets/.env",
        "p/.env.template/.env.production",
        "p/.env.template/deep/.env",
        "p/vendor/.env",
        "p/vendor/deep/y.lock",
        "p/ünï/clé1.pem",
        "p/ünï/xé.key",
        "p/ünï/xe.key",
        "p/ünï/xé.keys",
        "x/.env",
        "x/vendor/z.lock",
    ] {
        t.write(file);
    }
    t.link(&t.path("o/.git"), "p/l/.git");
    t.link(&t.path("p/config.toml"), "p/secrets/a.lock");
    t.link(&t.path("o"), "p/out");
    let hidden = strings(&[
        "**/.env",
        "**/.env.*",
        "**/secrets",
        "**/clé*.pem",
        "**/?é.key",
    ]);
    let frozen = strings(&["**/vendor", "**/*.lock", "**/données"]);
    let exceptions = strings(&["**/.env.template"]);
    let walked =
        |specs: &[String]| -> Vec<Walked> { specs.iter().filter_map(|s| Walked::of(s)).collect() };
    let (dot_git, hides, freezes) = (
        walked(&strings(&["**/.git"])),
        walked(&hidden),
        walked(&frozen),
    );
    let (p, x) = (t.path("p"), t.path("x"));
    let searches = [
        Search {
            patterns: &dot_git,
            exceptions: &[],
            skip_git_inert: true,
        },
        Search {
            patterns: &hides,
            exceptions: &exceptions,
            skip_git_inert: true,
        },
        Search {
            patterns: &freezes,
            exceptions: &[],
            skip_git_inert: true,
        },
    ];
    let [git, hid, froze] = walk(&searches, &[(p.as_str(), 0b111), (x.as_str(), 0b010)]);
    assert_eq!(git, walk_alone(&dot_git, std::slice::from_ref(&p), &[]));
    assert_eq!(
        hid,
        walk_alone(&hides, &[p.clone(), x.clone()], &exceptions)
    );
    assert_eq!(froze, walk_alone(&freezes, std::slice::from_ref(&p), &[]));
    assert!(
        git.contains(&t.path("p/secrets/r/.git")) && froze.contains(&t.path("p/secrets/a.lock")),
        "a hidden folder stops neither the .git search nor the frozen one: {git:?} {froze:?}"
    );

    let plan = t.plan(|policy| {
        policy.read_denies = hidden.clone();
        policy.read_exceptions = exceptions.clone();
        policy.write_denies = frozen.clone();
        policy.strict_reads = true;
        policy.read_allows = vec![x.clone()];
    });
    let m = Mounts::find(&plan);
    let sorted = |list: Vec<String>| {
        let mut list: Vec<String> = list
            .into_iter()
            .filter(|path| below(path, &p) || below(path, &x))
            .collect();
        list.sort();
        list
    };
    let want = |list: &[&str]| sorted(list.iter().map(|path| t.path(path)).collect());
    assert_eq!(
        sorted(m.git.clone()),
        want(&["p/.git", "p/sub/.git", "p/secrets/r/.git", "p/vendor/.git"]),
        "every .git folder in a root, but not a file, a link or one outside the roots"
    );
    assert_eq!(
        sorted(paths(&m.hidden)),
        want(&[
            "p/.env",
            "p/secrets",
            "p/.env.template/.env.production",
            "p/.env.template/deep/.env",
            "p/vendor/.env",
            "p/ünï/clé1.pem",
            "p/ünï/xé.key",
            "x/.env",
        ]),
    );
    assert_eq!(
        sorted(m.frozen.clone()),
        want(&[
            "p/.git/hooks",
            "p/sub/.git/hooks",
            "p/vendor",
            "p/données",
            "p/config.toml",
        ]),
        "a frozen link inside a hidden folder still freezes what it names"
    );
    assert!(m.git.windows(2).all(|w| w[0].len() <= w[1].len()));
    assert!(
        m.hidden
            .windows(2)
            .all(|w| w[0].path.len() <= w[1].path.len())
    );
    assert!(m.frozen.windows(2).all(|w| w[0].len() <= w[1].len()));

    for (glob, name, matches) in [
        ("?", "é", true),
        ("??", "é", false),
        ("?é.key", "xé.key", true),
        ("*é*", "caféine", true),
        ("clé*.pem", "cle1.pem", false),
    ] {
        assert_eq!(name_matches(glob, name), matches, "{glob} {name}");
    }
}

// ── The spawn's own folder ──────────────────────────────────────────────────

#[cfg(target_os = "linux")]
#[test]
fn the_parent_comes_from_the_uid_and_never_the_environment() {
    assert_eq!(parent_path(7), "/tmp/toshi-sandbox-7");
    assert!(
        !parent_path(7).contains("/run/user"),
        "no runtime folder moves it"
    );
    assert!(!parent_path(7).contains("XDG"), "no environment names it");
}

#[cfg(target_os = "linux")]
#[test]
fn a_box_fences_that_parent_whether_or_not_the_runtime_folder_is_there() {
    // The parent is the one folder every spawn writes to, and the box binds it read-only after its roots. A box
    // started while `/run/user/<uid>` was there therefore fences the folder a later spawn uses once logind has
    // removed it, and a box started after that fences that same folder: the two bind the same parent, because
    // naming it reads no folder at spawn time. Twin: the spawn's own folder is bound too, after the parent, so the
    // fence covers that folder without shadowing anything in it.
    let parent = parent_path(7);
    let own = Private {
        folder: format!("{parent}/toshi-sandbox-1-0-0"),
    };
    let argv = bwrap_args(&plan(&policy("none")), &mounts(), "/usr/bin/bwrap", &own);
    let fenced = at(&argv, &["--ro-bind", &parent, &parent]);
    assert!(
        fenced > at(&argv, &["--bind", BACKEND, BACKEND]),
        "the fence comes after the roots: {argv:?}"
    );
    assert!(
        at(&argv, &["--ro-bind", &own.folder, &own.folder]) > fenced,
        "the spawn's own folder is bound too: {argv:?}"
    );
    assert!(
        !argv.iter().any(|word| word.contains("/run/user")),
        "no runtime folder is named: {argv:?}"
    );
}

#[cfg(target_os = "linux")]
#[test]
fn the_parent_is_a_real_folder_of_this_user_s_mode_0700_or_the_spawn_fails_closed() {
    use std::os::unix::fs::PermissionsExt;

    let t = Tree::new(&["loose"]);
    // A folder this user alone may not use: not one the sandbox accepts.
    std::fs::set_permissions(t.path("loose"), std::fs::Permissions::from_mode(0o755))
        .expect("the mode is set");
    let refused = ensure(&t.path("loose")).expect_err("0755");
    assert!(refused.contains("0700"), "{refused}");
    std::fs::set_permissions(t.path("loose"), std::fs::Permissions::from_mode(0o700))
        .expect("the mode is set");
    ensure(&t.path("loose")).expect("0700");

    let made = t.path("made");
    ensure(&made).expect("a new folder is made");
    let mode = std::fs::symlink_metadata(&made)
        .expect("the folder's metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700, "a new parent is this user's alone");

    // A link is not a folder, whatever it points to.
    t.link(&t.path("loose"), "link");
    let refused = ensure(&t.path("link")).expect_err("a link");
    assert!(refused.contains("not a real folder"), "{refused}");
}

#[cfg(target_os = "linux")]
#[test]
fn a_spawn_folder_lives_under_its_parent_and_goes_when_the_spawn_ends() {
    use crate::linux::spawn::Folder;

    let t = Tree::new(&["run"]);
    let parent = t.path("run");
    let folder = Folder::under(&parent).expect("a folder");
    let inner = Inner {
        reads: None,
        bridge: None,
    };
    folder.write(&inner).expect("the inner plan is written");
    let path = folder.0.inner();
    assert!(
        path.starts_with(&format!("{parent}/toshi-sandbox-")),
        "{path}"
    );
    assert_eq!(
        folder.0.parent(),
        parent,
        "a spawn's folder is in the parent"
    );
    assert_eq!(std::fs::read_to_string(&path).ok(), Some(inner.word()));
    let made = folder.0.folder.clone();
    drop(folder);
    assert!(!std::path::Path::new(&made).exists(), "{made} is gone");
}

#[cfg(target_os = "linux")]
#[test]
fn the_addresses_a_box_must_not_reach_leave_out_loopback_and_link_local() {
    for address in ["203.0.113.9", "198.51.100.7", "192.168.1.5", "2001:db8::7"] {
        assert!(own(address.parse().expect("an address")), "{address}");
    }
    for address in [
        "127.0.0.1",
        "127.8.8.8",
        "::1",
        "fe80::1",
        "0.0.0.0",
        "::",
        "ff02::1",
        "::ffff:1.2.3.4",
    ] {
        assert!(!own(address.parse().expect("an address")), "{address}");
    }
}

// ── Out-of-band status pipes & Landlock ABI negotiation ─────────────────────

#[test]
fn status_fd_classifies_child_pid_and_zero_byte_eof_as_started_regardless_of_stderr() {
    use crate::linux::status_fd::{
        SandboxStartOutcome, classify_start, parse_bwrap_status, parse_helper_status,
    };

    let bwrap_stream = br#"{ "child-pid": 4242, "mnt-namespace": 100 }
{ "exit-code": 1 }
"#;
    assert_eq!(parse_bwrap_status(bwrap_stream), Ok(4242));
    assert_eq!(parse_helper_status(b""), Ok(()));
    assert_eq!(
        classify_start(bwrap_stream, b""),
        SandboxStartOutcome::Started { child_pid: 4242 }
    );
}

#[test]
fn status_fd_classifies_bwrap_eof_without_child_pid_as_setup_failure() {
    use crate::linux::status_fd::{SandboxStartOutcome, classify_start};

    assert_eq!(
        classify_start(b"", b""),
        SandboxStartOutcome::SetupFailed {
            phase: "bwrap".to_string(),
            errno: None,
            abi: None,
            detail: "bwrap exited before reporting child-pid on --json-status-fd".to_string(),
        }
    );
    assert_eq!(
        classify_start(br#"{"mnt-namespace": 100}"#, b""),
        SandboxStartOutcome::SetupFailed {
            phase: "bwrap".to_string(),
            errno: None,
            abi: None,
            detail: "bwrap exited before reporting child-pid on --json-status-fd".to_string(),
        }
    );
}

#[test]
fn status_fd_reports_exact_phase_errno_and_abi_from_helper_json() {
    use crate::linux::status_fd::{
        HelperStatus, SandboxStartOutcome, classify_start, parse_helper_status,
    };

    let payload = br#"{"phase":"landlock","errno":38,"abi":6,"detail":"landlock: restrict: Function not implemented"}
"#;
    let parsed = parse_helper_status(payload).expect_err("non-empty payload is a failure");
    assert_eq!(
        parsed,
        HelperStatus {
            phase: "landlock".to_string(),
            errno: Some(38),
            abi: Some(6),
            detail: "landlock: restrict: Function not implemented".to_string(),
        }
    );
    assert_eq!(
        classify_start(br#"{"child-pid": 99}"#, payload),
        SandboxStartOutcome::SetupFailed {
            phase: "landlock".to_string(),
            errno: Some(38),
            abi: Some(6),
            detail: "landlock: restrict: Function not implemented".to_string(),
        }
    );
}

#[test]
fn argv_wires_json_status_fd_and_helper_status_fd() {
    use crate::linux::argv::{bwrap_args_with_status_fd, spawn_with_status_fds};

    let p = plan(&policy("none"));
    let m = mounts();
    let bwrap = bwrap_args_with_status_fd(&p, &m, "/usr/bin/bwrap", &private(), Some(7));
    at(&bwrap, &["--json-status-fd", "7"]);
    let full = spawn_with_status_fds(
        &p,
        &m,
        &programs(),
        &private(),
        (1000, 1000),
        &[],
        Some(7),
        Some(9),
    );
    at(&full, &["--json-status-fd", "7"]);
    at(
        &full,
        &["inner", "--status-fd", "9", &private().inner(), "--"],
    );
}

#[test]
fn landlock_negotiation_enforces_abi_v6_scopes_and_downgrades_best_effort() {
    use crate::linux::landlock::{
        CompatLevel, EXECUTE, MAKE_BLOCK, READ_DIR, READ_FILE, REFER, SCOPE_ABSTRACT_UNIX,
        SCOPE_SIGNAL, allowed_for_abi, negotiate,
    };

    // ABI 6 and 7 always enforce abstract unix socket + signal scoping.
    for abi in [6, 7, 8] {
        let neg = negotiate(abi, true, CompatLevel::BestEffort).expect("abi >= 6 negotiates");
        assert_eq!(neg.kernel_abi, abi);
        assert_eq!(neg.effective_abi, abi.min(7));
        assert!(neg.is_scoped(), "abi {abi} must enforce IPC scoping");
        assert_eq!(neg.scoped, SCOPE_ABSTRACT_UNIX | SCOPE_SIGNAL);
        assert_eq!(neg.handled_fs, READ_FILE | READ_DIR | EXECUTE | REFER);
        assert_eq!(neg.attr_size, 24);
        assert!(neg.has_ruleset());
    }

    // ABI 4..5 under BestEffort gracefully omits `scoped` while keeping `REFER` and reporting effective ABI.
    for abi in [4, 5] {
        let neg = negotiate(abi, true, CompatLevel::BestEffort).expect("abi 4..5 negotiates");
        assert_eq!(neg.effective_abi, abi);
        assert!(!neg.is_scoped());
        assert_eq!(neg.scoped, 0);
        assert_eq!(neg.handled_fs, READ_FILE | READ_DIR | EXECUTE | REFER);
        assert_eq!(neg.attr_size, 16);
    }

    // ABI 2..3 uses 8-byte attr with REFER; ABI 1 omits REFER.
    let v2 = negotiate(2, true, CompatLevel::BestEffort).expect("abi 2");
    assert_eq!(v2.attr_size, 8);
    assert_eq!(v2.handled_fs, READ_FILE | READ_DIR | EXECUTE | REFER);
    assert_eq!(
        allowed_for_abi(true, 2),
        READ_FILE | EXECUTE | READ_DIR | REFER
    );

    let v1 = negotiate(1, true, CompatLevel::BestEffort).expect("abi 1");
    assert_eq!(v1.attr_size, 8);
    assert_eq!(v1.handled_fs, READ_FILE | READ_DIR | EXECUTE);
    assert_eq!(allowed_for_abi(true, 1), READ_FILE | EXECUTE | READ_DIR);
    assert_eq!(allowed_for_abi(false, 1), READ_FILE | EXECUTE);

    // Without strict reads on a pre-v6 kernel the domain still exists, to keep the command off the processes
    // outside it: it handles MAKE_BLOCK, with REFER on ABI 2+ so that moves between folders still work.
    let v5_no_reads = negotiate(5, false, CompatLevel::BestEffort).expect("abi 5 no reads");
    assert!(v5_no_reads.has_ruleset());
    assert_eq!(v5_no_reads.handled_fs, MAKE_BLOCK | REFER);
    assert_eq!(v5_no_reads.scoped, 0);
    let v1_no_reads = negotiate(1, false, CompatLevel::BestEffort).expect("abi 1 no reads");
    assert_eq!(v1_no_reads.handled_fs, MAKE_BLOCK, "ABI 1 has no REFER");
    for abi in 1..=8 {
        for reads in [true, false] {
            let neg = negotiate(abi, reads, CompatLevel::BestEffort).expect("abi >= 1 negotiates");
            assert!(neg.has_ruleset(), "abi {abi}, strict reads {reads}");
        }
    }
    // ABI 6+ needs no file right for the domain: the scope makes it.
    let v6_no_reads = negotiate(6, false, CompatLevel::BestEffort).expect("abi 6 no reads");
    assert_eq!(v6_no_reads.handled_fs, 0);
    assert!(v6_no_reads.is_scoped());

    // HardRequirement refuses kernels older than ABI 6; ABI < 1 always fails.
    assert!(negotiate(5, true, CompatLevel::HardRequirement).is_err());
    assert!(negotiate(6, true, CompatLevel::HardRequirement).is_ok());
    assert!(negotiate(0, true, CompatLevel::BestEffort).is_err());
}

/// Yama's `ptrace_scope`: from 2 up, not even a parent reaches its child's memory.
#[cfg(target_os = "linux")]
fn yama() -> u8 {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope")
        .ok()
        .and_then(|scope| scope.trim().parse().ok())
        .unwrap_or(0)
}

/// Forks a process that starts a child, then enters `domain` if there is one and reads the child's memory with
/// `process_vm_readv`, as the helper starts the bridge's `socat` before it enters its domain. Answers the read's
/// errno, or 0 when it read the child's word.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn read_an_older_child(domain: Option<landlock::NegotiatedAbi>) -> i32 {
    let word: u64 = 0x5eed_5eed;
    // SAFETY: each forked process makes only raw calls, and `restrict`'s, before it `_exit`s; this one waits.
    unsafe {
        let reader = libc::fork();
        assert!(reader >= 0, "fork: {}", std::io::Error::last_os_error());
        if reader == 0 {
            let child = libc::fork();
            if child == 0 {
                libc::pause();
                libc::_exit(0);
            }
            let entered = domain.is_none_or(|domain| landlock::restrict(domain, None).is_ok());
            let mut got = 0u64;
            let local = libc::iovec {
                iov_base: (&raw mut got).cast(),
                iov_len: 8,
            };
            let remote = libc::iovec {
                iov_base: (&raw const word).cast_mut().cast(),
                iov_len: 8,
            };
            let code = match entered {
                false => 255,
                true => match libc::process_vm_readv(child, &local, 1, &remote, 1, 0) {
                    8 if got == word => 0,
                    -1 => *libc::__errno_location(),
                    _ => 254,
                },
            };
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
            libc::_exit(code);
        }
        let mut status = 0;
        assert_eq!(libc::waitpid(reader, &mut status, 0), reader);
        assert!(libc::WIFEXITED(status), "the reader exits: {status:#x}");
        libc::WEXITSTATUS(status)
    }
}

#[cfg(target_os = "linux")]
#[test]
fn the_open_reads_domain_before_abi_6_keeps_a_command_off_a_process_started_before_it() {
    use crate::linux::landlock::{CompatLevel, abi, negotiate};
    let Ok(kernel) = abi() else {
        eprintln!("skipped: this kernel has no Landlock");
        return;
    };
    // The domain open reads get on ABI 1..5, which handles MAKE_BLOCK (and REFER) only so that it exists.
    let pre_scope =
        negotiate(kernel.min(5), false, CompatLevel::BestEffort).expect("abi 1..5 negotiates");
    assert_eq!(pre_scope.scoped, 0);
    assert_eq!(read_an_older_child(Some(pre_scope)), libc::EPERM);

    // Twin: without a domain the reader reaches its child, where Yama lets it.
    if yama() < 2 {
        assert_eq!(read_an_older_child(None), 0);
    }
}

// ── Mid-session hook creation: every .git's hooks, nested and linked ─────────

#[test]
fn a_nested_gits_hooks_are_frozen_after_its_bind_and_nothing_missing_is_made() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/sub/.git/hooks",
        "p/vendor/lib/.git",
        "h/.ssh",
        "o",
        "a",
    ]);
    for file in [
        "p/.git/config",
        "p/.git/index",
        "p/sub/.git/config",
        "p/sub/.git/config.worktree",
    ] {
        t.write(file);
    }
    let empty = PolicyRules::empty();
    let plan = t.plan_with_rules(&empty, |_| {});
    let m = Mounts::find(&plan);
    for frozen in ["p/.git/hooks", "p/sub/.git/hooks"] {
        assert!(
            m.frozen.contains(&t.path(frozen)),
            "{frozen} in {:?}",
            m.frozen
        );
    }
    for writable in [
        "p/.git/config",
        "p/.git/index",
        "p/sub/.git/config",
        "p/sub/.git/config.worktree",
    ] {
        assert!(
            !m.frozen.contains(&t.path(writable)),
            "with empty rules a .git's config stays writable: {writable} in {:?}",
            m.frozen
        );
    }
    // With bundled host rules, `.git/config` and `config.worktree` are frozen while `.git/index` stays writable.
    let bundled_m = Mounts::find(&t.plan(|_| {}));
    for frozen in [
        "p/.git/hooks",
        "p/.git/config",
        "p/sub/.git/hooks",
        "p/sub/.git/config",
        "p/sub/.git/config.worktree",
    ] {
        assert!(
            bundled_m.frozen.contains(&t.path(frozen)),
            "bundled host rules freeze {frozen} in {:?}",
            bundled_m.frozen
        );
    }
    assert!(
        !bundled_m.frozen.contains(&t.path("p/.git/index")),
        "normal git state stays writable: {:?}",
        bundled_m.frozen
    );
    let mut once = m.frozen.clone();
    once.sort();
    once.dedup();
    assert_eq!(once.len(), m.frozen.len(), "each once: {:?}", m.frozen);
    assert!(
        !std::path::Path::new(&t.path("p/vendor/lib/.git/hooks")).exists(),
        "the spawn makes nothing on the host"
    );
    let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
    for (git, frozen) in [
        ("p/.git", "p/.git/hooks"),
        ("p/sub/.git", "p/sub/.git/hooks"),
    ] {
        let (git, frozen) = (t.path(git), t.path(frozen));
        let bind = at(&argv, &["--bind", &git, &git]);
        let freeze = at(&argv, &["--ro-bind", &frozen, &frozen]);
        assert!(
            bind < freeze,
            "{frozen} is frozen after {git}'s bind: {argv:?}"
        );
    }
}

#[test]
fn a_linked_hooks_folder_freezes_its_target_inside_a_root_and_mounts_on_no_link() {
    let t = Tree::new(&[
        "p/.git",
        "p/sub/.git",
        "p/custom/hooks",
        "h/.ssh",
        "o/hooks",
        "a",
    ]);
    t.link(&t.path("p/custom/hooks"), "p/sub/.git/hooks");
    t.link(&t.path("o/hooks"), "p/.git/hooks");
    let plan = t.plan(|_| {});
    let m = Mounts::find(&plan);
    assert!(
        m.frozen.contains(&t.path("p/custom/hooks")),
        "{:?}",
        m.frozen
    );
    for unmounted in ["p/sub/.git/hooks", "p/.git/hooks", "o/hooks"] {
        assert!(
            !m.frozen.contains(&t.path(unmounted)),
            "no mount on a link, and none outside the roots, which are read-only already: {unmounted} in {:?}",
            m.frozen
        );
    }
    let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
    let git = t.path("p/sub/.git");
    let hooks = t.path("p/custom/hooks");
    assert!(
        at(&argv, &["--bind", &git, &git]) < at(&argv, &["--ro-bind", &hooks, &hooks]),
        "{argv:?}"
    );
}
// ── bwrap probe and microvm refusal ──────────────────────────────────────────

#[test]
fn probe_reports_bwrap_without_microvm() {
    let report = Bwrap::new().probe();
    assert_eq!(report["mechanism"], "bwrap", "{report}");
    assert!(report.get("microvm").is_none(), "{report}");
}

#[test]
fn a_microvm_policy_is_never_prepared_in_bwrap() {
    let mut policy = wire_policy();
    policy["mechanism"] = json!("microvm");
    let mut request = wire_request();
    request["policy"] = policy;
    let error = prepare(&Bwrap::new().with_helper(helper()), request).unwrap_err();
    assert_eq!(error.kind, Refusal::Unavailable);
    assert!(error.message.contains("microvm"));
}

fn absent(path: &str, folder: bool) -> Covered {
    Covered {
        path: path.to_string(),
        folder,
    }
}

#[test]
fn bwrap_covers_each_absent_frozen_path_after_the_frozen_ones_a_folder_with_a_read_only_tmpfs() {
    let mut m = mounts();
    m.absent_frozen = vec![
        absent("/work/repo/.toshi", true),
        absent("/work/repo/.envrc", false),
        absent("/work/repo/.git/hooks/pre-commit", false),
    ];
    let argv = bwrap_args(&plan(&policy("none")), &m, "/usr/bin/bwrap", &private());
    let frozen = at(
        &argv,
        &[
            "--ro-bind",
            "/work/repo/.git/hooks",
            "/work/repo/.git/hooks",
        ],
    );
    let toshi = at(
        &argv,
        &[
            "--perms",
            "555",
            "--tmpfs",
            "/work/repo/.toshi",
            "--remount-ro",
            "/work/repo/.toshi",
        ],
    );
    let envrc = at(&argv, &["--ro-bind", "/dev/null", "/work/repo/.envrc"]);
    let hook = at(
        &argv,
        &["--ro-bind", "/dev/null", "/work/repo/.git/hooks/pre-commit"],
    );
    assert!(frozen < toshi && toshi < envrc && envrc < hook, "{argv:?}");
    // Twin: a folder never gets `/dev/null`, and a file never a tmpfs.
    assert!(
        !argv
            .windows(3)
            .any(|w| w == ["--ro-bind", "/dev/null", "/work/repo/.toshi"]),
        "{argv:?}"
    );
    assert!(
        !argv
            .windows(2)
            .any(|w| w == ["--tmpfs", "/work/repo/.envrc"]),
        "{argv:?}"
    );
}

#[test]
fn an_absent_frozen_path_whose_folder_is_in_a_root_is_listed_but_nothing_is_made() {
    let t = Tree::new(&["p/.git", "p/.github", "p/.cursor", "p/sub", "h", "a"]);
    let empty = PolicyRules::empty();
    let plan = t.plan_with_rules(&empty, |p| {
        p.write_denies = strings(&[
            "**/.toshi/**",
            "**/.toshi",
            "**/.claude/**",
            "**/.cursor/**",
            "**/.github/agents/**",
            "**/.nope/deep/**",
            "**/.envrc",
            "**/*.pem",
            &t.path("p/plain"),
            &t.path("p/missing/x"),
        ]);
    });
    let m = Mounts::find(&plan);
    assert!(
        m.absent_frozen
            .windows(2)
            .all(|w| w[0].path.len() <= w[1].path.len()),
        "shortest first: {:?}",
        m.absent_frozen
    );
    let mut absent: Vec<(String, bool)> = m
        .absent_frozen
        .iter()
        .map(|c| (c.path.clone(), c.folder))
        .collect();
    absent.sort();
    let mut want = vec![
        (t.path("p/.claude"), true),
        (t.path("p/.envrc"), false),
        (t.path("p/.git/hooks"), true),
        (t.path("p/.github/agents"), true),
        (t.path("p/.toshi"), true),
        (t.path("p/plain"), false),
    ];
    want.sort();
    assert_eq!(
        absent, want,
        "no folder is made for a pattern, a glob names nothing absent, one that exists is frozen as it is, and a \
         path a folder pattern and a file pattern both name is a folder"
    );
    assert!(m.frozen.contains(&t.path("p/.cursor")), "{:?}", m.frozen);
    for (path, _) in &want {
        assert!(
            std::fs::symlink_metadata(path).is_err(),
            "find makes nothing: {path}"
        );
    }
}

/// The registry entries in `dir`'s list.
#[cfg(unix)]
fn registry(dir: &str) -> Vec<Value> {
    std::fs::read(format!("{dir}/placeholders.json"))
        .ok()
        .and_then(|text| serde_json::from_slice(&text).ok())
        .unwrap_or_default()
}

#[cfg(unix)]
#[test]
fn prepare_makes_empty_placeholders_and_removes_only_its_own_still_empty_ones() {
    use std::os::unix::fs::PermissionsExt;

    let t = Tree::new(&["p/.git", "h", "a", "r"]);
    t.write("p/.cursor");
    let empty = PolicyRules::empty();
    let plan = t.plan_with_rules(&empty, |p| {
        p.write_denies = strings(&[
            "**/.toshi/**",
            "**/.claude/**",
            "**/.cursor/**",
            "**/.envrc",
        ]);
    });
    let (m, placeholders) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    let mut active = m.absent_frozen.clone();
    active.sort_by(|a, b| a.path.cmp(&b.path));
    assert_eq!(
        active,
        [
            absent(&t.path("p/.claude"), true),
            absent(&t.path("p/.envrc"), false),
            absent(&t.path("p/.git/hooks"), true),
            absent(&t.path("p/.toshi"), true),
        ]
    );
    for placeholder in &active {
        let path = &placeholder.path;
        let meta = std::fs::symlink_metadata(path).expect("a placeholder is made");
        match placeholder.folder {
            true => {
                assert!(
                    meta.is_dir(),
                    "a folder pattern gets an empty folder: {path}"
                );
                assert_eq!(std::fs::read_dir(path).unwrap().count(), 0, "{path}");
                assert_eq!(meta.permissions().mode() & 0o777, 0o500, "{path}");
            }
            false => {
                assert!(meta.is_file() && meta.len() == 0, "{path}");
                assert_eq!(meta.permissions().mode() & 0o777, 0o400, "{path}");
            }
        }
    }
    assert_eq!(registry(&t.path("r")).len(), 4, "each made one is recorded");
    assert!(m.frozen.contains(&t.path("p/.cursor")), "{:?}", m.frozen);
    // What the host puts in a placeholder's place meanwhile is its own.
    std::fs::remove_dir(t.path("p/.claude")).unwrap();
    std::fs::write(t.path("p/.claude"), "host").unwrap();
    drop(placeholders);
    for gone in ["p/.toshi", "p/.git/hooks", "p/.envrc"] {
        assert!(std::fs::symlink_metadata(t.path(gone)).is_err(), "{gone}");
    }
    assert_eq!(
        std::fs::read_to_string(t.path("p/.claude")).unwrap(),
        "host"
    );
    assert_eq!(std::fs::read_to_string(t.path("p/.cursor")).unwrap(), "x");
    assert!(registry(&t.path("r")).is_empty(), "each is pruned");
}

#[cfg(unix)]
#[test]
fn a_placeholder_swapped_for_another_empty_file_or_folder_is_left_to_the_host() {
    let t = Tree::new(&["p/.git", "h", "a", "r"]);
    let plan = t.plan(|p| {
        p.write_denies = strings(&["**/.toshi/**", "**/.envrc"]);
    });
    let (m, placeholders) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    let (toshi, envrc) = (t.path("p/.toshi"), t.path("p/.envrc"));
    assert!(
        m.absent_frozen.contains(&absent(&toshi, true)),
        "{:?}",
        m.absent_frozen
    );
    assert!(
        m.absent_frozen.contains(&absent(&envrc, false)),
        "{:?}",
        m.absent_frozen
    );
    // An empty folder and an empty file of the host's own, new inodes, take the placeholders' names before the box
    // exits.
    std::fs::remove_dir(&toshi).unwrap();
    std::fs::create_dir(&toshi).unwrap();
    std::fs::remove_file(&envrc).unwrap();
    std::fs::write(&envrc, "").unwrap();
    drop(placeholders);
    assert!(
        std::fs::symlink_metadata(&toshi)
            .expect("the host's folder stays")
            .is_dir()
    );
    let meta = std::fs::symlink_metadata(&envrc).expect("the host's empty file stays");
    assert!(meta.is_file() && meta.len() == 0, "{envrc}");
    assert!(std::fs::symlink_metadata(t.path("p/.git/hooks")).is_err());
}

#[cfg(unix)]
#[test]
fn overlapping_boxes_share_a_placeholder_and_the_last_to_exit_removes_it() {
    let t = Tree::new(&["p/.git", "h", "a", "r"]);
    let empty = PolicyRules::empty();
    let plan = t.plan_with_rules(&empty, |p| {
        p.write_denies = strings(&["**/.toshi/**", "**/.envrc"]);
    });
    let registry_dir = t.path("r");
    let registry_dir = std::path::Path::new(&registry_dir);
    let paths = [
        absent(&t.path("p/.toshi"), true),
        absent(&t.path("p/.git/hooks"), true),
        absent(&t.path("p/.envrc"), false),
    ];
    let (first, first_held) = Mounts::prepare_in(&plan, registry_dir);
    let (second, second_held) = Mounts::prepare_in(&plan, registry_dir);
    for path in &paths {
        assert!(
            first.absent_frozen.contains(path),
            "{:?}",
            first.absent_frozen
        );
        assert!(
            second.absent_frozen.contains(path),
            "{:?}",
            second.absent_frozen
        );
        assert!(!second.frozen.contains(&path.path), "{:?}", second.frozen);
    }
    drop(first_held);
    for path in &paths {
        let meta = std::fs::symlink_metadata(&path.path).expect("the second box still holds it");
        assert_eq!(meta.is_dir(), path.folder, "{path:?}");
    }
    assert_eq!(
        registry(&t.path("r")).len(),
        3,
        "the second box still holds each"
    );
    drop(second_held);
    for path in &paths {
        assert!(
            std::fs::symlink_metadata(&path.path).is_err(),
            "the last box removes {path:?}"
        );
    }
    assert!(registry(&t.path("r")).is_empty());
}

#[cfg(unix)]
#[test]
fn a_killed_box_s_recorded_placeholders_go_at_the_next_prepare_but_the_host_s_empty_ones_stay() {
    let t = Tree::new(&["p/.git", "p/.claude", "h", "a", "r"]);
    std::fs::write(t.path("p/.envrc"), "").unwrap();
    let empty = PolicyRules::empty();
    let plan = t.plan_with_rules(&empty, |p| {
        p.write_denies = strings(&["**/.toshi/**", "**/.mcp.json", "**/.claude/**", "**/.envrc"]);
    });
    let registry_dir = t.path("r");
    let registry_dir = std::path::Path::new(&registry_dir);
    let (m, held) = Mounts::prepare_in(&plan, registry_dir);
    let made = [
        t.path("p/.toshi"),
        t.path("p/.mcp.json"),
        t.path("p/.git/hooks"),
    ];
    let mut active: Vec<&str> = m.absent_frozen.iter().map(|c| c.path.as_str()).collect();
    active.sort();
    let mut want: Vec<&str> = made.iter().map(String::as_str).collect();
    want.sort();
    assert_eq!(
        active, want,
        "the host's empty folder and file are frozen as they are"
    );
    assert!(m.frozen.contains(&t.path("p/.claude")), "{:?}", m.frozen);
    assert!(m.frozen.contains(&t.path("p/.envrc")), "{:?}", m.frozen);
    // SIGKILL: every lock goes with the process, and nothing is removed.
    held.abandon();
    for path in &made {
        assert!(
            std::fs::symlink_metadata(path).is_ok(),
            "left behind: {path}"
        );
    }
    assert_eq!(registry(&t.path("r")).len(), 3);

    // The next spawn, under a policy that freezes none of them, removes each the registry records.
    let (_, next) = Mounts::prepare_in(&t.plan_with_rules(&empty, |_| {}), registry_dir);
    for path in &made[..2] {
        assert!(
            std::fs::symlink_metadata(path).is_err(),
            "recovered: {path}"
        );
    }
    drop(next);
    assert!(
        std::fs::symlink_metadata(&made[2]).is_err(),
        "recovered: {}",
        made[2]
    );
    assert!(
        registry(&t.path("r")).is_empty(),
        "{:?}",
        registry(&t.path("r"))
    );
    // Twin: the host's own empty folder and empty file, never recorded, stay.
    assert!(
        std::fs::symlink_metadata(t.path("p/.claude"))
            .unwrap()
            .is_dir()
    );
    let envrc = std::fs::symlink_metadata(t.path("p/.envrc")).unwrap();
    assert!(envrc.is_file() && envrc.len() == 0);
}

#[cfg(unix)]
#[test]
#[allow(unsafe_code)]
fn a_host_locked_empty_folder_the_registry_does_not_record_is_frozen_and_never_removed() {
    use std::os::fd::AsRawFd;

    let t = Tree::new(&["p/.git", "p/.toshi", "h", "a", "r"]);
    let toshi = t.path("p/.toshi");
    let plan = t.plan(|p| {
        p.write_denies = strings(&["**/.toshi/**"]);
    });
    // The host holds its own empty folder shared, the way a box holds a placeholder.
    let host = std::fs::File::open(&toshi).unwrap();
    // SAFETY: the fd is open while `host` lives.
    assert_eq!(unsafe { libc::flock(host.as_raw_fd(), libc::LOCK_SH) }, 0);
    let (m, held) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    assert!(m.frozen.contains(&toshi), "{:?}", m.frozen);
    assert!(
        !m.absent_frozen.contains(&absent(&toshi, true)),
        "{:?}",
        m.absent_frozen
    );
    let names_toshi = |entry: &Value| entry["path"] == toshi.as_str();
    assert!(!registry(&t.path("r")).iter().any(names_toshi));
    drop(host);
    drop(held);
    assert!(
        std::fs::symlink_metadata(&toshi)
            .expect("the host's folder stays")
            .is_dir()
    );
}

#[cfg(unix)]
#[test]
fn a_recorded_entry_whose_mode_or_ctime_no_longer_matches_is_pruned_and_the_folder_kept() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};

    let t = Tree::new(&["p/.git", "p/.toshi", "h", "a", "r"]);
    let toshi = t.path("p/.toshi");
    std::fs::set_permissions(&toshi, std::fs::Permissions::from_mode(0o500)).unwrap();
    // The host's empty folder on an inode a killed box's placeholder once had: the same `(dev, ino)` and mode,
    // another ctime.
    let meta = std::fs::symlink_metadata(&toshi).unwrap();
    let entry = json!([{
        "dev": meta.dev(),
        "ino": meta.ino(),
        "is_dir": true,
        "path": toshi,
        "mode": meta.mode() & 0o7777,
        "ctime_sec": meta.ctime() - 1,
        "ctime_nsec": meta.ctime_nsec(),
    }]);
    std::fs::write(t.path("r/placeholders.json"), entry.to_string()).unwrap();
    let plan = t.plan(|p| {
        p.write_denies = strings(&["**/.toshi/**"]);
    });
    let (m, held) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    assert!(
        !registry(&t.path("r"))
            .iter()
            .any(|entry| entry["path"] == toshi.as_str()),
        "the stale entry is pruned"
    );
    assert!(m.frozen.contains(&toshi), "{:?}", m.frozen);
    drop(held);
    assert!(
        std::fs::symlink_metadata(&toshi)
            .expect("the host's folder stays")
            .is_dir()
    );
}

// ── A non-git root and its resolved `.git` denies ───────────────────────────

#[test]
fn a_worktree_s_resolved_git_folders_are_never_frozen_whole_but_their_hooks_are() {
    let mut p = policy("none");
    let (git_dir, common) = ("/work/main/.git/worktrees/repo", "/work/main/.git");
    p.write_denies = strings(&["**/.git", git_dir, common, "**/.git/config"]);
    let mut r = request(&p);
    r.git_dir = git_dir.to_string();
    r.git_common_dir = common.to_string();
    let plan = Plan::of(&p, &r, &helper()).unwrap();
    for whole in ["**/.git", git_dir, common] {
        assert!(
            !plan.frozen.iter().any(|f| f == whole),
            "{whole}: {:?}",
            plan.frozen
        );
    }
    for hooks in [format!("{git_dir}/hooks"), format!("{common}/hooks")] {
        assert!(plan.frozen.contains(&hooks), "{hooks}: {:?}", plan.frozen);
    }
    assert!(
        plan.frozen.iter().any(|f| f == "**/.git/config"),
        "{:?}",
        plan.frozen
    );
    assert_eq!(plan.git, [git_dir, common]);
}

#[cfg(unix)]
#[test]
fn a_non_git_root_gets_no_dot_git_placeholder_from_its_resolved_git_denies() {
    let t = Tree::new(&["p", "h", "a", "r"]);
    let dot_git = t.path("p/.git");
    let plan = t.plan(|p| {
        p.write_denies = strings(&[
            "**/.git",
            &dot_git,
            "**/.git/hooks/**",
            &format!("{dot_git}/hooks/**"),
            "**/.git/config",
            &format!("{dot_git}/config"),
        ]);
    });
    assert!(
        !plan.frozen.iter().any(|f| f == "**/.git" || *f == dot_git),
        "{:?}",
        plan.frozen
    );
    let (m, held) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    assert!(
        !m.absent_frozen
            .iter()
            .any(|c| c.path == dot_git || below(&c.path, &dot_git)),
        "{:?}",
        m.absent_frozen
    );
    let gone = |when: &str| {
        let error = std::fs::symlink_metadata(&dot_git).expect_err(when);
        assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{when}");
    };
    gone("no .git while the box runs");
    drop(held);
    gone("no .git after the box exits");
}

#[cfg(unix)]
#[test]
fn a_missing_dot_git_deny_makes_no_placeholder_but_a_real_git_keeps_its_cover() {
    let t = Tree::new(&["p/sub", "h", "a", "r"]);
    let (top, sub) = (t.path("p/.git"), t.path("p/sub/.git"));
    let plan = t.plan(|p| p.write_denies = strings(&[top.as_str(), &sub, "**/sub/.git"]));
    assert!(
        plan.frozen.contains(&sub),
        "the guard, not the plan, keeps it: {:?}",
        plan.frozen
    );
    let (m, held) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    assert!(
        !m.absent_frozen.iter().any(|c| c.path.ends_with("/.git")),
        "{:?}",
        m.absent_frozen
    );
    for path in [&top, &sub] {
        assert!(std::fs::symlink_metadata(path).is_err(), "{path}");
    }
    drop(held);

    // Twin: a real checkout's .git is bound writable, its config frozen and its missing hooks covered.
    let t = Tree::new(&["p/.git", "h", "a", "r"]);
    t.write("p/.git/config");
    let dot_git = t.path("p/.git");
    let plan = t.plan(|p| {
        p.write_denies = strings(&[
            "**/.git",
            &dot_git,
            "**/.git/config",
            &format!("{dot_git}/config"),
            "**/.git/hooks/**",
            &format!("{dot_git}/hooks/**"),
        ]);
    });
    let (m, held) = Mounts::prepare_in(&plan, std::path::Path::new(&t.path("r")));
    assert!(m.git.contains(&dot_git), "{:?}", m.git);
    assert!(!m.frozen.contains(&dot_git), "{:?}", m.frozen);
    assert!(
        m.frozen.contains(&t.path("p/.git/config")),
        "{:?}",
        m.frozen
    );
    assert!(
        m.absent_frozen
            .contains(&absent(&t.path("p/.git/hooks"), true)),
        "{:?}",
        m.absent_frozen
    );
    drop(held);
    assert!(std::fs::symlink_metadata(t.path("p/.git/hooks")).is_err());
    assert!(std::fs::symlink_metadata(&dot_git).unwrap().is_dir());
}

// ── The walk's reach, its budget and the control pipe ───────────────────────

#[test]
fn the_walk_skips_what_git_keeps_inert_but_every_hooks_folder_and_config_stays_frozen() {
    let t = Tree::new(&[
        "p/.git/hooks",
        "p/.git/objects/ab",
        "p/.git/logs/refs",
        "p/.git/refs/heads",
        "p/.git/worktrees/w/hooks",
        "p/.git/modules/m/hooks",
        "h/.ssh",
        "o",
        "a",
    ]);
    for file in [
        "p/.env",
        "p/.git/config",
        "p/.git/worktrees/w/.env",
        "p/.git/objects/ab/.env",
        "p/.git/logs/refs/.env",
        "p/.git/refs/heads/.env",
    ] {
        t.write(file);
    }
    let plan = t.plan(|p| {
        p.read_denies = strings(&["**/.env"]);
        p.write_denies = strings(&["**/hooks", "**/.git/config"]);
    });
    let m = Mounts::find(&plan);
    let hidden = paths(&m.hidden);
    for found in ["p/.env", "p/.git/worktrees/w/.env"] {
        assert!(hidden.contains(&t.path(found)), "{found} in {hidden:?}");
    }
    for inert in [
        "p/.git/objects/ab/.env",
        "p/.git/logs/refs/.env",
        "p/.git/refs/heads/.env",
    ] {
        assert!(
            !hidden.contains(&t.path(inert)),
            "the walk doesn't enter {inert}: {hidden:?}"
        );
    }
    for frozen in [
        "p/.git/hooks",
        "p/.git/config",
        "p/.git/worktrees/w/hooks",
        "p/.git/modules/m/hooks",
    ] {
        assert!(
            m.frozen.contains(&t.path(frozen)),
            "{frozen} in {:?}",
            m.frozen
        );
    }
}

#[test]
fn a_root_inside_another_is_walked_once_as_part_of_it_and_still_bound() {
    let t = Tree::new(&["p/cache", "h/.ssh", "o", "a"]);
    for at in 0..10 {
        t.write(&format!("p/cache/f{at}"));
    }
    let plan = t.plan(|p| p.writable_roots.push(t.path("p/cache")));
    // `p` holds 11 entries, `cache` and its ten files: walking `p/cache` again would read 21.
    let budget = WalkBudget {
        max_entries: 11,
        max_duration: std::time::Duration::from_secs(60),
    };
    let m = Mounts::find_with_budget(&plan, &budget, &mut || false)
        .expect("one walk of p reads 11 entries");
    assert_eq!(m.roots, [t.path("p"), t.path("p/cache")]);
    // Twin: one entry less and the same walk goes past its budget, so the budget counts every entry read.
    let tight = WalkBudget {
        max_entries: 10,
        ..budget
    };
    assert!(
        matches!(
            Mounts::find_with_budget(&plan, &tight, &mut || false),
            Err(WalkError::BudgetExceeded { entries: 10, .. })
        ),
        "the budget counts every entry"
    );
}

#[test]
fn a_walk_past_its_budget_fails_closed_and_says_where_to_start_instead() {
    let t = Tree::new(&["p/src", "h/.ssh", "o", "a"]);
    for at in 0..20 {
        t.write(&format!("p/src/f{at}"));
    }
    let plan = t.plan(|_| {});
    let budget = WalkBudget {
        max_entries: 5,
        max_duration: std::time::Duration::from_secs(60),
    };
    let error = Mounts::find_with_budget(&plan, &budget, &mut || false)
        .expect_err("21 entries are past a budget of 5");
    assert!(
        matches!(&error, WalkError::BudgetExceeded { root, limit, entries: 5, .. }
            if *root == t.path("p") && limit == "5 entries"),
        "{error:?}"
    );
    let message = error.to_string();
    assert!(
        message.starts_with(&format!(
            "sandbox mount walk of {} exceeded 5 entries (5 entries in ",
            t.path("p")
        )) && message.ends_with("ms); start the session inside a project directory"),
        "{message}"
    );
    let no_time = WalkBudget {
        max_entries: 100_000,
        max_duration: std::time::Duration::ZERO,
    };
    assert!(
        matches!(
            Mounts::find_with_budget(&plan, &no_time, &mut || false),
            Err(WalkError::BudgetExceeded { limit, entries: 0, .. }) if limit == "0ms"
        ),
        "a budget of no time fails at the first entry"
    );
    // Twin: the default budget walks the same tree.
    assert!(Mounts::find_with_budget(&plan, &WalkBudget::default(), &mut || false).is_ok());
}

#[test]
fn a_budget_of_nothing_fails_closed_even_on_an_empty_folder() {
    let t = Tree::new(&["e"]);
    let e = t.path("e");
    let patterns: Vec<Walked> = Walked::of("**/.git").into_iter().collect();
    let searches = [Search {
        patterns: &patterns,
        exceptions: &[],
        skip_git_inert: true,
    }];
    let tops = [(e.as_str(), 0b1)];
    let budget = WalkBudget {
        max_entries: 100_000,
        max_duration: std::time::Duration::from_secs(60),
    };
    let no_entries = WalkBudget {
        max_entries: 0,
        ..budget
    };
    assert!(
        matches!(
            walk_with_budget(&searches, &tops, &no_entries, &mut || false),
            Err(WalkError::BudgetExceeded { entries: 0, limit, .. }) if limit == "0 entries"
        ),
        "a budget of no entries fails on an empty folder"
    );
    let no_time = WalkBudget {
        max_duration: std::time::Duration::ZERO,
        ..budget
    };
    assert!(
        matches!(
            walk_with_budget(&searches, &tops, &no_time, &mut || false),
            Err(WalkError::BudgetExceeded { entries: 0, limit, .. }) if limit == "0ms"
        ),
        "a budget of no time fails on an empty folder"
    );
    // Twin: any budget at all walks the empty folder and finds nothing.
    assert!(matches!(
        walk_with_budget(&searches, &tops, &budget, &mut || false),
        Ok([found]) if found.is_empty()
    ));
}

#[cfg(target_os = "linux")]
#[test]
#[allow(unsafe_code)]
fn a_control_pipe_that_hangs_up_stops_prepare_mid_walk_and_nothing_is_made() {
    use std::os::fd::{FromRawFd, OwnedFd};

    use crate::linux::spawn_ctrl::CtrlWatcher;

    let t = Tree::new(&["p/src", "h/.ssh", "o", "a", "r"]);
    for at in 0..600 {
        t.write(&format!("p/src/f{at}"));
    }
    let plan = t.plan(|p| p.write_denies = strings(&["**/.toshi/**"]));
    let registry = std::path::PathBuf::from(t.path("r"));
    let budget = WalkBudget {
        max_entries: 100_000,
        max_duration: std::time::Duration::from_secs(60),
    };
    let pipe = || {
        let mut fds = [0; 2];
        // SAFETY: pipe2 fills two descriptors this test owns.
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        // SAFETY: each descriptor is new and owned once.
        unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) }
    };

    let (read, write) = pipe();
    let ctrl = CtrlWatcher::from_fd(read);
    let mut write = Some(write);
    let mut checks = 0;
    let stopped = Mounts::prepare_in_with_budget(&plan, &registry, &budget, &mut || {
        checks += 1;
        if checks == 2 {
            write.take();
        }
        ctrl.is_aborted()
    });
    assert!(
        matches!(stopped, Err(WalkError::Aborted)),
        "{:?}",
        stopped.as_ref().err()
    );
    assert_eq!(
        checks, 2,
        "the walk went on while the pipe was open and stopped at the next check after it hung up"
    );
    assert!(
        std::fs::symlink_metadata(t.path("p/.toshi")).is_err(),
        "a stopped prepare makes no placeholder"
    );

    // Twin: while the shell holds the write end, the same prepare finishes and makes its placeholder.
    let (read, _write) = pipe();
    let ctrl = CtrlWatcher::from_fd(read);
    let (m, held) =
        Mounts::prepare_in_with_budget(&plan, &registry, &budget, &mut || ctrl.is_aborted())
            .unwrap_or_else(|error| panic!("an open pipe lets the walk finish: {error}"));
    assert!(m.absent_frozen.contains(&absent(&t.path("p/.toshi"), true)));
    drop(held);
}

#[test]
fn a_spawn_with_more_bwrap_words_than_its_limit_fails_closed() {
    use crate::linux::argv::{MAX_BWRAP_ARGS, check_bwrap_args_limit};

    let at_limit = vec!["--tmpfs".to_string(); MAX_BWRAP_ARGS];
    assert_eq!(check_bwrap_args_limit(&at_limit), Ok(()));
    let over = vec!["--tmpfs".to_string(); MAX_BWRAP_ARGS + 1];
    let why = check_bwrap_args_limit(&over).expect_err("one word past the limit fails closed");
    assert!(
        why.contains(&(MAX_BWRAP_ARGS + 1).to_string())
            && why.contains("start the session inside a project directory"),
        "{why}"
    );
}

#[test]
fn instruction_write_denies_freeze_ungranted_and_rebind_exact_exceptions_blocking_symlinks() {
    let t = Tree::new(&[
        "p",
        "h",
        "a",
        "p/other",
        "p/.github/skills/foo",
        "p/.github/skills/bar",
        "p/.git/hooks",
        "p/link",
        "p/esc",
        "p/gitlink",
        "outside",
    ]);
    t.write("p/AGENTS.md");
    t.write("p/other/AGENTS.md");
    t.write("p/.github/skills/foo/SKILL.md");
    t.write("p/.github/skills/bar/SKILL.md");
    t.write("p/.git/config");
    t.write("outside/secret.md");
    t.link(&t.path("p/other/AGENTS.md"), "p/link/AGENTS.md");
    t.link(&t.path("outside/secret.md"), "p/esc/AGENTS.md");
    t.link(&t.path("p/.git/config"), "p/gitlink/AGENTS.md");

    let granted_root_agents = t.path("p/AGENTS.md");
    let granted_skill = t.path("p/.github/skills/foo/SKILL.md");
    let granted_missing = t.path("p/AGENTS.override.md");
    let ungranted_agents = t.path("p/other/AGENTS.md");
    let skills_dir = t.path("p/.github/skills");
    let plan = t.plan(|p| {
        p.write_denies = strings(&[
            "**/.git/hooks/**",
            "**/AGENTS.md",
            "**/AGENTS.override.md",
            "**/.github/skills/**",
        ]);
        p.write_exceptions = vec![
            granted_root_agents.clone(),
            granted_skill.clone(),
            granted_missing.clone(),
            t.path("p/link/AGENTS.md"),
            t.path("p/esc/AGENTS.md"),
            t.path("p/gitlink/AGENTS.md"),
        ];
    });
    let m = Mounts::find(&plan);
    assert!(
        !m.frozen.contains(&granted_root_agents),
        "granted AGENTS.md stays writable"
    );
    assert!(
        m.frozen.contains(&ungranted_agents),
        "ungranted other/AGENTS.md is RO-bound"
    );
    assert!(
        m.frozen.contains(&skills_dir),
        ".github/skills folder stays RO-bound"
    );
    assert_eq!(
        m.write_rebinds,
        std::slice::from_ref(&granted_skill),
        "only granted skill file is re-bound RW"
    );
    assert!(
        !m.absent_frozen.iter().any(|c| c.path == granted_missing),
        "granted missing AGENTS.override.md gets no /dev/null placeholder"
    );
    assert_eq!(
        m.write_exceptions,
        [
            granted_root_agents.clone(),
            granted_skill.clone(),
            granted_missing.clone()
        ],
        "symlink write_exceptions fail closed"
    );

    let args = crate::linux::argv::bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
    let ro_skills = args
        .windows(3)
        .position(|w| w == ["--ro-bind", &skills_dir, &skills_dir])
        .expect("skills dir RO-bound");
    let rw_skill = args
        .windows(3)
        .position(|w| w == ["--bind", &granted_skill, &granted_skill])
        .expect("granted skill RW-rebound");
    assert!(
        rw_skill > ro_skills,
        "RW rebind must follow RO bind of parent folder"
    );
    assert!(
        args.windows(3)
            .any(|w| w == ["--ro-bind", &ungranted_agents, &ungranted_agents]),
        "ungranted AGENTS.md is RO-bound in argv"
    );

    // Without grants, missing AGENTS.override.md gets an absent frozen placeholder.
    let ungranted_plan = t.plan(|p| {
        p.write_denies = strings(&[
            "**/AGENTS.md",
            "**/AGENTS.override.md",
            "**/.github/skills/**",
        ]);
    });
    let m_ungranted = Mounts::find(&ungranted_plan);
    assert!(m_ungranted.frozen.contains(&granted_root_agents));
    assert!(
        m_ungranted
            .absent_frozen
            .contains(&absent(&granted_missing, false))
    );
    assert!(m_ungranted.write_rebinds.is_empty());

    // F1 regression: an ancestor symlink redirecting a granted path onto an ungranted or operator-denied file
    // must fail closed; an explicit operator write deny on a granted path must also keep it frozen; and an
    // absent grant under a frozen folder never widens the frozen parent folder into writable.
    let t2 = Tree::new(&["p", "h", "a", "p/other", "p/.github/skills", "p/.git/hooks"]);
    t2.write("p/other/AGENTS.md");
    t2.write("p/AGENTS.md");
    t2.link(&t2.path("p/other"), "p/nested");
    let operator_denied = t2.path("p/AGENTS.md");
    let redirected_target = t2.path("p/other/AGENTS.md");
    let absent_under_frozen = t2.path("p/.github/skills/missing/SKILL.md");
    let plan2 = t2.plan(|p| {
        p.write_denies = vec![
            operator_denied.clone(),
            "**/AGENTS.md".to_string(),
            "**/.github/skills/**".to_string(),
        ];
        p.write_exceptions = vec![
            t2.path("p/nested/AGENTS.md"),
            operator_denied.clone(),
            absent_under_frozen.clone(),
        ];
    });
    assert!(
        !plan2.write_exceptions.contains(&operator_denied),
        "explicit operator write_deny must be dropped at Plan::of"
    );
    let m2 = Mounts::find(&plan2);
    assert!(
        m2.frozen.contains(&operator_denied),
        "operator-denied AGENTS.md stays frozen"
    );
    assert!(
        m2.frozen.contains(&redirected_target),
        "ancestor-symlink target stays frozen"
    );
    assert!(
        !m2.write_exceptions.contains(&redirected_target),
        "ancestor symlink cannot retarget write_exception"
    );
    assert!(
        m2.frozen.contains(&t2.path("p/.github/skills")) && m2.write_rebinds.is_empty(),
        "absent grant under frozen folder leaves parent RO with no rebind"
    );

    // F1 (deny-side alias): an operator deny written through a symlink (`p/alias/AGENTS.md` where
    // `p/alias -> p/target`) must still freeze `p/target/AGENTS.md` on the mount-only path even when
    // `p/target/AGENTS.md` is granted in `write_exceptions`.
    let t3 = Tree::new(&["p", "h", "a", "p/target", "p/.git/hooks"]);
    t3.write("p/target/AGENTS.md");
    t3.link(&t3.path("p/target"), "p/alias");
    let target_agents = t3.path("p/target/AGENTS.md");
    let alias_deny = t3.path("p/alias/AGENTS.md");
    let plan3 = t3.plan(|p| {
        p.write_denies = vec![alias_deny.clone(), "**/AGENTS.md".to_string()];
        p.write_exceptions = vec![target_agents.clone()];
    });
    let m3 = Mounts::find(&plan3);
    assert!(
        m3.frozen.contains(&target_agents),
        "deny-side alias keeps canonical target RO-bound"
    );
    assert!(
        !m3.write_exceptions.contains(&target_agents),
        "deny-side alias drops write_exception"
    );
    assert!(m3.write_rebinds.is_empty());
    let args3 = crate::linux::argv::bwrap_args(&plan3, &m3, "/usr/bin/bwrap", &private());
    assert!(
        args3
            .windows(3)
            .any(|w| w == ["--ro-bind", &target_agents, &target_agents]),
        "mount-only bwrap argv keeps alias-denied file RO-bound"
    );
}

#[test]
fn disjoint_cache_root_skips_workspace_globs_while_keeping_hooks_credentials_and_backend_protected()
{
    let t = Tree::new(&[
        "p",
        "h",
        "a",
        "p/.vscode",
        "p/.git/hooks",
        "cache/cargo/registry/src/bit-vec-0.9.1/.vscode",
        "cache/cargo/registry/src/pkg",
        "cache/foo/.git/hooks",
        "cache/locked",
        "cache/pkg-1",
    ]);
    t.write("p/.vscode/settings.json");
    t.write("p/AGENTS.md");
    t.write("cache/cargo/registry/src/bit-vec-0.9.1/.vscode/settings.json");
    t.write("cache/cargo/registry/src/pkg/AGENTS.md");
    t.write("cache/cargo/registry/src/pkg/.env");
    t.write("cache/foo/.git/hooks/pre-commit");
    t.write("cache/locked/pin");
    t.write("cache/pkg-1/LOCK");

    let cache = t.path("cache");
    let locked = t.path("cache/locked");
    let anchored_glob = format!("{cache}/pkg-*/LOCK");
    let plan = t.plan(|p| {
        p.cache_root = cache.clone();
        p.writable_roots.push(cache.clone());
        p.read_denies = strings(&["**/.env"]);
        p.write_denies = vec![
            "**/.git/hooks/**".to_string(),
            "**/.vscode/**".to_string(),
            "**/AGENTS.md".to_string(),
            locked.clone(),
            anchored_glob.clone(),
        ];
    });
    assert_eq!(plan.cache_root.as_deref(), Some(cache.as_str()));

    let m = Mounts::find(&plan);
    assert_eq!(m.cache_root.as_deref(), Some(cache.as_str()));
    assert!(
        !m.frozen.iter().any(|p| p.contains("bit-vec-0.9.1/.vscode")),
        "cache_root .vscode is not frozen: {:?}",
        m.frozen
    );
    assert!(
        !m.frozen.iter().any(|p| p.ends_with("pkg/AGENTS.md")),
        "cache_root AGENTS.md is not frozen: {:?}",
        m.frozen
    );
    assert!(
        !m.absent_frozen.iter().any(|c| c.path.starts_with(&cache)),
        "cache_root gets no top-level workspace placeholders: {:?}",
        m.absent_frozen
    );
    assert!(
        m.frozen.contains(&t.path("cache/foo/.git/hooks")),
        "cache .git/hooks stays frozen"
    );
    assert!(
        m.frozen.contains(&locked),
        "explicit absolute operator deny under cache stays frozen"
    );
    assert!(
        m.frozen.contains(&t.path("cache/pkg-1/LOCK")),
        "anchored glob write deny under cache stays frozen in mount-only mode: {:?}",
        m.frozen
    );
    assert!(
        m.hidden
            .iter()
            .any(|c| c.path == t.path("cache/cargo/registry/src/pkg/.env")),
        "cache .env stays hidden"
    );
    assert!(
        m.frozen.contains(&t.path("p/.vscode")),
        "backend .vscode stays frozen"
    );
    assert!(
        m.frozen.contains(&t.path("p/AGENTS.md")),
        "backend AGENTS.md stays frozen"
    );

    // Symlinked cache_root targeting backend fails closed: backend stays 100% protected.
    t.link(&t.path("p"), "h/cache-to-backend");
    let hostile = t.plan(|p| {
        p.cache_root = t.path("h/cache-to-backend");
        p.writable_roots.push(p.cache_root.clone());
        p.write_denies = strings(&["**/.vscode/**", "**/AGENTS.md"]);
    });
    let m_hostile = Mounts::find(&hostile);
    assert_eq!(
        m_hostile.cache_root, None,
        "alias to backend must fail closed"
    );
    assert!(m_hostile.frozen.contains(&t.path("p/.vscode")));
    assert!(m_hostile.frozen.contains(&t.path("p/AGENTS.md")));

    // Symlinked cache_root targeting $HOME (with backend outside $HOME) fails closed: $HOME is never exempt.
    t.write("h/AGENTS.md");
    t.link(&t.path("h"), "h/cache-to-home");
    let hostile_home = t.plan(|p| {
        p.cache_root = t.path("h/cache-to-home");
        p.writable_roots.push(p.cache_root.clone());
        p.write_denies = strings(&["**/.vscode/**", "**/AGENTS.md"]);
    });
    let m_home = Mounts::find(&hostile_home);
    assert_eq!(
        m_home.cache_root, None,
        "symlinked cache_root targeting HOME must fail closed"
    );
    assert!(
        m_home.frozen.contains(&t.path("h/AGENTS.md")),
        "HOME AGENTS.md stays frozen when cache_root symlinks to HOME: {:?}",
        m_home.frozen
    );

    // Intermediate symlink ancestor under $HOME fails closed too.
    t.dir.mkdir("other/sub");
    t.link(&t.path("other"), "h/cache-parent-link");
    let hostile_parent = t.plan(|p| {
        p.cache_root = t.path("h/cache-parent-link/sub");
        p.writable_roots.push(p.cache_root.clone());
        p.write_denies = strings(&["**/.vscode/**", "**/AGENTS.md"]);
    });
    assert_eq!(
        Mounts::find(&hostile_parent).cache_root,
        None,
        "cache_root behind a symlink ancestor under HOME must fail closed"
    );
}

// ── The per-call mode and operator provenance ───────────────────────────────

/// The plan `launch` carries.
fn carried(launch: Result<crate::PreparedLaunch, SandboxError>) -> Plan {
    Plan::parse(&launch.expect("prepared").argv_prefix[3]).expect("the word is a plan")
}

fn invalid(result: Result<impl std::fmt::Debug, SandboxError>, field: &str) {
    let error = result.expect_err(field);
    assert_eq!(error.kind, Refusal::InvalidArgument, "{error}");
    assert_eq!(error.field.as_deref(), Some(field), "{error}");
}

#[test]
fn one_provider_alternates_modes_and_only_host_mode_protects_the_host_s_paths() {
    let t = Tree::new(&["p/.git", "h/.ssh", "a", "cache", "tmp"]);
    let mut p = policy("none");
    p.writable_roots = vec![t.path("p")];
    p.env.insert("HOME".to_string(), t.path("h"));
    p.env.insert("TMPDIR".to_string(), t.path("tmp"));
    p.cache_root = t.path("cache");
    p.read_denies = strings(&["**/.env"]);
    p.write_denies = strings(&["**/.git", "**/vendor"]);
    let bare = PrepareInput {
        policy: Some(p),
        backend_root: t.path("p"),
        ..Default::default()
    };
    let full = PrepareInput {
        git_dir: t.path("p/.git"),
        git_common_dir: t.path("p/.git"),
        hooks_dir: t.path("p/.git/hooks"),
        agent_home: t.path("a"),
        ..bare.clone()
    };
    let rules = PolicyRules::bundled().unwrap();
    let provider = Bwrap::new().with_helper(helper());
    for _ in 0..2 {
        for request in [&bare, &full] {
            let plan = carried(provider.prepare_with_policy(request, PolicyMode::PolicyOnly));
            assert!(!plan.host_mode);
            assert_eq!(plan.hidden, ["**/.env"]);
            assert_eq!(plan.frozen, ["**/.git", "**/vendor"]);
            assert_eq!(plan.roots, [t.path("p"), t.path("tmp"), t.path("cache")]);
            assert!(plan.git.is_empty() && plan.agent_home.is_empty());
            assert_eq!((&plan.tmpdir, &plan.cache_root), (&None, &None));
            let m = Mounts::find(&plan);
            assert_eq!(m.frozen, [t.path("p/.git")], "the policy's own deny holds");
            assert!(m.hidden.is_empty() && m.git.is_empty(), "{m:?}");
            assert!(m.ancestor_hidden.is_empty(), "{m:?}");
            assert!(
                !(m.absent_frozen.iter()).any(|c| c.path.contains("/.git")),
                "no hooks placeholder: {:?}",
                m.absent_frozen
            );
        }
        let plan = carried(provider.prepare_with_policy(&full, PolicyMode::Host(rules)));
        assert!(plan.host_mode);
        assert_eq!(plan, carried(provider.prepare(&full)));
        assert!(plan.hidden.contains(&"**/.env".to_string()));
        assert!(plan.hidden.contains(&t.path("h/.aws/**")));
        assert!(plan.hidden.contains(&t.path("h/.ssh")));
        assert!(plan.hidden.contains(&t.path("a")));
        assert_eq!(plan.hidden.iter().filter(|h| *h == "**/.env").count(), 1);
        assert!(plan.exceptions.contains(&"**/.env.example".to_string()));
        assert!(plan.frozen.contains(&"**/AGENTS.md".to_string()));
        assert!(plan.frozen.contains(&"**/.git/config".to_string()));
        assert_eq!(plan.git, [t.path("p/.git")]);
        assert_eq!(plan.cache_root, Some(t.path("cache")));
        let m = Mounts::find(&plan);
        assert!(m.frozen.is_empty() && m.git == [t.path("p/.git")], "{m:?}");
        assert!(
            m.absent_frozen
                .contains(&absent(&t.path("p/.git/hooks"), true))
        );
        assert!(
            m.absent_frozen
                .contains(&absent(&t.path("p/AGENTS.md"), false))
        );
        let error = provider
            .prepare_with_policy(&bare, PolicyMode::Host(rules))
            .expect_err("host mode needs the host's paths");
        assert_eq!(error.kind, Refusal::Unavailable);
    }

    // A plan written before modes existed is a host one.
    let mut word: Value =
        serde_json::from_str(&carried(provider.prepare(&full)).word()).expect("JSON");
    word.as_object_mut().unwrap().remove("host_mode");
    assert!(Plan::parse(&word.to_string()).unwrap().host_mode);
}

#[test]
fn host_mode_enforces_custom_rules_with_dedup_legacy_prepare_and_operator_provenance() {
    let t = Tree::new(&["p/.git", "p/sub", "h/.ssh", "h/custom-vault", "a"]);
    for file in [
        "h/custom-vault/token",
        "p/custom.secret.live",
        "p/custom.secret.example",
        "p/custom.lock",
        "p/CUSTOM_GUIDE.md",
        "p/sub/CUSTOM_GUIDE.md",
        "p/.git/custom-meta",
    ] {
        t.write(file);
    }
    let custom = PolicyRules::parse(
        r#"{
            "version": 1,
            "path_groups": { "toshi_data": ["~/.local/share/toshi/agent/**"] },
            "credential_paths": ["~/custom-vault/**", "**/custom.secret.*"],
            "credential_path_exceptions": ["**/custom.secret.example"],
            "strict_read_exceptions": [],
            "protected_paths": ["**/.git", "**/.git/custom-meta", "**/custom.lock", "**/custom.absent"],
            "instruction_paths": ["**/CUSTOM_GUIDE.md"]
        }"#,
    )
    .expect("custom rules parse");

    let mut p = policy("none");
    p.writable_roots = vec![t.path("p")];
    p.env.insert("HOME".to_string(), t.path("h"));
    let req = PrepareInput {
        policy: Some(p.clone()),
        backend_root: t.path("p"),
        git_dir: t.path("p/.git"),
        git_common_dir: t.path("p/.git"),
        hooks_dir: t.path("p/.git/hooks"),
        agent_home: t.path("a"),
        ..Default::default()
    };
    let provider = Bwrap::new().with_helper(helper());

    // Alternate Host(&custom) and PolicyOnly on one immutable provider with empty SandboxPolicy lists.
    for _ in 0..2 {
        let host_plan = carried(provider.prepare_with_policy(&req, PolicyMode::Host(&custom)));
        let legacy_plan = carried(provider.clone().with_rules(custom.clone()).prepare(&req));
        assert_eq!(host_plan, legacy_plan);
        let m = Mounts::find(&host_plan);
        assert!(paths(&m.hidden).contains(&t.path("h/custom-vault")));
        assert!(paths(&m.hidden).contains(&t.path("p/custom.secret.live")));
        assert!(!paths(&m.hidden).contains(&t.path("p/custom.secret.example")));
        assert!(m.frozen.contains(&t.path("p/custom.lock")));
        assert!(m.frozen.contains(&t.path("p/CUSTOM_GUIDE.md")));
        assert!(m.frozen.contains(&t.path("p/sub/CUSTOM_GUIDE.md")));
        assert!(m.frozen.contains(&t.path("p/.git/custom-meta")));
        assert!(
            m.absent_frozen
                .contains(&absent(&t.path("p/custom.absent"), false))
        );
        assert!(m.git == [t.path("p/.git")]);

        let open_plan = carried(provider.prepare_with_policy(&req, PolicyMode::PolicyOnly));
        let open_m = Mounts::find(&open_plan);
        assert!(open_m.hidden.is_empty());
        assert!(open_m.frozen.is_empty());
        assert!(open_m.absent_frozen.is_empty());
        assert!(open_m.git.is_empty());
    }

    // Already-expanded SandboxPolicy inputs deduplicate cleanly with Host(&custom).
    let mut pre_expanded = p.clone();
    pre_expanded.read_denies = custom.credential_paths.clone();
    pre_expanded.read_exceptions = custom.credential_path_exceptions.clone();
    pre_expanded.write_denies = custom.protected_paths.clone();
    pre_expanded.write_denies.push(t.path("p/.git/custom-meta"));
    pre_expanded
        .write_denies
        .extend_from_slice(&custom.instruction_paths);
    let expanded_req = PrepareInput {
        policy: Some(pre_expanded),
        ..req.clone()
    };
    let expanded_plan =
        carried(provider.prepare_with_policy(&expanded_req, PolicyMode::Host(&custom)));
    for list in [
        &expanded_plan.hidden,
        &expanded_plan.exceptions,
        &expanded_plan.frozen,
    ] {
        let mut unique = list.clone();
        unique.sort();
        unique.dedup();
        assert_eq!(unique.len(), list.len(), "no duplicates in {list:?}");
    }

    // Operator denies override rules exceptions and write_exceptions.
    let mut op_policy = p.clone();
    op_policy.write_exceptions = vec![t.path("p/CUSTOM_GUIDE.md")];
    let allowed_req = PrepareInput {
        policy: Some(op_policy.clone()),
        ..req.clone()
    };
    let allowed_m = Mounts::find(&carried(
        provider.prepare_with_policy(&allowed_req, PolicyMode::Host(&custom)),
    ));
    assert!(!allowed_m.frozen.contains(&t.path("p/CUSTOM_GUIDE.md")));
    assert!(allowed_m.frozen.contains(&t.path("p/sub/CUSTOM_GUIDE.md")));
    assert!(!paths(&allowed_m.hidden).contains(&t.path("p/custom.secret.example")));

    op_policy.operator_read_denies = strings(&["**/custom.secret.example"]);
    op_policy.operator_write_denies = strings(&["**/CUSTOM_GUIDE.md"]);
    let op_req = PrepareInput {
        policy: Some(op_policy),
        ..req.clone()
    };
    let op_m = Mounts::find(&carried(
        provider.prepare_with_policy(&op_req, PolicyMode::Host(&custom)),
    ));
    assert!(paths(&op_m.hidden).contains(&t.path("p/custom.secret.example")));
    assert!(op_m.frozen.contains(&t.path("p/CUSTOM_GUIDE.md")));

    // Malformed custom PolicyRules fail closed with InvalidArgument.
    let mut bad_rules = PolicyRules::empty();
    bad_rules.credential_paths.push("relative/bad".to_string());
    invalid(
        provider.prepare_with_policy(&req, PolicyMode::Host(&bad_rules)),
        "rules.credential_paths",
    );
}

#[test]
fn a_preset_never_picks_the_mode_and_an_unknown_or_conflicting_one_is_refused() {
    let provider = Bwrap::new().with_helper(helper());
    let rules = PolicyRules::empty();
    let modes = [PolicyMode::PolicyOnly, PolicyMode::Host(&rules)];
    let with = |preset: &str| {
        let mut p = policy("none");
        p.policy_preset = preset.to_string();
        request(&p)
    };
    for preset in ["", "host", "none"] {
        let asked = with(preset);
        let legacy = provider.prepare(&asked);
        let planned = Plan::of(&policy_of(&asked), &asked, &helper());
        if preset == "none" {
            // A caller that names no mode keeps the host's protections, or is refused.
            invalid(legacy, "policy.policy_preset");
            invalid(planned, "policy.policy_preset");
            let own_rules = provider.clone().with_rules(rules.clone());
            invalid(own_rules.prepare(&asked), "policy.policy_preset");
        } else {
            assert!(carried(legacy).host_mode, "{preset:?}");
            assert!(planned.unwrap().host_mode, "{preset:?}");
        }
        let [only, hosted] = modes.map(|mode| provider.prepare_with_policy(&with(preset), mode));
        if preset == "host" {
            invalid(only, "policy.policy_preset");
        } else {
            assert!(!carried(only).host_mode);
        }
        if preset == "none" {
            invalid(hosted, "policy.policy_preset");
        } else {
            assert!(carried(hosted).host_mode);
        }
    }
    for unknown in ["strict", "NONE"] {
        invalid(provider.prepare(&with(unknown)), "policy.policy_preset");
        invalid(
            Plan::of(&policy_of(&with(unknown)), &with(unknown), &helper()),
            "policy.policy_preset",
        );
        for mode in modes {
            invalid(
                provider.prepare_with_policy(&with(unknown), mode),
                "policy.policy_preset",
            );
        }
    }
}

fn policy_of(request: &PrepareInput) -> SandboxPolicy {
    request.policy.clone().expect("a policy")
}

#[test]
fn an_operator_s_git_deny_is_never_stripped_and_holds_without_the_general_lists() {
    let t = Tree::new(&["p/.git/hooks", "p/sub/.git", "h", "a"]);
    let git = t.path("p/.git");
    for (spec, nested) in [
        ("**/.git".to_string(), true),
        (git.clone(), false),
        (format!("{git}/**"), false),
    ] {
        for listed in [false, true] {
            let plan = t.plan(|p| {
                p.operator_write_denies = vec![spec.clone()];
                if listed {
                    p.write_denies = strings(&["**/.git", &git]);
                }
            });
            assert_eq!(plan.operator_frozen, std::slice::from_ref(&spec));
            assert_eq!(plan.frozen.contains(&git), listed, "{:?}", plan.frozen);
            let m = Mounts::find(&plan);
            assert!(m.frozen.contains(&git), "{spec}: {:?}", m.frozen);
            assert_eq!(m.frozen.contains(&t.path("p/sub/.git")), nested, "{spec}");
        }
    }
    for field in [
        "policy.operator_read_denies",
        "policy.operator_write_denies",
    ] {
        let mut p = policy("none");
        let list = match field {
            "policy.operator_read_denies" => &mut p.operator_read_denies,
            _ => &mut p.operator_write_denies,
        };
        list.push("relative".to_string());
        invalid(Plan::of(&p, &request(&p), &helper()), field);
    }
}

#[test]
fn an_operator_s_deny_over_the_agent_s_home_closes_its_worktrees() {
    let t = Tree::new(&["p", "h", "a/auth", "a/worktree/r/wt1", "a/worktree/r/wt2"]);
    let (home, wt) = (t.path("a"), t.path("a/worktree/r/wt1"));
    let name = home.rsplit('/').next().unwrap();
    let top = t.path("p").trim_end_matches("/p").to_string();
    let open = Mounts::find(&t.plan_in("a/worktree/r/wt1", |_| {}));
    assert_eq!(open.ancestor_hidden, std::slice::from_ref(&home));
    for deny in [
        home.clone(),
        format!("{home}/**"),
        top.clone(),
        format!("{top}/?/**"),
        format!("**/{name}/**"),
    ] {
        for read in [true, false] {
            let plan = t.plan_in("a/worktree/r/wt1", |p| match read {
                true => p.operator_read_denies = vec![deny.clone()],
                false => p.operator_write_denies = vec![deny.clone()],
            });
            assert!(plan.agent_home.is_empty(), "{deny}, read {read}");
            let m = Mounts::find(&plan);
            assert!(m.ancestor_hidden.is_empty(), "{deny}: {m:?}");
            assert!(
                m.hidden.iter().any(|c| below(&wt, &c.path)),
                "{deny}: {m:?}"
            );
        }
    }
    // The spawn sees through a link the plan can't, and a deny on the worktree itself closes the home too.
    t.link(&home, "alias");
    for deny in [t.path("alias"), wt.clone()] {
        let m = Mounts::find(&t.plan_in("a/worktree/r/wt1", |p| {
            p.operator_write_denies = vec![deny.clone()];
        }));
        assert!(m.ancestor_hidden.is_empty(), "{deny}: {m:?}");
    }
    // In policy-only mode the home is a folder like any other: nothing hides it, nor a sibling worktree.
    let m = Mounts::find(&t.plan_in("a/worktree/r/wt1", |p| p.policy_preset = "none".into()));
    assert!(m.ancestor_hidden.is_empty() && m.hidden.is_empty(), "{m:?}");
    assert_eq!(m.roots, [wt]);
}

/// The roots `m` leaves writable.
fn open_roots(m: &Mounts) -> Vec<String> {
    let shut = |root: &&String| {
        let over = |path: &String| path == *root || below(root, path);
        m.frozen.iter().any(over) || m.hidden.iter().any(|c| c.folder && over(&c.path))
    };
    m.roots.iter().filter(|root| !shut(root)).cloned().collect()
}

#[test]
fn a_deny_above_a_root_covers_the_root() {
    let t = Tree::new(&["p", "h", "a", "w/p/in/.git", "x/locked/sub"]);
    t.write("w/p/AGENTS.md");
    t.link(&t.path("x/locked"), "named");
    let (p, wp, sub) = (t.path("p"), t.path("w/p"), t.path("x/locked/sub"));
    let agents = t.path("w/p/AGENTS.md");
    let (w, x) = (t.path("w"), t.path("x"));
    let cases = [
        (w.clone(), &wp),
        (format!("{w}/**"), &wp),
        (wp.clone(), &wp),
        ("**/w/p".to_string(), &wp),
        ("**/locked".to_string(), &sub),
        ("**/locked/**".to_string(), &sub),
        ("**/l?cked/*".to_string(), &sub),
        ("**/sub".to_string(), &sub),
        ("**/named/**".to_string(), &sub),
        (t.path("named"), &sub),
        (format!("{x}/**/sub"), &sub),
    ];
    for preset in ["host", "none"] {
        let find = |list: usize, deny: &str| {
            Mounts::find(&t.plan(|policy| {
                policy.policy_preset = preset.to_string();
                policy
                    .writable_roots
                    .extend([wp.clone(), t.path("named/sub")]);
                if preset == "host" {
                    policy.write_exceptions = vec![agents.clone()];
                }
                let lists = [
                    &mut policy.operator_write_denies,
                    &mut policy.write_denies,
                    &mut policy.operator_read_denies,
                    &mut policy.read_denies,
                ];
                lists.into_iter().nth(list).unwrap().push(deny.to_string());
            }))
        };
        let twin = find(0, "**/unrelated");
        assert_eq!(open_roots(&twin), [p.clone(), wp.clone(), sub.clone()]);
        assert_eq!(twin.write_exceptions.len(), usize::from(preset == "host"));
        for (deny, shut) in &cases {
            for list in 0..4 {
                let what = format!("{preset}, list {list}, {deny}");
                let m = find(list, deny);
                let open = [&p, &wp, &sub].into_iter().filter(|root| root != shut);
                assert_eq!(open_roots(&m), open.cloned().collect::<Vec<_>>(), "{what}");
                let writes = list < 2;
                assert_eq!(m.frozen.contains(shut), writes, "{what}: {m:?}");
                if *shut == &wp {
                    assert!(m.write_exceptions.is_empty(), "{what}: {m:?}");
                    assert!(m.write_rebinds.is_empty(), "{what}: {m:?}");
                }
            }
        }
    }
}

#[test]
fn a_deny_above_the_cache_the_session_s_temp_folder_or_a_worktree_covers_it() {
    // The cache root skips the policy's own patterns, and never an operator's or an absolute one.
    let t = Tree::new(&["p", "h", "a", "x/.vscode/cache", "b/s/own", "b/s/sib"]);
    let cache = t.path("x/.vscode/cache");
    for (operator, deny, open) in [
        (false, "**/.vscode/**".to_string(), true),
        (false, t.path("x"), false),
        (true, "**/.vscode/**".to_string(), false),
    ] {
        let m = Mounts::find(&t.plan(|p| {
            p.cache_root = cache.clone();
            let list = match operator {
                true => &mut p.operator_write_denies,
                false => &mut p.write_denies,
            };
            list.push(deny.clone());
        }));
        assert_eq!(m.cache_root.as_ref(), Some(&cache), "{deny}");
        assert_eq!(!m.frozen.contains(&cache), open, "{deny}: {m:?}");
    }

    // The session's own temp folder is read-only in the mask, which stays.
    let (parent, own) = (t.path("b/s"), t.path("b/s/own"));
    for preset in ["host", "none"] {
        for deny in [t.path("b"), format!("{}/**", t.path("b")), "**/s/**".into()] {
            let plan = t.plan(|p| {
                p.policy_preset = preset.to_string();
                p.env.insert("TMPDIR".into(), own.clone());
                p.session_tmp_parent = parent.clone();
                p.operator_write_denies = vec![deny.clone()];
            });
            let m = Mounts::find(&plan);
            assert_eq!(m.frozen, std::slice::from_ref(&own), "{preset}, {deny}");
            assert_eq!(m.session_tmp_parent, Some((parent.clone(), own.clone())));
            let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
            let order = [
                at(&argv, &["--tmpfs", &parent]),
                at(&argv, &["--ro-bind", &own, &own]),
                at(&argv, &["--remount-ro", &parent]),
            ];
            assert!(order.is_sorted(), "{order:?} in {argv:?}");
        }
    }

    // The agent's own home is carved open for a worktree, but no deny between the two is.
    let t = Tree::new(&["h/.local/share/toshi/agent/worktree/r/wt1"]);
    let home = t.path("h/.local/share/toshi/agent");
    let wt = format!("{home}/worktree/r/wt1");
    let find = |operator: bool, deny: String| {
        let mut p = policy("none");
        p.writable_roots = vec![wt.clone()];
        p.env.insert("HOME".to_string(), t.path("h"));
        p.write_denies = vec![format!("{home}/**")];
        match operator {
            true => p.operator_write_denies.push(deny),
            false => p.write_denies.push(deny),
        }
        let request = PrepareInput {
            backend_root: wt.clone(),
            agent_home: home.clone(),
            ..request(&p)
        };
        Mounts::find(&Plan::of(&p, &request, &helper()).expect("a plan"))
    };
    let open = find(false, "**/unrelated".into());
    assert_eq!(open.ancestor_hidden, std::slice::from_ref(&home));
    assert_eq!(open_roots(&open), std::slice::from_ref(&wt), "{open:?}");
    for operator in [false, true] {
        for deny in [format!("{home}/worktree/**"), "**/r/**".to_string()] {
            let m = find(operator, deny.clone());
            assert!(open_roots(&m).is_empty(), "{operator}, {deny}: {m:?}");
        }
    }
}

#[test]
fn no_exception_reopens_an_operator_s_deny() {
    let t = Tree::new(&["p", "h", "a"]);
    for file in ["p/.env", "p/.env.example", "p/AGENTS.md", "p/key"] {
        t.write(file);
    }
    let (example, agents) = (t.path("p/.env.example"), t.path("p/AGENTS.md"));
    let lists = |p: &mut SandboxPolicy| {
        p.read_denies = strings(&["**/.env", "**/.env.*"]);
        p.read_exceptions = strings(&["**/.env.example"]);
        p.write_denies = strings(&["**/AGENTS.md"]);
        p.write_exceptions = vec![agents.clone()];
    };
    for (deny, reopened) in [("**/.env*", false), ("**/key", true)] {
        let m = Mounts::find(&t.plan(|p| {
            lists(p);
            p.operator_read_denies = strings(&[deny]);
        }));
        assert!(paths(&m.hidden).contains(&t.path("p/.env")));
        assert_eq!(!paths(&m.hidden).contains(&example), reopened, "{deny}");
        assert_eq!(m.write_exceptions, std::slice::from_ref(&agents), "{deny}");
    }
    for (read, deny) in [
        (false, "**/AGENTS.md".to_string()),
        (false, "**/AGENTS.m?".to_string()),
        (false, agents.clone()),
        (true, "**/AGENTS.md".to_string()),
    ] {
        let plan = t.plan(|p| {
            lists(p);
            match read {
                true => p.operator_read_denies = vec![deny.clone()],
                false => p.operator_write_denies = vec![deny.clone()],
            }
        });
        assert!(plan.write_exceptions.is_empty(), "{deny}: {plan:?}");
        // Nor does the spawn grant one a plan lets through.
        let forced = Plan {
            write_exceptions: vec![agents.clone()],
            write_rules: Some(PolicyRules::bundled().unwrap().clone()),
            ..plan
        };
        let m = Mounts::find(&forced);
        assert!(m.write_exceptions.is_empty(), "{deny}: {m:?}");
        let held = m.frozen.contains(&agents) || paths(&m.hidden).contains(&agents);
        assert!(held, "{deny}: {m:?}");
    }
    // A missing file an operator denied gets its placeholder whatever is excepted.
    std::fs::remove_file(&agents).unwrap();
    let m = Mounts::find(&t.plan(|p| {
        lists(p);
        p.operator_write_denies = strings(&["**/AGENTS.md"]);
    }));
    assert!(m.absent_frozen.contains(&absent(&agents, false)), "{m:?}");
}

#[test]
fn a_write_exception_no_instruction_rule_proves_is_refused_or_dropped() {
    let provider = Bwrap::new().with_helper(helper());
    let mut p = policy("none");
    p.write_exceptions = strings(&["/work/repo/AGENTS.md", "/work/repo/src/main.rs"]);
    let empty = PolicyRules::empty();
    for mode in [PolicyMode::PolicyOnly, PolicyMode::Host(&empty)] {
        invalid(
            provider.prepare_with_policy(&request(&p), mode),
            "policy.write_exceptions",
        );
    }
    let plan = carried(provider.prepare(&request(&p)));
    assert_eq!(plan.write_exceptions, ["/work/repo/AGENTS.md"]);
    assert!(plan.write_rules.is_some());

    // At the spawn, a plan that carries no rules or isn't a host one grants none.
    let t = Tree::new(&["p", "h", "a"]);
    t.write("p/AGENTS.md");
    let plan = t.plan(|p| p.write_exceptions = vec![t.path("p/AGENTS.md")]);
    assert_eq!(Mounts::find(&plan).write_exceptions.len(), 1);
    for stripped in [
        Plan {
            write_rules: None,
            ..plan.clone()
        },
        Plan {
            host_mode: false,
            ..plan.clone()
        },
    ] {
        assert!(Mounts::find(&stripped).write_exceptions.is_empty());
    }
}

#[test]
fn a_deny_aimed_inside_a_git_folder_is_found_where_git_keeps_things_inert() {
    let t = Tree::new(&["p/.git/hooks", "p/.git/objects/ab", "p/.git/info", "h", "a"]);
    for file in [
        "p/.git/objects/ab/secret",
        "p/.git/info/exclude",
        "p/.git/objects/ab/.env",
    ] {
        t.write(file);
    }
    let (object, info) = ("**/.git/objects/ab/secret", "**/info/exclude");
    for preset in ["host", "none"] {
        for operator in [false, true] {
            let m = Mounts::find(&t.plan(|p| {
                p.policy_preset = preset.to_string();
                let (reads, writes) = match operator {
                    true => (&mut p.operator_read_denies, &mut p.operator_write_denies),
                    false => (&mut p.read_denies, &mut p.write_denies),
                };
                *reads = strings(&[object]);
                *writes = strings(&[info]);
            }));
            assert!(
                paths(&m.hidden).contains(&t.path("p/.git/objects/ab/secret"))
                    && m.frozen.iter().any(|f| {
                        let exclude = t.path("p/.git/info/exclude");
                        f == &exclude || below(&exclude, f)
                    }),
                "{preset}, operator {operator}: {m:?}"
            );
        }
        // With empty host rules, `**/info/exclude` itself is matched rather than subsumed by `**/.git/info/**`.
        if preset == "host" {
            let m = Mounts::find(&t.plan_with_rules(&PolicyRules::empty(), |p| {
                p.read_denies = strings(&[object]);
                p.write_denies = strings(&[info]);
            }));
            assert!(
                paths(&m.hidden).contains(&t.path("p/.git/objects/ab/secret"))
                    && m.frozen.contains(&t.path("p/.git/info/exclude")),
                "empty host rules: {m:?}"
            );
        }
        // A pattern that names nothing of git's skips them in host mode alone.
        let m = Mounts::find(&t.plan(|p| {
            p.policy_preset = preset.to_string();
            p.read_denies = strings(&["**/.env"]);
        }));
        let found = paths(&m.hidden).contains(&t.path("p/.git/objects/ab/.env"));
        assert_eq!(found, preset == "none", "{preset}: {m:?}");
    }

    // The bundled lists alone don't send the walk into an object store.
    for n in 0..300 {
        t.write(&format!("p/.git/objects/ab/{n}"));
    }
    let budget = WalkBudget {
        max_entries: 100,
        ..WalkBudget::unlimited()
    };
    let bundled = |more: &[&str]| {
        t.plan(|p| {
            let rules = PolicyRules::bundled().unwrap();
            p.read_denies.clone_from(&rules.credential_paths);
            p.write_denies.clone_from(&rules.protected_paths);
            p.write_denies.extend_from_slice(&rules.instruction_paths);
            p.write_denies.extend(strings(more));
        })
    };
    let find = |plan: &Plan| Mounts::find_with_budget(plan, &budget, &mut || false);
    let m = find(&bundled(&[])).expect("the object store isn't walked");
    assert!(m.frozen.contains(&t.path("p/.git/info")), "{:?}", m.frozen);
    assert!(
        find(&bundled(&[object])).is_err(),
        "a deny in it is looked for"
    );
}

#[test]
fn an_operator_s_write_deny_holds_in_the_cache_root_and_in_a_disposable_repository() {
    let t = Tree::new(&["p", "h", "a", "cache/pkg", "tmp/repo/.git/worktrees/w"]);
    for file in [
        "cache/pkg/AGENTS.md",
        "tmp/repo/.git/config",
        "tmp/repo/.git/worktrees/w/gitdir",
    ] {
        t.write(file);
    }
    let denies = strings(&["**/AGENTS.md", "**/.git/config", "**/.git/**/gitdir"]);
    let find = |operator: bool| {
        Mounts::find(&t.plan(|p| {
            p.cache_root = t.path("cache");
            p.env.insert("TMPDIR".into(), t.path("tmp"));
            p.write_denies.clone_from(&denies);
            if operator {
                p.operator_write_denies.clone_from(&denies);
            }
        }))
    };
    for operator in [false, true] {
        let m = find(operator);
        assert_eq!(m.cache_root, Some(t.path("cache")), "{m:?}");
        assert_eq!(m.tmpdir, Some(t.path("tmp")), "{m:?}");
        for file in [
            "cache/pkg/AGENTS.md",
            "tmp/repo/.git/config",
            "tmp/repo/.git/worktrees/w/gitdir",
        ] {
            let frozen = m.frozen.contains(&t.path(file));
            assert_eq!(frozen, operator, "{file}: {:?}", m.frozen);
        }
        let placeholder = absent(&t.path("cache/AGENTS.md"), false);
        assert_eq!(m.absent_frozen.contains(&placeholder), operator);
        assert!(
            m.absent_frozen
                .contains(&absent(&t.path("tmp/repo/.git/hooks"), true)),
            "{m:?}"
        );
    }
}

// ── The session's own temp folder beside other sessions' ────────────────────

#[test]
fn a_session_temp_parent_is_the_folder_right_over_tmpdir_and_masks_nothing_the_box_needs() {
    let plan_for = |parent: &str, tmp: Option<&str>, preset: &str| {
        let mut p = policy("none");
        p.policy_preset = preset.to_string();
        p.session_tmp_parent = parent.to_string();
        if let Some(tmp) = tmp {
            p.env.insert("TMPDIR".to_string(), tmp.to_string());
        }
        plan_by_preset(&p, &request(&p))
    };
    for preset in ["host", "none"] {
        let plan = plan_for("/var/tmp/s/", Some("/var/tmp/s/one"), preset).unwrap();
        assert_eq!(plan.session_tmp_parent.as_deref(), Some("/var/tmp/s"));
        assert_eq!(plan.session_tmpdir.as_deref(), Some("/var/tmp/s/one"));
        for (parent, tmp) in [
            ("var/tmp/s", Some("/var/tmp/s/one")),
            ("~/s", Some("/h/ada/s/one")),
            ("/var/tmp/x/../s", Some("/var/tmp/s/one")),
            ("/var/tmp/s\0", Some("/var/tmp/s/one")),
            ("/var/tmp/*", Some("/var/tmp/*/one")),
            ("/", Some("/one")),
            ("/tmp", Some("/tmp/one")),
            ("/var/tmp", Some("/var/tmp/one")),
            ("/var/tmp/s", None),
            ("/var/tmp/s", Some("/var/tmp/s/one/two")),
            ("/var/tmp/s", Some("/var/tmp/other/one")),
            ("/var/tmp/s", Some("/var/tmp/s")),
            (HOME, Some("/h/ada/one")),
            ("/h", Some("/h/one")),
            ("/work", Some("/work/one")),
            (BACKEND, Some("/work/repo/one")),
            ("/work/repo/tmp", Some("/work/repo/tmp/one")),
        ] {
            invalid(plan_for(parent, tmp, preset), "policy.session_tmp_parent");
        }
    }
    let plain = plan_for("", Some("/var/tmp/s/one"), "host").unwrap();
    assert_eq!(
        (plain.session_tmp_parent, plain.session_tmpdir),
        (None, None)
    );
}

/// A tree whose broad root `b` holds the folder of session temp folders `b/s`, and a plan over it.
fn sessions(t: &Tree, edit: impl FnOnce(&mut SandboxPolicy)) -> Plan {
    t.plan(|p| {
        p.writable_roots.push(t.path("b"));
        p.env.insert("TMPDIR".into(), t.path("b/s/own"));
        p.session_tmp_parent = t.path("b/s");
        edit(p);
    })
}

#[test]
fn only_the_session_s_own_temp_folder_is_mounted_over_the_masked_parent() {
    let t = Tree::new(&["p", "h", "a", "b/s/own/repo/.git", "b/s/sib/repo/.git"]);
    for file in [
        "b/.env",
        "b/s/own/.env",
        "b/s/sib/.env",
        "b/s/sib/AGENTS.md",
    ] {
        t.write(file);
    }
    let (parent, own, sib) = (t.path("b/s"), t.path("b/s/own"), t.path("b/s/sib"));
    for preset in ["host", "none"] {
        let plan = sessions(&t, |p| {
            p.policy_preset = preset.to_string();
            p.writable_roots.extend([sib.clone(), parent.clone()]);
            p.read_denies = vec!["**/.env".to_string(), format!("{sib}/AGENTS.md")];
            p.write_denies = vec!["**/AGENTS.md".to_string(), format!("{sib}/new")];
            p.strict_reads = true;
            p.read_allows = vec![sib.clone(), parent.clone()];
        });
        let m = Mounts::find(&plan);
        assert_eq!(m.roots, [t.path("p"), t.path("b"), own.clone()], "{preset}");
        assert_eq!(m.session_tmp_parent, Some((parent.clone(), own.clone())));
        assert!(paths(&m.hidden).contains(&t.path("b/s/own/.env")), "{m:?}");
        assert!(paths(&m.hidden).contains(&t.path("b/.env")), "{m:?}");
        let mounted = (m.git.iter().chain(&m.frozen))
            .chain(m.hidden.iter().chain(&m.absent_frozen).map(|c| &c.path));
        for path in mounted {
            assert!(path != &sib && !below(path, &sib), "{preset}: {path}");
        }
        let hooks = absent(&t.path("b/s/own/repo/.git/hooks"), true);
        assert_eq!(m.absent_frozen.contains(&hooks), preset == "host");
        let reads = m.reads.clone().expect("strict reads");
        assert!(reads.contains(&own) && !reads.contains(&parent) && !reads.contains(&sib));

        let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
        let order = [
            at(&argv, &["--bind", &t.path("b"), &t.path("b")]),
            at(&argv, &["--perms", "700", "--tmpfs", &parent]),
            at(&argv, &["--bind", &own, &own]),
            at(&argv, &["--ro-bind", "/dev/null", &t.path("b/s/own/.env")]),
            at(&argv, &["--chmod", "111", &parent, "--remount-ro", &parent]),
        ];
        assert!(order.is_sorted(), "{order:?} in {argv:?}");
        assert_eq!(argv.iter().filter(|word| **word == own).count(), 2);
    }

    // The broad root's walk stays out of the masked folder, whatever other sessions keep there.
    for n in 0..300 {
        t.write(&format!("b/s/sib/{n}"));
    }
    let budget = WalkBudget {
        max_entries: 100,
        ..WalkBudget::unlimited()
    };
    let plan = sessions(&t, |p| p.read_denies = strings(&["**/.env"]));
    let m = Mounts::find_with_budget(&plan, &budget, &mut || false).expect("siblings aren't read");
    assert!(paths(&m.hidden).contains(&t.path("b/s/own/.env")));
}

#[test]
fn a_mount_over_the_masked_parent_goes_down_before_it_or_replaces_it() {
    let t = Tree::new(&["p", "h", "a", "b/s/own/repo/.git", "b/s/sib"]);
    t.write("b/s/own/repo/.git/config");
    let (parent, own, broad) = (t.path("b/s"), t.path("b/s/own"), t.path("b"));
    // A frozen folder's bind would show the siblings again, and what it holds stays read-only.
    for frozen in [&broad, &parent] {
        let plan = sessions(&t, |p| p.operator_write_denies = vec![frozen.clone()]);
        let m = Mounts::find(&plan);
        let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
        let order = [
            at(&argv, &["--ro-bind", frozen, frozen]),
            at(&argv, &["--tmpfs", &parent]),
            at(&argv, &["--ro-bind", &own, &own]),
        ];
        assert!(order.is_sorted(), "{order:?} in {argv:?}");
        let binds = argv.windows(2).filter(|w| w[0] == "--bind");
        for bind in binds {
            assert!(!below(&bind[1], &parent), "{bind:?}");
        }
        assert_eq!(argv.iter().filter(|word| *word == frozen).count(), {
            // Its two words, the broad root's bind, and the mask and seal over the parent.
            if frozen == &broad { 4 } else { 5 }
        });
    }
    // A hidden folder over them all needs no mask, and leaves nothing to seal.
    let plan = sessions(&t, |p| p.operator_read_denies = vec![broad.clone()]);
    let m = Mounts::find(&plan);
    assert_eq!(m.session_tmp_parent, None);
    let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
    at(&argv, &["--perms", "000", "--tmpfs", &broad]);
    assert!(
        !argv.windows(2).any(|w| w == ["--remount-ro", &parent]),
        "{argv:?}"
    );

    // Inside the agent's own home, the parent is made in the home's tmpfs and sealed before it.
    let t = Tree::new(&["h", "a/worktree/r/wt1", "a/tmp/s/own", "a/tmp/s/sib"]);
    let plan = t.plan_in("a/worktree/r/wt1", |p| {
        p.env.insert("TMPDIR".into(), t.path("a/tmp/s/own"));
        p.session_tmp_parent = t.path("a/tmp/s");
    });
    let m = Mounts::find(&plan);
    assert_eq!(m.ancestor_hidden, [t.path("a")]);
    let argv = bwrap_args(&plan, &m, "/usr/bin/bwrap", &private());
    let order = [
        at(&argv, &["--tmpfs", &t.path("a")]),
        at(&argv, &["--dir", &t.path("a/tmp")]),
        at(&argv, &["--tmpfs", &t.path("a/tmp/s")]),
        at(&argv, &["--remount-ro", &t.path("a/tmp/s")]),
        at(&argv, &["--chmod", "111", &t.path("a/tmp")]),
        at(&argv, &["--remount-ro", &t.path("a")]),
    ];
    assert!(order.is_sorted(), "{order:?} in {argv:?}");
    assert!(!argv.windows(2).any(|w| w == ["--dir", &t.path("a/tmp/s")]));
}

#[test]
fn a_session_temp_folder_that_moved_or_is_a_link_stops_the_spawn() {
    let t = Tree::new(&["p/in", "h", "a", "b/s/own", "b/s/sib", "o/own"]);
    t.write("b/s/file");
    t.link(&t.path("b/s"), "b/linked");
    t.link(&t.path("b/s/sib"), "b/s/to-sibling");
    t.link(&t.path("o/own"), "b/s/outside");
    let find = |parent: &str, own: &str| {
        let plan = Plan {
            session_tmp_parent: Some(t.path(parent)),
            session_tmpdir: Some(t.path(own)),
            ..sessions(&t, |_| {})
        };
        Mounts::find_with_budget(&plan, &WalkBudget::unlimited(), &mut || false)
    };
    assert!(find("b/s", "b/s/own").is_ok());
    for (parent, own) in [
        ("b/linked", "b/linked/own"),
        ("b/s", "b/s/to-sibling"),
        ("b/s", "b/s/outside"),
        ("b/s", "b/s/file"),
        ("b/s", "b/s/missing"),
        ("b/missing", "b/missing/own"),
        ("b/s", "o/own"),
        ("p", "p/in"),
        ("", "h"),
    ] {
        let error = find(parent, own).expect_err(own);
        assert!(
            matches!(error, WalkError::InvalidSessionTmpParent(_)),
            "{parent}, {own}: {error}"
        );
    }
    let half = Plan {
        session_tmpdir: None,
        ..sessions(&t, |_| {})
    };
    let error = Mounts::find_with_budget(&half, &WalkBudget::unlimited(), &mut || false);
    assert!(matches!(error, Err(WalkError::InvalidSessionTmpParent(_))));
}
