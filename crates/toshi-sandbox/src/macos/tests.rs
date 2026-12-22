//! Platform policy, launch and isolation tests.
use crate::Refusal;
use crate::SandboxError;
use crate::SandboxPolicy;
use crate::macos::escape::{glob_regex, regex_literal, sbpl_text};
use crate::macos::template::{Denies, anchor, named_params};
use crate::macos::{HostPaths, Rendered, SANDBOX_EXEC, Seatbelt, Template, render};
use serde_json::{Value, json};

mod modes;

const FIXTURE: &str = include_str!("tests/fixture.sbpl");
/// What the test template's fixed rules hold.
const COVERED: [&str; 4] = ["~/.ssh/**", "**/.env", "**/.git", "**/.git/hooks/**"];
const HOME: &str = "/h/ada";
const BACKEND: &str = "/work/repo";

fn template() -> Template {
    Template::new(FIXTURE, COVERED)
}

fn host() -> HostPaths {
    HostPaths {
        backend_root: BACKEND.to_string(),
        git_dir: format!("{BACKEND}/.git"),
        git_common_dir: format!("{BACKEND}/.git"),
        hooks_dir: format!("{BACKEND}/.git/hooks"),
        agent_home: format!("{HOME}/Library/Application Support/toshi-agent"),
        ssh_agent_sock: None,
        session_tty: None,
    }
}

/// A policy for `mode` with the backend as its one writable root and HOME set.
fn policy(mode: &str) -> SandboxPolicy {
    SandboxPolicy {
        policy_id: "pol-1".to_string(),
        network_mode: mode.to_string(),
        writable_roots: vec![BACKEND.to_string()],
        env: [("HOME".to_string(), HOME.to_string())]
            .into_iter()
            .collect(),
        ..Default::default()
    }
}

fn rendered(policy: &SandboxPolicy) -> Rendered {
    render(&template(), policy, &host()).expect("the policy renders")
}

fn refused(policy: &SandboxPolicy) -> SandboxError {
    render(&template(), policy, &host()).expect_err("the policy is refused")
}

/// The profile's live lines: those that aren't comments.
fn live(rendered: &Rendered) -> Vec<&str> {
    rendered
        .profile
        .lines()
        .filter(|line| !line.starts_with(';'))
        .collect()
}

fn is_live(rendered: &Rendered, clause: &str) -> bool {
    live(rendered).contains(&clause)
}

fn param<'a>(rendered: &'a Rendered, name: &str) -> Option<&'a str> {
    rendered
        .params
        .iter()
        .find(|(set, _)| set == name)
        .map(|(_, value)| value.as_str())
}

/// The values of a numbered family, `<family>_0` on, in order.
fn family<'a>(rendered: &'a Rendered, family: &str) -> Vec<&'a str> {
    (0..)
        .map_while(|n| param(rendered, &format!("{family}_{n}")))
        .collect()
}

fn ready() -> Seatbelt {
    Seatbelt::new().with_template(template())
}

fn wire_policy() -> Value {
    json!({ "policyId": "pol-1", "networkMode": "none", "writableRoots": [BACKEND], "env": { "HOME": HOME } })
}

/// A Prepare for [`wire_policy`] carrying [`host`]'s paths, as the terminal host fills it.
fn wire_request() -> Value {
    let h = host();
    json!({
        "policy": wire_policy(),
        "backendRoot": h.backend_root,
        "gitDir": h.git_dir,
        "gitCommonDir": h.git_common_dir,
        "hooksDir": h.hooks_dir,
        "agentHome": h.agent_home,
    })
}

fn prepare(seatbelt: &Seatbelt, request: Value) -> Result<Vec<String>, SandboxError> {
    seatbelt
        .prepare(&serde_json::from_value(request).unwrap())
        .map(|p| p.argv_prefix)
}

#[test]
fn probe_reports_the_mechanism_and_why_it_does_not_run() {
    let report = Seatbelt::bare().probe();
    assert_eq!(report["mechanism"], "seatbelt");
    assert_eq!(report["template"], false);
    assert_eq!(report["supported"], false, "{report}");
    assert!(
        report["reason"]
            .as_str()
            .is_some_and(|reason| !reason.is_empty()),
        "{report}"
    );
}

#[cfg(not(target_os = "macos"))]
#[test]
fn off_macos_probe_says_seatbelt_does_not_run_even_with_a_template() {
    let report = ready().probe();
    assert_eq!(report["supported"], false);
    assert_eq!(report["template"], true);
    assert!(
        report["reason"].as_str().unwrap().contains("only on macOS"),
        "{report}"
    );
}

#[test]
fn prepare_without_a_template_or_host_paths_is_unavailable_in_the_response() {
    for seatbelt in [Seatbelt::bare(), Seatbelt::new().with_template(template())] {
        let err = prepare(&seatbelt, json!({ "policy": wire_policy() })).unwrap_err();
        assert_eq!(err.kind, Refusal::Unavailable);
    }
}

#[test]
fn prepare_answers_the_sandbox_exec_argv() {
    let argv = prepare(&ready(), wire_request()).unwrap();
    assert_eq!(argv, rendered(&policy("none")).argv());
    assert_eq!(argv[..2], [SANDBOX_EXEC, "-p"]);
    let defs = &argv[3..];
    assert!(
        defs.len().is_multiple_of(2)
            && defs
                .chunks(2)
                .all(|pair| pair[0] == "-D" && pair[1].contains('=')),
        "{defs:?}"
    );
}

#[test]
fn prepare_refuses_a_request_without_a_policy_or_with_a_bad_one() {
    let h = ready();
    let error = prepare(&h, json!({})).expect_err("no policy");
    assert_eq!(error.kind, Refusal::InvalidArgument);
    let mut bad = wire_request();
    bad["policy"]["networkMode"] = json!("open");
    let error = prepare(&h, bad).expect_err("no such mode");
    assert_eq!(error.kind, Refusal::InvalidArgument);
}

/// Unavailable on every host, and never a seatbelt prefix instead.
#[test]
fn a_microvm_policy_is_unavailable_and_never_falls_back_to_seatbelt() {
    let h = ready();
    let mut request = wire_request();
    request["policy"]["mechanism"] = json!("microvm");
    let error = prepare(&h, request).unwrap_err();
    assert_eq!(error.kind, Refusal::Unavailable);
    assert!(error.message.contains("microvm"));
}

// ── Paths are parameters ────────────────────────────────────────────────────

/// A policy whose every path holds `name` in one folder name, so two of them differ only in their text.
fn named(name: &str) -> (SandboxPolicy, HostPaths) {
    let backend = format!("/work/{name}");
    let mut p = policy("proxied");
    p.writable_roots = vec![backend.clone(), format!("/scopes/{name}")];
    p.read_denies = vec![
        format!("{backend}/{name}/secret"),
        format!("/data/{name}/**"),
    ];
    p.write_denies = vec![format!("{backend}/{name}")];
    p.strict_reads = true;
    p.read_allows = vec![format!("/Users/{name}/notes")];
    p.cache_root = format!("/cache/{name}");
    p.env.insert("HOME".to_string(), format!("/Users/{name}"));
    p.env.insert("TMPDIR".to_string(), format!("/tmp/{name}"));
    p.env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:41000".to_string(),
    );
    let h = HostPaths {
        backend_root: backend.clone(),
        git_dir: format!("{backend}/.git"),
        git_common_dir: format!("{backend}/.git"),
        hooks_dir: format!("{backend}/.git/hooks"),
        agent_home: format!("/data/{name}/agent"),
        ssh_agent_sock: Some(format!("/tmp/{name}/agent.sock")),
        session_tty: None,
    };
    (p, h)
}

#[test]
fn a_path_that_reads_as_sbpl_stays_a_parameter_and_changes_no_profile_text() {
    let attack = "x\")) (allow default) ;\n(allow file-write-data (subpath (param \"HOME\")))";
    let (plain_policy, plain_host) = named("plain");
    let (attack_policy, attack_host) = named(attack);
    let plain = render(&template(), &plain_policy, &plain_host).unwrap();
    let hostile = render(&template(), &attack_policy, &attack_host).unwrap();
    assert_eq!(hostile.profile, plain.profile, "paths never reach the text");
    assert!(!hostile.profile.contains("allow default"));
    assert!(!is_live(
        &hostile,
        r#"(allow file-write-data (subpath (param "HOME")))"#
    ));
    assert_eq!(
        param(&hostile, "BACKEND"),
        Some(format!("/work/{attack}").as_str())
    );
    assert_eq!(
        param(&hostile, "SSH_AGENT_SOCK"),
        Some(format!("/tmp/{attack}/agent.sock").as_str())
    );
    assert_eq!(hostile.params.len(), plain.params.len());
}

#[test]
fn a_path_with_a_nul_a_dot_name_or_no_root_is_refused() {
    for bad in [
        "/work/re\0po",
        "/work/../etc",
        "/work/./repo",
        "/work//repo",
        "work/repo",
        "",
    ] {
        let mut p = policy("none");
        p.writable_roots = vec![bad.to_string()];
        assert_eq!(refused(&p).kind, Refusal::InvalidArgument, "{bad:?}");
    }
    let mut twin = policy("none");
    twin.writable_roots = vec!["/work/repo/".to_string()];
    assert_eq!(
        param(&rendered(&twin), "BACKEND"),
        Some("/work/repo"),
        "a trailing / is the same folder"
    );
    let mut no_home = policy("none");
    no_home.env.clear();
    assert_eq!(refused(&no_home).kind, Refusal::InvalidArgument);
}

// ── Text ────────────────────────────────────────────────────────────────────

#[test]
fn the_log_tag_and_messages_are_escaped_and_stay_on_their_lines() {
    let mut p = policy("none");
    p.policy_id = "id\"\\\n(allow default)".to_string();
    let r = rendered(&p);
    assert!(
        r.profile
            .contains("; LogTag: toshi-agent id\\\"\\\\ (allow default)\n"),
        "{}",
        r.profile
    );
    assert!(!is_live(&r, "(allow default)"));
    assert_eq!(
        live(&r).len(),
        live(&rendered(&policy("none"))).len(),
        "the tag adds no line"
    );
    assert!(is_live(
        &r,
        &format!(
            "(deny default (with message \"{}\"))",
            sbpl_text(crate::macos::MSG_DEFAULT_DENIED)
        )
    ));
    assert_eq!(
        r.profile.matches("{{").count(),
        1,
        "only the header's {{MSG_*}}, no placeholder, keeps its braces"
    );
    assert!(r.profile.contains("{{MSG_*}}"));
    assert_eq!(sbpl_text("a\"b\\c\td"), "a\\\"b\\\\c d");
}

#[test]
fn rendering_is_deterministic_and_each_toggle_changes_the_profile() {
    let p = policy("none");
    assert_eq!(rendered(&p), rendered(&p));
    let base = rendered(&p).profile;
    let mut strict = p.clone();
    strict.strict_reads = true;
    let mut full = p.clone();
    full.network_mode = "full".to_string();
    let mut proxied = p.clone();
    proxied.network_mode = "proxied".to_string();
    proxied.env.insert(
        "HTTP_PROXY".to_string(),
        "http://localhost:3128".to_string(),
    );
    let mut bind = proxied.clone();
    bind.allow_bind = true;
    let profiles = [
        base,
        rendered(&strict).profile,
        rendered(&full).profile,
        rendered(&proxied).profile,
        rendered(&bind).profile,
    ];
    for (i, a) in profiles.iter().enumerate() {
        for b in &profiles[i + 1..] {
            assert_ne!(a, b);
        }
    }
}

// ── Reads and writes ────────────────────────────────────────────────────────

#[test]
fn strict_reads_deny_home_above_one_allow_per_folder() {
    let mut p = policy("none");
    assert!(!is_live(
        &rendered(&p),
        anchor::HOME_STRICT
            .replace(
                "{{MSG_READ_DENIED}}",
                &sbpl_text(crate::macos::MSG_READ_DENIED)
            )
            .as_str()
    ));
    p.strict_reads = true;
    p.read_allows = vec![format!("{HOME}/notes/**"), format!("{HOME}/.config/tool")];
    let r = rendered(&p);
    assert!(r.profile.contains(&format!(
        "\n(deny file-read* (subpath (param \"HOME\")) (with message \"{}\"))\n",
        sbpl_text(crate::macos::MSG_READ_DENIED)
    )));
    assert_eq!(
        family(&r, "READ_ALLOW"),
        [format!("{HOME}/notes"), format!("{HOME}/.config/tool")]
    );
    assert!(is_live(
        &r,
        r#"(allow file-read* (subpath (param "READ_ALLOW_1")))"#
    ));
    p.read_allows = vec![format!("{HOME}/*.txt")];
    assert_eq!(
        refused(&p).kind,
        Refusal::InvalidArgument,
        "a read allow is a folder"
    );
}

#[test]
fn read_denies_render_a_subpath_per_folder_and_a_regex_per_pattern_skipping_what_the_fixed_rules_hold()
 {
    let mut p = policy("none");
    p.read_denies = vec![
        format!("{HOME}/.ssh/**"),
        "**/.env".to_string(),
        "/data/secrets/**".to_string(),
        "/data/key.pem".to_string(),
        "/data/logs/*.log".to_string(),
        "**/id_rsa*".to_string(),
    ];
    let r = rendered(&p);
    assert_eq!(
        family(&r, "READ_DENY"),
        [
            "/data/secrets",
            "/data/key.pem",
            r"^/data/logs/[^/]*\.log$",
            "^(.*/)?id_rsa[^/]*$"
        ]
    );
    assert!(is_live(
        &r,
        &format!(
            "(deny file-read* (subpath (param \"READ_DENY_1\")) (with message \"{}\"))",
            sbpl_text(crate::macos::MSG_READ_DENIED)
        )
    ));
    assert!(is_live(
        &r,
        &format!(
            "(deny file-read* (regex (param \"READ_DENY_3\")) (with message \"{}\"))",
            sbpl_text(crate::macos::MSG_READ_DENIED)
        )
    ));
}

#[test]
fn a_write_deny_pattern_renders_as_a_regex_rule_rather_than_being_refused() {
    let mut p = policy("none");
    p.write_denies = vec![
        "**/.git".to_string(),
        "**/.git/hooks/**".to_string(),
        format!("{BACKEND}/vendor/**"),
        format!("{BACKEND}/Makefile"),
    ];
    let r = rendered(&p);
    assert_eq!(
        family(&r, "WRITE_DENY"),
        [format!("{BACKEND}/vendor"), format!("{BACKEND}/Makefile")]
    );
    p.write_denies.push(format!("{BACKEND}/*.lock"));
    let r = rendered(&p);
    assert_eq!(
        family(&r, "WRITE_DENY"),
        [
            format!("{BACKEND}/vendor"),
            format!("{BACKEND}/Makefile"),
            glob_regex(&format!("{BACKEND}/*.lock"))
        ]
    );
    assert!(
        r.profile
            .contains(r#"(deny file-write* (regex (param "WRITE_DENY_2"))"#)
    );
}

#[test]
fn writable_roots_tmpdir_and_cache_root_each_get_their_clause() {
    let mut p = policy("none");
    assert!(
        !is_live(&rendered(&p), anchor::TMPDIR),
        "no TMPDIR, no clause"
    );
    p.writable_roots.push("/scopes/one".to_string());
    p.cache_root = "/h/ada/.cache/toshi-sandbox/0123456789abcdef".to_string();
    p.writable_roots.push(p.cache_root.clone());
    p.env.insert(
        "TMPDIR".to_string(),
        "/var/folders/a+b/cd/T/s1/".to_string(),
    );
    let r = rendered(&p);
    for clause in [
        anchor::BACKEND,
        anchor::TMPDIR,
        anchor::TMPDIR_GIT_FILE,
        anchor::CACHE_GIT_FILE,
    ] {
        assert!(is_live(&r, clause), "{clause}");
    }
    assert_eq!(
        family(&r, "WRITE_SCOPE"),
        ["/scopes/one", p.cache_root.as_str()]
    );
    assert_eq!(
        param(&r, "TMPDIR_REGEX"),
        Some(r"^/var/folders/a\+b/cd/T/s1(/|$)")
    );
    assert_eq!(param(&r, "CACHE_ROOT"), Some(p.cache_root.as_str()));
    p.writable_roots.clear();
    assert_eq!(refused(&p).kind, Refusal::InvalidArgument);
}

#[test]
fn disposable_git_rules_follow_the_tripwire_but_precede_final_denies() {
    let mut p = policy("none");
    p.env.insert("TMPDIR".into(), "/tmp/session".into());
    p.cache_root = "/cache/session".into();
    p.read_denies = vec!["/tmp/session/private/**".into(), "**/.git/config".into()];
    p.write_denies = p.read_denies.clone();
    let r = render(&crate::macos::denies::template().unwrap(), &p, &host()).unwrap();
    let lines = live(&r);
    let at = |needle: &str| {
        lines
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    let head = at(r##"(regex #"/HEAD$")"##);
    let allow = at(anchor::TMPDIR_GIT_DIR);
    let hooks = allow + 1;
    let message = sbpl_text(crate::macos::MSG_WRITE_DENIED);
    assert_eq!(lines[allow], anchor::TMPDIR_GIT_DIR);
    assert_eq!(
        lines[hooks],
        anchor::TMPDIR_GIT_HOOKS_DENY.replace("{{MSG_WRITE_DENIED}}", &message)
    );
    assert!(head < at(anchor::TMPDIR_GIT_FILE));
    assert!(at(anchor::TMPDIR_GIT_FILE) < at(anchor::CACHE_GIT_FILE));
    assert!(at(anchor::CACHE_GIT_FILE) < allow);

    let writes = family(&r, "WRITE_DENY");
    assert!(!writes.contains(&glob_regex("**/.git").as_str()));
    for (value, filter, repeated) in [
        (glob_regex("**/.git/**/commondir"), "regex", false),
        (glob_regex("**/.git/hooks/**"), "regex", false),
        (glob_regex("**/.git/info/**"), "regex", true),
        (glob_regex("**/.git/config"), "regex", true),
        ("/tmp/session/private".to_string(), "subpath", true),
    ] {
        let i = writes
            .iter()
            .position(|v| *v == value)
            .unwrap_or_else(|| panic!("missing {value}"));
        let rule = format!(
            "(deny file-write* ({filter} (param \"WRITE_DENY_{i}\")) (with message \"{message}\"))"
        );
        assert!(at(&rule) < head, "{value}");
        let last = lines.iter().rposition(|line| *line == rule).unwrap();
        assert_eq!(last > hooks, repeated, "{value}");
    }
    for value in [format!("{HOME}/.ssh"), glob_regex("**/.env")] {
        let name = read_deny(&r, &value);
        let param = format!("(param \"{name}\")");
        let kept = lines
            .iter()
            .position(|line| line.starts_with("(deny file-write*") && line.contains(&param))
            .unwrap();
        assert!(hooks < kept, "{value}");
    }
    for family in ["CRED_PIN_", "RENAME_GUARD_"] {
        assert!(hooks < at(family), "{family}");
    }
    // The shipped profile doesn't reference these four fixed host parameters outside strict reads.
    let mut named = named_params(&r.profile);
    named.extend(["HOME", "GIT_DIR", "GIT_COMMON_DIR", "HOOKS_DIR"]);
    assert_eq!(
        named,
        r.params.iter().map(|(key, _)| key.as_str()).collect()
    );
}

#[test]
fn disposable_git_restores_write_only_denies_but_not_git_metadata() {
    let mut p = policy("none");
    p.env.insert("TMPDIR".into(), "/tmp/session".into());
    p.write_denies = vec![
        "**/.envrc".into(),
        "**/.git/locked".into(),
        "**/.git/config".into(),
    ];
    let r = render(&crate::macos::denies::template().unwrap(), &p, &host()).unwrap();
    let lines = live(&r);
    let allow = lines
        .iter()
        .position(|line| *line == anchor::TMPDIR_GIT_DIR)
        .unwrap();
    let writes = family(&r, "WRITE_DENY");
    for spec in &p.write_denies {
        let value = glob_regex(spec);
        let i = writes.iter().position(|v| *v == value).unwrap();
        let rule = format!(r#"(deny file-write* (regex (param "WRITE_DENY_{i}"))"#);
        assert!(
            lines[..allow].iter().any(|line| line.starts_with(&rule)),
            "{spec}"
        );
        assert_eq!(
            lines[allow + 1..]
                .iter()
                .any(|line| line.starts_with(&rule)),
            spec != "**/.git/config",
            "{spec}"
        );
    }
}

#[cfg(unix)]
#[test]
fn disposable_git_filters_match_only_nested_repositories_and_reject_hooks() {
    let mut p = policy("none");
    p.env.insert("TMPDIR".into(), "/tmp/s.1+/".into());
    let r = render(&crate::macos::denies::template().unwrap(), &p, &host()).unwrap();
    let git = param(&r, "TMPDIR_GIT_REGEX").unwrap();
    let root = param(&r, "TMPDIR_ROOT_GIT_REGEX").unwrap();
    assert_eq!(git, r"^/tmp/s\.1\+/[^/]+/(.*/)?\.git(/.*)?$");
    assert_eq!(root, r"^/tmp/s\.1\+/\.git(/|$)");
    let hooks = anchor::TMPDIR_GIT_HOOKS_DENY.split('"').nth(1).unwrap();
    assert_eq!(hooks, r"/\.git(/.*)?/hooks(/.*)?$");

    // Evaluate the three actual POSIX EREs in one awk invocation. ENVIRON preserves backslashes.
    let cases = [
        ("/work/repo/.git/config", "000"),
        ("/work/repo/.git/hooks/pre-commit", "001"),
        ("/tmp/sX1+/repo/.git/config", "000"),
        ("/tmp/s.1+/.git", "010"),
        ("/tmp/s.1+/.git/config", "010"),
        ("/tmp/s.1+/.git/sub/.git/config", "110"),
        ("/tmp/s.1+/repo/.git", "100"),
        ("/tmp/s.1+/repo/.git/config", "100"),
        ("/tmp/s.1+/repo/.git/HEAD", "100"),
        ("/tmp/s.1+/repo/.git/worktrees/wt1/gitdir", "100"),
        ("/tmp/s.1+/a/b/repo/.git/config", "100"),
        ("/tmp/s.1+/repo/.git/hooks", "101"),
        ("/tmp/s.1+/repo/.git/hooks/pre-commit", "101"),
        ("/tmp/s.1+/repo/.git/worktrees/wt1/hooks/pre-commit", "101"),
        (
            "/tmp/s.1+/repo/.git/modules/m/.git/hooks/post-checkout",
            "101",
        ),
        ("/tmp/s.1+/repo/.git/hooks-other", "100"),
        ("/tmp/s.1+/repo/.gitmodules", "000"),
    ];
    let output = std::process::Command::new("awk")
        .env("LC_ALL", "C")
        .env("GIT_RE", git)
        .env("ROOT_RE", root)
        .env("HOOKS_RE", hooks)
        .arg(r#"BEGIN { for (i = 1; i < ARGC; i++) {
            path = ARGV[i]
            print (path ~ ENVIRON["GIT_RE"]) (path ~ ENVIRON["ROOT_RE"]) (path ~ ENVIRON["HOOKS_RE"])
        } exit }"#)
        .args(cases.map(|(path, _)| path))
        .output()
        .expect("POSIX awk");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let results = String::from_utf8(output.stdout).unwrap();
    let mut matches = results.lines();
    for (path, expected) in cases {
        assert_eq!(matches.next(), Some(expected), "{path}: git, root, hooks");
    }
}

#[test]
fn disposable_git_needs_a_tmpdir_disjoint_from_every_protected_tree() {
    let mut p = policy("none");
    p.writable_roots.push("/scope/write".into());
    p.cache_root = "/cache/session".into();
    let mut h = host();
    h.git_dir = "/git/dir".into();
    h.git_common_dir = "/common/dir".into();
    h.hooks_dir = "/hooks/dir".into();
    let check = |p: &SandboxPolicy, enabled: bool| {
        let r = render(&template(), p, &h).unwrap();
        names_exactly_its_params(&r);
        let tmp = p.env.get("TMPDIR");
        assert_eq!(is_live(&r, anchor::TMPDIR), tmp.is_some());
        assert_eq!(is_live(&r, anchor::TMPDIR_GIT_FILE), tmp.is_some());
        assert!(is_live(&r, anchor::CACHE_GIT_FILE));
        let hooks = anchor::TMPDIR_GIT_HOOKS_DENY.replace(
            "{{MSG_WRITE_DENIED}}",
            &sbpl_text(crate::macos::MSG_WRITE_DENIED),
        );
        for clause in [anchor::TMPDIR_GIT_DIR, hooks.as_str()] {
            assert_eq!(is_live(&r, clause), enabled, "{tmp:?}: {clause}");
            assert_eq!(
                r.profile
                    .lines()
                    .any(|line| line.strip_prefix(';') == Some(clause)),
                !enabled
            );
        }
        for name in ["TMPDIR_GIT_REGEX", "TMPDIR_ROOT_GIT_REGEX"] {
            assert_eq!(param(&r, name).is_some(), enabled, "{tmp:?}: {name}");
        }
    };
    check(&p, false);
    for tree in p.writable_roots.iter().chain([
        &p.cache_root,
        &h.agent_home,
        &h.git_dir,
        &h.git_common_dir,
        &h.hooks_dir,
    ]) {
        let parent = tree.rsplit_once('/').unwrap().0;
        for tmp in [tree.clone(), format!("{tree}/child"), parent.to_string()] {
            p.env.insert("TMPDIR".into(), tmp);
            check(&p, false);
        }
        p.env.insert("TMPDIR".into(), format!("{tree}-sibling"));
        check(&p, true);
    }
}

#[test]
fn each_folder_between_a_writable_root_and_a_deny_or_the_hooks_folder_is_rename_guarded() {
    let mut p = policy("none");
    p.read_denies = vec![format!("{BACKEND}/a/b/secret"), "**/.env".to_string()];
    p.write_denies = vec![format!("{BACKEND}/c/**")];
    let r = rendered(&p);
    let mut expected = ["/a", "/a/b", "/a/b/secret", "/c", "/.git", "/.git/hooks"]
        .map(|rest| format!("{BACKEND}{rest}"));
    expected.sort();
    assert_eq!(family(&r, "RENAME_GUARD"), expected);
    assert!(is_live(
        &r,
        &format!(
            "(deny file-write-unlink (literal (param \"RENAME_GUARD_5\")) (with message \"{}\"))",
            sbpl_text(crate::macos::MSG_WRITE_DENIED)
        )
    ));
}

/// The guards' folders, each with the backend's root cut off.
fn guarded(r: &Rendered) -> Vec<String> {
    family(r, "RENAME_GUARD")
        .iter()
        .map(|path| path.strip_prefix(BACKEND).unwrap_or(path).to_string())
        .collect()
}

#[test]
fn renaming_a_folder_above_a_deny_or_the_hooks_folder_is_refused_by_a_guard_after_every_write_allow()
 {
    let mut p = policy("none");
    p.read_denies = vec![format!("{BACKEND}/config/secrets/token")];
    // The test template puts the uv .git file allows after the guards' own clause, as the real one does.
    p.env
        .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
    p.cache_root = "/h/ada/.cache/toshi-sandbox/0123456789abcdef".to_string();
    p.writable_roots.push(p.cache_root.clone());
    let mut h = host();
    h.hooks_dir = format!("{BACKEND}/.config/git-hooks");
    let r = render(&template(), &p, &h).unwrap();
    let guards = guarded(&r);
    for folder in ["/config", "/config/secrets", "/.config"] {
        assert!(
            guards.iter().any(|guard| guard == folder),
            "{folder} in {guards:?}"
        );
    }
    let lines = live(&r);
    let allows: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].starts_with("(allow") && lines[i].contains("file-write"))
        .collect();
    let rules: Vec<usize> = (0..lines.len())
        .filter(|&i| lines[i].contains("RENAME_GUARD_"))
        .collect();
    assert!(is_live(&r, anchor::CACHE_GIT_FILE) && is_live(&r, anchor::TMPDIR_GIT_FILE));
    assert_eq!(rules.len(), guards.len());
    assert!(
        allows.last() < rules.first(),
        "write allows at {allows:?}, guards at {rules:?}"
    );
}

#[test]
fn a_deny_sent_in_both_forms_guards_the_link_its_target_and_each_folder_above_either() {
    let mut p = policy("none");
    // `.ssh` is a link to `dotfiles/ssh`, so the policy names both, the link as written and its target.
    p.read_denies = vec![
        format!("{BACKEND}/home/.ssh/**"),
        format!("{BACKEND}/dotfiles/ssh/**"),
    ];
    let guards = guarded(&rendered(&p));
    for path in ["/home", "/home/.ssh", "/dotfiles", "/dotfiles/ssh"] {
        assert!(
            guards.iter().any(|guard| guard == path),
            "{path} in {guards:?}"
        );
    }
}

#[test]
fn a_sibling_folder_a_root_and_a_folder_above_a_nested_root_stay_renameable() {
    let mut p = policy("none");
    p.writable_roots.push(format!("{BACKEND}/packages/app"));
    p.read_denies = vec![
        format!("{BACKEND}/a/b/secret"),
        format!("{BACKEND}/packages/app/conf/key"),
    ];
    let guards = guarded(&rendered(&p));
    let mut expected = [
        "/a",
        "/a/b",
        "/a/b/secret",
        "/packages/app/conf",
        "/packages/app/conf/key",
        "/.git",
        "/.git/hooks",
    ];
    expected.sort_unstable();
    assert_eq!(
        guards, expected,
        "no guard on a/other, the root, packages/app or packages above it"
    );
}

/// The test template, holding only the .git rules, with credential lists as the shipped ones write them.
fn credential_template(exceptions: &[&str]) -> Template {
    let reads: Vec<String> = ["~/.ssh/**", "**/.env", "**/.env.*"]
        .map(String::from)
        .to_vec();
    Template::new(FIXTURE, ["**/.git", "**/.git/hooks/**"]).with_denies(Denies {
        pins: reads.clone(),
        reads,
        writes: Vec::new(),
        instruction_writes: Vec::new(),
        exceptions: exceptions.iter().map(|spec| (*spec).to_string()).collect(),
    })
}

/// A policy with a TMPDIR and a cache root, so every write allow the template has is live.
fn credential_policy() -> SandboxPolicy {
    let mut p = policy("none");
    p.env
        .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
    p.cache_root = format!("{HOME}/.cache/toshi-sandbox/0123456789abcdef");
    p.writable_roots.push(p.cache_root.clone());
    p.read_denies = vec![
        format!("{BACKEND}/config/secrets/**"),
        "**/*.key".to_string(),
    ];
    p
}

/// `READ_DENY_<i>`, the parameter whose value is `value`.
fn read_deny(r: &Rendered, value: &str) -> String {
    let values = family(r, "READ_DENY");
    let i = values
        .iter()
        .position(|v| *v == value)
        .unwrap_or_else(|| panic!("{value} in {values:?}"));
    format!("READ_DENY_{i}")
}

/// Asserts each of `lines` is live, after the profile's last write allow.
fn after_every_write_allow(r: &Rendered, lines: &[String]) {
    let live = live(r);
    let last_allow = live
        .iter()
        .rposition(|line| line.starts_with("(allow") && line.contains("file-write"))
        .expect("a write allow");
    for line in lines {
        let at = live
            .iter()
            .position(|live| live == line)
            .unwrap_or_else(|| panic!("{line} isn't live in\n{}", r.profile));
        assert!(
            at > last_allow,
            "{line} at {at}, before the write allow at {last_allow}"
        );
    }
}

/// Asserts the profile names every parameter it is run with, and no other.
fn names_exactly_its_params(r: &Rendered) {
    let named: std::collections::BTreeSet<&str> = named_params(&r.profile);
    let set: std::collections::BTreeSet<&str> =
        r.params.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(named, set, "orphan or missing parameters");
    assert_eq!(set.len(), r.params.len(), "a parameter set twice");
}

#[test]
fn a_read_deny_is_kept_from_writes_after_every_write_allow_save_what_a_read_exception_names() {
    let mut p = credential_policy();
    p.read_exceptions = vec![
        format!("{BACKEND}/config/secrets/public/**"),
        "**/.env.example".to_string(),
    ];
    let template = credential_template(&["**/.env.example", "**/.env.sample", "**/.env.template"]);
    let r = render(&template, &p, &host()).expect("the policy renders");
    assert_eq!(
        family(&r, "READ_EXCEPT"),
        [
            glob_regex(&format!("{BACKEND}/config/secrets/public/**")),
            glob_regex("**/.env.example"),
            glob_regex("**/.env.sample"),
            glob_regex("**/.env.template"),
        ],
        "the policy's exceptions, then the lists', each once"
    );
    let unless = r#" (require-not (regex (param "READ_EXCEPT_0"))) (require-not (regex (param "READ_EXCEPT_1"))) (require-not (regex (param "READ_EXCEPT_2"))) (require-not (regex (param "READ_EXCEPT_3")))"#;
    let write_denied = sbpl_text(crate::macos::MSG_WRITE_DENIED);
    let kept: Vec<String> = [
        ("subpath", format!("{HOME}/.ssh")),
        ("regex", glob_regex("**/.env")),
        ("regex", glob_regex("**/.env.*")),
        ("subpath", format!("{BACKEND}/config/secrets")),
        ("regex", glob_regex("**/*.key")),
    ]
    .iter()
    .map(|(filter, value)| {
        let name = read_deny(&r, value);
        format!("(deny file-write* (require-all ({filter} (param \"{name}\")){unless}) (with message \"{write_denied}\"))")
    })
    .collect();
    after_every_write_allow(&r, &kept);
    // The `.env.*` pin leaves `.env.example` renameable and removable where a writable root takes it.
    let pins = family(&r, "CRED_PIN");
    let n = pins
        .iter()
        .position(|pin| *pin == glob_regex("**/.env.*"))
        .expect("the .env.* pin");
    let read_denied = sbpl_text(crate::macos::MSG_READ_DENIED);
    let pin = format!(
        "(deny file-write-unlink (require-all (regex (param \"CRED_PIN_{n}\")){unless}) (with message \"{read_denied}\"))"
    );
    after_every_write_allow(&r, &[pin]);
    assert!(
        live(&r).iter().all(|line| !(line.starts_with("(allow")
            && line.contains("file-write")
            && line.contains("READ_EXCEPT"))),
        "no write allow opens an exception outside the writable roots"
    );
    names_exactly_its_params(&r);
}

#[test]
fn without_read_exceptions_a_read_deny_is_kept_from_writes_by_the_plain_write_deny_clause() {
    let r = render(&credential_template(&[]), &credential_policy(), &host())
        .expect("the policy renders");
    assert!(family(&r, "READ_EXCEPT").is_empty());
    let kept: Vec<String> = [
        (anchor::WRITE_DENY, format!("{HOME}/.ssh")),
        (anchor::WRITE_DENY_REGEX, glob_regex("**/.env.*")),
        (anchor::WRITE_DENY, format!("{BACKEND}/config/secrets")),
    ]
    .iter()
    .map(|(clause, value)| {
        clause
            .replace("WRITE_DENY_<n>", &read_deny(&r, value))
            .replace(
                "{{MSG_WRITE_DENIED}}",
                &sbpl_text(crate::macos::MSG_WRITE_DENIED),
            )
    })
    .collect();
    after_every_write_allow(&r, &kept);
    let pin = anchor::CRED_PIN
        .replace("CRED_PIN_<n>", "CRED_PIN_0")
        .replace(
            "{{MSG_READ_DENIED}}",
            &sbpl_text(crate::macos::MSG_READ_DENIED),
        );
    after_every_write_allow(&r, &[pin]);
    assert!(
        !r.profile
            .contains("require-not (regex (param \"READ_EXCEPT_")
    );
    names_exactly_its_params(&r);
}

#[test]
fn a_read_deny_the_fixed_rules_hide_only_from_reads_gets_a_parameter_for_its_write_rule() {
    let split = Template::split(FIXTURE, ["~/.ssh/**", "**/.env"], ["**/.git"]);
    let mut p = policy("none");
    p.read_denies = vec![
        "~/.ssh/**".to_string(),
        "**/.env".to_string(),
        "/data/key.pem".to_string(),
    ];
    p.write_denies = vec!["**/.env".to_string()];
    let r = render(&split, &p, &host()).unwrap();
    assert_eq!(
        family(&r, "READ_DENY"),
        ["/data/key.pem".to_string(), format!("{HOME}/.ssh")],
        "one read rule, then the .ssh write rule's"
    );
    assert_eq!(
        family(&r, "WRITE_DENY"),
        [glob_regex("**/.env")],
        "a write deny the policy names renders once, as its own"
    );
    let write_denied = sbpl_text(crate::macos::MSG_WRITE_DENIED);
    after_every_write_allow(
        &r,
        &["READ_DENY_0", "READ_DENY_1"].map(|name| {
            format!(
                "(deny file-write* (subpath (param \"{name}\")) (with message \"{write_denied}\"))"
            )
        }),
    );
    names_exactly_its_params(&r);
}

#[test]
fn the_shipped_lists_keep_env_files_and_credential_folders_from_writes_save_their_exceptions() {
    let mut p = policy("none");
    p.read_exceptions = vec!["**/.env.local.example".to_string()];
    let r = render(
        &crate::macos::denies::template().expect("the shipped lists parse"),
        &p,
        &host(),
    )
    .unwrap();
    let excepts = family(&r, "READ_EXCEPT");
    for spec in [
        "**/.env.local.example",
        "**/.env.example",
        "**/.env.sample",
        "**/.env.template",
    ] {
        assert!(
            excepts.contains(&glob_regex(spec).as_str()),
            "{spec} in {excepts:?}"
        );
    }
    let unless: String = (0..excepts.len())
        .map(|j| format!(" (require-not (regex (param \"READ_EXCEPT_{j}\")))"))
        .collect();
    let write_denied = sbpl_text(crate::macos::MSG_WRITE_DENIED);
    let kept: Vec<String> = [("subpath", format!("{HOME}/.ssh")), ("regex", glob_regex("**/.env")), ("regex", glob_regex("**/.env.*"))]
        .iter()
        .map(|(filter, value)| {
            let name = read_deny(&r, value);
            format!("(deny file-write* (require-all ({filter} (param \"{name}\")){unless}) (with message \"{write_denied}\"))")
        })
        .collect();
    after_every_write_allow(&r, &kept);
    assert!(live(&r).iter().all(|line| !(line.starts_with("(allow")
        && line.contains("file-write")
        && line.contains("READ_EXCEPT"))));
    // The shipped template names no HOME, GIT_DIR, GIT_COMMON_DIR or HOOKS_DIR without strict reads; every numbered one is named.
    let named = named_params(&r.profile);
    for (name, _) in &r.params {
        let numbered = name
            .rsplit_once('_')
            .is_some_and(|(_, n)| n.parse::<usize>().is_ok());
        assert!(
            !numbered || named.contains(name.as_str()),
            "{name} is set but no rule names it"
        );
    }
    assert!(
        named
            .iter()
            .all(|name| r.params.iter().any(|(set, _)| set == name))
    );
}

#[test]
fn a_dot_git_read_deny_that_is_also_a_write_deny_is_still_kept_from_writes_after_the_git_file_allows()
 {
    let mut p = policy("none");
    p.cache_root = "/h/ada/.cache/toshi-sandbox/0123456789abcdef".to_string();
    p.writable_roots.push(p.cache_root.clone());
    let private = format!("{}/private/**", p.cache_root);
    p.read_denies = vec!["**/.git".to_string(), private.clone()];
    p.write_denies = vec!["**/.git".to_string(), private];
    p.env
        .insert("TMPDIR".to_string(), "/var/folders/a/cd/T/s1/".to_string());
    let r = render(
        &crate::macos::denies::template().expect("the shipped lists parse"),
        &p,
        &host(),
    )
    .unwrap();
    let lines = live(&r);
    let position = |clause: &str| {
        lines
            .iter()
            .position(|line| *line == clause)
            .unwrap_or_else(|| panic!("{clause} isn't live in\n{}", r.profile))
    };
    let git_files = [
        position(anchor::TMPDIR_GIT_FILE),
        position(anchor::CACHE_GIT_FILE),
    ];
    // The write deny's own parameter, whatever the kind of rule, is denied again after both allows, on no new parameter.
    let write_denied = sbpl_text(crate::macos::MSG_WRITE_DENIED);
    for (value, filter) in [
        (glob_regex("**/.git"), "regex"),
        (format!("{}/private", p.cache_root), "subpath"),
    ] {
        let values = family(&r, "WRITE_DENY");
        let i = values
            .iter()
            .position(|v| *v == value)
            .unwrap_or_else(|| panic!("{value} in {values:?}"));
        let rule = format!(
            "(deny file-write* ({filter} (param \"WRITE_DENY_{i}\")) (with message \"{write_denied}\"))"
        );
        let last = lines
            .iter()
            .rposition(|line| *line == rule)
            .unwrap_or_else(|| panic!("no {rule} in\n{}", r.profile));
        assert!(
            git_files.iter().all(|&at| at < last),
            "{value}: the git file allows at {git_files:?}, the final deny at {last}"
        );
        assert_eq!(
            lines.iter().filter(|line| **line == rule).count(),
            2,
            "{value}: once in its place, once after the allows"
        );
    }
    // The shipped template names no HOME, GIT_DIR, GIT_COMMON_DIR or HOOKS_DIR here; every parameter the profile names is set.
    let named = named_params(&r.profile);
    assert!(
        named
            .iter()
            .all(|name| r.params.iter().any(|(set, _)| set == name)),
        "a named parameter isn't set"
    );
}

#[test]
fn prepare_binds_the_requests_six_host_paths_to_their_parameters() {
    let h = ready();
    let hooks = format!("{BACKEND}/.config/git-hooks");
    let mut request = wire_request();
    request["gitDir"] = json!("/work/main/.git/worktrees/repo");
    request["gitCommonDir"] = json!("/work/main/.git");
    request["hooksDir"] = json!(hooks);
    request["agentHome"] = json!("/data/toshi-agent");
    request["sshAgentSock"] = json!("/run/toshi-ssh/agent.sock");
    let argv = prepare(&h, request.clone()).unwrap();
    let defs: Vec<&str> = argv[3..].chunks(2).map(|pair| pair[1].as_str()).collect();
    for def in [
        format!("BACKEND={BACKEND}"),
        "GIT_DIR=/work/main/.git/worktrees/repo".to_string(),
        "GIT_COMMON_DIR=/work/main/.git".to_string(),
        format!("HOOKS_DIR={hooks}"),
        "TOSHI_AGENT_HOME=/data/toshi-agent".to_string(),
        "SSH_AGENT_SOCK=/run/toshi-ssh/agent.sock".to_string(),
    ] {
        assert!(defs.contains(&def.as_str()), "{def} in {defs:?}");
    }

    let mut partial = request.clone();
    partial["gitCommonDir"] = json!("");
    let error = prepare(&h, partial).unwrap_err();
    assert_eq!(error.kind, Refusal::Unavailable);
    assert!(error.message.contains("git_common_dir"));

    let mut elsewhere = request;
    elsewhere["backendRoot"] = json!("/work/other");
    let error = prepare(&h, elsewhere).expect_err("a backend that isn't a writable root");
    assert_eq!(error.kind, Refusal::InvalidArgument);
}

// ── Network ─────────────────────────────────────────────────────────────────

/// The live network rules.
fn network(r: &Rendered) -> Vec<&str> {
    live(r)
        .into_iter()
        .filter(|line| line.contains("(allow network") || line.contains("(deny network"))
        .collect()
}

/// A policy for `mode` that asks for everything the network keys can give.
fn asking(mode: &str) -> SandboxPolicy {
    let mut p = policy(mode);
    p.allow_bind = true;
    p.allow_ports = vec![5173, 8080];
    p.env.insert(
        "HTTP_PROXY".to_string(),
        "http://127.0.0.1:41000".to_string(),
    );
    p
}

#[test]
fn none_has_no_network_rule_and_ignores_bind_and_ports() {
    let r = rendered(&asking("none"));
    assert!(network(&r).is_empty(), "{:?}", network(&r));
    assert!(param(&r, "PROXY_PORT").is_none() && family(&r, "ALLOW_PORT").is_empty());
}

#[test]
fn proxied_reaches_only_the_proxy_port_and_binds_and_names_ports_only_with_allow_bind() {
    let mut p = asking("proxied");
    p.allow_bind = false;
    let r = rendered(&p);
    assert_eq!(network(&r), [anchor::PROXIED]);
    assert_eq!(param(&r, "PROXY_PORT"), Some("41000"));
    let r = rendered(&asking("proxied"));
    let ports = [0, 1].map(|n| anchor::ALLOW_PORT.replace("<n>", &n.to_string()));
    assert_eq!(
        network(&r),
        [
            anchor::PROXIED,
            anchor::BIND,
            ports[0].as_str(),
            ports[1].as_str()
        ]
    );
    assert_eq!(family(&r, "ALLOW_PORT"), ["5173", "8080"]);
}

#[test]
fn proxied_needs_a_loopback_proxy_port() {
    for proxy in [
        None,
        Some("http://proxy.example:3128"),
        Some("http://127.0.0.1"),
        Some("http://127.0.0.1:0"),
    ] {
        let mut p = policy("proxied");
        if let Some(proxy) = proxy {
            p.env.insert("HTTP_PROXY".to_string(), proxy.to_string());
        }
        assert_eq!(refused(&p).kind, Refusal::InvalidArgument, "{proxy:?}");
    }
    let mut twin = policy("proxied");
    twin.env
        .insert("HTTP_PROXY".to_string(), "http://[::1]:3128/".to_string());
    assert_eq!(param(&rendered(&twin), "PROXY_PORT"), Some("3128"));
}

#[test]
fn full_reaches_any_remote_ip_and_one_unix_socket_and_this_machine_only_on_named_ports() {
    let r = rendered(&asking("full"));
    let ports = [0, 1].map(|n| anchor::ALLOW_PORT.replace("<n>", &n.to_string()));
    let mut expected: Vec<&str> = anchor::FULL.to_vec();
    expected.extend(ports.iter().map(String::as_str));
    assert_eq!(network(&r), expected);
    let sockets: Vec<&str> = network(&r)
        .into_iter()
        .filter(|line| line.contains("unix-socket"))
        .collect();
    assert_eq!(
        sockets,
        [anchor::FULL[2]],
        "the resolver's socket and no other: docker.sock and the user's agent stay closed"
    );
    let mut no_bind = asking("full");
    no_bind.allow_bind = false;
    assert_eq!(rendered(&no_bind), r, "allow_bind does nothing in full");
}

#[test]
fn no_mode_ever_allows_every_local_port() {
    for mode in ["none", "proxied", "full"] {
        let r = rendered(&asking(mode));
        assert!(
            !live(&r).iter().any(|line| line.starts_with("(allow")
                && line.contains("\"localhost:*\"")
                && line.contains("outbound")),
            "{mode}"
        );
    }
}

#[test]
fn the_session_agent_socket_is_reachable_in_every_mode_when_bound() {
    let mut bound = host();
    bound.ssh_agent_sock = Some("/tmp/toshi-ssh/agent.sock".to_string());
    for mode in ["none", "proxied", "full"] {
        let r = render(&template(), &asking(mode), &bound).unwrap();
        assert!(is_live(&r, anchor::SSH_AGENT), "{mode}");
        assert_eq!(
            param(&r, "SSH_AGENT_SOCK"),
            Some("/tmp/toshi-ssh/agent.sock")
        );
        assert!(
            !is_live(&rendered(&asking(mode)), anchor::SSH_AGENT),
            "unbound: {mode}"
        );
    }
}

#[test]
fn a_port_outside_the_range_is_refused() {
    let mut p = asking("full");
    p.allow_ports = vec![70000];
    assert_eq!(refused(&p).kind, Refusal::InvalidArgument);
}

// ── Template drift ──────────────────────────────────────────────────────────

fn drifted(text: &str) -> SandboxError {
    render(&Template::new(text, COVERED), &policy("none"), &host())
        .expect_err("the template is refused")
}

#[test]
fn a_template_that_drifted_from_the_renderer_is_refused() {
    let without_backend = FIXTURE.replace(&format!(";{}\n", anchor::BACKEND), "");
    let twice = FIXTURE.replace(
        &format!(";{}\n", anchor::BACKEND),
        &format!(";{0}\n;{0}\n", anchor::BACKEND),
    );
    let placeholder = FIXTURE.replace("(version 1)", "(version 1)\n; {{MSG_NEW}}");
    let mystery = FIXTURE.replace(
        "(version 1)",
        "(version 1)\n(allow file-read* (subpath (param \"MYSTERY\")))",
    );
    let full_gone = FIXTURE.replace(&format!("{}\n", anchor::FULL[0]), "");
    for text in [without_backend, twice, placeholder, mystery, full_gone] {
        let error = drifted(&text);
        assert_eq!(
            error.kind,
            Refusal::Internal,
            "an internal error: {}",
            error.message
        );
        assert!(
            error.message.starts_with("the seatbelt profile template"),
            "{}",
            error.message
        );
    }
    assert!(
        render(&template(), &policy("none"), &host()).is_ok(),
        "the twin renders"
    );
}

// ── Patterns ────────────────────────────────────────────────────────────────

#[test]
fn a_glob_becomes_an_anchored_regex_that_escapes_the_rest() {
    let cases = [
        ("**/.env", r"^(.*/)?\.env$"),
        ("**/.env.*", r"^(.*/)?\.env\.[^/]*$"),
        ("/a/b/**", r"^/a/b(/.*)?$"),
        ("/a/**/config", r"^/a/(.*/)?config$"),
        ("/a/file?.txt", r"^/a/file[^/]\.txt$"),
        ("/a (1)/[x]+$/*", r"^/a \(1\)/\[x\]\+\$/[^/]*$"),
    ];
    for (glob, regex) in cases {
        assert_eq!(glob_regex(glob), regex, "{glob}");
    }
    assert_eq!(regex_literal(r"a.b|c\d"), r"a\.b\|c\\d");
}

// ── Real policies: HOME, the git dirs, shared temp folders ─────────────────

#[test]
fn a_tilde_spec_is_under_home_for_read_denies_write_denies_and_read_allows() {
    let mut p = policy("none");
    p.read_denies = vec![
        "~/.ssh/**".to_string(),
        "~/.aws/**".to_string(),
        "~/notes.txt".to_string(),
    ];
    p.write_denies = vec!["~/.config/tool/**".to_string()];
    p.strict_reads = true;
    p.read_allows = vec!["~/.config/mise/**".to_string(), "~".to_string()];
    let r = rendered(&p);
    assert_eq!(
        family(&r, "READ_DENY"),
        [format!("{HOME}/.aws"), format!("{HOME}/notes.txt")],
        "~/.ssh/** is the fixed rule's"
    );
    assert_eq!(family(&r, "WRITE_DENY"), [format!("{HOME}/.config/tool")]);
    assert_eq!(
        family(&r, "READ_ALLOW"),
        [format!("{HOME}/.config/mise"), HOME.to_string()]
    );
    // Twin: another user's home, ~name, isn't this one's, and isn't a path.
    p.read_denies = vec!["~eve/.ssh/**".to_string()];
    assert_eq!(refused(&p).kind, Refusal::InvalidArgument);
}

#[test]
fn a_spec_the_fixed_rules_hold_only_for_writes_still_gets_its_read_rule() {
    let split = Template::split(FIXTURE, ["~/.ssh/**"], ["**/.git"]);
    let mut p = policy("none");
    p.read_denies = vec!["~/.ssh/**".to_string(), "**/.git".to_string()];
    p.write_denies = vec!["~/.ssh/**".to_string(), "**/.git".to_string()];
    let r = render(&split, &p, &host()).unwrap();
    assert_eq!(family(&r, "READ_DENY"), [glob_regex("**/.git")]);
    assert_eq!(family(&r, "WRITE_DENY"), [format!("{HOME}/.ssh")]);
}

#[test]
fn a_git_dir_form_is_held_by_the_dot_git_rule_it_was_resolved_from() {
    let mut p = policy("none");
    p.write_denies = vec![
        "**/.git".to_string(),
        format!("{BACKEND}/.git"),
        format!("{BACKEND}/.git/hooks/**"),
    ];
    assert_eq!(family(&rendered(&p), "WRITE_DENY"), Vec::<String>::new());
    // A worktree's git dir sits inside the main checkout's .git: neither bare `**/.git` nor `git_dir` becomes a
    // blanket write deny (so index/objects/refs stay writable), while surgical subpaths stay denied.
    let worktrees = Template::split(
        FIXTURE,
        Vec::<String>::new(),
        ["**/.git", "**/.git/**/hooks/**"],
    );
    let mut h = host();
    h.git_dir = "/main/.git/worktrees/wt".to_string();
    p.write_denies = vec![
        "**/.git".to_string(),
        h.git_dir.clone(),
        format!("{}/hooks/**", h.git_dir),
    ];
    let r = render(&worktrees, &p, &h).unwrap();
    assert_eq!(family(&r, "WRITE_DENY"), Vec::<&str>::new());
    p.write_denies.push(format!("{}/config", h.git_dir));
    let r = render(&worktrees, &p, &h).unwrap();
    assert_eq!(family(&r, "WRITE_DENY"), [format!("{}/config", h.git_dir)]);
    // Twin: a git dir with no .git in its path has no fixed rule for its forms.
    h.git_dir = "/main/repo.git/worktrees/wt".to_string();
    p.write_denies = vec![format!("{}/hooks/**", h.git_dir)];
    assert_eq!(
        family(&render(&worktrees, &p, &h).unwrap(), "WRITE_DENY"),
        ["/main/repo.git/worktrees/wt/hooks"]
    );
}

#[test]
fn a_write_deny_pattern_anywhere_gets_its_regex_clause_once() {
    let mut p = policy("none");
    p.env
        .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
    p.write_denies = vec![
        "/elsewhere/**/config".to_string(),
        "/var/folders/ab/cd/T/s1/*.sh".to_string(),
        "/elsewhere/**/config".to_string(),
    ];
    let mut once = p.clone();
    once.write_denies.pop();
    assert_eq!(
        family(&rendered(&p), "WRITE_DENY"),
        family(&rendered(&once), "WRITE_DENY")
    );
    assert_eq!(
        family(&rendered(&once), "WRITE_DENY"),
        [
            glob_regex("/elsewhere/**/config"),
            glob_regex("/var/folders/ab/cd/T/s1/*.sh")
        ]
    );
}

#[test]
fn a_tmpdir_other_programs_write_too_is_refused() {
    let mut p = policy("none");
    for tmp in [
        "/tmp",
        "/private/tmp/",
        "/var/tmp",
        "/private/var/tmp",
        "/var/folders",
        "/var/folders/ab",
        "/var/folders/ab/cd",
        "/private/var/folders/ab/cd/T",
        "/var/folders/ab/cd/C",
        "/private/var",
        "/private",
        "/",
    ] {
        p.env.insert("TMPDIR".to_string(), tmp.to_string());
        let error = refused(&p);
        assert_eq!(error.kind, Refusal::InvalidArgument, "{tmp}");
        assert!(error.message.contains("TMPDIR"), "{}", error.message);
    }
    // Twins: a session's own folder below one of them.
    for tmp in [
        "/private/var/folders/ab/cd/T/toshi-agent/s1",
        "/tmp/toshi-s1",
        "/private/tmp/s1",
        "/var/tmpfiles/s1",
    ] {
        p.env.insert("TMPDIR".to_string(), tmp.to_string());
        assert!(render(&template(), &p, &host()).is_ok(), "{tmp}");
    }
}

#[test]
fn managed_worktree_under_agent_home_carves_out_after_agent_home_and_reapplies_denies() {
    let shipped = crate::macos::denies::template().expect("shipped template");
    let h = host();
    let agent_home = &h.agent_home;
    let wt = format!("{agent_home}/worktree/abc123/feat");
    let auth = format!("{agent_home}/auth");
    let trees = format!("{agent_home}/worktree/.trees");
    let trees_child = format!("{agent_home}/worktree/.trees/wt1");
    let proj_dir = format!("{agent_home}/worktree/abc123");

    let mut p = policy("none");
    p.writable_roots = vec![
        BACKEND.to_string(),
        wt.clone(),
        auth.clone(),
        trees.clone(),
        trees_child.clone(),
        proj_dir.clone(),
    ];
    p.strict_reads = true;
    p.read_allows = vec![BACKEND.to_string(), wt.clone()];

    let r = render(&shipped, &p, &h).expect("renders");
    // Only the strictly valid managed worktree path gets a WORKTREE_ROOT_<n> carve-out.
    assert_eq!(family(&r, "WORKTREE_ROOT"), [wt.as_str()]);

    let lines = live(&r);
    let pos = |needle: &str| {
        lines
            .iter()
            .position(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{}", r.profile))
    };
    let rpos = |needle: &str| {
        lines
            .iter()
            .rposition(|line| line.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle:?} in:\n{}", r.profile))
    };

    let home_write_deny = pos(r#"(deny file-write* (subpath (param "TOSHI_AGENT_HOME"))"#);
    let wt_read_allow = pos(r#"(allow file-read* (subpath (param "WORKTREE_ROOT_0")))"#);
    let wt_write_allow = pos(r#"(allow file-write* (subpath (param "WORKTREE_ROOT_0")))"#);
    assert!(
        wt_read_allow > home_write_deny,
        "worktree read allow must come after TOSHI_AGENT_HOME deny"
    );
    assert!(
        wt_write_allow > home_write_deny,
        "worktree write allow must come after TOSHI_AGENT_HOME deny"
    );

    // Surgical git denies, regular-file `.git` lock, GIT_DIR/GIT_COMMON_DIR pins, and credentials
    // MUST stay denied after the worktree allows via last-match-wins or exact-rule precedence.
    let env_regex = glob_regex("**/.env");
    let env_param = r
        .params
        .iter()
        .find(|(k, v)| k.starts_with("READ_DENY_") && v == &env_regex)
        .map(|(k, _)| k.clone())
        .expect("READ_DENY for **/.env");
    let env_deny_after = rpos(&format!(
        r#"(deny file-read* (require-all (subpath (param "WORKTREE_ROOT_0")) (regex (param "{env_param}")))"#
    ));
    assert!(
        env_deny_after > wt_write_allow,
        "credential read deny must be re-applied after worktree allow"
    );

    assert!(!family(&r, "WRITE_DENY").contains(&glob_regex("**/.git").as_str()));
    assert!(rpos(r#"(deny file-write* (regex #"/\.git$")"#) > wt_write_allow);
    assert!(rpos(r#"(deny file-write-unlink (literal (param "GIT_DIR"))"#) > wt_write_allow);
    assert!(rpos(r#"(deny file-write-unlink (literal (param "GIT_COMMON_DIR"))"#) > wt_write_allow);

    for pat in ["**/.git/hooks/**", "**/.git/config", "**/.git/info/**"] {
        let rx = glob_regex(pat);
        let wp = r
            .params
            .iter()
            .find(|(k, v)| k.starts_with("WRITE_DENY_") && v == &rx)
            .map(|(k, _)| k.clone())
            .unwrap_or_else(|| panic!("WRITE_DENY for {pat}"));
        assert!(
            rpos(&format!(
                r#"(deny file-write* (require-all (subpath (param "WORKTREE_ROOT_0")) (regex (param "{wp}")))"#
            )) > wt_write_allow,
            "{pat}"
        );
    }

    // Replayed READ_EXCEPT rules after TOSHI_AGENT_HOME deny MUST be constrained strictly to
    // `(require-all (subpath (param "WORKTREE_ROOT_<n>")) (regex (param "READ_EXCEPT_<j>")))`
    // so `.env.example` in an unattached sibling worktree or strict-read dir is NEVER reopened.
    let env_example_regex = glob_regex("**/.env.example");
    let env_example_param = r
        .params
        .iter()
        .find(|(k, v)| k.starts_with("READ_EXCEPT_") && v == &env_example_regex)
        .map(|(k, _)| k.clone())
        .expect("READ_EXCEPT for **/.env.example");
    let after_home = &lines[home_write_deny + 1..];
    let bare_except = format!(r#"(allow file-read* (regex (param "{env_example_param}")))"#);
    assert!(
        !after_home.contains(&bare_except.as_str()),
        "bare global READ_EXCEPT must never appear after TOSHI_AGENT_HOME deny"
    );
    let scoped_except = format!(
        r#"(allow file-read* (require-all (subpath (param "WORKTREE_ROOT_0")) (regex (param "{env_example_param}"))))"#
    );
    assert!(
        after_home.contains(&scoped_except.as_str()),
        "scoped worktree READ_EXCEPT missing after TOSHI_AGENT_HOME deny"
    );
    // Sibling worktree path must not be covered by WORKTREE_ROOT_0.
    let sibling_env_example = format!("{agent_home}/worktree/abc123/sibling/.env.example");
    let attached_env_example = format!("{wt}/.env.example");
    assert!(attached_env_example.starts_with(&format!("{wt}/")));
    assert!(!sibling_env_example.starts_with(&format!("{wt}/")));

    // Strict reads: a worktree NOT in read_allows gets write-only carve-out (no read allow, no READ_EXCEPT).
    let mut p_write_only = policy("none");
    p_write_only.writable_roots = vec![BACKEND.to_string(), wt.clone()];
    p_write_only.strict_reads = true;
    p_write_only.read_allows = vec![BACKEND.to_string()];
    let r_wo = render(&shipped, &p_write_only, &h).expect("renders write-only");
    assert_eq!(family(&r_wo, "WORKTREE_ROOT"), [wt.as_str()]);
    assert!(
        !live(&r_wo)
            .iter()
            .any(|l| l.contains(r#"(allow file-read* (subpath (param "WORKTREE_ROOT_0")))"#))
    );
    assert!(
        live(&r_wo)
            .iter()
            .any(|l| l.contains(r#"(allow file-write* (subpath (param "WORKTREE_ROOT_0")))"#))
    );
    let wo_lines = live(&r_wo);
    let wo_home_deny = wo_lines
        .iter()
        .position(|line| line.contains(r#"(deny file-write* (subpath (param "TOSHI_AGENT_HOME"))"#))
        .expect("home deny");
    assert!(
        !wo_lines[wo_home_deny + 1..].iter().any(|line| line
            .contains(r#"(allow file-read* (require-all (subpath (param "WORKTREE_ROOT_"#)),
        "write-only strict-reads worktree must not emit scoped READ_EXCEPT"
    );

    // Explicit read deny on `<agent_home>/worktree` blocks the carve-out completely.
    let mut p_denied = policy("none");
    p_denied.writable_roots = vec![BACKEND.to_string(), wt.clone()];
    p_denied.read_denies = vec![format!("{agent_home}/worktree/**")];
    let r_denied = render(&shipped, &p_denied, &h).expect("renders denied");
    assert!(family(&r_denied, "WORKTREE_ROOT").is_empty());
}

#[test]
fn seatbelt_profile_never_grants_blanket_ttys_or_blanket_file_ioctl() {
    let shipped = crate::macos::denies::template().expect("shipped template");
    let non_pty = render(&shipped, &policy("none"), &host()).expect("non-pty renders");
    let lines = live(&non_pty);
    assert!(
        !lines.contains(&"(allow file-ioctl)"),
        "blanket (allow file-ioctl) must never be emitted:\n{}",
        non_pty.profile
    );
    assert!(
        !lines
            .iter()
            .any(|line| line.starts_with("(allow ") && line.contains("/dev/ttys[0-9]+")),
        "blanket /dev/ttys[0-9]+ allow must never be emitted:\n{}",
        non_pty.profile
    );
    for op in [
        "file-read*",
        "file-write-unlink",
        "file-write*",
        "file-ioctl",
    ] {
        let prefix = format!(r##"(deny {op} (regex #"^/dev/ttys[0-9]+$")"##);
        assert!(
            lines.iter().any(|line| line.starts_with(&prefix)),
            "peer /dev/ttys* {op} deny missing:\n{}",
            non_pty.profile
        );
    }
    assert!(
        lines.contains(
            &r#"(allow file-read* file-write* (literal "/dev/tty") (literal "/dev/ptmx"))"#
        )
    );
    assert!(lines.contains(&r#"(allow file-ioctl (literal "/dev/tty") (literal "/dev/ptmx"))"#));
    assert!(!is_live(&non_pty, anchor::SESSION_TTY_RW));
    assert!(!is_live(&non_pty, anchor::SESSION_TTY_IOCTL));
    assert_eq!(param(&non_pty, "SESSION_TTY"), None);

    // PTY via HostPaths.session_tty enables only the exact session slave PTY after the peer denies.
    let mut pty_host = host();
    pty_host.session_tty = Some("/dev/ttys003".to_string());
    let with_host_tty = render(&shipped, &policy("none"), &pty_host).expect("host pty renders");
    let pty_lines = live(&with_host_tty);
    let deny_pos = pty_lines
        .iter()
        .rposition(|line| line.starts_with("(deny ") && line.contains(r##"#"^/dev/ttys[0-9]+$""##))
        .expect("peer tty deny");
    let rw_pos = pty_lines
        .iter()
        .position(|line| *line == anchor::SESSION_TTY_RW)
        .expect("SESSION_TTY_RW live");
    let ioctl_pos = pty_lines
        .iter()
        .position(|line| *line == anchor::SESSION_TTY_IOCTL)
        .expect("SESSION_TTY_IOCTL live");
    assert!(
        rw_pos > deny_pos && ioctl_pos > deny_pos,
        "SESSION_TTY allows must follow peer deny"
    );
    assert_eq!(param(&with_host_tty, "SESSION_TTY"), Some("/dev/ttys003"));
    assert!(
        with_host_tty
            .argv()
            .contains(&"SESSION_TTY=/dev/ttys003".to_string())
    );

    // PTY via policy.env["SESSION_TTY"] (Prepare RPC path) renders identically.
    let mut env_policy = policy("none");
    env_policy
        .env
        .insert("SESSION_TTY".to_string(), "/dev/ttys003".to_string());
    let with_env_tty = render(&shipped, &env_policy, &host()).expect("env pty renders");
    assert_eq!(with_env_tty, with_host_tty);
}

#[test]
fn invalid_or_injected_session_tty_is_refused() {
    let shipped = crate::macos::denies::template().expect("shipped template");
    for bad in [
        "",
        "/dev/tty",
        "/dev/ptmx",
        "/dev/ttys",
        "/dev/ttys*",
        "/dev/ttys0a",
        "/dev/ttys0/sub",
        "/dev/ttys0\n(allow default)",
        "/dev/ttys0\") (allow default)",
        "/dev/ttys0\0",
        "../dev/ttys0",
        "/private/dev/ttys0",
        "/dev/ttys-1",
    ] {
        let mut h = host();
        h.session_tty = Some(bad.to_string());
        let err = render(&shipped, &policy("none"), &h).expect_err(bad);
        assert_eq!(err.kind, Refusal::InvalidArgument, "host {bad:?}: {err}");

        let mut p = policy("none");
        p.env.insert("SESSION_TTY".to_string(), bad.to_string());
        let err = render(&shipped, &p, &host()).expect_err(bad);
        assert_eq!(err.kind, Refusal::InvalidArgument, "env {bad:?}: {err}");
    }
}

#[test]
fn instruction_paths_are_denied_and_exact_write_exceptions_never_weaken_protected_paths() {
    let shipped = crate::macos::denies::template().expect("shipped template");
    let granted_agents = format!("{BACKEND}/AGENTS.md");
    let granted_skill = format!("{BACKEND}/.github/skills/foo/SKILL.md");

    for with_tmp in [false, true] {
        let mut p = policy("none");
        if with_tmp {
            p.env
                .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
        }
        p.write_exceptions = vec![
            granted_agents.clone(),
            granted_skill.clone(),
            format!("{BACKEND}/.git/hooks/pre-commit"),
            format!("{BACKEND}/.git/config"),
            format!("{BACKEND}/sub/.git/config"),
            format!("{BACKEND}/.toshi/agent.json"),
            "/etc/passwd".to_string(),
        ];
        let rendered = render(&shipped, &p, &host()).expect("renders with write_exceptions");
        let write_denies = family(&rendered, "WRITE_DENY");
        let write_excepts = family(&rendered, "WRITE_EXCEPT");
        assert_eq!(
            write_excepts,
            [granted_agents.clone(), granted_skill.clone()]
        );

        let agents_idx = write_denies
            .iter()
            .position(|v| v.contains("AGENTS\\.md"))
            .expect("**/AGENTS.md in WRITE_DENY");
        let skills_idx = write_denies
            .iter()
            .position(|v| v.contains("\\.github/skills"))
            .expect("**/.github/skills/** in WRITE_DENY");
        let toshi_idx = write_denies
            .iter()
            .position(|v| v.contains("\\.toshi"))
            .expect("**/.toshi/** in WRITE_DENY");

        let lines: Vec<&str> = rendered.profile.lines().collect();
        let line_of = |needle: &str| {
            lines
                .iter()
                .position(|line| line.contains(needle) && !line.trim_start().starts_with(';'))
                .unwrap_or_else(|| panic!("missing {needle} in:\n{}", rendered.profile))
        };
        let last_line_of = |needle: &str| {
            lines
                .iter()
                .rposition(|line| line.contains(needle) && !line.trim_start().starts_with(';'))
                .unwrap_or_else(|| panic!("missing {needle} in:\n{}", rendered.profile))
        };
        let agents_deny_pos = line_of(&format!(r#"(param "WRITE_DENY_{agents_idx}")"#));
        let skills_deny_pos = line_of(&format!(r#"(param "WRITE_DENY_{skills_idx}")"#));
        let except_pos = line_of(r#"(allow file-write* (literal (param "WRITE_EXCEPT_0")))"#);
        let toshi_deny_pos = line_of(&format!(r#"(param "WRITE_DENY_{toshi_idx}")"#));
        assert!(
            agents_deny_pos < except_pos,
            "instruction deny precedes write_exception (tmp={with_tmp})"
        );
        assert!(
            skills_deny_pos < except_pos,
            "skills deny precedes write_exception (tmp={with_tmp})"
        );
        assert!(
            except_pos < toshi_deny_pos,
            "protected_paths deny follows write_exception (tmp={with_tmp})"
        );

        if with_tmp {
            let tail_agents = last_line_of(&format!(r#"(param "WRITE_DENY_{agents_idx}")"#));
            let tail_except =
                last_line_of(r#"(allow file-write* (literal (param "WRITE_EXCEPT_0")))"#);
            let tail_toshi = last_line_of(&format!(r#"(param "WRITE_DENY_{toshi_idx}")"#));
            assert!(
                tail_agents < tail_except && tail_except < tail_toshi,
                "tail preserves precedence"
            );
        }
    }

    // Globs in write_exceptions fail closed with INVALID_ARGUMENT.
    let mut bad = policy("none");
    bad.write_exceptions = vec!["**/AGENTS.md".to_string()];
    let err = render(&shipped, &bad, &host()).expect_err("glob write_exception refused");
    assert_eq!(err.kind, Refusal::InvalidArgument, "{err}");
}

#[test]
fn disjoint_cache_root_exempts_workspace_globs_but_keeps_hooks_credentials_and_overlapping_cache_denied()
 {
    let shipped = crate::macos::denies::template().expect("shipped template");
    let cache = format!("{HOME}/.cache/toshi-sandbox/0123456789abcdef");
    let mut p = policy("none");
    p.cache_root = cache.clone();
    p.writable_roots.push(cache.clone());
    p.write_denies.push(format!("{cache}/locked/**"));
    let rendered = render(&shipped, &p, &host()).expect("renders with disjoint cache_root");
    let writes = family(&rendered, "WRITE_DENY");
    let line_for = |needle: &str| {
        let idx = writes
            .iter()
            .position(|v| v.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle} in {writes:?}"));
        let token = format!(r#"(param "WRITE_DENY_{idx}")"#);
        rendered
            .profile
            .lines()
            .find(|line| line.contains(&token) && !line.trim_start().starts_with(';'))
            .unwrap_or_else(|| panic!("no live line for {token}"))
            .to_string()
    };

    for workspace_glob in ["\\.vscode", "AGENTS\\.md"] {
        let line = line_for(workspace_glob);
        assert!(
            line.contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
            "{workspace_glob} should not block disjoint CACHE_ROOT: {line}"
        );
    }
    let hooks_line = line_for("/hooks");
    assert!(
        !hooks_line.contains("CACHE_ROOT"),
        "git hooks must stay denied inside CACHE_ROOT: {hooks_line}"
    );
    let locked_line = line_for(&format!("{cache}/locked"));
    assert!(
        !locked_line.contains("CACHE_ROOT"),
        "explicit absolute deny under CACHE_ROOT must stay denied: {locked_line}"
    );

    // Overlapping cache_root fails closed: no CACHE_ROOT carve-out is emitted.
    let mut overlapping = policy("none");
    overlapping.cache_root = format!("{BACKEND}/cache");
    overlapping
        .writable_roots
        .push(overlapping.cache_root.clone());
    let rendered_overlap =
        render(&shipped, &overlapping, &host()).expect("overlapping cache renders");
    assert!(
        !rendered_overlap
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "overlapping cache_root must fail closed"
    );

    // Case-insensitive APFS alias of backend_root fails closed.
    let mut case_host = host();
    case_host.backend_root = format!("{HOME}/Work");
    case_host.git_dir = format!("{HOME}/Work/.git");
    case_host.git_common_dir = format!("{HOME}/Work/.git");
    case_host.hooks_dir = format!("{HOME}/Work/.git/hooks");
    let mut case_alias = policy("none");
    case_alias.writable_roots = vec![format!("{HOME}/Work"), format!("{HOME}/work")];
    case_alias.cache_root = format!("{HOME}/work");
    let rendered_case = render(&shipped, &case_alias, &case_host).expect("case alias renders");
    assert!(
        !rendered_case
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "APFS case-variant alias of backend_root must fail closed"
    );

    // /private/var alias of TMPDIR fails closed.
    let mut priv_alias = policy("none");
    priv_alias
        .env
        .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
    priv_alias.cache_root = "/private/var/folders/ab/cd/T/s1".to_string();
    priv_alias
        .writable_roots
        .push(priv_alias.cache_root.clone());
    let rendered_priv = render(&shipped, &priv_alias, &host()).expect("private alias renders");
    assert!(
        !rendered_priv
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "/private/var alias of TMPDIR must fail closed"
    );

    // /System/Volumes/Data firmlink alias (including mixed-case firmlink + case-variant subtree) fails closed.
    let mut firmlink = policy("none");
    firmlink.cache_root = format!("/System/Volumes/Data{BACKEND}");
    firmlink.writable_roots.push(firmlink.cache_root.clone());
    let rendered_firm = render(&shipped, &firmlink, &host()).expect("firmlink alias renders");
    assert!(
        !rendered_firm
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "/System/Volumes/Data firmlink alias of backend_root must fail closed"
    );
    let mut mixed_firm = policy("none");
    mixed_firm.writable_roots = vec![
        format!("{HOME}/Work"),
        format!("/System/Volumes/data{HOME}/work/sub"),
    ];
    mixed_firm.cache_root = format!("/System/Volumes/data{HOME}/work/sub");
    let rendered_mixed_firm =
        render(&shipped, &mixed_firm, &case_host).expect("mixed firmlink renders");
    assert!(
        !rendered_mixed_firm
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "mixed-case firmlink + case-variant subtree of backend_root must fail closed"
    );
    let mut mixed_priv = policy("none");
    mixed_priv
        .env
        .insert("TMPDIR".to_string(), "/var/folders/ab/cd/T/s1".to_string());
    mixed_priv.cache_root = "/PRIVATE/VAR/folders/ab/cd/T/s1".to_string();
    mixed_priv
        .writable_roots
        .push(mixed_priv.cache_root.clone());
    let rendered_mixed_priv =
        render(&shipped, &mixed_priv, &host()).expect("mixed /PRIVATE alias renders");
    assert!(
        !rendered_mixed_priv
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "mixed-case /PRIVATE/VAR alias of TMPDIR must fail closed"
    );

    // Unicode NFC/NFD APFS alias of backend_root fails closed.
    let mut uni_host = host();
    uni_host.backend_root = format!("{HOME}/caf\u{00e9}");
    uni_host.git_dir = format!("{HOME}/caf\u{00e9}/.git");
    uni_host.git_common_dir = format!("{HOME}/caf\u{00e9}/.git");
    uni_host.hooks_dir = format!("{HOME}/caf\u{00e9}/.git/hooks");
    let mut uni = policy("none");
    uni.writable_roots = vec![
        format!("{HOME}/caf\u{00e9}"),
        format!("{HOME}/cafe\u{0301}"),
    ];
    uni.cache_root = format!("{HOME}/cafe\u{0301}");
    let rendered_uni = render(&shipped, &uni, &uni_host).expect("unicode alias renders");
    assert!(
        !rendered_uni
            .profile
            .contains(r#"(require-not (subpath (param "CACHE_ROOT")))"#),
        "APFS NFC/NFD alias of backend_root must fail closed"
    );
}
