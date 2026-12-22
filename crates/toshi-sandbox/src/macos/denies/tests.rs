//! The shipped template with its deny lists, rendered in one pass.

use std::collections::{BTreeSet, HashMap};

use crate::SandboxPolicy;

use super::{parse, template};
use crate::macos::{HostPaths, Rendered, render};

const HOME: &str = "/h/ada";
const BACKEND: &str = "/h/ada/src/app";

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

fn policy(mode: &str) -> SandboxPolicy {
    let env: HashMap<String, String> = [("HOME", HOME), ("HTTP_PROXY", "http://127.0.0.1:7890")]
        .into_iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    SandboxPolicy {
        policy_id: "pol-1".to_string(),
        network_mode: mode.to_string(),
        writable_roots: vec![BACKEND.to_string()],
        env: env.into_iter().collect(),
        ..Default::default()
    }
}

fn family(rendered: &Rendered, family: &str) -> Vec<String> {
    let value = |n: usize| {
        rendered
            .params
            .iter()
            .find(|(name, _)| *name == format!("{family}_{n}"))
            .map(|(_, v)| v.clone())
    };
    (0..).map_while(value).collect()
}

fn shipped(policy: &SandboxPolicy) -> Rendered {
    render(
        &template().expect("the shipped lists parse"),
        policy,
        &host(),
    )
    .expect("the policy renders")
}

#[test]
fn the_shipped_lists_render_in_every_mode_with_one_clause_per_pattern() {
    for mode in ["none", "proxied", "full"] {
        let rendered = shipped(&policy(mode));
        for name in ["READ_DENY", "WRITE_DENY", "READ_EXCEPT", "CRED_PIN"] {
            let values = family(&rendered, name);
            assert!(!values.is_empty(), "{mode}: {name}");
            let unique: BTreeSet<&String> = values.iter().collect();
            assert_eq!(
                unique.len(),
                values.len(),
                "{mode}: {name} holds a rule twice"
            );
        }
        assert!(
            family(&rendered, "READ_DENY").contains(&format!("{HOME}/.ssh")),
            "{mode}"
        );
        assert!(
            family(&rendered, "WRITE_DENY").contains(&format!("{BACKEND}/.git/hooks")),
            "{mode}"
        );
        let live = rendered
            .profile
            .lines()
            .filter(|line| !line.starts_with(';'));
        assert!(live.clone().all(|line| !line.contains("<n>")), "{mode}");
        assert!(
            live.clone()
                .all(|line| !line.contains("(string-append (param \"HOME\")")),
            "{mode}"
        );
    }
}

#[test]
fn a_glob_write_deny_renders_as_a_regex_rule_not_an_error() {
    let mut p = policy("none");
    p.write_denies = vec![
        "**/*.pem".to_string(),
        "/h/ada/src/app/secrets/**/*.key".to_string(),
    ];
    let rendered = shipped(&p);
    let writes = family(&rendered, "WRITE_DENY");
    for regex in [
        r"^(.*/)?[^/]*\.pem$",
        r"^/h/ada/src/app/secrets/(.*/)?[^/]*\.key$",
    ] {
        assert_eq!(writes.iter().filter(|w| *w == regex).count(), 1, "{regex}");
    }
    assert!(
        rendered
            .profile
            .contains(r#"(deny file-write* (regex (param "WRITE_DENY_"#)
    );
}

#[test]
fn a_session_deny_the_lists_hold_renders_once() {
    let mut p = policy("none");
    p.read_denies = vec!["~/.ssh/**".to_string(), "**/.env".to_string()];
    p.write_denies = vec!["**/.git/hooks/**".to_string()];
    let once = shipped(&p);
    let alone = shipped(&policy("none"));
    for name in ["READ_DENY", "WRITE_DENY"] {
        let sorted = |r: &Rendered| family(r, name).into_iter().collect::<BTreeSet<String>>();
        assert_eq!(
            family(&once, name).len(),
            family(&alone, name).len(),
            "{name}: a rule twice"
        );
        assert_eq!(sorted(&once), sorted(&alone), "{name}");
    }
}

#[test]
fn lists_that_name_no_data_dir_or_a_missing_group_are_refused() {
    assert!(parse("not json").is_err());
    assert!(parse(r#"{"path_groups": {"toshi_data": []}}"#).is_err());
    assert!(
        parse(r#"{"path_groups": {"toshi_data": ["~/x/**"]}, "credential_paths": ["@gone"], "protected_paths": []}"#)
            .is_err()
    );
}

#[test]
fn lists_with_no_rule_need_no_data_dir_and_lists_with_one_still_do() {
    use crate::PolicyRules;
    use crate::macos::template::Denies;

    assert_eq!(
        super::from_shared(&PolicyRules::empty()),
        Ok(Denies::default())
    );
    let lists = |groups: &str, credentials: &str| {
        format!(
            r#"{{"version": 1, "path_groups": {groups}, "credential_paths": {credentials}, "credential_path_exceptions": [], "strict_read_exceptions": [], "protected_paths": []}}"#
        )
    };
    assert_eq!(parse(&lists("{}", "[]")), Ok(Denies::default()));
    for groups in ["{}", r#"{"toshi_data": []}"#] {
        assert_eq!(
            parse(&lists(groups, r#"["~/.ssh/**"]"#)),
            Err("path_groups.toshi_data is empty".to_string()),
            "{groups}"
        );
    }
    let named = lists(r#"{"toshi_data": ["~/x/**"]}"#, r#"["~/.ssh/**"]"#);
    assert_eq!(parse(&named).map(|denies| denies.reads.len()), Ok(1));
}

#[test]
fn a_shipped_list_whose_referenced_group_is_empty_is_refused() {
    let mut document: serde_json::Value =
        serde_json::from_str(crate::DEFAULT_DENY_LISTS).expect("the shipped lists are JSON");
    document["path_groups"]["shell_rc"] = serde_json::json!([]);
    let mutated = serde_json::to_string(&document).expect("serialize");
    assert!(mutated.contains("\"@shell_rc\""), "the references stay");
    assert!(parse(&mutated).is_err());
}

fn live_lines(r: &Rendered) -> Vec<&str> {
    r.profile
        .lines()
        .filter(|line| !line.starts_with(';'))
        .collect()
}

fn write_denies_match(r: &Rendered, paths: &[&str]) -> Vec<bool> {
    let values = family(r, "WRITE_DENY");
    let lines = live_lines(r);
    let mut subpaths = Vec::new();
    let mut regexes = Vec::new();
    for (i, val) in values.iter().enumerate() {
        let param = format!(r#"(param "WRITE_DENY_{i}")"#);
        if lines
            .iter()
            .any(|l| l.contains(&param) && l.contains("(subpath "))
        {
            subpaths.push(val.as_str());
        } else if lines
            .iter()
            .any(|l| l.contains(&param) && l.contains("(regex "))
        {
            regexes.push(val.as_str());
        }
    }
    #[cfg(unix)]
    let regex_hits: Vec<Vec<bool>> = {
        let mut cmd = std::process::Command::new("awk");
        cmd.env("LC_ALL", "C").env("NRE", regexes.len().to_string());
        for (i, re) in regexes.iter().enumerate() {
            cmd.env(format!("RE_{i}"), re);
        }
        let out = cmd
            .arg(
                r#"BEGIN {
                n = ENVIRON["NRE"] + 0
                for (j = 1; j < ARGC; j++) {
                    hit = 0
                    for (i = 0; i < n; i++) {
                        if (ARGV[j] ~ ENVIRON["RE_" i]) { hit = 1; break }
                    }
                    print hit
                }
                exit
            }"#,
            )
            .args(paths)
            .output()
            .expect("POSIX awk");
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| vec![l == "1"])
            .collect()
    };
    paths
        .iter()
        .enumerate()
        .map(|(idx, &path)| {
            let sub = subpaths
                .iter()
                .any(|dir| path == *dir || path.starts_with(&format!("{dir}/")));
            #[cfg(unix)]
            let reg = regex_hits[idx][0];
            #[cfg(not(unix))]
            let reg = false;
            sub || reg
        })
        .collect()
}

fn render_git_case(
    roots: &[&str],
    backend: &str,
    git_dir: &str,
    git_common_dir: &str,
    hooks_dir: &str,
) -> Rendered {
    let mut p = policy("none");
    p.writable_roots = roots.iter().map(|s| (*s).to_string()).collect();
    // Mirror what toshi.policy-engine passes in `policy.write_denies`, including bare `**/.git`, resolved
    // `git_dir`, and `git_common_dir` alongside surgical subpaths.
    p.write_denies = vec![
        "**/.git".to_string(),
        git_dir.to_string(),
        git_common_dir.to_string(),
        "**/.git/hooks/**".to_string(),
        format!("{git_dir}/hooks/**"),
        format!("{git_common_dir}/hooks/**"),
        format!("{hooks_dir}/**"),
        "**/.git/config".to_string(),
        format!("{git_dir}/config"),
        format!("{git_common_dir}/config"),
        "**/.git/**/info/**".to_string(),
        format!("{git_dir}/info/**"),
        format!("{git_common_dir}/info/**"),
    ];
    let h = HostPaths {
        backend_root: backend.to_string(),
        git_dir: git_dir.to_string(),
        git_common_dir: git_common_dir.to_string(),
        hooks_dir: hooks_dir.to_string(),
        agent_home: format!("{HOME}/Library/Application Support/toshi-agent"),
        ssh_agent_sock: None,
        session_tty: None,
    };
    render(&template().expect("shipped template"), &p, &h).expect("renders")
}

#[test]
fn surgical_git_allows_normal_git_state_and_denies_metadata_across_repo_layouts() {
    let main_repo = BACKEND.to_string();
    let wt_repo = format!("{HOME}/src/wt");
    let custom_repo = format!("{HOME}/src/custom-wt");
    let main_common = format!("{main_repo}/.git");
    let wt_git_dir = format!("{main_common}/worktrees/wt1");
    let custom_bare = format!("{HOME}/src/bare.git");

    let cases = [
        (
            "standard",
            render_git_case(
                &[main_repo.as_str()],
                &main_repo,
                &main_common,
                &main_common,
                &format!("{main_common}/hooks"),
            ),
            main_repo.as_str(),
            main_common.as_str(),
            main_common.as_str(),
            format!("{main_common}/hooks"),
        ),
        (
            "linked_worktree",
            render_git_case(
                &[wt_repo.as_str(), main_repo.as_str()],
                &wt_repo,
                &wt_git_dir,
                &main_common,
                &format!("{main_repo}/.husky"),
            ),
            wt_repo.as_str(),
            wt_git_dir.as_str(),
            main_common.as_str(),
            format!("{main_repo}/.husky"),
        ),
        (
            "custom_non_dot_git_dir",
            render_git_case(
                &[custom_repo.as_str(), custom_bare.as_str()],
                &custom_repo,
                &custom_bare,
                &custom_bare,
                &format!("{custom_bare}/hooks"),
            ),
            custom_repo.as_str(),
            custom_bare.as_str(),
            custom_bare.as_str(),
            format!("{custom_bare}/hooks"),
        ),
    ];

    for (name, r, repo, git_dir, common_dir, hooks_dir) in cases {
        let mut allowed_paths = vec![
            format!("{git_dir}/index"),
            format!("{git_dir}/index.lock"),
            format!("{git_dir}/COMMIT_EDITMSG"),
            format!("{git_dir}/logs/refs/heads/main"),
            format!("{common_dir}/objects/ab/1234"),
            format!("{common_dir}/refs/heads/main"),
        ];
        if git_dir.contains("/.git") {
            allowed_paths.push(format!("{git_dir}/logs/HEAD"));
        }
        let denied_paths = [
            format!("{repo}/.git/hooks/pre-commit"),
            format!("{repo}/.git/config"),
            format!("{repo}/.git/config.worktree"),
            format!("{repo}/.git/info/attributes"),
            format!("{repo}/.git/info/exclude"),
            format!("{git_dir}/config"),
            format!("{git_dir}/config.worktree"),
            format!("{git_dir}/hooks/pre-commit"),
            format!("{git_dir}/info/attributes"),
            format!("{git_dir}/commondir"),
            format!("{git_dir}/gitdir"),
            format!("{common_dir}/hooks/pre-push"),
            format!("{common_dir}/config"),
            format!("{common_dir}/info/attributes"),
            format!("{hooks_dir}/pre-commit"),
            format!("{repo}/.gitmodules"),
        ];
        // Verify writable coverage for both `git_dir` and `common_dir` under BACKEND / WRITE_SCOPE.
        let mut writable: Vec<String> = vec![repo.to_string()];
        writable.extend(family(&r, "WRITE_SCOPE"));
        for p in &allowed_paths {
            assert!(
                writable
                    .iter()
                    .any(|root| p.starts_with(&format!("{root}/"))),
                "{name}: {p} must be under a writable root {writable:?}"
            );
            assert!(
                !p.ends_with("/.git")
                    && (!p.ends_with("/HEAD")
                        || p.contains("/.git/logs/")
                        || p.contains("/.git/refs/")
                        || p.contains("/.git/worktrees/")
                        || p.contains("/.git/modules/")),
                "{name}: test path {p} should not trip fixed .git/HEAD locks"
            );
        }
        let mut all: Vec<&str> = allowed_paths.iter().map(String::as_str).collect();
        all.extend(denied_paths.iter().map(String::as_str));
        let hits = write_denies_match(&r, &all);
        for (i, p) in allowed_paths.iter().enumerate() {
            assert!(
                !hits[i],
                "{name}: normal git file must stay writable, blocked by WRITE_DENY: {p}"
            );
        }
        for (i, p) in denied_paths.iter().enumerate() {
            assert!(
                hits[allowed_paths.len() + i],
                "{name}: surgical git file must stay denied in WRITE_DENY: {p}"
            );
        }

        // Fixed template protections: `.git` exact match (locks regular-file `gitdir:` pointers and `.git`
        // creation/unlink/rename) after BACKEND allow and before TMPDIR_GIT_FILE/CACHE_GIT_FILE/TMPDIR_GIT_DIR,
        // plus `file-write-unlink` pins on GIT_DIR and GIT_COMMON_DIR and RENAME_GUARD entries.
        let lines = live_lines(&r);
        let backend_pos = lines
            .iter()
            .position(|l| l.contains(r#"(allow file-write* (subpath (param "BACKEND")))"#))
            .unwrap();
        let git_lock_pos = lines
            .iter()
            .position(|l| l.contains(r##"(deny file-write* (regex #"/\.git$")"##))
            .unwrap();
        assert!(
            git_lock_pos > backend_pos,
            "{name}: .git regex lock must follow BACKEND allow"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains(r#"(deny file-write-unlink (literal (param "GIT_DIR"))"#)),
            "{name}"
        );
        assert!(
            lines.iter().any(
                |l| l.contains(r#"(deny file-write-unlink (literal (param "GIT_COMMON_DIR"))"#)
            ),
            "{name}"
        );

        let guards = family(&r, "RENAME_GUARD");
        if git_dir.starts_with(&format!("{repo}/")) {
            assert!(guards.contains(&git_dir.to_string()), "{name}: {guards:?}");
        }

        // Reading `.git/config`, `.git/config.worktree`, and `GIT_DIR/config` must stay allowed.
        for cfg in [
            format!("{repo}/.git/config"),
            format!("{repo}/.git/config.worktree"),
            format!("{git_dir}/config"),
        ] {
            assert!(!family(&r, "READ_DENY").contains(&cfg), "{name}: {cfg}");
        }
    }
}

#[test]
fn explicit_standalone_git_dir_write_deny_without_blanket_dot_git_is_preserved() {
    let mut p = policy("none");
    p.write_denies = vec![format!("{BACKEND}/.git")];
    let r = render(&template().expect("shipped template"), &p, &host()).expect("renders");
    assert!(family(&r, "WRITE_DENY").contains(&format!("{BACKEND}/.git")));
}

#[test]
fn dot_git_lock_precedes_disposable_tmpdir_and_uv_cache_allows() {
    let mut p = policy("none");
    p.env
        .insert("TMPDIR".to_string(), "/tmp/session-tmp".to_string());
    p.cache_root = format!("{HOME}/.cache/toshi-sandbox/0123456789abcdef");
    p.writable_roots.push(p.cache_root.clone());
    let r = render(&template().expect("shipped template"), &p, &host()).expect("renders");
    let lines = live_lines(&r);
    let pos = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("missing {needle}"))
    };
    let git_lock = pos(r##"(deny file-write* (regex #"/\.git$")"##);
    let tmp_file = pos(r#"(allow file-write* (require-all (regex (param "TMPDIR_REGEX"))"#);
    let cache_file = pos(r#"(allow file-write* (require-all (subpath (param "CACHE_ROOT"))"#);
    let tmp_dir = pos(r#"(allow file-write* (require-all (regex (param "TMPDIR_GIT_REGEX"))"#);
    assert!(git_lock < tmp_file && tmp_file < cache_file && cache_file < tmp_dir);
}
