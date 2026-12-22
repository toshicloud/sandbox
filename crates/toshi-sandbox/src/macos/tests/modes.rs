//! `PolicyMode`, the operator's own denies and `session_tmp_parent`, on the shipped template. Most cases ask what a
//! profile lets a command do to a path, through [`allows`], rather than which lines it holds.

use super::*;
use crate::macos::render_with_policy;
use crate::{PolicyMode, PolicyRules, PrepareInput};

// ── What a profile decides ──────────────────────────────────────────────────

/// One SBPL expression. A string and a `#"…"` regex are both `Text`.
#[derive(Clone, Debug)]
enum Sx {
    Atom(String),
    Text(String),
    List(Vec<Sx>),
}

/// The expression `text` starts with and what follows it; `None` when it doesn't end on this line.
fn parse_sx(text: &str) -> Option<(Sx, &str)> {
    let text = text.trim_start();
    if let Some(mut rest) = text.strip_prefix('(') {
        let mut items = Vec::new();
        loop {
            rest = rest.trim_start();
            if let Some(after) = rest.strip_prefix(')') {
                return Some((Sx::List(items), after));
            }
            let (item, after) = parse_sx(rest)?;
            items.push(item);
            rest = after;
        }
    }
    if let Some(rest) = text.strip_prefix("#\"").or_else(|| text.strip_prefix('"')) {
        let (value, after) = rest.split_once('"')?;
        return Some((Sx::Text(value.to_string()), after));
    }
    let end = text
        .find(|c: char| c.is_whitespace() || c == '(' || c == ')')
        .unwrap_or(text.len());
    (end > 0).then(|| (Sx::Atom(text[..end].to_string()), &text[end..]))
}

fn head(sx: &Sx) -> (&str, &[Sx]) {
    match sx {
        Sx::List(items) => match items.split_first() {
            Some((Sx::Atom(name), rest)) => (name, rest),
            _ => ("", &[]),
        },
        _ => ("", &[]),
    }
}

/// The text a filter's argument stands for: itself, or the parameter it names.
fn text(r: &Rendered, sx: &Sx) -> String {
    match (sx, head(sx)) {
        (Sx::Text(value), _) => value.clone(),
        (_, ("param", [Sx::Text(name)])) => param(r, name).expect("a set parameter").to_string(),
        other => panic!("an argument this test doesn't read: {other:?}"),
    }
}

/// One piece of the extended regexes the profile uses, each with its quantifier: `?`, `*` or none, a space.
#[derive(Debug)]
enum Re {
    Char(char),
    Any,
    /// `[^/]`
    Name,
    /// `[0-9]`
    Digit,
    Start,
    End,
    Group(Vec<Vec<(Re, char)>>),
}

/// The alternatives `text` starts with, up to the `)` that closes them or the end.
fn parse_re(text: &mut &str) -> Vec<Vec<(Re, char)>> {
    let mut alternatives = vec![Vec::new()];
    while let Some(c) = text.chars().next().filter(|c| *c != ')') {
        let mut width = c.len_utf8();
        let atom = match c {
            '|' => {
                *text = &text[1..];
                alternatives.push(Vec::new());
                continue;
            }
            '^' => Re::Start,
            '$' => Re::End,
            '.' => Re::Any,
            '\\' => {
                let escaped = text[1..].chars().next().expect("an escaped character");
                width += escaped.len_utf8();
                Re::Char(escaped)
            }
            '[' => {
                width = text.find(']').expect("a closed class") + 1;
                match &text[..width] {
                    "[^/]" => Re::Name,
                    "[0-9]" => Re::Digit,
                    other => panic!("a class this test doesn't read: {other}"),
                }
            }
            '(' => {
                *text = &text[1..];
                let group = parse_re(text);
                Re::Group(group)
            }
            c => Re::Char(c),
        };
        *text = &text[width..];
        let quantifier = text.chars().next().filter(|c| "?*+".contains(*c));
        *text = &text[quantifier.map_or(0, char::len_utf8)..];
        let last = alternatives.last_mut().expect("one alternative");
        last.push((atom, quantifier.unwrap_or(' ')));
    }
    alternatives
}

/// Whether `sequence` matches `text` from `at` and `then` holds where it ends.
fn re_from(
    sequence: &[(Re, char)],
    text: &[char],
    at: usize,
    then: &dyn Fn(usize) -> bool,
) -> bool {
    let Some(((atom, quantifier), rest)) = sequence.split_first() else {
        return then(at);
    };
    let after = |at: usize| re_from(rest, text, at, then);
    let once = |at: usize, then: &dyn Fn(usize) -> bool| {
        let one =
            |takes: &dyn Fn(char) -> bool| text.get(at).is_some_and(|c| takes(*c)) && then(at + 1);
        match atom {
            Re::Char(expected) => one(&|c| c == *expected),
            Re::Any => one(&|_| true),
            Re::Name => one(&|c| c != '/'),
            Re::Digit => one(&|c| c.is_ascii_digit()),
            Re::Start => at == 0 && then(at),
            Re::End => at == text.len() && then(at),
            Re::Group(any) => any.iter().any(|alt| re_from(alt, text, at, then)),
        }
    };
    match (quantifier, atom) {
        (' ', _) => once(at, &after),
        ('?', _) => once(at, &after) || after(at),
        ('*' | '+', Re::Char(_) | Re::Any | Re::Name | Re::Digit) => {
            let least = at + usize::from(*quantifier == '+');
            let mut end = at;
            loop {
                if end >= least && after(end) {
                    return true;
                }
                if !once(end, &|_| true) {
                    return false;
                }
                end += 1;
            }
        }
        other => panic!("a repeat this test doesn't read: {other:?}"),
    }
}

/// Whether `regex` matches somewhere in `path`. In this process, since a test that starts a program per rule keeps
/// other tests' descriptors open in each fork.
fn regex_matches(regex: &str, path: &str) -> bool {
    let mut rest = regex;
    let alternatives = parse_re(&mut rest);
    assert!(rest.is_empty(), "{regex}: unread {rest}");
    let text: Vec<char> = path.chars().collect();
    (0..=text.len()).any(|at| {
        alternatives
            .iter()
            .any(|alternative| re_from(alternative, &text, at, &|_| true))
    })
}

/// [`regex_matches`] agrees with POSIX `awk` on every regex a full host profile holds.
#[cfg(unix)]
#[test]
fn the_regex_reader_agrees_with_awk() {
    let mut p = session_policy();
    p.operator_read_denies = owned(["**/.env*", "/work/*/k?y"]);
    p.operator_write_denies = owned(["**/.git"]);
    let r = hosted(&p);
    let mut regexes: Vec<String> = r
        .params
        .iter()
        .filter(|(_, value)| value.starts_with('^'))
        .map(|(_, value)| value.clone())
        .collect();
    for line in live(&r) {
        let fixed = line.split("#\"").skip(1);
        regexes.extend(fixed.map(|rest| rest.split('"').next().unwrap().to_string()));
    }
    let paths = [
        "/work/repo/.git",
        "/work/repo/.git/index",
        "/work/repo/.git/logs/HEAD",
        "/work/repo/bare/HEAD",
        "/work/repo/.gitmodules",
        "/work/repo/a/.env.example",
        "/work/repo/key",
        "/scratch/run/sessions/s1",
        "/scratch/run/sessions/s1/repo/.git/hooks/pre-commit",
        "/scratch/run/sessions/s1-evil/a",
        "/h/ada/.ssh/id_rsa.pub",
        "/dev/ttys003",
        "/",
    ];
    let mut awk = std::process::Command::new("awk");
    awk.env("LC_ALL", "C").env("N", regexes.len().to_string());
    for (i, regex) in regexes.iter().enumerate() {
        awk.env(format!("RE_{i}"), regex);
    }
    let out = awk
        .arg(
            r#"BEGIN { for (j = 1; j < ARGC; j++) for (i = 0; i < ENVIRON["N"] + 0; i++)
                print (ARGV[j] ~ ENVIRON["RE_" i]); exit }"#,
        )
        .args(paths)
        .output()
        .expect("POSIX awk");
    assert!(out.status.success());
    let answers = String::from_utf8(out.stdout).unwrap();
    let mut answers = answers.lines();
    for path in paths {
        for regex in &regexes {
            let expected = answers.next() == Some("1");
            assert_eq!(regex_matches(regex, path), expected, "{regex} on {path}");
        }
    }
    assert_eq!(answers.next(), None);
}

/// Whether `filter` holds for `path`, taken as a regular file.
fn holds(r: &Rendered, filter: &Sx, path: &str) -> bool {
    match head(filter) {
        ("subpath", [folder]) => {
            let folder = text(r, folder);
            path == folder || path.starts_with(&format!("{folder}/"))
        }
        ("literal", [one]) => path == text(r, one),
        ("regex", [regex]) => regex_matches(&text(r, regex), path),
        ("require-all", all) => all.iter().all(|filter| holds(r, filter, path)),
        ("require-not", [not]) => !holds(r, not, path),
        ("vnode-type", [Sx::Atom(kind)]) => kind == "REGULAR-FILE",
        other => panic!("a filter this test doesn't read: {other:?}"),
    }
}

/// What `r` answers `operation` on `path`: the last rule that names the operation itself and matches, or else the
/// last one for its `*` family, or else the default deny.
fn allows(r: &Rendered, operation: &str, path: &str) -> bool {
    let family = if operation.starts_with("file-read") {
        "file-read*"
    } else {
        "file-write*"
    };
    let rules: Vec<Sx> = live(r)
        .into_iter()
        .filter(|line| line.contains(" file-"))
        .filter_map(|line| Some(parse_sx(line)?.0))
        .collect();
    [operation, family]
        .iter()
        .find_map(|name| {
            rules.iter().rev().find_map(|rule| {
                let (verdict, parts) = head(rule);
                let named = |part: &Sx| matches!(part, Sx::Atom(atom) if atom == name);
                let filters: Vec<&Sx> = parts
                    .iter()
                    .filter(|part| matches!(part, Sx::List(_)) && head(part).0 != "with")
                    .collect();
                // Several filters in one rule are alternatives.
                let matched =
                    filters.is_empty() || filters.iter().any(|filter| holds(r, filter, path));
                (parts.iter().any(named) && matched).then_some(verdict == "allow")
            })
        })
        .unwrap_or(false)
}

fn reads(r: &Rendered, path: &str) -> bool {
    allows(r, "file-read-data", path)
}

fn writes(r: &Rendered, path: &str) -> bool {
    allows(r, "file-write-create", path)
}

fn unlinks(r: &Rendered, path: &str) -> bool {
    allows(r, "file-write-unlink", path)
}

// ── Rendering in each mode ──────────────────────────────────────────────────

const TMP_PARENT: &str = "/scratch/run/sessions";

fn shipped() -> Template {
    crate::macos::denies::template().expect("the shipped template")
}

fn bundled() -> &'static PolicyRules {
    PolicyRules::bundled().expect("the shipped lists parse")
}

fn try_in(mode: PolicyMode<'_>, policy: &SandboxPolicy) -> Result<Rendered, SandboxError> {
    let host = match mode {
        PolicyMode::Host(_) => host(),
        PolicyMode::PolicyOnly => HostPaths {
            backend_root: BACKEND.to_string(),
            ..HostPaths::default()
        },
    };
    render_with_policy(&shipped(), policy, &host, mode)
}

fn in_mode(mode: PolicyMode<'_>, policy: &SandboxPolicy) -> Rendered {
    try_in(mode, policy).unwrap_or_else(|error| panic!("{mode:?}: {error}"))
}

fn hosted(policy: &SandboxPolicy) -> Rendered {
    in_mode(PolicyMode::Host(bundled()), policy)
}

fn modes() -> [PolicyMode<'static>; 2] {
    [PolicyMode::PolicyOnly, PolicyMode::Host(bundled())]
}

#[track_caller]
fn refused_as_invalid(result: Result<Rendered, SandboxError>, field: &str, what: &str) {
    let error = result.expect_err(what);
    assert_eq!(error.kind, Refusal::InvalidArgument, "{what}: {error}");
    assert_eq!(error.field.as_deref(), Some(field), "{what}: {error}");
}

fn owned<const N: usize>(specs: [&str; N]) -> Vec<String> {
    specs.map(String::from).to_vec()
}

/// The line numbers, among the live ones, of the rules that name the parameter holding `value` in `family`.
fn rules_on(r: &Rendered, numbered: &str, value: &str) -> Vec<usize> {
    let values = family(r, numbered);
    let n = values
        .iter()
        .position(|v| *v == value)
        .unwrap_or_else(|| panic!("{value} in {values:?}"));
    let name = format!("(param \"{numbered}_{n}\")");
    lines_with(r, &name)
}

fn lines_with(r: &Rendered, needle: &str) -> Vec<usize> {
    live(r)
        .iter()
        .enumerate()
        .filter(|(_, line)| line.contains(needle))
        .map(|(i, _)| i)
        .collect()
}

fn from_argv(argv: &[String]) -> Rendered {
    let params = argv[3..].chunks(2).map(|pair| {
        let (name, value) = pair[1].split_once('=').expect("NAME=value");
        (name.to_string(), value.to_string())
    });
    Rendered {
        profile: argv[2].clone(),
        params: params.collect(),
    }
}

#[test]
fn one_seatbelt_serves_policy_only_and_host_sessions_in_turn() {
    let seatbelt = Seatbelt::new();
    let mut full: PrepareInput = serde_json::from_value(wire_request()).unwrap();
    let p = full.policy.as_mut().unwrap();
    p.writable_roots = owned([BACKEND, HOME]);
    p.env.insert("TMPDIR".into(), "/tmp/session".into());
    p.cache_root = "/cache/session".into();
    p.writable_roots.push(p.cache_root.clone());
    let bare = PrepareInput {
        policy: full.policy.clone(),
        backend_root: full.backend_root.clone(),
        ..PrepareInput::default()
    };
    let agent_home = host().agent_home;
    let host_paths = [
        format!("{HOME}/.ssh/id_ed25519"),
        format!("{BACKEND}/.env"),
        format!("{agent_home}/state.json"),
    ];
    let host_writes = [
        format!("{BACKEND}/.git/hooks/pre-commit"),
        format!("{BACKEND}/.git"),
        format!("{BACKEND}/bare/HEAD"),
        format!("{BACKEND}/AGENTS.md"),
    ];
    for _ in 0..2 {
        let only = seatbelt
            .prepare_with_policy(&bare, PolicyMode::PolicyOnly)
            .unwrap();
        let r = from_argv(&only.argv_prefix);
        for needle in [
            "TOSHI_AGENT_HOME",
            "/HEAD$",
            r"/\.git",
            "GIT_DIR",
            "GIT_COMMON_DIR",
            "WORKTREE_ROOT",
            "TMPDIR_GIT",
            "CACHE_",
            "READ_DENY",
            "WRITE_DENY",
        ] {
            assert!(lines_with(&r, needle).is_empty(), "{needle}");
        }
        for name in ["GIT_DIR", "GIT_COMMON_DIR", "HOOKS_DIR", "TOSHI_AGENT_HOME"] {
            assert_eq!(param(&r, name), None, "{name}");
        }
        for path in &host_paths {
            assert!(reads(&r, path) && writes(&r, path), "{path}");
        }
        for path in &host_writes {
            assert!(writes(&r, path) && unlinks(&r, path), "{path}");
        }
        assert!(!writes(&r, "/etc/hosts"), "the policy's own bounds hold");

        let hosted = seatbelt
            .prepare_with_policy(&full, PolicyMode::Host(bundled()))
            .unwrap();
        assert_eq!(hosted, seatbelt.prepare(&full).unwrap(), "the same lists");
        let r = from_argv(&hosted.argv_prefix);
        for path in &host_paths {
            assert!(!reads(&r, path) && !writes(&r, path), "{path}");
        }
        for path in &host_writes {
            assert!(!writes(&r, path), "{path}");
        }
    }
    let error = seatbelt
        .prepare_with_policy(&bare, PolicyMode::Host(bundled()))
        .unwrap_err();
    assert_eq!(error.kind, Refusal::Unavailable, "a host profile's paths");
}

#[test]
fn the_preset_never_picks_the_mode_and_a_conflict_or_an_unknown_one_is_refused() {
    let seatbelt = Seatbelt::new();
    let mut request: PrepareInput = serde_json::from_value(wire_request()).unwrap();
    let mut ask = |preset: &str, mode: Option<PolicyMode<'_>>| {
        request.policy.as_mut().unwrap().policy_preset = preset.to_string();
        let launch = match mode {
            Some(mode) => seatbelt.prepare_with_policy(&request, mode),
            None => seatbelt.prepare(&request),
        }?;
        Ok::<bool, SandboxError>(is_live(
            &from_argv(&launch.argv_prefix),
            &anchor::HOST_BLOCK[2]
                .replace("{{MSG_PROTECTED}}", &sbpl_text(crate::macos::MSG_PROTECTED)),
        ))
    };
    let (only, hosted) = (PolicyMode::PolicyOnly, PolicyMode::Host(bundled()));
    for (preset, mode, host_mode) in [
        ("", None, true),
        ("host", None, true),
        ("", Some(only), false),
        ("none", Some(only), false),
        ("", Some(hosted), true),
        ("host", Some(hosted), true),
    ] {
        assert_eq!(ask(preset, mode), Ok(host_mode), "{preset:?} {mode:?}");
    }
    for (preset, mode) in [
        ("host", Some(only)),
        ("none", Some(hosted)),
        ("none", None),
        ("strict", None),
        ("NONE", Some(only)),
        ("NONE", Some(hosted)),
    ] {
        let error = ask(preset, mode).expect_err(preset);
        assert_eq!(error.kind, Refusal::InvalidArgument, "{preset:?} {mode:?}");
        assert_eq!(error.field.as_deref(), Some("policy.policy_preset"));
    }
    // The free function is host mode alone too.
    let mut p = policy("none");
    for preset in ["none", "open"] {
        p.policy_preset = preset.into();
        let result = render(&shipped(), &p, &host());
        refused_as_invalid(result, "policy.policy_preset", preset);
    }
}

#[test]
fn policy_only_refuses_a_template_with_other_host_rules_than_the_shipped_ones() {
    let error = render_with_policy(
        &template(),
        &policy("none"),
        &host(),
        PolicyMode::PolicyOnly,
    )
    .expect_err("the test template hides ~/.ssh in a rule of its own");
    assert_eq!(error.kind, Refusal::Internal, "{error}");
}

#[test]
fn host_mode_takes_its_rules_from_the_call_and_not_from_the_template() {
    let mut p = policy("none");
    p.writable_roots.push(HOME.to_string());
    let r = in_mode(PolicyMode::Host(&PolicyRules::empty()), &p);
    assert!(
        reads(&r, &format!("{HOME}/.ssh/id_rsa")),
        "no list, no deny"
    );
    assert!(!reads(&r, &format!("{}/auth", host().agent_home)));
    assert!(!writes(&r, &format!("{BACKEND}/.git")));

    let mut rules = PolicyRules::empty();
    rules.credential_paths = owned(["~/.vault/**"]);
    let mode = PolicyMode::Host(&rules);
    refused_as_invalid(try_in(mode, &p), "rules", "no toshi_data");
    rules
        .path_groups
        .insert("toshi_data".into(), owned(["~/x/**"]));
    let r = in_mode(PolicyMode::Host(&rules), &p);
    assert!(!reads(&r, &format!("{HOME}/.vault/token")));
    assert!(reads(&r, &format!("{HOME}/.ssh/id_rsa")));
}

// ── The operator's own denies ───────────────────────────────────────────────

#[test]
fn an_operator_dot_git_deny_is_kept_whole_in_the_repository_the_cache_and_tmpdir() {
    let mut p = policy("none");
    p.env.insert("TMPDIR".into(), "/tmp/session".into());
    p.cache_root = "/cache/session".into();
    p.writable_roots.push(p.cache_root.clone());
    let mut h = host();
    h.git_dir = format!("{BACKEND}/meta");
    h.git_common_dir = h.git_dir.clone();
    p.write_denies = vec!["**/.git".into(), h.git_dir.clone()];
    let hosted = |p: &SandboxPolicy| {
        render_with_policy(&shipped(), p, &h, PolicyMode::Host(bundled())).unwrap()
    };
    let paths = [
        format!("{BACKEND}/.git/index"),
        format!("{BACKEND}/meta/index"),
        "/tmp/session/repo/.git/index".to_string(),
        "/tmp/session/repo/.git/config".to_string(),
        "/cache/session/.git".to_string(),
        "/tmp/session/.git".to_string(),
    ];
    let twin = hosted(&p);
    for path in &paths {
        assert!(writes(&twin, path), "the host's own `**/.git`: {path}");
    }
    for spec in ["**/.git", "**/.git/**"] {
        p.operator_write_denies = owned([spec]);
        let r = hosted(&p);
        for path in &paths {
            assert!(!writes(&r, path), "{spec}: {path}");
        }
        assert!(writes(&r, "/tmp/session/repo/src/main.rs"));
        let rules = rules_on(&r, "WRITE_DENY", &glob_regex("**/.git/**"));
        let git_dir = lines_with(&r, "(param \"TMPDIR_GIT_REGEX\")");
        assert!(rules.last() > git_dir.last(), "{rules:?} {git_dir:?}");
    }
    // The resolved folder alone, and a pattern the disposable .git allow skips for the host's lists.
    p.operator_write_denies = vec![h.git_dir.clone(), "**/.git/config".into()];
    let r = hosted(&p);
    assert!(!writes(&r, &format!("{BACKEND}/meta/index")));
    assert!(!writes(&r, "/tmp/session/repo/.git/config"));
    assert!(writes(&r, "/tmp/session/repo/.git/index"));
}

#[test]
fn an_operator_write_deny_holds_in_a_cache_the_host_lists_leave_open() {
    let mut p = policy("none");
    p.cache_root = "/cache/session".into();
    p.writable_roots.push(p.cache_root.clone());
    let path = "/cache/session/pkg/.vscode/settings.json";
    assert!(writes(&hosted(&p), path));
    p.operator_write_denies = owned(["**/.vscode/**"]);
    assert!(!writes(&hosted(&p), path));
    assert!(writes(&hosted(&p), "/cache/session/pkg/index.js"));
}

#[test]
fn an_operator_deny_on_the_data_folder_or_a_worktree_keeps_the_worktree_hidden() {
    let agent_home = host().agent_home;
    let wt = format!("{agent_home}/worktree/abc/feat");
    let file = format!("{wt}/src/main.rs");
    let mut p = policy("none");
    p.writable_roots.push(wt.clone());
    p.read_denies = vec![format!("{agent_home}/**")];
    let twin = hosted(&p);
    assert!(
        reads(&twin, &file) && writes(&twin, &file),
        "the host's own"
    );
    for spec in [
        agent_home.clone(),
        format!("{agent_home}/**"),
        agent_home.to_uppercase(),
        format!("/System/Volumes/Data{agent_home}/**"),
        format!("{agent_home}/worktree/**"),
        wt.clone(),
        "**/worktree/**".to_string(),
    ] {
        for reading in [true, false] {
            let mut p = p.clone();
            if reading {
                p.operator_read_denies = vec![spec.clone()];
            } else {
                p.operator_write_denies = vec![spec.clone()];
            }
            let r = hosted(&p);
            assert!(family(&r, "WORKTREE_ROOT").is_empty(), "{spec} {reading}");
            assert!(!reads(&r, &file) && !writes(&r, &file), "{spec} {reading}");
        }
    }
    // One inside the worktree leaves the rest of it open.
    p.operator_read_denies = vec![format!("{wt}/private/**"), "**/.env*".into()];
    p.operator_write_denies = vec![format!("{wt}/locked")];
    let r = hosted(&p);
    assert!(reads(&r, &file) && writes(&r, &file));
    assert!(!reads(&r, &format!("{wt}/private/key")));
    assert!(!reads(&r, &format!("{wt}/.env.example")));
    assert!(!writes(&r, &format!("{wt}/locked/file")));
}

/// The denies put back over an opened worktree hold in it alone: the backend keeps the exceptions its own rules make.
#[test]
fn a_worktree_s_denies_leave_the_backend_s_exceptions_open() {
    let wt = format!("{}/worktree/abc/feat", host().agent_home);
    let second = format!("{}/worktree/abc/fix", host().agent_home);
    let sibling = format!("{}/worktree/abc/other", host().agent_home);
    let mut p = policy("none");
    p.writable_roots.extend([wt.clone(), second.clone()]);
    // A cache adds rules whose filter is a `require-all` already.
    p.cache_root = "/cache/session".into();
    p.writable_roots.push(p.cache_root.clone());
    p.write_exceptions = vec![
        format!("{BACKEND}/AGENTS.md"),
        format!("{second}/AGENTS.md"),
    ];
    let r = hosted(&p);
    assert_eq!(family(&r, "WORKTREE_ROOT"), [&wt, &second]);
    for root in [BACKEND, &wt, &second] {
        let at = |name: &str| format!("{root}/{name}");
        assert!(reads(&r, &at("src/a.rs")) && writes(&r, &at("src/a.rs")));
        assert!(reads(&r, &at(".env.example")), "{root}");
        for hidden in [".env", "sub/.env.local"] {
            assert!(
                !reads(&r, &at(hidden)) && !writes(&r, &at(hidden)),
                "{root}"
            );
        }
        for kept in [
            ".git",
            ".git/hooks/pre-commit",
            ".vscode/a.json",
            "sub/AGENTS.md",
        ] {
            assert!(!writes(&r, &at(kept)), "{root}/{kept}");
        }
        assert_eq!(writes(&r, &at("AGENTS.md")), root != wt, "{root}");
    }
    assert!(writes(&r, "/cache/session/pkg/.vscode/a.json"));
    for file in ["a.rs", ".env.example", "AGENTS.md"] {
        let path = format!("{sibling}/{file}");
        assert!(!reads(&r, &path) && !writes(&r, &path), "{path}");
    }

    // Every rule after the worktrees' own allows names a worktree or was in the template.
    let first = lines_with(
        &r,
        "(allow file-write* (subpath (param \"WORKTREE_ROOT_0\")))",
    )[0];
    let head = lines_with(&r, "#\"/HEAD$\"")[0];
    for line in &live(&r)[first..head] {
        let except = line.starts_with("(allow file-write* (literal (param \"WRITE_EXCEPT_");
        assert!(line.contains("WORKTREE_ROOT_") || except, "{line}");
        let (_, rest) = parse_sx(line).expect("balanced");
        assert_eq!(rest, "", "{line}");
        assert_eq!(line.matches("(require-all").count().max(1), 1, "{line}");
        let message = line.contains("(with message \"toshi-agent sandbox: ");
        assert_eq!(message, line.starts_with("(deny"), "{line}");
    }

    // An operator's deny wins in both.
    p.operator_read_denies = owned(["**/.env*"]);
    p.operator_write_denies = owned(["**/AGENTS.md", "**/generated"]);
    let r = hosted(&p);
    for root in [BACKEND, &wt, &second] {
        let at = |name: &str| format!("{root}/{name}");
        assert!(!reads(&r, &at(".env.example")), "{root}");
        assert!(!writes(&r, &at("AGENTS.md")), "{root}");
        assert!(!writes(&r, &at("generated/a.rs")), "{root}");
        assert!(reads(&r, &at("src/a.rs")) && writes(&r, &at("src/a.rs")));
    }
}

#[test]
fn an_operator_deny_on_an_instruction_file_overrides_a_write_exception() {
    let agents = format!("{BACKEND}/AGENTS.md");
    let mut p = policy("none");
    p.write_exceptions = vec![agents.clone()];
    p.env.insert("TMPDIR".into(), "/tmp/session".into());
    let twin = hosted(&p);
    assert!(writes(&twin, &agents) && !writes(&twin, &format!("{BACKEND}/sub/AGENTS.md")));
    for spec in ["**/AGENTS.md", "**/agents.md", &agents] {
        for reading in [true, false] {
            let mut p = p.clone();
            if reading {
                p.operator_read_denies = owned([spec]);
            } else {
                p.operator_write_denies = owned([spec]);
            }
            let r = hosted(&p);
            assert!(family(&r, "WRITE_EXCEPT").is_empty(), "{spec} {reading}");
            assert!(!writes(&r, &agents), "{spec} {reading}");
        }
    }
    // With another file's exception live, the operator's rule still comes after it.
    p.write_exceptions.push(format!("{BACKEND}/sub/AGENT.md"));
    p.operator_write_denies = owned(["**/AGENTS.md"]);
    let r = hosted(&p);
    assert_eq!(
        family(&r, "WRITE_EXCEPT"),
        [format!("{BACKEND}/sub/AGENT.md")]
    );
    let first = |lines: Vec<usize>| lines[0];
    let deny = first(rules_on(&r, "WRITE_DENY", &glob_regex("**/AGENTS.md/**")));
    assert!(first(lines_with(&r, "WRITE_EXCEPT_0")) < deny);
}

#[test]
fn no_read_exception_reopens_or_unpins_an_operator_read_deny() {
    let example = format!("{BACKEND}/.env.example");
    let mut p = policy("none");
    p.read_denies = owned(["**/.env*"]);
    p.operator_read_denies = owned(["**/*.pem"]);
    let twin = hosted(&p);
    assert!(reads(&twin, &example) && writes(&twin, &example) && unlinks(&twin, &example));
    assert!(!reads(&twin, &format!("{BACKEND}/.env.local")));
    assert!(!reads(&twin, &format!("{BACKEND}/key.pem")));
    for spec in ["**/.env*", &example] {
        p.operator_read_denies = owned([spec]);
        let r = hosted(&p);
        assert!(!reads(&r, &example), "{spec}");
        assert!(!writes(&r, &example), "{spec}");
        assert!(!unlinks(&r, &example), "{spec}");
    }
    // The policy's own exceptions don't reopen one either, in both modes.
    p.read_exceptions = vec![example.clone()];
    for mode in modes() {
        let r = in_mode(mode, &p);
        assert!(!reads(&r, &example) && !unlinks(&r, &example), "{mode:?}");
        let excepts = lines_with(&r, "(allow file-read* (regex (param \"READ_EXCEPT_");
        let deny = lines_with(&r, "(deny file-read* (subpath (param \"READ_DENY_");
        assert!(excepts.last() < deny.last(), "{mode:?}");
    }
}

#[test]
fn an_operator_deny_needs_no_copy_in_the_policy_lists_and_covers_what_a_matched_folder_holds() {
    let mut p = policy("none");
    p.operator_read_denies = owned(["**/secrets", "/work/repo/keys"]);
    p.operator_write_denies = owned(["**/dist", "/work/repo/vendor"]);
    for mode in modes() {
        let r = in_mode(mode, &p);
        for path in ["secrets", "a/secrets/token", "keys", "keys/a"] {
            let path = format!("{BACKEND}/{path}");
            assert!(!reads(&r, &path) && !writes(&r, &path), "{mode:?} {path}");
            assert!(!unlinks(&r, &path), "{mode:?} {path}");
        }
        for path in ["dist/a.js", "a/dist", "vendor/lib.rs"] {
            let path = format!("{BACKEND}/{path}");
            assert!(reads(&r, &path) && !writes(&r, &path), "{mode:?} {path}");
        }
        assert!(writes(&r, &format!("{BACKEND}/secretsauce")), "{mode:?}");
    }
    for (field, reading) in [
        ("policy.operator_read_denies", true),
        ("policy.operator_write_denies", false),
    ] {
        let mut p = policy("none");
        let list = if reading {
            &mut p.operator_read_denies
        } else {
            &mut p.operator_write_denies
        };
        list.push("relative/path".into());
        for mode in modes() {
            refused_as_invalid(try_in(mode, &p), field, "a relative spec");
        }
    }
}

#[test]
fn every_denied_read_is_pinned_in_both_modes() {
    let mut p = policy("none");
    p.read_denies = vec![format!("{BACKEND}/data/**"), "**/*.key".into()];
    p.operator_read_denies = owned(["**/*.pem"]);
    for mode in modes() {
        let r = in_mode(mode, &p);
        let pins = family(&r, "CRED_PIN");
        for pin in [
            format!("^{BACKEND}/data(/|$)"),
            glob_regex("**/*.key"),
            glob_regex("**/*.pem/**"),
        ] {
            assert!(pins.contains(&pin.as_str()), "{mode:?}: {pin} in {pins:?}");
        }
        for path in ["data", "data/a", "a.key", "a.pem"] {
            assert!(
                !unlinks(&r, &format!("{BACKEND}/{path}")),
                "{mode:?} {path}"
            );
        }
        assert!(unlinks(&r, &format!("{BACKEND}/a.txt")), "{mode:?}");
    }
}

#[test]
fn a_policy_only_profile_guards_its_own_denies_and_home_only_under_strict_reads() {
    let mut p = policy("none");
    p.writable_roots.push("/h".into());
    p.read_denies = vec![format!("{BACKEND}/a/b/*.env")];
    p.write_denies = vec![format!("{BACKEND}/c/**")];
    p.operator_read_denies = vec![format!("{BACKEND}/d/e")];
    p.operator_write_denies = vec![format!("{BACKEND}/f/*/g")];
    // Host paths a caller fills in anyway are read by no rule.
    let guards = |p: &SandboxPolicy, mode| {
        let r = render_with_policy(&shipped(), p, &host(), mode).unwrap();
        let guards = family(&r, "RENAME_GUARD");
        guards.into_iter().map(str::to_string).collect::<Vec<_>>()
    };
    let own = ["/a", "/a/b", "/c", "/d", "/d/e", "/f"].map(|rest| format!("{BACKEND}{rest}"));
    assert_eq!(guards(&p, PolicyMode::PolicyOnly), own);
    let with_host = guards(&p, PolicyMode::Host(bundled()));
    let h = host();
    for path in own
        .iter()
        .chain([&h.git_dir, &h.hooks_dir, &h.agent_home, &HOME.to_string()])
    {
        assert!(with_host.contains(path), "{path} in {with_host:?}");
    }
    p.strict_reads = true;
    let mut strict = own.to_vec();
    strict.insert(0, HOME.to_string());
    assert_eq!(guards(&p, PolicyMode::PolicyOnly), strict);
}

#[test]
fn a_write_exception_no_instruction_list_backs_is_refused() {
    let mut p = policy("none");
    p.write_exceptions = vec![format!("{BACKEND}/AGENTS.md")];
    let empty = PolicyRules::empty();
    for mode in [PolicyMode::PolicyOnly, PolicyMode::Host(&empty)] {
        refused_as_invalid(try_in(mode, &p), "policy.write_exceptions", "unproven");
    }
    assert!(try_in(PolicyMode::Host(bundled()), &p).is_ok());
}

// ── Other sessions' temp folders ────────────────────────────────────────────

fn session_policy() -> SandboxPolicy {
    let mut p = policy("none");
    p.writable_roots.push("/scratch".into());
    p.env.insert("TMPDIR".into(), format!("{TMP_PARENT}/s1"));
    p.session_tmp_parent = TMP_PARENT.into();
    p
}

#[test]
fn only_the_sessions_own_temp_folder_is_reachable_under_a_broad_root() {
    for mode in modes() {
        let mut p = session_policy();
        let twin = {
            let mut p = p.clone();
            p.session_tmp_parent.clear();
            in_mode(mode, &p)
        };
        assert!(reads(&twin, &format!("{TMP_PARENT}/s2/a")), "{mode:?}");
        assert!(unlinks(&twin, "/scratch/run"), "{mode:?}");

        p.operator_read_denies = vec![format!("{TMP_PARENT}/s1/private/**")];
        // A session's TMPDIR as a root of its own leaves the folders above it guarded.
        p.writable_roots.push(format!("{TMP_PARENT}/s1"));
        let r = in_mode(mode, &p);
        for own in ["s1", "s1/a"].map(|name| format!("{TMP_PARENT}/{name}")) {
            assert!(reads(&r, &own) && writes(&r, &own), "{mode:?} {own}");
        }
        assert!(unlinks(&r, &format!("{TMP_PARENT}/s1/a")), "{mode:?}");
        assert!(
            !reads(&r, &format!("{TMP_PARENT}/s1/private/key")),
            "{mode:?}"
        );
        for other in ["", "/s2", "/s2/a", "/future", "/s1-evil", "/s1-evil/a"] {
            let other = format!("{TMP_PARENT}{other}");
            assert!(!reads(&r, &other), "{mode:?} {other}");
            assert!(!writes(&r, &other), "{mode:?} {other}");
            assert!(!unlinks(&r, &other), "{mode:?} {other}");
        }
        assert!(!unlinks(&r, "/scratch/run"), "{mode:?}: a folder above");
        assert!(writes(&r, "/scratch/run/notes") && unlinks(&r, "/scratch/run/notes"));
        let guards = family(&r, "RENAME_GUARD");
        assert!(guards.contains(&"/scratch/run") && guards.contains(&TMP_PARENT));

        let masks = lines_with(&r, "(param \"SESSION_TMP_PARENT\")");
        assert_eq!(masks.len(), 3, "{mode:?}");
        let last_allow = live(&r).iter().rposition(|line| line.starts_with("(allow"));
        assert!(Some(masks[0]) > last_allow, "{mode:?}");
    }
}

#[test]
fn a_session_tmp_parent_that_the_rules_cannot_hold_is_refused() {
    let set = |parent: &str, tmp: Option<&str>| {
        let mut p = session_policy();
        p.session_tmp_parent = parent.into();
        match tmp {
            Some(tmp) => p.env.insert("TMPDIR".into(), tmp.into()),
            None => p.env.remove("TMPDIR"),
        };
        p
    };
    let mut cases = vec![
        ("no TMPDIR", set(TMP_PARENT, None)),
        (
            "above the parent",
            set("/scratch/run", Some("/scratch/run/sessions/s1")),
        ),
        ("TMPDIR itself", set(TMP_PARENT, Some(TMP_PARENT))),
        (
            "another case",
            set("/scratch/run/Sessions", Some("/scratch/run/sessions/s1")),
        ),
        ("HOME", set(HOME, Some(&format!("{HOME}/s1")))),
        ("above HOME", set("/h", Some("/h/s1"))),
        ("HOME in another case", set("/H/ADA", Some("/H/ADA/s1"))),
        ("the backend", set(BACKEND, Some(&format!("{BACKEND}/s1")))),
        ("above the backend", set("/work", Some("/work/s1"))),
        (
            "in the backend",
            set(
                &format!("{BACKEND}/tmp"),
                Some(&format!("{BACKEND}/tmp/s1")),
            ),
        ),
        (
            "in the backend's case alias",
            set("/WORK/repo/tmp", Some("/WORK/repo/tmp/s1")),
        ),
        (
            "in the backend's data volume alias",
            set(
                "/System/Volumes/Data/work/repo/tmp",
                Some("/System/Volumes/Data/work/repo/tmp/s1"),
            ),
        ),
        ("a pattern", set("/scratch/*", Some("/scratch/*/s1"))),
        ("a class", set("/scratch/[ab]", Some("/scratch/[ab]/s1"))),
        ("relative", set("scratch/run", Some("/scratch/run/s1"))),
        ("a tilde", set("~/tmp", Some(&format!("{HOME}/tmp/s1")))),
        ("dots", set("/scratch/x/../run", Some("/scratch/run/s1"))),
        ("a NUL", set("/scratch/\0", Some("/scratch/run/s1"))),
    ];
    for shared in [
        "/",
        "/tmp",
        "/TMP",
        "/var/tmp",
        "/private/tmp",
        "/private/var/tmp",
        "/var/folders/a/b/T",
        "/private/var/folders/a/b/T",
        "/System/Volumes/Data/private/tmp",
    ] {
        let tmp = format!("{}/s1", shared.trim_end_matches('/'));
        cases.push((shared, set(shared, Some(&tmp))));
    }
    for (what, p) in &cases {
        for mode in modes() {
            refused_as_invalid(try_in(mode, p), "policy.session_tmp_parent", what);
        }
    }
    // Twins: a folder of the host's own below a shared one, and a trailing slash.
    for parent in ["/var/folders/a/b/T/toshi", "/tmp/toshi/", TMP_PARENT] {
        let tmp = format!("{}/s1", parent.trim_end_matches('/'));
        for mode in modes() {
            let r = in_mode(mode, &set(parent, Some(&tmp)));
            assert_eq!(
                param(&r, "SESSION_TMP_PARENT"),
                Some(parent.trim_end_matches('/'))
            );
        }
    }
}
