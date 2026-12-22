//! A profile template and the edits the renderer makes to it.
//!
//! The renderer edits whole lines only: it turns a commented clause on, a live one off, or one commented clause
//! into one numbered clause per session rule. Each line it edits must appear in the template exactly once, so a
//! template that drifted from the renderer is refused rather than rendered without the clause it lacks.

use std::collections::BTreeSet;

use crate::SandboxError;

/// The template lines the renderer edits, each as it reads when it is on. A numbered one names its family's
/// parameter with `<n>`, which the renderer replaces with each rule's index.
pub(crate) mod anchor {
    /// Strict reads: nothing under HOME but what the policy names.
    pub const HOME_STRICT: &str =
        r#"(deny file-read* (subpath (param "HOME")) (with message "{{MSG_READ_DENIED}}"))"#;
    pub const READ_ALLOW: &str = r#"(allow file-read* (subpath (param "READ_ALLOW_<n>")))"#;
    pub const READ_DENY_SUBPATH: &str = r#"(deny file-read* (subpath (param "READ_DENY_<n>")) (with message "{{MSG_READ_DENIED}}"))"#;
    pub const READ_DENY_REGEX: &str =
        r#"(deny file-read* (regex (param "READ_DENY_<n>")) (with message "{{MSG_READ_DENIED}}"))"#;
    pub const BACKEND: &str = r#"(allow file-write* (subpath (param "BACKEND")))"#;
    pub const WRITE_SCOPE: &str = r#"(allow file-write* (subpath (param "WRITE_SCOPE_<n>")))"#;
    pub const READ_EXCEPT: &str = r#"(allow file-read* (regex (param "READ_EXCEPT_<n>")))"#;
    pub const WRITE_DENY_REGEX: &str = r#"(deny file-write* (regex (param "WRITE_DENY_<n>")) (with message "{{MSG_WRITE_DENIED}}"))"#;
    pub const CRED_PIN: &str = r#"(deny file-write-unlink (regex (param "CRED_PIN_<n>")) (with message "{{MSG_READ_DENIED}}"))"#;
    pub const TMPDIR: &str = r#"(allow file-write* (regex (param "TMPDIR_REGEX")))"#;
    pub const WRITE_DENY: &str = r#"(deny file-write* (subpath (param "WRITE_DENY_<n>")) (with message "{{MSG_WRITE_DENIED}}"))"#;
    pub const RENAME_GUARD: &str = r#"(deny file-write-unlink (literal (param "RENAME_GUARD_<n>")) (with message "{{MSG_WRITE_DENIED}}"))"#;
    /// The regular file named `.git` that uv marks its cache with, in TMPDIR and in the sandbox cache.
    pub const TMPDIR_GIT_FILE: &str = r##"(allow file-write* (require-all (regex (param "TMPDIR_REGEX")) (regex #"/\.git$") (vnode-type REGULAR-FILE)))"##;
    pub const CACHE_GIT_FILE: &str = r##"(allow file-write* (require-all (subpath (param "CACHE_ROOT")) (regex #"/\.git$") (vnode-type REGULAR-FILE)))"##;
    pub const TMPDIR_GIT_DIR: &str = r#"(allow file-write* (require-all (regex (param "TMPDIR_GIT_REGEX")) (require-not (regex (param "TMPDIR_ROOT_GIT_REGEX")))))"#;
    pub const TMPDIR_GIT_HOOKS_DENY: &str = r##"(deny file-write* (regex #"/\.git(/.*)?/hooks(/.*)?$") (with message "{{MSG_WRITE_DENIED}}"))"##;
    /// The host's own protections: live in the template, turned off in a policy-only profile.
    pub const HOST_BLOCK: [&str; 7] = [
        r#"(deny file-read* (subpath (param "TOSHI_AGENT_HOME")) (with message "{{MSG_READ_DENIED}}"))"#,
        r#"(deny file-write-unlink (subpath (param "TOSHI_AGENT_HOME")) (with message "{{MSG_READ_DENIED}}"))"#,
        r#"(deny file-write* (subpath (param "TOSHI_AGENT_HOME")) (with message "{{MSG_PROTECTED}}"))"#,
        r##"(deny file-write* (require-all (regex #"/HEAD$") (require-not (regex #"/\.git/(logs/.*|refs/.*|worktrees/.*|modules/.*)?HEAD$"))) (with message "{{MSG_WRITE_DENIED}}"))"##,
        r##"(deny file-write* (regex #"/\.git$") (with message "{{MSG_PROTECTED}}"))"##,
        r#"(deny file-write-unlink (literal (param "GIT_DIR")) (with message "{{MSG_PROTECTED}}"))"#,
        r#"(deny file-write-unlink (literal (param "GIT_COMMON_DIR")) (with message "{{MSG_PROTECTED}}"))"#,
    ];
    /// Every other session's temp folder, the entries beside TMPDIR in the folder that holds it.
    pub const SESSION_TMP_PARENT: [&str; 3] = [
        r#"(deny file-read* (require-all (subpath (param "SESSION_TMP_PARENT")) (require-not (regex (param "TMPDIR_REGEX")))) (with message "{{MSG_READ_DENIED}}"))"#,
        r#"(deny file-write-unlink (require-all (subpath (param "SESSION_TMP_PARENT")) (require-not (regex (param "TMPDIR_REGEX")))) (with message "{{MSG_READ_DENIED}}"))"#,
        r#"(deny file-write* (require-all (subpath (param "SESSION_TMP_PARENT")) (require-not (regex (param "TMPDIR_REGEX")))) (with message "{{MSG_WRITE_DENIED}}"))"#,
    ];
    pub const WORKTREE_READ: &str = r#"(allow file-read* (subpath (param "WORKTREE_ROOT_<n>")))"#;
    pub const WORKTREE_WRITE: &str = r#"(allow file-write* (subpath (param "WORKTREE_ROOT_<n>")))"#;
    /// `full`: live in the template, turned off in every other mode.
    pub const FULL: [&str; 4] = [
        r#"(allow network-outbound (remote ip "*:*"))"#,
        r#"(deny network-outbound (remote ip "localhost:*"))"#,
        r#"(allow network-outbound (remote unix-socket (path-literal "/private/var/run/mDNSResponder")))"#,
        r#"(allow network-bind network-inbound (local ip "*:*"))"#,
    ];
    pub const PROXIED: &str =
        r#"(allow network-outbound (remote ip (string-append "localhost:" (param "PROXY_PORT"))))"#;
    pub const BIND: &str = r#"(allow network-bind network-inbound (local ip "localhost:*"))"#;
    pub const ALLOW_PORT: &str = r#"(allow network-outbound (remote ip (string-append "localhost:" (param "ALLOW_PORT_<n>"))))"#;
    pub const SSH_AGENT: &str =
        r#"(allow network-outbound (remote unix-socket (path-literal (param "SSH_AGENT_SOCK"))))"#;
    pub const SESSION_TTY_RW: &str =
        r#"(allow file-read* file-write* (literal (param "SESSION_TTY")))"#;
    pub const SESSION_TTY_IOCTL: &str = r#"(allow file-ioctl (literal (param "SESSION_TTY")))"#;
}

/// An SBPL profile template, and the deny specs its own rules already hold, for reads and for writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Template {
    lines: Vec<String>,
    reads: Vec<String>,
    writes: Vec<String>,
    denies: Denies,
}

/// The deny lists' paths as specs the renderer adds to the session's own denies, so one pass writes them all.
/// A spec is written as [`Template::split`] takes one: `~/` or `<GIT_DIR>`, `<GIT_COMMON_DIR>`, `<HOOKS_DIR>`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Denies {
    /// Hidden from reads.
    pub reads: Vec<String>,
    /// Kept from writes (`protected_paths`).
    pub writes: Vec<String>,
    /// Kept from writes unless explicitly exempted by `write_exceptions` (`instruction_paths`).
    pub instruction_writes: Vec<String>,
    /// Patterns read again after every read deny.
    pub exceptions: Vec<String>,
    /// Paths that are never renamed or unlinked.
    pub pins: Vec<String>,
}

/// The values a covered spec's leading `~/` or `<NAME>` stands for: HOME and the parameters the fixed rules name.
pub(crate) struct Anchors<'a> {
    pub home: &'a str,
    pub git_dir: &'a str,
    pub git_common_dir: &'a str,
    pub hooks_dir: &'a str,
    pub agent_home: &'a str,
}

impl Template {
    /// `text`, a profile template carrying the clauses the renderer edits, and `covered`, each deny spec its
    /// fixed rules already enforce, for reads and for writes alike: a policy deny equal to one gets no session
    /// rule of its own. A template whose fixed rules hold some specs only for reads and others only for writes,
    /// as the credential and protected paths are, needs [`Template::split`]: a read deny this one skips for a
    /// write rule would go unenforced.
    pub fn new<S: Into<String>>(text: &str, covered: impl IntoIterator<Item = S>) -> Template {
        let covered: Vec<String> = covered.into_iter().map(Into::into).collect();
        Template::split(text, covered.clone(), covered)
    }

    /// `text`, with `reads`, the deny specs its fixed rules hide from reads, and `writes`, those they keep from
    /// writes. A spec is written with `~/` for HOME, or `<GIT_DIR>`, `<GIT_COMMON_DIR>`, `<HOOKS_DIR>` or
    /// `<TOSHI_AGENT_HOME>` for that parameter's folder, with each group spelled out.
    pub fn split<R: Into<String>, W: Into<String>>(
        text: &str,
        reads: impl IntoIterator<Item = R>,
        writes: impl IntoIterator<Item = W>,
    ) -> Template {
        Template {
            lines: text.lines().map(str::to_string).collect(),
            reads: reads.into_iter().map(Into::into).collect(),
            writes: writes.into_iter().map(Into::into).collect(),
            denies: Denies::default(),
        }
    }

    /// This template, with the deny lists `denies` rendered with every session.
    #[must_use]
    pub fn with_denies(mut self, denies: Denies) -> Template {
        self.denies = denies;
        self
    }

    /// This template's text, holding `covered` in its fixed rules for reads and writes alike, and `denies` as its
    /// deny lists. The template itself is left as it is, so one can serve sessions with different lists.
    pub(crate) fn with_rules(&self, covered: &str, denies: Denies) -> Template {
        Template {
            lines: self.lines.clone(),
            reads: vec![covered.to_string()],
            writes: vec![covered.to_string()],
            denies,
        }
    }

    /// The deny lists' specs, each anchor written as its folder.
    pub(crate) fn listed(&self, anchors: &Anchors) -> Denies {
        let resolve = |specs: &[String]| specs.iter().map(|spec| anchors.resolve(spec)).collect();
        Denies {
            reads: resolve(&self.denies.reads),
            writes: resolve(&self.denies.writes),
            instruction_writes: resolve(&self.denies.instruction_writes),
            exceptions: resolve(&self.denies.exceptions),
            pins: resolve(&self.denies.pins),
        }
    }

    /// The specs the fixed rules hide from reads, each anchor written as its folder.
    pub(crate) fn covered_reads(&self, anchors: &Anchors) -> BTreeSet<String> {
        self.reads
            .iter()
            .map(|spec| anchors.resolve(spec))
            .collect()
    }

    /// The specs the fixed rules keep from writes, each anchor written as its folder.
    pub(crate) fn covered_writes(&self, anchors: &Anchors) -> BTreeSet<String> {
        self.writes
            .iter()
            .map(|spec| anchors.resolve(spec))
            .collect()
    }

    pub(crate) fn draft(&self) -> Draft {
        Draft {
            lines: self.lines.clone(),
        }
    }
}

impl Anchors<'_> {
    /// `spec` with its leading `~/` or `<NAME>` written as that folder.
    fn resolve(&self, spec: &str) -> String {
        let named = [
            ("<GIT_DIR>", self.git_dir),
            ("<GIT_COMMON_DIR>", self.git_common_dir),
            ("<HOOKS_DIR>", self.hooks_dir),
            ("<TOSHI_AGENT_HOME>", self.agent_home),
        ];
        let (folder, rest) = match spec.strip_prefix('~').filter(|rest| rest.starts_with('/')) {
            Some(rest) => (self.home, rest),
            None => match named
                .iter()
                .find_map(|(name, folder)| Some((*folder, spec.strip_prefix(name)?)))
            {
                Some(found) => found,
                None => return spec.to_string(),
            },
        };
        format!("{}{rest}", folder.trim_end_matches('/'))
    }
}

/// A template being rendered.
pub(crate) struct Draft {
    lines: Vec<String>,
}

impl Draft {
    /// The index of the one line that reads `text`.
    fn line(&self, text: &str) -> Result<usize, SandboxError> {
        let mut found = self
            .lines
            .iter()
            .enumerate()
            .filter(|(_, line)| line.trim_end() == text)
            .map(|(i, _)| i);
        match (found.next(), found.next()) {
            (Some(i), None) => Ok(i),
            (None, _) => Err(drift(format!("has no line {text}"))),
            (Some(_), Some(_)) => Err(drift(format!("has the line {text} more than once"))),
        }
    }

    /// Checks that `clause` is live.
    pub(crate) fn expect(&self, clause: &str) -> Result<(), SandboxError> {
        self.line(clause).map(drop)
    }

    /// Turns the commented `clause` on.
    pub(crate) fn enable(&mut self, clause: &str) -> Result<(), SandboxError> {
        let i = self.line(&format!(";{clause}"))?;
        self.lines[i] = clause.to_string();
        Ok(())
    }

    /// Turns the live `clause` off.
    pub(crate) fn disable(&mut self, clause: &str) -> Result<(), SandboxError> {
        let i = self.line(clause)?;
        self.lines[i] = format!(";{clause}");
        Ok(())
    }

    /// Replaces the commented `clause` with `lines` in place; when `lines` is empty, leaves it commented.
    pub(crate) fn replace_commented(
        &mut self,
        clause: &str,
        lines: impl IntoIterator<Item = String>,
    ) -> Result<(), SandboxError> {
        let i = self.line(&format!(";{clause}"))?;
        let lines: Vec<String> = lines.into_iter().collect();
        if !lines.is_empty() {
            self.lines.splice(i..=i, lines);
        }
        Ok(())
    }

    /// Replaces the commented `clause` with one live copy per index, each naming `<family>_<index>`. No indices
    /// leave it commented.
    pub(crate) fn number(
        &mut self,
        clause: &str,
        family: &str,
        indices: impl IntoIterator<Item = usize>,
    ) -> Result<(), SandboxError> {
        let i = self.line(&format!(";{clause}"))?;
        let copies = copies(clause, family, indices)?;
        if !copies.is_empty() {
            self.lines.splice(i..=i, copies);
        }
        Ok(())
    }

    /// Checks that `clause` is commented in the template, which leaves it so, and adds one live copy per index
    /// after the template's last line, so no rule the template places later can win over one.
    pub(crate) fn number_last(
        &mut self,
        clause: &str,
        family: &str,
        indices: impl IntoIterator<Item = usize>,
    ) -> Result<(), SandboxError> {
        self.line(&format!(";{clause}"))?;
        let copies = copies(clause, family, indices)?;
        self.append_lines(clause, copies)
    }

    /// Checks that `clause` is commented in the template, which leaves it so, and adds `lines`, each the renderer's
    /// own copy of it, such as one whose filter a `require-all` narrows, after the template's last line, so no
    /// rule the template places later can win over one.
    pub(crate) fn append_lines(
        &mut self,
        clause: &str,
        lines: impl IntoIterator<Item = String>,
    ) -> Result<(), SandboxError> {
        self.line(&format!(";{clause}"))?;
        self.lines.extend(lines);
        Ok(())
    }

    /// The profile's text, each placeholder `{{NAME}}` (capitals, digits and `_`) replaced by `text(NAME)` in one
    /// pass, so a replacement is never read again. A placeholder `text` doesn't know is refused; other text in
    /// braces, such as the header's `{{MSG_*}}`, is left as it is.
    pub(crate) fn finish(
        self,
        text: impl Fn(&str) -> Option<String>,
    ) -> Result<String, SandboxError> {
        let joined = self.lines.join("\n") + "\n";
        let mut out = String::with_capacity(joined.len());
        let mut rest = joined.as_str();
        while let Some(start) = rest.find("{{") {
            out.push_str(&rest[..start]);
            let after = &rest[start + 2..];
            let len = after
                .find(|c: char| !(c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_'))
                .unwrap_or(after.len());
            let (name, tail) = after.split_at(len);
            let Some(tail) = tail.strip_prefix("}}").filter(|_| !name.is_empty()) else {
                out.push_str("{{");
                rest = after;
                continue;
            };
            let Some(value) = text(name) else {
                return Err(drift(format!(
                    "has a placeholder {{{{{name}}}}} the renderer doesn't fill"
                )));
            };
            out.push_str(&value);
            rest = tail;
        }
        out.push_str(rest);
        Ok(out)
    }
}

/// One copy of `clause` per index, its `<family>_<n>` naming `<family>_<index>`.
fn copies(
    clause: &str,
    family: &str,
    indices: impl IntoIterator<Item = usize>,
) -> Result<Vec<String>, SandboxError> {
    let marker = format!("{family}_<n>");
    if !clause.contains(&marker) {
        return Err(drift(format!("clause {clause} doesn't name {marker}")));
    }
    Ok(indices
        .into_iter()
        .map(|n| clause.replace(&marker, &format!("{family}_{n}")))
        .collect())
}

/// The parameters a profile's live lines name, each `(param "NAME")`.
pub(crate) fn named_params(profile: &str) -> BTreeSet<&str> {
    let mut names = BTreeSet::new();
    for line in profile
        .lines()
        .filter(|line| !line.trim_start().starts_with(';'))
    {
        let mut rest = line;
        while let Some(start) = rest.find("(param \"") {
            let after = &rest[start + 8..];
            let Some(end) = after.find('"') else { break };
            names.insert(&after[..end]);
            rest = &after[end..];
        }
    }
    names
}

/// The template doesn't match the renderer: a defect in this build, not in the request.
pub(crate) fn drift(what: String) -> SandboxError {
    SandboxError::internal(format!("the seatbelt profile template {what}"))
}
