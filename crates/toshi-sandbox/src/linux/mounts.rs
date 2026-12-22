//! What a [`Plan`] covers on disk at this spawn, found by the helper outside the box just before it starts bwrap.
//!
//! bwrap, seccomp and Landlock don't see a new file's name, so a mount covers only what exists now: each spawn walks
//! the writable roots (and, with strict reads, the read allows) for every `**/` pattern and every `.git` folder
//! again, all of them in one pass. bwrap can't mount on a link, at any step of a path, so each path is mounted at its real path; a dangling
//! link or one in a loop resolves to nothing and gets no mount.

use std::fs;
use std::net::IpAddr;
use std::path::{Component, Path, PathBuf};

use crate::linux::argv::is_safe_bwrap_dir_target;
use crate::linux::glob::{Walked, covers, is_glob, name_matches};
use crate::linux::plan::{Network, Plan, at_or_under, overlaps, shared_temp};

#[cfg(unix)]
pub(crate) mod placeholders;
mod walk;
mod write_exceptions;

use write_exceptions::{resolve_cache_root, resolve_write_exceptions};

pub(crate) use walk::{Search, WalkBudget, WalkError};
use walk::{names_git_inert, walk_around};
#[cfg(test)]
pub(crate) use walk::{walk, walk_with_budget};

/// What git runs from in a `.git` folder: every one the spawn finds inside a root, nested ones too, is frozen, so a
/// command can't plant a hook a later `git` on the host runs. A `.git`'s config stays writable, so git works in the
/// box; `write_denies` freezes it where a policy asks.
pub(crate) const GIT_FROZEN: [&str; 1] = ["hooks"];

/// The bundled write denies on git's own metadata. What they name in a folder git keeps inert is no config, hook or
/// pointer git reads there, only a ref or an object of that name, so they alone don't send the walk into a
/// checkout's object store.
const GIT_METADATA: [&str; 9] = [
    "**/.git/hooks/**",
    "**/.git/config",
    "**/.git/**/config",
    "**/.git/**/config.worktree",
    "**/.git/**/hooks/**",
    "**/.git/info/**",
    "**/.git/**/info/**",
    "**/.git/**/commondir",
    "**/.git/**/gitdir",
];

/// The host's resolver file, and systemd-resolved's list of its upstream servers.
const RESOLV: &str = "/etc/resolv.conf";
const UPSTREAM: &str = "/run/systemd/resolve/resolv.conf";

/// The mounts and the Landlock read list for one spawn, every path real.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Mounts {
    /// Read-write binds, each on itself.
    pub roots: Vec<String>,
    /// The session temp root after resolving aliases and rechecking disjointness.
    pub tmpdir: Option<String>,
    /// The sandbox-private cache root after resolving aliases and rechecking disjointness.
    pub cache_root: Option<String>,
    /// Non-disposable `.git` folders bound on themselves so they can't be renamed or removed.
    pub git: Vec<String>,
    /// Read-only binds inside a root, or over a whole one.
    pub frozen: Vec<String>,
    /// Exact granted regular files below a frozen folder, re-bound read-write after `frozen` and before `hidden`.
    pub write_rebinds: Vec<String>,
    /// Spawn-time validated exact real paths allowed through a frozen folder.
    pub write_exceptions: Vec<String>,
    /// Frozen paths missing now whose folder is in a root, shortest first, each a folder when its pattern names one
    /// (`/**`, a `.git`'s hooks): a folder gets an empty read-only tmpfs and a file `/dev/null` bound read-only on it,
    /// so a command can't make one a later tool on the host reads.
    pub absent_frozen: Vec<Covered>,
    /// Empty, unreadable mounts, shortest first.
    pub hidden: Vec<Covered>,
    /// The agent's home when the backend is a worktree inside it, and nothing else: an empty tmpfs mounted before
    /// the roots, so the backend's bind lands on it and it doesn't cover it, then made `111` and read-only once
    /// everything is mounted. No other root inside it is bound.
    pub ancestor_hidden: Vec<String>,
    /// The folder of session temp folders and this session's own in it: an empty tmpfs over the first after the
    /// roots, with only the second, which is one of the roots, bound back. No other mount is inside the first.
    pub session_tmp_parent: Option<(String, String)>,
    /// With strict reads, what Landlock lets the command read.
    pub reads: Option<Vec<String>>,
    /// In `full`, the upstream resolver file and where it is bound: over the host's when that one names only a
    /// loopback stub, which the namespace can't reach.
    pub resolv: Option<(String, String)>,
}

/// The walk's searches, a bit each in a top's mask, in the order [`Mounts::find_with_budget`] lists them.
const GIT: u32 = 1;
const HIDDEN: u32 = 1 << 1;
const OP_HIDDEN: u32 = 1 << 2;
const FROZEN: u32 = 1 << 3;
const OP_FROZEN: u32 = 1 << 4;
const CACHE_HOOKS: u32 = 1 << 5;

/// What the walk found for each deny list, and each `.git`.
struct Found {
    dot_gits: Vec<String>,
    hidden: Vec<String>,
    op_hidden: Vec<String>,
    frozen: Vec<String>,
    op_frozen: Vec<String>,
}

/// A path a pattern covers, and whether it is a folder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Covered {
    pub path: String,
    pub folder: bool,
}

impl Mounts {
    /// What `plan` covers now, with no walk budget.
    #[cfg(test)]
    pub(crate) fn find(plan: &Plan) -> Mounts {
        match Mounts::find_with_budget(plan, &WalkBudget::unlimited(), &mut || false) {
            Ok(mounts) => mounts,
            Err(error) => unreachable!("an unlimited walk never stops: {error}"),
        }
    }

    /// What `plan` covers now, or why the walk stopped first: past `budget`, or `is_aborted` true.
    pub(crate) fn find_with_budget(
        plan: &Plan,
        budget: &WalkBudget,
        is_aborted: &mut dyn FnMut() -> bool,
    ) -> Result<Mounts, WalkError> {
        let session = session_tmp(plan)?;
        let (mut roots, backend, home) = bound_roots(plan);
        if let Some((parent, own)) = &session {
            roots.retain(|root| root == own || !at_or_under(root, parent));
            push(&mut roots, own.clone());
        }
        let mut tops = roots.clone();
        if let Some(strict) = &plan.strict {
            for allow in &strict.allows {
                if let Some(real) = real(allow).filter(|real| {
                    Path::new(real).is_dir()
                        && !in_roots(real, &roots)
                        && !wiped(real, session.as_ref())
                }) {
                    push(&mut tops, real);
                }
            }
        }

        // One walk for all: the roots for each `.git` and every `**/` deny, the other tops for the hidden ones.
        // Each search stops only at its own matches: a frozen link inside a hidden folder can resolve to a path
        // outside it, a `.git` inside one is still bound, and an operator's deny is found where another list's match
        // or exception would have ended the search.
        let host = |pattern: &str| -> Vec<Walked> {
            let pattern = plan.host_mode.then(|| Walked::of(pattern));
            pattern.flatten().into_iter().collect()
        };
        let (dot_git, cache_hooks) = (host("**/.git"), host("**/.git/**/hooks"));
        let (hides, mut freezes) = (walked(&plan.hidden), walked(&plan.frozen));
        let (op_hides, op_freezes) = (walked(&plan.operator_hidden), walked(&plan.operator_frozen));
        let policy_frozen =
            (plan.frozen.iter()).filter(|spec| !GIT_METADATA.contains(&spec.as_str()));
        if let Some(hooks) = cache_hooks.first()
            && !freezes.contains(hooks)
        {
            freezes.push(hooks.clone());
        }
        let searches = [
            Search {
                patterns: &dot_git,
                exceptions: &[],
                skip_git_inert: true,
            },
            Search {
                patterns: &hides,
                exceptions: &plan.exceptions,
                skip_git_inert: plan.host_mode && !names_git_inert(&plan.hidden),
            },
            Search {
                patterns: &op_hides,
                exceptions: &[],
                skip_git_inert: plan.host_mode && !names_git_inert(&plan.operator_hidden),
            },
            Search {
                patterns: &freezes,
                exceptions: &[],
                skip_git_inert: plan.host_mode && !names_git_inert(policy_frozen),
            },
            Search {
                patterns: &op_freezes,
                exceptions: &[],
                skip_git_inert: plan.host_mode && !names_git_inert(&plan.operator_frozen),
            },
            Search {
                patterns: &cache_hooks,
                exceptions: &[],
                skip_git_inert: true,
            },
        ];
        // A disjoint sandbox cache root skips workspace-relative `**/` write denies (such as `**/.vscode/**` and
        // `**/AGENTS.md`) so package-manager unpacks succeed, while keeping credentials hidden, `.git/hooks` frozen
        // and every operator's deny.
        let cache_root = resolve_cache_root(plan, &roots, &[]);
        let masked: Vec<(&str, u32)> = tops
            .iter()
            .enumerate()
            .map(|(at, top)| match at < roots.len() {
                // Discover cache checkouts too: their hooks folder may need a placeholder.
                true if cache_root.as_deref() == Some(top.as_str()) => {
                    let mask = GIT | HIDDEN | OP_HIDDEN | CACHE_HOOKS | OP_FROZEN;
                    (top.as_str(), mask)
                }
                true => {
                    let mask = GIT | HIDDEN | OP_HIDDEN | FROZEN | OP_FROZEN;
                    (top.as_str(), mask)
                }
                false => (top.as_str(), HIDDEN | OP_HIDDEN),
            })
            .collect();
        // A top another one holds, for every search it is walked for, is walked once, as part of the other: a
        // cache root inside the backend isn't read twice. `roots` keeps it, since it is still bound. A walk from above
        // the masked temp parent doesn't enter it, so the session's own folder there is walked on its own.
        let masked_parent = session.as_ref().map(|(parent, _)| parent.as_str());
        let cut = |top: &str, holder: &str| {
            masked_parent.is_some_and(|parent| below(top, parent) && below(parent, holder))
        };
        let walked_tops: Vec<(&str, u32)> = masked
            .iter()
            .enumerate()
            .filter(|&(at, &(top, mask))| {
                !masked.iter().enumerate().any(|(other, &(holder, holds))| {
                    other != at
                        && holds & mask == mask
                        && ((top == holder && other < at)
                            || (subsumed(top, holder) && !cut(top, holder)))
                })
            })
            .map(|(_, &top)| top)
            .collect();
        let [
            dot_gits,
            hidden,
            op_hidden,
            mut frozen,
            op_frozen,
            cache_frozen,
        ] = walk_around(&searches, &walked_tops, masked_parent, budget, is_aborted)?;
        frozen.extend(cache_frozen);
        let found = Found {
            dot_gits,
            hidden,
            op_hidden,
            frozen,
            op_frozen,
        };
        Ok(Mounts::assemble(plan, roots, backend, home, session, found))
    }

    /// The mounts for `roots`, from each `.git`, hidden and frozen path a walk found, or none.
    fn assemble(
        plan: &Plan,
        roots: Vec<String>,
        backend: Option<String>,
        home: Option<String>,
        session: Option<(String, String)>,
        found: Found,
    ) -> Mounts {
        let Found {
            dot_gits,
            hidden,
            op_hidden,
            mut frozen,
            op_frozen,
        } = found;
        let kept = |path: &String| !wiped(path, session.as_ref());
        let mut git = Vec::new();
        let mut dot_git_files = Vec::new();
        for found in dot_gits {
            match fs::symlink_metadata(&found) {
                Ok(meta) if meta.is_dir() => push(&mut git, found),
                Ok(meta) if meta.is_file() => push(&mut dot_git_files, found),
                _ => {}
            }
        }
        for folder in &plan.git {
            if let Some(real) =
                real(folder).filter(|real| Path::new(real).is_dir() && in_roots(real, &roots))
            {
                push(&mut git, real);
            }
        }
        git.retain(kept);
        git.sort_by_key(String::len);
        let tmpdir = disposable_root(plan, &roots, &git);
        let cache_root = resolve_cache_root(plan, &roots, &git);
        let backend_dot_git = backend
            .as_deref()
            .map(|b| format!("{}/.git", b.trim_end_matches('/')));
        for file in dot_git_files {
            if tmpdir
                .as_deref()
                .is_some_and(|tmp| disposable_git(tmp, &file))
            {
                continue;
            }
            let freeze = home.as_deref().is_some_and(|h| below(&file, h))
                || backend_dot_git.as_deref() == Some(file.as_str())
                || is_gitdir_pointer(&file);
            if freeze {
                push(&mut frozen, file);
            }
        }
        if let Some(tmp) = &tmpdir {
            // Exempt only disposable git metadata, never hooks, links or another matching deny.
            // Absolute rules are applied separately by `covered` below.
            let denies: Vec<_> = plan
                .frozen
                .iter()
                .filter(|spec| {
                    !matches!(
                        spec.as_str(),
                        "**/.git/config"
                            | "**/.git/**/config"
                            | "**/.git/**/config.worktree"
                            | "**/.git/**/commondir"
                            | "**/.git/**/gitdir"
                    )
                })
                .filter_map(|spec| Walked::of(spec))
                .collect();
            frozen.retain(|path| {
                if !disposable_git(tmp, path) || real(path).as_ref() != Some(path) {
                    return true;
                }
                let names: Vec<_> = path[tmp.len() + 1..].split('/').collect();
                (1..=names.len()).any(|end| denies.iter().any(|rule| rule.matches(&names[..end])))
            });
        }

        // The home that may be carved open: its own deny doesn't close a worktree in it, any other over it does.
        let carved = home.clone();
        let beside_home = |specs: &[String]| -> Vec<String> {
            let names_home = |spec: &String| {
                let base = spec.strip_suffix("/**").unwrap_or(spec);
                carved.is_some() && (carved.as_deref() == Some(base) || real(base) == carved)
            };
            (specs.iter().filter(|spec| !names_home(spec)))
                .cloned()
                .collect()
        };
        let mut op_frozen = covered(op_frozen, &plan.operator_frozen, &[]);
        for c in denied_roots(plan, &roots, &op_frozen, &plan.operator_frozen) {
            push_covered(&mut op_frozen, c);
        }
        let mut hidden = covered(hidden, &plan.hidden, &plan.exceptions);
        for c in denied_roots(plan, &roots, &[], &beside_home(&plan.hidden)) {
            if !excepted(&c.path, &plan.exceptions) {
                push_covered(&mut hidden, c);
            }
        }
        for c in covered(op_hidden, &plan.operator_hidden, &[])
            .into_iter()
            .chain(denied_roots(plan, &roots, &[], &plan.operator_hidden))
        {
            push_covered(&mut hidden, c);
        }
        hidden.retain(|c| kept(&c.path));
        // Another hidden folder that holds the backend or any managed worktree extra root under the
        // home (such as a deny on the home's worktree folder) keeps the home a plain hidden mount,
        // so that deny still hides the root. What the home holds outside `roots` its empty tmpfs wipes.
        let home_roots: Vec<&String> = match &home {
            Some(home) => roots.iter().filter(|root| below(root, home)).collect(),
            None => Vec::new(),
        };
        let ancestor_hidden: Vec<String> = match home {
            Some(home)
                if !home_roots.is_empty()
                    && hidden.iter().any(|c| c.folder && c.path == home)
                    && !home_roots.iter().any(|root| {
                        hidden
                            .iter()
                            .any(|c| c.folder && c.path != home && below(root, &c.path))
                    })
                    // Nor does a carve-out open what an operator froze, or hid under another name.
                    && !covers(&plan.operator_hidden, &home)
                    && !covers(&plan.operator_frozen, &home)
                    && !op_frozen.iter().filter(|c| c.folder).any(|c| {
                        at_or_under(&home, &c.path)
                            || home_roots.iter().any(|root| at_or_under(root, &c.path))
                    }) =>
            {
                vec![home]
            }
            _ => Vec::new(),
        };
        let hidden: Vec<Covered> = hidden
            .into_iter()
            .filter(|c| !ancestor_hidden.contains(&c.path))
            .filter(|c| in_roots(&c.path, &roots) || !below_any(&c.path, &ancestor_hidden))
            .collect();
        let folders: Vec<String> = hidden
            .iter()
            .filter(|c| c.folder)
            .map(|c| c.path.clone())
            .collect();
        let mut hidden: Vec<Covered> = hidden
            .into_iter()
            .filter(|c| !below_any(&c.path, &folders))
            .collect();
        hidden.sort_by_key(|c| c.path.len());

        let mut write_exceptions = resolve_write_exceptions(plan, &roots, &git, &hidden, &folders);
        write_exceptions
            .retain(|ex| kept(ex) && !op_frozen.iter().any(|c| at_or_under(ex, &c.path)));
        let mut frozen = covered(frozen, &plan.frozen, &[]);
        for path in git_frozen(&git, tmpdir.as_deref())
            .into_iter()
            .chain(op_frozen)
        {
            push_covered(&mut frozen, path);
        }
        // A frozen folder above a root is no mount of its own: it goes on the root. The cache root skips the policy's
        // `**/` denies here too, and an operator's are in `op_frozen` for every root.
        let above: Vec<Covered> = (frozen.iter())
            .filter(|c| carved.as_ref() != Some(&c.path))
            .cloned()
            .collect();
        let specs = beside_home(&plan.frozen);
        let (cache, others): (Vec<String>, Vec<String>) =
            (roots.iter().cloned()).partition(|root| cache_root.as_deref() == Some(root.as_str()));
        let rooted: Vec<String> = (specs.iter())
            .filter(|spec| !spec.starts_with("**/"))
            .cloned()
            .collect();
        for c in denied_roots(plan, &others, &above, &specs)
            .into_iter()
            .chain(denied_roots(plan, &cache, &above, &rooted))
        {
            push_covered(&mut frozen, c);
        }
        frozen.retain(|c| kept(&c.path));
        let mut frozen: Vec<Covered> = frozen
            .into_iter()
            .filter(|c| in_roots(&c.path, &roots) && !below_any(&c.path, &folders))
            .filter(|c| !hidden.iter().any(|h| h.path == c.path))
            .filter(|c| c.folder || !write_exceptions.contains(&c.path))
            .collect();
        frozen.sort_by_key(|c| c.path.len());
        let frozen_folders: Vec<String> = frozen
            .iter()
            .filter(|c| c.folder)
            .map(|c| c.path.clone())
            .collect();
        let frozen: Vec<String> = frozen
            .into_iter()
            .filter(|c| !below_any(&c.path, &frozen_folders))
            .map(|c| c.path)
            .collect();
        let write_rebinds: Vec<String> = write_exceptions
            .iter()
            .filter(|ex| {
                below_any(ex, &frozen_folders)
                    && fs::symlink_metadata(ex).is_ok_and(|meta| meta.is_file())
                    && !below_any(ex, &folders)
                    && !hidden.iter().any(|h| h.path == **ex)
            })
            .cloned()
            .collect();
        let taken: Vec<&str> = (frozen.iter().chain(&git).map(String::as_str))
            .chain(hidden.iter().map(|c| c.path.as_str()))
            .collect();
        let covers: Vec<String> = folders.into_iter().chain(frozen_folders).collect();
        let absent_frozen = absent(
            plan,
            &roots,
            &git,
            &taken,
            &covers,
            &write_exceptions,
            cache_root.as_deref(),
            session.as_ref(),
        );
        // Even a disposable repo keeps its hook mounts and missing-hook placeholders above.
        if let Some(tmp) = &tmpdir {
            git.retain(|path| !disposable_git(tmp, path));
        }

        let reads = plan.strict.as_ref().map(|strict| {
            let mut reads = roots.clone();
            for allow in &strict.allows {
                push(&mut reads, allow.clone());
            }
            for sibling in siblings(&strict.home) {
                push(&mut reads, sibling);
            }
            if let Some((parent, _)) = &session {
                reads.retain(|read| read != parent && kept(read));
            }
            reads
        });
        let resolv = match plan.network {
            Network::Full { .. } => resolv(),
            Network::None | Network::Proxied { .. } => None,
        };
        // A hidden folder over the temp parent hides every session's folder in it already.
        let session_tmp_parent = session.filter(|(parent, _)| {
            !hidden
                .iter()
                .any(|c| c.folder && at_or_under(parent, &c.path))
        });
        Mounts {
            roots,
            tmpdir,
            cache_root,
            git,
            frozen,
            write_rebinds,
            write_exceptions,
            absent_frozen,
            hidden,
            ancestor_hidden,
            session_tmp_parent,
            reads,
            resolv,
        }
    }
}

/// The real folder of session temp folders and this session's own directly in it, when the plan isolates it: both
/// real folders and neither a link, the first holding neither HOME nor the backend. Anything else stops the spawn,
/// since what would be masked isn't what the plan checked.
fn session_tmp(plan: &Plan) -> Result<Option<(String, String)>, WalkError> {
    let Some(raw_parent) = &plan.session_tmp_parent else {
        return Ok(None);
    };
    let bad = |why: String| WalkError::InvalidSessionTmpParent(why);
    let folder = |raw: &String| -> Result<String, WalkError> {
        let meta = fs::symlink_metadata(raw).map_err(|error| bad(format!("{raw}: {error}")))?;
        if !meta.is_dir() {
            return Err(bad(format!("{raw} isn't a real folder")));
        }
        real(raw).ok_or_else(|| bad(format!("{raw} doesn't resolve")))
    };
    let raw_own = (plan.session_tmpdir.as_ref())
        .ok_or_else(|| bad(format!("{raw_parent} comes with no TMPDIR")))?;
    let (parent, own) = (folder(raw_parent)?, folder(raw_own)?);
    if Path::new(&own).parent() != Some(Path::new(&parent)) {
        return Err(bad(format!("{own} isn't directly in {parent}")));
    }
    if shared_temp(&parent) || !is_safe_bwrap_dir_target(&parent) {
        return Err(bad(format!("{parent} can't be masked")));
    }
    let real_home = real(&plan.home).unwrap_or_else(|| plan.home.clone());
    if at_or_under(&real_home, &parent) {
        return Err(bad(format!("{parent} is, or holds, HOME")));
    }
    if real(&plan.backend).is_some_and(|backend| overlaps(&parent, &backend)) {
        return Err(bad(format!("{parent} overlaps the backend's root")));
    }
    Ok(Some((parent, own)))
}

/// Whether the mask over `session`'s parent leaves nothing at `path`: it is in the parent, and not in this session's
/// own folder. A mount there would make its name again, and a placeholder would land in another session's folder.
fn wiped(path: &str, session: Option<&(String, String)>) -> bool {
    session.is_some_and(|(parent, own)| below(path, parent) && !at_or_under(path, own))
}

/// Each of `roots` a deny covers whole: one that is, or is inside, a folder of `found` or a path `specs` name, by its
/// real path or as the plan wrote it. A walk sees only the names inside a root, so a deny that ends at the root or
/// above it is found here alone.
fn denied_roots(
    plan: &Plan,
    roots: &[String],
    found: &[Covered],
    specs: &[String],
) -> Vec<Covered> {
    let named = |root: &String| {
        covers(specs, root)
            || (plan.roots.iter())
                .any(|raw| raw != root && covers(specs, raw) && real(raw).as_ref() == Some(root))
    };
    roots
        .iter()
        .filter(|root| {
            (found.iter()).any(|c| c.folder && at_or_under(root, &c.path)) || named(root)
        })
        .map(|root| Covered {
            path: root.clone(),
            folder: true,
        })
        .collect()
}

fn push_covered(list: &mut Vec<Covered>, covered: Covered) {
    if !list.iter().any(|c| c.path == covered.path) {
        list.push(covered);
    }
}

/// Resolve the session root separately from the other roots: two different names may
/// have collapsed into a single bind. Never grant the exception through such an alias.
fn disposable_root(plan: &Plan, roots: &[String], git: &[String]) -> Option<String> {
    let tmp = plan.tmpdir.as_ref().filter(|_| plan.host_mode)?;
    let resolved = real(tmp)?;
    if shared_temp(&resolved) || !Path::new(&resolved).is_dir() || !roots.contains(&resolved) {
        return None;
    }
    let overlaps_real = |path: &String| {
        overlaps(&resolved, path) || real(path).is_some_and(|other| overlaps(&resolved, &other))
    };
    if plan
        .roots
        .iter()
        .filter(|root| *root != tmp)
        .chain(&plan.git)
        .chain([&plan.agent_home])
        .filter(|path| !path.is_empty())
        .any(overlaps_real)
        || roots
            .iter()
            .any(|root| root != &resolved && overlaps(&resolved, root))
    {
        return None;
    }
    // The request's custom hooks and any explicitly denied agent home are carried
    // among the absolute rules. Reject aliases into the session from outside it.
    if plan
        .frozen
        .iter()
        .chain(&plan.hidden)
        .chain(&plan.operator_frozen)
        .chain(&plan.operator_hidden)
        .filter(|path| path.starts_with('/') && !overlaps(path, tmp))
        .any(overlaps_real)
    {
        return None;
    }
    if git
        .iter()
        .any(|dir| overlaps(&resolved, dir) && !disposable_git(&resolved, dir))
    {
        return None;
    }
    Some(resolved)
}

/// Only a repository below a temp subfolder is disposable, never the root's own git metadata
/// or a hooks tree. The temp root is already disjoint from all other writable roots.
fn disposable_git(tmp: &str, path: &str) -> bool {
    let Ok(relative) = Path::new(path).strip_prefix(tmp) else {
        return false;
    };
    let mut names = relative.iter();
    if names.next().is_none_or(|first| first == ".git") {
        return false;
    }
    names.any(|name| name == ".git") && !names.any(|name| name == "hooks")
}

use super::plan::is_managed_worktree;

/// Whether regular file `path` begins with `gitdir:` (a linked worktree or submodule `.git` file).
fn is_gitdir_pointer(path: &str) -> bool {
    use std::io::Read as _;
    let Ok(mut file) = fs::File::open(path) else {
        return false;
    };
    let mut buf = [0u8; 7];
    file.read_exact(&mut buf).is_ok() && &buf == b"gitdir:"
}

/// The real roots `plan` binds, with the backend and the agent's home when the home holds the
/// backend or any managed worktree extra root (`<agent_home>/worktree/<project>/<name>`). No other
/// root inside the home (e.g. `auth`, `vault`, `.trees`, `worktree` itself) is bound, so neither
/// bwrap nor Landlock opens the home's own data. A home that a root is or holds stays plain hidden.
fn bound_roots(plan: &Plan) -> (Vec<String>, Option<String>, Option<String>) {
    let mut roots = Vec::new();
    for root in &plan.roots {
        if let Some(real) = real(root).filter(|real| Path::new(real).is_dir()) {
            push(&mut roots, real);
        }
    }
    let backend = real(&plan.backend).filter(|backend| in_roots(backend, &roots));
    let home = real(&plan.agent_home).filter(|home| {
        Path::new(home).is_dir()
            && !in_roots(home, &roots)
            && (plan.default_agent_home.is_empty()
                || real(&plan.default_agent_home).as_deref() == Some(home.as_str()))
            && (backend
                .as_deref()
                .is_some_and(|backend| below(backend, home))
                || roots.iter().any(|root| is_managed_worktree(root, home)))
    });
    if let Some(home) = &home {
        roots.retain(|root| {
            !below(root, home)
                || backend
                    .as_deref()
                    .is_some_and(|backend| root == backend || below(root, backend))
                || is_managed_worktree(root, home)
        });
    }
    (roots, backend, home)
}

/// Whether a walk of `holder` reaches all of `top`: `top` is inside it, and on Unix every folder from `holder`
/// down to `top` is on `holder`'s file system, which the walk doesn't leave.
fn subsumed(top: &str, holder: &str) -> bool {
    if !below(top, holder) {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let dev = |path: &Path| fs::symlink_metadata(path).ok().map(|meta| meta.dev());
        let Some(root_dev) = dev(Path::new(holder)) else {
            return false;
        };
        let mut folder = Path::new(top);
        while folder != Path::new(holder) {
            if dev(folder) != Some(root_dev) {
                return false;
            }
            let Some(parent) = folder.parent() else {
                return false;
            };
            folder = parent;
        }
    }
    true
}

/// Each frozen path that is missing now but whose folder exists in a root, at its real folder: a `.git`'s hooks, a
/// plain `write_denies` path, and a `**/` one with no glob in it at the top of each root. No folder is made, so a
/// pattern whose folder is missing too gets none, and nor does a path named `.git`. Only an operator's deny reaches
/// into the cache root, and no write exception opens one. `taken` are mounted already;
/// nothing below `covers` is listed. A hooks folder and a pattern ending in `/**` name a folder, any other pattern a
/// file; a path both name is a folder.
#[allow(clippy::too_many_arguments)]
fn absent(
    plan: &Plan,
    roots: &[String],
    git: &[String],
    taken: &[&str],
    covers: &[String],
    write_exceptions: &[String],
    cache_root: Option<&str>,
    session: Option<&(String, String)>,
) -> Vec<Covered> {
    // Each path, whether it is a folder, and whether an operator denied it.
    let mut candidates: Vec<(PathBuf, bool, bool)> = Vec::new();
    for folder in git {
        for name in GIT_FROZEN {
            candidates.push((Path::new(folder).join(name), true, false));
        }
    }
    let specs = (plan.frozen.iter().map(|spec| (spec, false)))
        .chain(plan.operator_frozen.iter().map(|spec| (spec, true)));
    for (spec, operator) in specs {
        let folder = spec.ends_with("/**");
        match spec.strip_prefix("**/") {
            None => {
                let base = spec.strip_suffix("/**").unwrap_or(spec);
                if !is_glob(base) {
                    candidates.push((PathBuf::from(base), folder, operator));
                }
            }
            Some(rel) => {
                let rel = rel.strip_suffix("/**").unwrap_or(rel);
                let plain = Path::new(rel)
                    .components()
                    .all(|part| matches!(part, Component::Normal(_)));
                if rel.is_empty() || is_glob(rel) || !plain {
                    continue;
                }
                candidates.extend(
                    roots
                        .iter()
                        .filter(|root| operator || cache_root != Some(root.as_str()))
                        .map(|root| (Path::new(root).join(rel), folder, operator)),
                );
            }
        }
    }
    let mut out: Vec<Covered> = Vec::new();
    for (candidate, folder, operator) in candidates {
        if fs::symlink_metadata(&candidate).is_ok() {
            continue;
        }
        let (Some(parent), Some(name)) = (candidate.parent(), candidate.file_name()) else {
            continue;
        };
        let (Some(parent), Some(name)) = (parent.to_str().and_then(real), name.to_str()) else {
            continue;
        };
        // A placeholder named `.git` would make a non-git folder look like a broken checkout to git on the host.
        if name == ".git" {
            continue;
        }
        if !Path::new(&parent).is_dir() || !in_roots(&parent, roots) {
            continue;
        }
        let path = format!("{}/{name}", parent.trim_end_matches('/'));
        if (!folder && !operator && write_exceptions.contains(&path)) || wiped(&path, session) {
            continue;
        }
        if fs::symlink_metadata(&path).is_err()
            && !taken.contains(&path.as_str())
            && !below_any(&path, covers)
        {
            match out.iter_mut().find(|c| c.path == path) {
                Some(found) => found.folder |= folder,
                None => out.push(Covered { path, folder }),
            }
        }
    }
    out.sort_by_key(|c| c.path.len());
    out
}

/// Existing hooks and commondir pointers, each at its real path: a link
/// resolves to the target it names, which the caller keeps only inside a root. [`Mounts::find`] makes nothing: a
/// missing hooks folder goes in `absent_frozen`, which [`Mounts::prepare_with_budget`] covers with a placeholder for the spawn
/// and removes when its [`placeholders::Placeholders`] drop.
fn git_frozen(git: &[String], tmpdir: Option<&str>) -> Vec<Covered> {
    let mut out: Vec<Covered> = Vec::new();
    for folder in git {
        // Freeze an existing pointer without creating a placeholder that changes git discovery.
        let commondir =
            (!tmpdir.is_some_and(|tmp| disposable_git(tmp, folder))).then_some("commondir");
        for name in GIT_FROZEN.into_iter().chain(commondir) {
            let path = format!("{folder}/{name}");
            if fs::symlink_metadata(&path).is_err() {
                continue;
            }
            let Some(real) = real(&path) else { continue };
            let Ok(meta) = fs::metadata(&real) else {
                continue;
            };
            if !out.iter().any(|c| c.path == real) {
                out.push(Covered {
                    path: real,
                    folder: meta.is_dir(),
                });
            }
        }
    }
    out
}

/// Each `**/` pattern of `specs`.
fn walked(specs: &[String]) -> Vec<Walked> {
    specs.iter().filter_map(|spec| Walked::of(spec)).collect()
}

/// Each path `specs` covers: `found`, what the walk found for its `**/` patterns, then what each absolute path or
/// glob names anywhere, at its real path and once, but those an exception names.
pub(crate) fn covered(
    mut found: Vec<String>,
    specs: &[String],
    exceptions: &[String],
) -> Vec<Covered> {
    for spec in specs.iter().filter(|spec| !spec.starts_with("**/")) {
        let base = spec.strip_suffix("/**").unwrap_or(spec);
        match is_glob(base) {
            true => found.extend(expand(base)),
            false if fs::symlink_metadata(base).is_ok() => found.push(base.to_string()),
            false => {}
        }
    }
    let mut out: Vec<Covered> = Vec::new();
    for path in found {
        if excepted(&path, exceptions) {
            continue;
        }
        let Some(real) = real(&path) else { continue };
        let Ok(meta) = fs::metadata(&real) else {
            continue;
        };
        if !out.iter().any(|c| c.path == real) {
            out.push(Covered {
                path: real,
                folder: meta.is_dir(),
            });
        }
    }
    out
}

/// The paths an absolute glob names now, one name at a time.
fn expand(glob: &str) -> Vec<String> {
    let mut paths = vec![PathBuf::from("/")];
    for name in glob.split('/').filter(|name| !name.is_empty()) {
        paths = match is_glob(name) {
            false => paths.into_iter().map(|path| path.join(name)).collect(),
            true => paths
                .into_iter()
                .flat_map(|path| {
                    let entries: Vec<PathBuf> = fs::read_dir(&path)
                        .into_iter()
                        .flatten()
                        .flatten()
                        .filter(|entry| {
                            entry
                                .file_name()
                                .to_str()
                                .is_some_and(|entry| name_matches(name, entry))
                        })
                        .map(|entry| entry.path())
                        .collect();
                    entries
                })
                .collect(),
        };
    }
    paths
        .into_iter()
        .filter(|path| fs::symlink_metadata(path).is_ok())
        .filter_map(|path| path.to_str().map(str::to_string))
        .collect()
}

/// Whether an exception leaves `path` readable: a `**/` one that matches its last names, or an absolute one at
/// or above it.
pub(crate) fn excepted(path: &str, exceptions: &[String]) -> bool {
    let names: Vec<&str> = path.split('/').filter(|name| !name.is_empty()).collect();
    exceptions
        .iter()
        .any(|exception| match Walked::of(exception) {
            Some(pattern) => pattern.matches(&names),
            None => {
                let exception = exception.strip_suffix("/**").unwrap_or(exception);
                path == exception || below(path, exception)
            }
        })
}

/// Every sibling on the way down to `home`: what Landlock must name, since it can only allow.
fn siblings(home: &str) -> Vec<String> {
    let home = real(home).unwrap_or_else(|| home.to_string());
    let mut out = Vec::new();
    let mut folder = PathBuf::from("/");
    for part in home.split('/').filter(|name| !name.is_empty()) {
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            if entry.file_name().to_str() != Some(part)
                && let Some(path) = entry.path().to_str()
            {
                out.push(path.to_string());
            }
        }
        folder.push(part);
    }
    out
}

/// The upstream resolver file to bind over the host's, when the host's names only a loopback server: under
/// `--no-map-gw` the namespace can't reach the host's loopback, and mapping it would open every listener there.
fn resolv() -> Option<(String, String)> {
    let host = fs::read_to_string(RESOLV).ok()?;
    if !nameservers(&host).iter().any(IpAddr::is_loopback) {
        return None;
    }
    let upstream = fs::read_to_string(UPSTREAM).ok()?;
    if !nameservers(&upstream).iter().any(|ip| !ip.is_loopback()) {
        return None;
    }
    Some((UPSTREAM.to_string(), real(RESOLV)?))
}

/// Every nameserver address a resolv.conf names, in order.
pub(crate) fn nameservers(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some("nameserver"))
                .then(|| fields.next()?.parse().ok())
                .flatten()
        })
        .collect()
}

/// `path`'s real path, when it resolves to something.
pub(crate) fn real(path: &str) -> Option<String> {
    fs::canonicalize(path)
        .ok()?
        .into_os_string()
        .into_string()
        .ok()
}

fn push(list: &mut Vec<String>, value: String) {
    if !list.contains(&value) {
        list.push(value);
    }
}

/// Whether `path` is one of `roots` or inside one.
pub(crate) fn in_roots(path: &str, roots: &[String]) -> bool {
    roots.iter().any(|root| path == root || below(path, root))
}

fn below_any(path: &str, folders: &[String]) -> bool {
    folders.iter().any(|folder| below(path, folder))
}

/// Whether `path` is strictly inside `folder`.
pub(crate) fn below(path: &str, folder: &str) -> bool {
    match folder {
        "/" => path.len() > 1 && path.starts_with('/'),
        _ => path
            .strip_prefix(folder)
            .is_some_and(|rest| rest.starts_with('/')),
    }
}
