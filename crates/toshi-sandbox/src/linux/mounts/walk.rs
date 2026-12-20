//! The one walk every spawn makes over its tops, within a [`WalkBudget`]: each folder read once for every search
//! still looking in it.

use std::ffi::OsStr;
use std::fmt;
use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use super::excepted;
use crate::linux::glob::Walked;

/// What git keeps in a `.git` folder that nothing runs from: the walk doesn't enter one of these inside a `.git`,
/// since a checkout's object store can hold millions of files. Never `hooks`, `worktrees` or `modules`, whose
/// hooks are frozen, nor a config.
const GIT_INERT: [&str; 7] = [
    "objects",
    "logs",
    "refs",
    "info",
    "rr-cache",
    "branches",
    "packed-refs",
];

/// The environment variables that set a spawn's [`WalkBudget`]: the most entries, and the most milliseconds.
const MAX_WALK_ENTRIES: &str = "TOSHI_SANDBOX_MAX_WALK_ENTRIES";
const MAX_WALK_MS: &str = "TOSHI_SANDBOX_MAX_WALK_MS";

/// How far one spawn's walk may go before the spawn fails closed: a session started over a whole home or `/`
/// would otherwise walk for minutes before the command starts, or never.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct WalkBudget {
    pub max_entries: usize,
    pub max_duration: Duration,
}

impl Default for WalkBudget {
    fn default() -> WalkBudget {
        WalkBudget {
            max_entries: 100_000,
            max_duration: Duration::from_secs(5),
        }
    }
}

impl WalkBudget {
    /// The default budget, with each limit the environment sets in its place; `0` fails every walk at once.
    pub(crate) fn from_env() -> WalkBudget {
        let var = |name: &str| std::env::var(name).ok()?.trim().parse::<u64>().ok();
        let mut budget = WalkBudget::default();
        if let Some(entries) = var(MAX_WALK_ENTRIES) {
            budget.max_entries = usize::try_from(entries).unwrap_or(usize::MAX);
        }
        if let Some(ms) = var(MAX_WALK_MS) {
            budget.max_duration = Duration::from_millis(ms);
        }
        budget
    }

    /// No limit: what a caller with no spawn to fail gets.
    #[cfg(test)]
    pub(crate) fn unlimited() -> WalkBudget {
        WalkBudget {
            max_entries: usize::MAX,
            max_duration: Duration::MAX,
        }
    }
}

/// Why a walk stopped before it was done: either way the spawn fails closed and nothing runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum WalkError {
    /// It went past its [`WalkBudget`] under `root`; `limit` says which.
    BudgetExceeded {
        root: String,
        limit: String,
        entries: usize,
        elapsed_ms: u128,
    },
    /// The control pipe closed: whoever asked for the spawn is gone or cancelled it.
    Aborted,
}

impl fmt::Display for WalkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WalkError::BudgetExceeded {
                root,
                limit,
                entries,
                elapsed_ms,
            } => write!(
                f,
                "sandbox mount walk of {root} exceeded {limit} ({entries} entries in {elapsed_ms}ms); start the \
                 session inside a project directory"
            ),
            WalkError::Aborted => write!(
                f,
                "sandbox mount walk aborted: the control pipe closed before the box started"
            ),
        }
    }
}

/// One set of `**/` patterns the walk looks for, and the exceptions that leave a match of one readable.
pub(crate) struct Search<'a> {
    pub patterns: &'a [Walked],
    pub exceptions: &'a [String],
}

impl Search<'_> {
    /// Whether a pattern matches the path `rel`, relative to the top.
    fn matches(&self, rel: &[String]) -> bool {
        rel.last().is_some_and(|name| {
            self.patterns
                .iter()
                .any(|pattern| pattern.may_end(name) && pattern.matches(rel))
        })
    }
}

/// For each search, every path under the tops whose mask holds its bit that a pattern matches and no exception
/// names, without following a link and without entering a match: a matched folder is mounted whole. An excepted
/// folder is entered, since an exception leaves only the paths it names readable, not a match inside one.
///
/// One pass serves every search: a folder is read once for all the searches still looking in it, each found in the
/// order a walk of its own would find it, and a folder none is still looking in isn't entered. Nothing is cached
/// from one spawn to the next, so a file made since the last one is found.
#[cfg(test)]
pub(crate) fn walk<const N: usize>(
    searches: &[Search<'_>; N],
    tops: &[(&str, u32)],
) -> [Vec<String>; N] {
    match walk_with_budget(searches, tops, &WalkBudget::unlimited(), &mut || false) {
        Ok(found) => found,
        Err(error) => unreachable!("an unlimited walk never stops: {error}"),
    }
}

/// [`walk`] within `budget`: it stops at the entry that goes past the most entries, or past the most time or with
/// `is_aborted` true at a check every 256 entries. It doesn't enter what git keeps inside a `.git` that nothing
/// runs from ([`GIT_INERT`]), nor, on Unix, a folder on another file system than its top's.
pub(crate) fn walk_with_budget<const N: usize>(
    searches: &[Search<'_>; N],
    tops: &[(&str, u32)],
    budget: &WalkBudget,
    is_aborted: &mut dyn FnMut() -> bool,
) -> Result<[Vec<String>; N], WalkError> {
    let started = Instant::now();
    // A budget of nothing fails closed even where there is nothing to read.
    if budget.max_entries == 0 || budget.max_duration.is_zero() {
        let limit = match budget.max_entries {
            0 => "0 entries".to_string(),
            _ => format!("{}ms", budget.max_duration.as_millis()),
        };
        return Err(WalkError::BudgetExceeded {
            root: tops
                .first()
                .map_or_else(String::new, |(top, _)| top.to_string()),
            limit,
            entries: 0,
            elapsed_ms: started.elapsed().as_millis(),
        });
    }
    let mut entries: usize = 0;
    let mut found: [Vec<String>; N] = std::array::from_fn(|_| Vec::new());
    let live = searches
        .iter()
        .enumerate()
        .filter(|(_, search)| !search.patterns.is_empty())
        .fold(0, |mask, (at, _)| mask | 1 << at);
    // The names from the top down to the entry being matched: a folder's own when it is read, then each entry's
    // in turn.
    let mut rel: Vec<String> = Vec::new();
    for &(top, mask) in tops {
        if mask & live == 0 {
            continue;
        }
        #[cfg(unix)]
        let root_dev = {
            use std::os::unix::fs::MetadataExt;
            fs::symlink_metadata(top).ok().map(|meta| meta.dev())
        };
        // Each folder still to read: its path, its depth below the top, the searches looking in it, and its name.
        let mut pending: Vec<(PathBuf, usize, u32, String)> =
            vec![(PathBuf::from(top), 0, mask & live, String::new())];
        while let Some((folder, depth, mask, name)) = pending.pop() {
            // A folder is read after its parent and before any folder outside the parent, so the parent's names
            // are still in `rel`.
            rel.truncate(depth.saturating_sub(1));
            if depth > 0 {
                rel.push(name);
            }
            let Ok(listing) = fs::read_dir(&folder) else {
                continue;
            };
            let in_git = folder.file_name() == Some(OsStr::new(".git"));
            for entry in listing.flatten() {
                let over = |limit: String, entries: usize| WalkError::BudgetExceeded {
                    root: top.to_string(),
                    limit,
                    entries,
                    elapsed_ms: started.elapsed().as_millis(),
                };
                if entries >= budget.max_entries {
                    return Err(over(format!("{} entries", budget.max_entries), entries));
                }
                if entries & 255 == 0 {
                    if started.elapsed() >= budget.max_duration {
                        let limit = format!("{}ms", budget.max_duration.as_millis());
                        return Err(over(limit, entries));
                    }
                    if is_aborted() {
                        return Err(WalkError::Aborted);
                    }
                }
                entries += 1;
                let Ok(name) = entry.file_name().into_string() else {
                    continue;
                };
                let is_folder = entry.file_type().is_ok_and(|kind| kind.is_dir());
                rel.push(name);
                let mut path: Option<PathBuf> = None;
                let mut inside = mask;
                for (at, (search, found)) in searches.iter().zip(found.iter_mut()).enumerate() {
                    let bit = 1 << at;
                    if mask & bit == 0 || !search.matches(&rel) {
                        continue;
                    }
                    match path.get_or_insert_with(|| entry.path()).to_str() {
                        Some(path) if excepted(path, search.exceptions) => {
                            if !is_folder {
                                inside &= !bit;
                            }
                        }
                        Some(path) => {
                            found.push(path.to_string());
                            inside &= !bit;
                        }
                        None => inside &= !bit,
                    }
                }
                let name = rel.pop().unwrap_or_default();
                if in_git && GIT_INERT.contains(&name.as_str()) {
                    continue;
                }
                #[cfg(unix)]
                if is_folder && inside != 0 && root_dev.is_some() {
                    use std::os::unix::fs::MetadataExt;
                    if entry.metadata().ok().map(|meta| meta.dev()) != root_dev {
                        continue;
                    }
                }
                if is_folder && inside != 0 {
                    pending.push((
                        path.unwrap_or_else(|| entry.path()),
                        depth + 1,
                        inside,
                        name,
                    ));
                }
            }
        }
        // The deadline is polled every 256 entries, so a walk that went past it after the last poll stops here.
        if started.elapsed() >= budget.max_duration {
            return Err(WalkError::BudgetExceeded {
                root: top.to_string(),
                limit: format!("{}ms", budget.max_duration.as_millis()),
                entries,
                elapsed_ms: started.elapsed().as_millis(),
            });
        }
    }
    Ok(found)
}
