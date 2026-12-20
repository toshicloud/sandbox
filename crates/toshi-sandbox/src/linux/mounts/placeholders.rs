//! The placeholders [`Mounts::prepare_with_budget`] puts at absent frozen paths, and the registry that cleans up after a box
//! killed before it could remove its own.
//!
//! bwrap needs something to mount on, so each absent frozen path gets a placeholder for the spawn: under a
//! folder-shaped pattern (`**/.toshi/**`, a `.git`'s hooks) an empty folder, mode 0500, which bwrap covers with an
//! empty read-only tmpfs, so a path inside it reads as missing; under any other an empty file, mode 0400, with
//! `/dev/null` bound on it. Each box holds its placeholders with a shared `flock` while it runs; the last box holding
//! one removes it, and only while its name still points at the very inode that was made, so nothing the host put
//! there since is lost.
//!
//! A box killed outright never removes its own. So each placeholder made is recorded by `(dev, ino)`, mode and ctime in
//! `placeholders.json` in the spawn parent before the box starts, and pruned when it goes; each prepare first removes
//! a recorded one no live box holds. An empty file or folder the registry doesn't name is the host's own and is never
//! removed.
//!
//! Locks are taken in one order, `placeholders.lock` then a placeholder's: a box releases its placeholders' locks
//! before it takes the registry's to prune them, and a sweep or a claim only probes a placeholder's lock, never
//! waits on it; a claim touches the lock only of one the registry records.

use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{Covered, Mounts, WalkBudget, WalkError, push};
use crate::linux::plan::Plan;

/// The registry's lock and its list, both in the spawn parent.
const LOCK: &str = "placeholders.lock";
const LIST: &str = "placeholders.json";
/// The most entries the list keeps; the oldest go first.
const CAP: usize = 4096;
/// A placeholder file's mode, a placeholder folder's, and the mode an open that makes nothing passes.
const FILE_MODE: libc::c_uint = 0o400;
const DIR_MODE: libc::mode_t = 0o500;
const NO_MODE: libc::c_uint = 0;

impl Mounts {
    /// What `plan` covers now, with a placeholder made for each absent frozen path and recorded in the registry in
    /// the spawn parent, or why the walk stopped first ([`Mounts::find_with_budget`]); nothing is made then. A
    /// placeholder another live box holds, which the walk finds as a frozen empty file or folder, is joined and
    /// mounted the same way; anything else that appears meanwhile is frozen as it is. With no spawn parent the spawn
    /// goes on without a registry.
    pub(crate) fn prepare_with_budget(
        plan: &Plan,
        budget: &WalkBudget,
        is_aborted: &mut dyn FnMut() -> bool,
    ) -> Result<(Mounts, Placeholders), WalkError> {
        #[cfg(target_os = "linux")]
        let registry = crate::linux::spawn::parent().ok().map(PathBuf::from);
        #[cfg(not(target_os = "linux"))]
        let registry: Option<PathBuf> = None;
        prepare_at(plan, registry.as_deref(), budget, is_aborted)
    }

    /// [`Mounts::prepare_with_budget`] with no budget and the registry in `registry_dir`.
    #[cfg(test)]
    pub(crate) fn prepare_in(plan: &Plan, registry_dir: &Path) -> (Mounts, Placeholders) {
        match prepare_at(
            plan,
            Some(registry_dir),
            &WalkBudget::unlimited(),
            &mut || false,
        ) {
            Ok(prepared) => prepared,
            Err(error) => unreachable!("an unlimited walk never stops: {error}"),
        }
    }

    /// [`Mounts::prepare_with_budget`] with the registry in `registry_dir`.
    #[cfg(test)]
    pub(crate) fn prepare_in_with_budget(
        plan: &Plan,
        registry_dir: &Path,
        budget: &WalkBudget,
        is_aborted: &mut dyn FnMut() -> bool,
    ) -> Result<(Mounts, Placeholders), WalkError> {
        prepare_at(plan, Some(registry_dir), budget, is_aborted)
    }
}

fn prepare_at(
    plan: &Plan,
    registry_dir: Option<&Path>,
    budget: &WalkBudget,
    is_aborted: &mut dyn FnMut() -> bool,
) -> Result<(Mounts, Placeholders), WalkError> {
    // What a killed box left goes first, so the walk finds those paths absent again.
    if let Some(mut registry) = registry_dir.and_then(Registry::open) {
        registry.sweep();
    }
    let mut mounts = Mounts::find_with_budget(plan, budget, is_aborted)?;
    let mut placeholders = Placeholders {
        entries: Vec::new(),
        registry: registry_dir.map(Path::to_path_buf),
    };
    // Held while this box claims: no other box sees a placeholder between its making and its lock and record.
    let mut registry = registry_dir.and_then(Registry::open);
    let mut empty = Vec::new();
    let mut frozen = Vec::new();
    for path in std::mem::take(&mut mounts.frozen) {
        match empty_kind(&path) {
            Some(folder) => empty.push(Covered { path, folder }),
            None => frozen.push(path),
        }
    }
    mounts.frozen = frozen;
    let mut active = Vec::new();
    let absent = std::mem::take(&mut mounts.absent_frozen);
    for wanted in absent.into_iter().chain(empty) {
        match claim(&wanted.path, wanted.folder, registry.as_mut()) {
            Claim::Held(held) => {
                active.push(Covered {
                    path: wanted.path,
                    folder: held.entry.is_dir,
                });
                placeholders.entries.push(held);
            }
            Claim::Frozen => push(&mut mounts.frozen, wanted.path),
            Claim::Skipped => {}
        }
    }
    drop(registry);
    mounts.frozen.sort_by_key(String::len);
    active.sort_by_key(|c| c.path.len());
    mounts.absent_frozen = active;
    Ok((mounts, placeholders))
}

/// Whether `path` is an empty folder (`Some(true)`) or an empty file (`Some(false)`), a link not followed.
fn empty_kind(path: &str) -> Option<bool> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.is_file() && meta.len() == 0 {
        return Some(false);
    }
    (meta.is_dir() && fs::read_dir(path).ok()?.next().is_none()).then_some(true)
}

/// The placeholders [`Mounts::prepare_with_budget`] made or joined, each held with a shared `flock` while its box runs. When
/// this drops, after the box exits, the last box holding one removes it, and only while its name still points at
/// the very empty file or folder that was made, so nothing the host put there since is lost.
pub(crate) struct Placeholders {
    entries: Vec<Placeholder>,
    registry: Option<PathBuf>,
}

impl Placeholders {
    /// Lets go of every placeholder the way a killed box does: each lock goes, nothing is removed or pruned.
    #[cfg(test)]
    pub(crate) fn abandon(mut self) {
        self.entries.clear();
        self.registry = None;
    }
}

/// One placeholder: its folder and the placeholder itself, both held open, so the drop checks and removes it through
/// the folder it was made in, never by a path that may have moved, and its `(dev, ino)` can't be reused meanwhile.
struct Placeholder {
    dir_fd: OwnedFd,
    fd: OwnedFd,
    name: CString,
    entry: Entry,
}

impl Drop for Placeholders {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // Each placeholder this box was the last to hold, and whether it was removed.
        let mut done: Vec<(Entry, bool)> = Vec::new();
        for held in std::mem::take(&mut self.entries).into_iter().rev() {
            // SAFETY: the fd is open while `held` lives. An exclusive lock taken without blocking means no other
            // live box still holds this placeholder; while one does, the last of them to exit removes it.
            if unsafe { libc::flock(held.fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                continue;
            }
            let removed = still_named(&held.dir_fd, &held.name, &held.entry)
                // SAFETY: the folder fd and the NUL-terminated name live across the call. A folder that isn't
                // empty is refused, so nothing put in it is lost.
                && unsafe {
                    libc::unlinkat(held.dir_fd.as_raw_fd(), held.name.as_ptr(), removal(held.entry.is_dir))
                } == 0;
            done.push((held.entry.clone(), removed));
            // `held` drops here, and its lock with it, before the registry's lock is taken.
        }
        let Some(dir) = self.registry.as_deref() else {
            return;
        };
        if done.is_empty() {
            return;
        }
        let Some(mut registry) = Registry::open(dir) else {
            return;
        };
        // One removed whose name now holds its very inode again is another box's new placeholder: it stays.
        registry.entries.retain(|kept| {
            !done
                .iter()
                .any(|(gone, removed)| kept == gone && (!removed || !named(gone)))
        });
        registry.save();
    }
}

/// `unlinkat`'s flag for a placeholder.
fn removal(is_dir: bool) -> libc::c_int {
    match is_dir {
        true => libc::AT_REMOVEDIR,
        false => 0,
    }
}

/// One placeholder a box made, as the registry records it: its `(dev, ino)`, and its permission bits and ctime as
/// made, so an inode the file system reuses for something of the host's never matches.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    dev: libc::dev_t,
    ino: libc::ino_t,
    is_dir: bool,
    path: String,
    mode: libc::mode_t,
    ctime_sec: libc::time_t,
    ctime_nsec: libc::c_long,
}

impl Entry {
    /// The entry `st`, a placeholder file or folder at `path`, would be recorded as.
    fn of(st: &libc::stat, is_dir: bool, path: &str) -> Entry {
        Entry {
            dev: st.st_dev,
            ino: st.st_ino,
            is_dir,
            path: path.to_string(),
            mode: st.st_mode & 0o7777,
            ctime_sec: st.st_ctime,
            ctime_nsec: st.st_ctime_nsec,
        }
    }

    /// Whether `st` is this very placeholder: the same `(dev, ino)`, kind, permission bits and ctime, still empty
    /// when a file, and this user's.
    #[allow(unsafe_code)]
    fn is(&self, st: &libc::stat) -> bool {
        is_placeholder(st, (self.dev, self.ino), self.is_dir)
            && *self == Entry::of(st, self.is_dir, &self.path)
            // SAFETY: geteuid has no preconditions.
            && st.st_uid == unsafe { libc::geteuid() }
    }
}

/// The registry in one folder, locked while it lives.
struct Registry {
    dir: PathBuf,
    entries: Vec<Entry>,
    _lock: OwnedFd,
}

impl Registry {
    /// The registry in `dir`, locked, or `None` when its lock can't be taken: the spawn then goes on without it.
    #[allow(unsafe_code)]
    fn open(dir: &Path) -> Option<Registry> {
        let lock = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(LOCK))
            .ok()?;
        let lock = OwnedFd::from(lock);
        // SAFETY: the fd is open. No box waits on this lock while it holds a placeholder's exclusively.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) } != 0 {
            return None;
        }
        let entries = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(dir.join(LIST))
            .ok()
            .and_then(|file| serde_json::from_reader(std::io::BufReader::new(file)).ok())
            .unwrap_or_default();
        Some(Registry {
            dir: dir.to_path_buf(),
            entries,
            _lock: lock,
        })
    }

    fn holds(&self, entry: &Entry) -> bool {
        self.entries.contains(entry)
    }

    /// Records `entry` at once, before the box that made it starts.
    fn record(&mut self, entry: Entry) {
        if !self.holds(&entry) {
            self.entries.push(entry);
        }
        self.save();
    }

    /// Writes the list whole, the oldest past [`CAP`] dropped: a temp file renamed over it, so a reader never sees
    /// half of one.
    fn save(&mut self) {
        let over = self.entries.len().saturating_sub(CAP);
        self.entries.drain(..over);
        let Ok(text) = serde_json::to_vec(&self.entries) else {
            return;
        };
        let temp = self.dir.join(format!("{LIST}.tmp"));
        let written = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp)
            .and_then(|mut file| file.write_all(&text));
        if written.is_ok() {
            let _ = fs::rename(&temp, self.dir.join(LIST));
        }
    }

    /// Removes each recorded placeholder no live box holds, and drops each entry that names nothing now.
    fn sweep(&mut self) {
        let before = self.entries.len();
        self.entries.retain(|entry| !settle(entry));
        if self.entries.len() != before {
            self.save();
        }
    }
}

/// Whether `entry` is done with, its placeholder removed now when no live box holds it. One gone, or no longer the
/// very placeholder it records (a reused inode's `(dev, ino)` with another mode or ctime is the host's), is only
/// dropped from the list; one a live box holds, or that can't be checked now, stays.
#[allow(unsafe_code)]
fn settle(entry: &Entry) -> bool {
    let (dir_fd, name) = match folder_of(&entry.path) {
        Ok(found) => found,
        Err(gone) => return gone,
    };
    if !lstat_at(&dir_fd, &name).is_some_and(|st| entry.is(&st)) {
        return true;
    }
    // SAFETY: the folder fd and the NUL-terminated name live across the call. O_NONBLOCK, so a FIFO swapped in
    // can't stall the spawn; a valid fd is owned at once.
    let opened = unsafe {
        libc::openat(
            dir_fd.as_raw_fd(),
            name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
            NO_MODE,
        )
    };
    if opened < 0 {
        return false;
    }
    let fd = unsafe { OwnedFd::from_raw_fd(opened) };
    if !fstat(&fd).is_some_and(|st| entry.is(&st)) {
        return true;
    }
    // SAFETY: the fd is open. Never waits: a live box holding it keeps it.
    if unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return false;
    }
    if !still_named(&dir_fd, &name, entry) {
        return true;
    }
    // SAFETY: as above. A folder that isn't empty is refused, and is the host's now.
    let removed =
        unsafe { libc::unlinkat(dir_fd.as_raw_fd(), name.as_ptr(), removal(entry.is_dir)) } == 0;
    removed || matches!(errno(), libc::ENOENT | libc::ENOTEMPTY)
}

/// Whether `entry`'s name holds its very placeholder now.
fn named(entry: &Entry) -> bool {
    folder_of(&entry.path).is_ok_and(|(dir_fd, name)| still_named(&dir_fd, &name, entry))
}

/// `path`'s folder, open, and its last name; or whether there is nothing there to keep track of: `true` when the
/// folder is gone or the path names none, `false` when it can't be opened now.
#[allow(unsafe_code)]
fn folder_of(path: &str) -> Result<(OwnedFd, CString), bool> {
    let path = Path::new(path);
    let (Some(parent), Some(name)) = (
        path.parent().and_then(Path::to_str),
        path.file_name().and_then(OsStr::to_str),
    ) else {
        return Err(true);
    };
    let (Ok(parent), Ok(name)) = (
        CString::new(parent.as_bytes()),
        CString::new(name.as_bytes()),
    ) else {
        return Err(true);
    };
    // SAFETY: `parent` is NUL-terminated and lives across the call; a valid fd is owned at once.
    let dir = unsafe {
        libc::open(
            parent.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if dir < 0 {
        return Err(matches!(errno(), libc::ENOENT | libc::ENOTDIR));
    }
    Ok((unsafe { OwnedFd::from_raw_fd(dir) }, name))
}

/// What [`claim`] did with one absent frozen path.
enum Claim {
    /// A placeholder this box made, or one another live box holds, now held by this one too.
    Held(Placeholder),
    /// Something that isn't a live placeholder is there now: it is frozen as it is.
    Frozen,
    /// Nothing to mount: the folder is gone, the name can't be made, or a link is there now.
    Skipped,
}

/// What [`make`] did.
enum Made {
    New(OwnedFd),
    Taken,
    Failed,
}

/// A new placeholder at `name` in `dir`, an empty folder when `folder`, opened; never through a link and never one
/// someone else made.
#[allow(unsafe_code)]
fn make(dir: &OwnedFd, name: &CStr, folder: bool) -> Made {
    let made = match folder {
        true => {
            // SAFETY: the folder fd and the NUL-terminated name live across each call. mkdirat never follows a
            // link at the name, and O_NOFOLLOW | O_DIRECTORY opens only a folder.
            if unsafe { libc::mkdirat(dir.as_raw_fd(), name.as_ptr(), DIR_MODE) } != 0 {
                return taken_or_failed();
            }
            unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    NO_MODE,
                )
            }
        }
        false => {
            // SAFETY: as above. O_EXCL | O_NOFOLLOW never follows a link and never takes over a file someone
            // else made.
            let made = unsafe {
                libc::openat(
                    dir.as_raw_fd(),
                    name.as_ptr(),
                    libc::O_WRONLY
                        | libc::O_CREAT
                        | libc::O_EXCL
                        | libc::O_NOFOLLOW
                        | libc::O_CLOEXEC,
                    FILE_MODE,
                )
            };
            if made < 0 {
                return taken_or_failed();
            }
            made
        }
    };
    match made < 0 {
        true => Made::Failed,
        // SAFETY: a valid fd, owned at once.
        false => Made::New(unsafe { OwnedFd::from_raw_fd(made) }),
    }
}

fn taken_or_failed() -> Made {
    match errno() == libc::EEXIST {
        true => Made::Taken,
        false => Made::Failed,
    }
}

/// Makes `path`'s placeholder through its folder's fd, records it and holds it shared, or joins one another live box
/// holds, or takes over one the registry records that no live box holds.
#[allow(unsafe_code)]
fn claim(path: &str, folder: bool, mut registry: Option<&mut Registry>) -> Claim {
    let Ok((dir_fd, name)) = folder_of(path) else {
        return Claim::Skipped;
    };
    // A box that exits between this one's open and its lock removes the placeholder: this one then starts over.
    for _ in 0..4 {
        match make(&dir_fd, &name, folder) {
            Made::New(fd) => {
                let Some(st) = fstat(&fd) else {
                    return Claim::Skipped;
                };
                // A folder the host swapped in between mkdirat and openat is its own: never recorded or held.
                if folder && !made_here(&st) {
                    return Claim::Frozen;
                }
                // SAFETY: the fd is open. The inode is new, so only another box's brief probe can delay this.
                unsafe { libc::flock(fd.as_raw_fd(), libc::LOCK_SH) };
                let held = Placeholder {
                    dir_fd,
                    fd,
                    name,
                    entry: Entry::of(&st, folder, path),
                };
                if let Some(registry) = registry.as_deref_mut() {
                    registry.record(held.entry.clone());
                }
                return Claim::Held(held);
            }
            Made::Taken => {}
            Made::Failed => return Claim::Skipped,
        }
        // SAFETY: as in `make`. O_NONBLOCK, so a FIFO there can't stall the spawn.
        let opened = unsafe {
            libc::openat(
                dir_fd.as_raw_fd(),
                name.as_ptr(),
                libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
                NO_MODE,
            )
        };
        if opened < 0 {
            return frozen_unless_link(&dir_fd, &name);
        }
        let fd = unsafe { OwnedFd::from_raw_fd(opened) };
        let raw = fd.as_raw_fd();
        let Some(st) = fstat(&fd) else {
            return Claim::Frozen;
        };
        let is_dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        if !is_placeholder(&st, (st.st_dev, st.st_ino), is_dir) {
            return Claim::Frozen;
        }
        let entry = Entry::of(&st, is_dir, path);
        match registry.as_deref() {
            // Only one the registry records is a box's: anything else is the host's, frozen as it is, its lock never
            // touched, so a lock the host holds on it proves nothing and can't stall this box.
            Some(registry) => {
                if !registry.holds(&entry) || !entry.is(&st) {
                    return Claim::Frozen;
                }
            }
            // SAFETY: the fd is open. With no registry, only a lock some live box holds marks a placeholder; an
            // exclusive probe that takes means none does, so it is the host's own.
            None => {
                if unsafe { libc::flock(raw, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                    unsafe { libc::flock(raw, libc::LOCK_UN) };
                    return Claim::Frozen;
                }
                if errno() != libc::EWOULDBLOCK {
                    return Claim::Frozen;
                }
            }
        }
        // SAFETY: the fd is open. Joins another live box, or takes over one a killed box left; never waits, so an
        // exclusive lock (a box removing it, or the host's) freezes it as it is.
        if unsafe { libc::flock(raw, libc::LOCK_SH | libc::LOCK_NB) } != 0 {
            return Claim::Frozen;
        }
        // A box that exited between the open and the lock removed the name, leaving this inode orphaned.
        if still_named(&dir_fd, &name, &entry) {
            return Claim::Held(Placeholder {
                dir_fd,
                fd,
                name,
                entry,
            });
        }
    }
    Claim::Skipped
}

/// Whether `st` is the placeholder `id`: the same `(dev, ino)`, and a folder, or an empty regular file.
fn is_placeholder(st: &libc::stat, id: (libc::dev_t, libc::ino_t), is_dir: bool) -> bool {
    let kind = st.st_mode & libc::S_IFMT;
    (st.st_dev, st.st_ino) == id
        && match is_dir {
            true => kind == libc::S_IFDIR,
            false => kind == libc::S_IFREG && st.st_size == 0,
        }
}

/// Whether `st`, just opened at the name this box's mkdirat made, is that folder: mode 0500 and this user's.
#[allow(unsafe_code)]
fn made_here(st: &libc::stat) -> bool {
    st.st_mode & libc::S_IFMT == libc::S_IFDIR
        && st.st_mode & 0o7777 == DIR_MODE
        // SAFETY: geteuid has no preconditions.
        && st.st_uid == unsafe { libc::geteuid() }
}

/// Whether `name` in `dir` is still the very placeholder `entry` records.
fn still_named(dir: &OwnedFd, name: &CStr, entry: &Entry) -> bool {
    lstat_at(dir, name).is_some_and(|st| entry.is(&st))
}

/// What is at `name` in `dir` when it can't be opened: frozen as it is, unless it is a link or gone.
fn frozen_unless_link(dir: &OwnedFd, name: &CStr) -> Claim {
    match lstat_at(dir, name).is_some_and(|st| st.st_mode & libc::S_IFMT != libc::S_IFLNK) {
        true => Claim::Frozen,
        false => Claim::Skipped,
    }
}

/// The stat of `name` in `dir` itself, a link not followed, or `None` when there is none.
#[allow(unsafe_code)]
fn lstat_at(dir: &OwnedFd, name: &CStr) -> Option<libc::stat> {
    // SAFETY: `st` is written by fstatat; the folder fd and the NUL-terminated name live across the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let flags = libc::AT_SYMLINK_NOFOLLOW;
    (unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, flags) } == 0).then_some(st)
}

/// `fd`'s stat, or `None` when the kernel refuses.
#[allow(unsafe_code)]
fn fstat(fd: &OwnedFd) -> Option<libc::stat> {
    // SAFETY: `st` is written by fstat on an fd that lives across the call.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    (unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } == 0).then_some(st)
}

/// The calling thread's last OS error number.
fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
}
