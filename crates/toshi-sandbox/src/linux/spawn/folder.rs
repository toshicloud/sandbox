//! Helper executable resolution and per-sandbox private scratch directory lifecycle.

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::linux::argv::{Inner, Private, Programs, SYSTEM_BINS};
use crate::linux::plan::{Network, Plan};

pub(super) const PARENT: &str = "toshi-sandbox";
pub(super) const PREFIX: &str = "toshi-sandbox-";

/// The programs `plan` runs, each from a system folder.
pub(super) fn programs(plan: &Plan) -> Result<Programs, String> {
    let bwrap = find("bwrap")?;
    crate::linux::probe::verify_bwrap_binary(&bwrap)?;
    let runner = match plan.network {
        Network::Full { .. } => Some(runner()?),
        Network::None | Network::Proxied { .. } => None,
    };
    let pasta = match plan.network {
        Network::Full { .. } => Some(find("pasta")?),
        Network::None | Network::Proxied { .. } => None,
    };
    let socat = match plan.network {
        Network::Proxied { .. } => Some(find("socat")?),
        Network::None | Network::Full { .. } => None,
    };
    Ok(Programs {
        bwrap,
        runner,
        pasta,
        socat,
    })
}

/// The first executable `name` in the system folders.
pub(crate) fn find(name: &str) -> Result<String, String> {
    locate(name).ok_or_else(|| format!("{name} isn't installed in {}", SYSTEM_BINS.join(", ")))
}

/// The first executable `name` in the system folders, when there is one.
fn locate(name: &str) -> Option<String> {
    SYSTEM_BINS
        .iter()
        .map(|folder| format!("{folder}/{name}"))
        .find(|path| {
            fs::metadata(path)
                .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        })
}

/// The words that start the `netns` stage: a program pasta may run, then the words that make it run the ones
/// after. pasta's AppArmor profile in distro packaging runs only a program whose resolved path is under `/bin`
/// or `/usr/bin` unconfined, and this helper is wherever it was installed. `env` is that program where it is
/// a file there; a distro whose `env` is a link out of those folders gets `sh` instead.
pub(crate) fn runner() -> Result<Vec<String>, String> {
    for (name, words) in [
        ("env", Vec::new()),
        (
            "sh",
            ["-c", r#"exec "$@""#, "sh"].map(str::to_string).to_vec(),
        ),
    ] {
        let Some(program) = locate(name).filter(|program| resolves_in_system_bins(program)) else {
            continue;
        };
        return Ok(std::iter::once(program).chain(words).collect());
    }
    Err("no program pasta may run starts the network stage: /bin and /usr/bin hold neither an env nor a sh \
         that resolves there"
        .to_string())
}

/// Whether `path` resolves inside `/usr/bin` or `/bin`, the folders pasta's profile runs a program from: a
/// link into `/usr/lib` is outside them, as Ubuntu's `/usr/bin/env` is.
pub(crate) fn resolves_in_system_bins(path: &str) -> bool {
    ["/usr/bin/", "/bin/"]
        .iter()
        .any(|folder| fs::canonicalize(path).is_ok_and(|real| real.starts_with(folder)))
}

/// This spawn's own folder, removed when the spawn ends.
pub(crate) struct Folder(pub(crate) Private);

impl Folder {
    /// A new folder of this user's alone, with the helper's mount point, under [`parent`]. Leftovers of spawns
    /// whose helper is gone are swept first, so a killed helper's folder doesn't outlive it.
    pub(crate) fn make() -> Result<Folder, String> {
        let parent = parent()?;
        sweep(&parent);
        Folder::under(&parent)
    }

    /// A new folder of this user's alone under `base`, with the helper's mount point.
    pub(crate) fn under(base: &str) -> Result<Folder, String> {
        static COUNT: AtomicU32 = AtomicU32::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.subsec_nanos());
        let mut last = None;
        for _ in 0..16 {
            let n = COUNT.fetch_add(1, Ordering::SeqCst);
            let folder = format!("{base}/{PREFIX}{}-{nanos:x}-{n}", std::process::id());
            match fs::DirBuilder::new().mode(0o700).create(&folder) {
                Ok(()) => {
                    let private = Folder(Private { folder });
                    fs::OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(private.0.helper())
                        .map_err(|error| format!("the helper's mount point: {error}"))?;
                    return Ok(private);
                }
                Err(error) => last = Some(error),
            }
        }
        Err(format!(
            "no folder of its own under {base}: {}",
            last.map_or_else(String::new, |e| e.to_string())
        ))
    }

    /// Writes `inner` where the inner helper reads it, a new file of this user's alone.
    pub(crate) fn write(&self, inner: &Inner) -> Result<(), String> {
        let path = self.0.inner();
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .map_err(|error| format!("the inner plan {path}: {error}"))?;
        file.write_all(inner.word().as_bytes())
            .map_err(|error| format!("the inner plan {path}: {error}"))
    }
}

/// The folder every spawn's own folder goes in: one of this user's under `/tmp`, named from the uid alone, never
/// the environment, and checked as a real folder of this user's, mode 0700, or the spawn fails closed. Nothing at
/// spawn time moves it, so it fences each spawn from the next: `/run/user/<uid>` goes with the user's last session
/// while a box may still run, so a parent picked by whether it exists would let that box write a later spawn's
/// plan and socket. Another user may hold the name first, `/tmp` being sticky: the spawn then fails closed.
#[allow(unsafe_code)]
pub(crate) fn parent() -> Result<String, String> {
    // SAFETY: a plain read of this process's id.
    let uid = unsafe { libc::getuid() };
    let path = parent_path(uid);
    ensure(&path)?;
    Ok(path)
}

/// Where the parent goes: under `/tmp`, from the uid alone.
pub(crate) fn parent_path(uid: u32) -> String {
    format!("/tmp/{PARENT}-{uid}")
}

/// `path` made, or checked: a real folder of this user's, mode 0700, or the spawn fails closed.
#[allow(unsafe_code)]
pub(crate) fn ensure(path: &str) -> Result<(), String> {
    // SAFETY: a plain read of this process's id.
    let uid = unsafe { libc::getuid() };
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(format!("the spawn folder {path}: {error}")),
    }
    let meta =
        fs::symlink_metadata(path).map_err(|error| format!("the spawn folder {path}: {error}"))?;
    if !meta.is_dir() {
        return Err(format!("the spawn folder {path} is not a real folder"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(format!(
            "the spawn folder {path} has mode {mode:04o}, not 0700"
        ));
    }
    if meta.uid() != uid {
        return Err(format!("the spawn folder {path} belongs to another user"));
    }
    Ok(())
}

/// Removes what a killed helper left in `base`, the parent of every spawn folder: a folder of this user's whose
/// helper is gone. Only the names a helper makes go, so a folder holding anything else stays.
#[allow(unsafe_code)]
fn sweep(base: &str) {
    // SAFETY: a plain read of this process's id.
    let uid = unsafe { libc::getuid() };
    for entry in fs::read_dir(base).into_iter().flatten().flatten() {
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let Some(pid) = name
            .strip_prefix(PREFIX)
            .and_then(|rest| rest.split('-').next())
        else {
            continue;
        };
        let ours = entry
            .metadata()
            .is_ok_and(|meta| meta.is_dir() && std::os::unix::fs::MetadataExt::uid(&meta) == uid);
        if pid.parse::<u32>().is_err() || !ours || Path::new(&format!("/proc/{pid}")).exists() {
            continue;
        }
        drop(Folder(Private {
            folder: format!("{base}/{name}"),
        }));
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.socket());
        let _ = fs::remove_file(self.0.inner());
        let _ = fs::remove_file(self.0.helper());
        let _ = fs::remove_dir(&self.0.folder);
    }
}
