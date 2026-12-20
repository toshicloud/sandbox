//! Test trees with canonical paths, removed on drop.
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

pub struct ScratchDir(PathBuf);

impl ScratchDir {
    pub fn canonical(tag: &str) -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("{tag}-{}-{id}", std::process::id()));
        std::fs::create_dir(&root).expect("create test directory");
        Self(root.canonicalize().expect("resolve test directory"))
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
    pub fn join(&self, name: impl AsRef<Path>) -> PathBuf {
        self.path().join(name)
    }
    pub fn mkdir(&self, name: impl AsRef<Path>) {
        std::fs::create_dir_all(self.join(name)).expect("create test subtree");
    }
    pub fn write(&self, name: impl AsRef<Path>, data: impl AsRef<[u8]>) {
        let path = self.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).expect("create test parent");
        std::fs::write(path, data).expect("write fixture");
    }
}
impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
