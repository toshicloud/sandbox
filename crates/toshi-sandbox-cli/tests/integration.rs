//! Linux live tests run commands with the CLI binary as the spawn helper.
#![deny(unsafe_code)]

#[cfg(target_os = "linux")]
#[path = "integration/linux_live.rs"]
mod linux_live;

#[cfg(target_os = "linux")]
#[path = "integration/listen.rs"]
mod listen;
