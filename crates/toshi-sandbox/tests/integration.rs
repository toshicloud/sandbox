//! The seatbelt sandbox from outside the crate. On macOS, `macos_live` runs real commands under the profiles
//! `Prepare` renders. No other system has `sandbox-exec`, so anywhere else this binary holds no tests.
#![forbid(unsafe_code)]

#[cfg(target_os = "macos")]
#[path = "integration/macos_live.rs"]
mod macos_live;
