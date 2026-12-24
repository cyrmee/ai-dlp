//! Where a connection that the system's firewall handed to the proxy was going. Each system's
//! firewall is asked in its own way: conntrack on Linux, pf on macOS.

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
pub(crate) use linux::original_destination;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::open_firewall;
#[cfg(target_os = "macos")]
pub(crate) use macos::original_destination;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::original_destination;
#[cfg(windows)]
pub use windows::{ended, turned};
