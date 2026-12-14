//! Operating system detection and collector dispatch.
//!
//! The module behaves like `ansible.builtin.stat` on POSIX systems and like
//! `ansible.windows.win_stat` on Windows. Because an Ansible module is
//! executed on the target itself, the collector can be chosen at compile time
//! from the target the binary was built for; [`detect`] exposes that decision
//! as a value so argument validation and dispatch agree on it.

use serde::Serialize;

use crate::ModuleArgs;

#[cfg(unix)]
pub mod unix;
#[cfg(any(windows, test))]
pub mod windows;

/// Algorithms accepted by `ansible.builtin.stat`.
pub const UNIX_CHECKSUM_ALGORITHMS: [&str; 6] =
    ["md5", "sha1", "sha224", "sha256", "sha384", "sha512"];

/// Algorithms accepted by `ansible.windows.win_stat` (no `sha224`).
pub const WINDOWS_CHECKSUM_ALGORITHMS: [&str; 5] = ["md5", "sha1", "sha256", "sha384", "sha512"];

/// The platform whose output contract the module must follow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Os {
    /// POSIX systems, with Linux as the primary target.
    Unix,
    /// Microsoft Windows.
    Windows,
}

impl Os {
    /// Stable name used in debug output and error messages.
    pub fn name(self) -> &'static str {
        match self {
            Os::Unix => "unix",
            Os::Windows => "windows",
        }
    }

    /// Checksum algorithms accepted on this platform.
    pub fn checksum_algorithms(self) -> &'static [&'static str] {
        match self {
            Os::Unix => &UNIX_CHECKSUM_ALGORITHMS,
            Os::Windows => &WINDOWS_CHECKSUM_ALGORITHMS,
        }
    }
}

/// Detect the operating system this module is running on.
///
/// `std::env::consts::OS` is the OS the binary was compiled for, which is the
/// target Ansible copied the module to.
pub fn detect() -> Os {
    match std::env::consts::OS {
        "windows" => Os::Windows,
        _ => Os::Unix,
    }
}

/// Why a collector could not produce a result.
pub enum CollectError {
    /// The requested path does not exist (or is not accessible).
    ///
    /// `win_stat` reports a missing path as `{"exists": false}` rather than as
    /// an error, so only the POSIX collector returns this.
    #[cfg(unix)]
    NotFound,
    /// The module must fail with this message.
    Fatal(String),
}

/// Platform-specific result payload.
#[derive(Serialize)]
#[serde(untagged)]
pub enum Stat {
    #[cfg(unix)]
    Unix(unix::StatInfo),
    #[cfg(any(windows, test))]
    Windows(windows::WinStat),
}

/// A successful collection plus any non-fatal warnings to report.
pub struct Collected {
    pub stat: Stat,
    pub warnings: Vec<String>,
}

/// Run the collector for `os`.
pub fn collect(os: Os, params: &ModuleArgs) -> Result<Collected, CollectError> {
    match os {
        #[cfg(unix)]
        Os::Unix => {
            let path = std::path::PathBuf::from(unix::expand_path(&params.path));
            unix::collect(&path, params).map(|stat| Collected {
                stat: Stat::Unix(stat),
                warnings: Vec::new(),
            })
        }
        #[cfg(windows)]
        Os::Windows => {
            let outcome = windows::collect(params)?;
            Ok(Collected {
                stat: Stat::Windows(outcome.stat),
                warnings: outcome.warnings,
            })
        }
        #[allow(unreachable_patterns)]
        _ => Err(CollectError::Fatal(format!(
            "unsupported operating system: {}",
            std::env::consts::OS
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_the_build_target() {
        #[cfg(windows)]
        assert_eq!(detect(), Os::Windows);

        #[cfg(all(unix, not(windows)))]
        assert_eq!(detect(), Os::Unix);
    }

    #[test]
    fn checksum_choices_follow_each_contract() {
        assert!(Os::Unix.checksum_algorithms().contains(&"sha224"));
        assert!(!Os::Windows.checksum_algorithms().contains(&"sha224"));
        assert!(Os::Windows.checksum_algorithms().contains(&"sha512"));
    }

    #[test]
    fn windows_payload_serializes_untagged() {
        let stat = Stat::Windows(windows::WinStat::missing());
        let json = serde_json::to_value(stat).unwrap();
        assert_eq!(json, serde_json::json!({"exists": false}));
    }
}
