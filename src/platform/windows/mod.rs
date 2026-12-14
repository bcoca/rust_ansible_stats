//! Windows collector, compatible with `ansible.windows.win_stat`.

mod model;

pub use model::WinStat;

#[cfg(windows)]
mod collect;

#[cfg(windows)]
pub use collect::collect;
