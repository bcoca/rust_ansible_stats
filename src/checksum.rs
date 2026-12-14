//! Checksum helpers shared by the platform collectors.

use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use md5::Md5;
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};

/// Stream `path` through `algorithm` and return the lowercase hex digest.
///
/// The caller is responsible for validating `algorithm` for the target
/// platform: `sha224` is accepted by `ansible.builtin.stat` but not by
/// `ansible.windows.win_stat`.
pub fn checksum_for(path: &Path, algorithm: &str) -> io::Result<String> {
    match algorithm {
        "md5" => hash_with::<Md5>(path),
        "sha1" => hash_with::<Sha1>(path),
        "sha224" => hash_with::<Sha224>(path),
        "sha256" => hash_with::<Sha256>(path),
        "sha384" => hash_with::<Sha384>(path),
        "sha512" => hash_with::<Sha512>(path),
        _ => unreachable!("checksum_algorithm is validated before use"),
    }
}

fn hash_with<D: Digest>(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = D::new();
    let mut buffer = [0u8; 64 * 1024];

    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }

    let digest = hasher.finalize();
    Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
}
