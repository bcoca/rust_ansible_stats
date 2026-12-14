//! Windows metadata collection using the Win32 API.
//!
//! The field set, defaults and edge-case behaviour mirror
//! `plugins/modules/win_stat.ps1` from `ansible.windows`.

use std::ffi::c_void;
use std::fs;
use std::io;
use std::path::Path;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_MORE_DATA, GENERIC_READ, HLOCAL, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows_sys::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    LookupAccountSidW, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SID_NAME_USE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_HIDDEN,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_NONE, FindClose, FindFirstFileNameW,
    FindNextFileNameW, GetFileAttributesExW, GetFileExInfoStandard, GetFullPathNameW,
    GetVolumePathNameW, NetShareEnum, OPEN_EXISTING, SHARE_INFO_2, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

use super::model::{
    ReparseKind, WinStat, attribute_string, expand_percent_vars, filetime_to_unix_seconds,
    parse_reparse_buffer, windows_extension, windows_file_name,
};
use crate::ModuleArgs;
use crate::checksum::checksum_for;
use crate::platform::CollectError;

const FSCTL_GET_REPARSE_POINT: u32 = 0x0009_00A8;
const MAXIMUM_REPARSE_DATA_BUFFER_SIZE: usize = 16 * 1024;
const MAX_PATH_CHARS: usize = 260;
const MAX_FOLLOW_DEPTH: usize = 40;
const MAX_DIRECTORY_DEPTH: usize = 256;

/// A completed `win_stat` run.
pub struct Outcome {
    pub stat: WinStat,
    pub warnings: Vec<String>,
}

struct FileInfo {
    attributes: u32,
    size: u64,
    creation_time: f64,
    last_access_time: f64,
    last_write_time: f64,
    full_path: String,
}

struct LinkInfo {
    kind: ReparseKind,
    target: Option<String>,
    absolute: Option<String>,
    hard_targets: Vec<String>,
}

/// Collect the `win_stat` payload for the requested path.
pub fn collect(params: &ModuleArgs) -> Result<Outcome, CollectError> {
    let path = normalize_input_path(&params.path).map_err(CollectError::Fatal)?;
    let mut warnings = Vec::new();

    let mut current = path;
    let mut followed = 0usize;
    let (info, link) = loop {
        let info = match file_info(&current) {
            Some(info) => info,
            None => {
                return Ok(Outcome {
                    stat: WinStat::missing(),
                    warnings,
                });
            }
        };

        let link = link_info(&info.full_path, &info, &mut warnings);

        let next = if params.follow {
            match &link {
                Some(link)
                    if matches!(
                        link.kind,
                        ReparseKind::SymbolicLink | ReparseKind::JunctionPoint
                    ) =>
                {
                    link.absolute.clone()
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some(next) = next {
            followed += 1;
            if followed > MAX_FOLLOW_DEPTH {
                return Err(CollectError::Fatal(format!(
                    "Too many levels of symbolic links: {}",
                    info.full_path
                )));
            }
            current = next;
            continue;
        }

        break (info, link);
    };

    let attributes = info.attributes;
    let mut stat = WinStat {
        exists: true,
        attributes: Some(attribute_string(attributes)),
        isarchive: Some(attributes & FILE_ATTRIBUTE_ARCHIVE != 0),
        isdir: Some(false),
        ishidden: Some(attributes & FILE_ATTRIBUTE_HIDDEN != 0),
        isjunction: Some(false),
        islnk: Some(false),
        isreadonly: Some(attributes & FILE_ATTRIBUTE_READONLY != 0),
        isreg: Some(false),
        isshared: Some(false),
        nlink: Some(1),
        hlnk_targets: Some(Vec::new()),
        creationtime: Some(info.creation_time),
        lastaccesstime: Some(info.last_access_time),
        lastwritetime: Some(info.last_write_time),
        path: Some(info.full_path.clone()),
        filename: Some(windows_file_name(&info.full_path)),
        owner: Some(owner(&info.full_path)),
        ..WinStat::default()
    };

    if attributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
        stat.isdir = Some(true);

        match share_name(&info.full_path) {
            Ok(Some(name)) => {
                stat.isshared = Some(true);
                stat.sharename = Some(name);
            }
            Ok(None) => {}
            Err(error) => warnings.push(format!(
                "Failed to check share info for '{}': {error}",
                info.full_path
            )),
        }

        if params.get_size {
            stat.size = Some(directory_size(Path::new(&info.full_path), 0).unwrap_or(0));
        }
    } else {
        stat.extension = Some(windows_extension(&info.full_path));
        stat.isreg = Some(true);

        if params.get_checksum {
            match checksum_for(Path::new(&info.full_path), &params.checksum_algorithm) {
                Ok(checksum) => stat.checksum = Some(checksum),
                Err(error) => {
                    return Err(CollectError::Fatal(format!(
                        "Failed to get hash of file, set get_checksum to False to ignore this error: {error}"
                    )));
                }
            }
        }

        if params.get_size {
            stat.size = Some(info.size);
        }
    }

    if let Some(link) = link {
        match link.kind {
            ReparseKind::SymbolicLink => {
                stat.islnk = Some(true);
                stat.isreg = Some(false);
                stat.lnk_target = link.target;
                stat.lnk_source = link.absolute;
            }
            ReparseKind::JunctionPoint => {
                stat.isjunction = Some(true);
                stat.isreg = Some(false);
                stat.lnk_target = link.target;
                stat.lnk_source = link.absolute;
            }
            ReparseKind::HardLink => {
                stat.lnk_type = Some("hard".to_string());
                stat.nlink = Some(link.hard_targets.len() as u64);
                let current = info.full_path.to_lowercase();
                stat.hlnk_targets = Some(
                    link.hard_targets
                        .into_iter()
                        .filter(|target| target.to_lowercase() != current)
                        .collect(),
                );
            }
        }
    }

    Ok(Outcome { stat, warnings })
}

/// Apply the path handling of Ansible's `path` argument type on Windows.
fn normalize_input_path(input: &str) -> Result<String, String> {
    // Ansible leaves extended-length paths untouched.
    let expanded = if input.starts_with(r"\\?\") {
        input.to_string()
    } else {
        expand_percent_vars(input)
    };

    if expanded.chars().any(|character| {
        let code = character as u32;
        code < 0x20 || matches!(character, '"' | '<' | '>' | '|')
    }) {
        return Err("string value contains invalid path characters, cannot convert to path".into());
    }

    full_path(&expanded)
        .ok_or_else(|| format!("cannot convert path to an absolute path: {expanded}"))
}

fn full_path(path: &str) -> Option<String> {
    let wide = to_wide(path);
    let required =
        unsafe { GetFullPathNameW(wide.as_ptr(), 0, std::ptr::null_mut(), std::ptr::null_mut()) };
    if required == 0 {
        return None;
    }

    let mut buffer = vec![0u16; required as usize];
    let copied = unsafe {
        GetFullPathNameW(
            wide.as_ptr(),
            buffer.len() as u32,
            buffer.as_mut_ptr(),
            std::ptr::null_mut(),
        )
    };
    if copied == 0 || copied as usize > buffer.len() {
        return None;
    }

    Some(String::from_utf16_lossy(&buffer[..copied as usize]))
}

fn file_info(path: &str) -> Option<FileInfo> {
    let wide = to_wide(path);
    let mut data = WIN32_FILE_ATTRIBUTE_DATA::default();
    let success = unsafe {
        GetFileAttributesExW(
            wide.as_ptr(),
            GetFileExInfoStandard,
            &mut data as *mut _ as *mut c_void,
        )
    };
    if success == 0 {
        // `Get-AnsibleItem -ErrorAction SilentlyContinue` returns $null for any
        // failure, so every error is reported as a missing path.
        return None;
    }

    let full_path = full_path(path)?;
    let size = ((data.nFileSizeHigh as u64) << 32) | data.nFileSizeLow as u64;

    Some(FileInfo {
        attributes: data.dwFileAttributes,
        size,
        creation_time: filetime_to_unix_seconds(
            data.ftCreationTime.dwHighDateTime,
            data.ftCreationTime.dwLowDateTime,
        ),
        last_access_time: filetime_to_unix_seconds(
            data.ftLastAccessTime.dwHighDateTime,
            data.ftLastAccessTime.dwLowDateTime,
        ),
        last_write_time: filetime_to_unix_seconds(
            data.ftLastWriteTime.dwHighDateTime,
            data.ftLastWriteTime.dwLowDateTime,
        ),
        full_path,
    })
}

fn link_info(path: &str, info: &FileInfo, warnings: &mut Vec<String>) -> Option<LinkInfo> {
    if info.attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return match reparse_link(path) {
            Ok(link) => Some(link),
            Err(error) => {
                warnings.push(format!("Failed to check/get link info for file: {error}"));
                None
            }
        };
    }

    if info.attributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return match hard_link_info(path) {
            Ok(link) => link,
            Err(error) => {
                warnings.push(format!("Failed to check/get link info for file: {error}"));
                None
            }
        };
    }

    None
}

fn reparse_link(path: &str) -> Result<LinkInfo, String> {
    let wide = to_wide(path);
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_NONE,
            std::ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(format!(
            "CreateFile({path}) failed: {}",
            io::Error::last_os_error()
        ));
    }

    let mut buffer = vec![0u8; MAXIMUM_REPARSE_DATA_BUFFER_SIZE];
    let mut returned = 0u32;
    let success = unsafe {
        DeviceIoControl(
            handle,
            FSCTL_GET_REPARSE_POINT,
            std::ptr::null(),
            0,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len() as u32,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    unsafe { CloseHandle(handle) };

    if success == 0 {
        return Err(format!(
            "DeviceIoControl() failed for file at {path}: {}",
            io::Error::last_os_error()
        ));
    }

    let parsed = parse_reparse_buffer(&buffer[..returned as usize])?;
    let absolute = if parsed.relative {
        let directory = parent_directory(path);
        let combined = join_path(&directory, &parsed.target);
        full_path(&combined)
            .ok_or_else(|| format!("failed to resolve link target for {path}: {combined}"))?
    } else {
        parsed.target.clone()
    };

    Ok(LinkInfo {
        kind: parsed.kind,
        target: Some(parsed.target),
        absolute: Some(absolute),
        hard_targets: Vec::new(),
    })
}

fn hard_link_info(path: &str) -> Result<Option<LinkInfo>, String> {
    let wide = to_wide(path);
    let mut volume_buffer = vec![0u16; MAX_PATH_CHARS];
    let success = unsafe {
        GetVolumePathNameW(
            wide.as_ptr(),
            volume_buffer.as_mut_ptr(),
            volume_buffer.len() as u32,
        )
    };
    if success == 0 {
        return Err(format!(
            "GetVolumePathName() failed for {path}: {}",
            io::Error::last_os_error()
        ));
    }
    let volume = string_until_nul(&volume_buffer);

    let mut buffer = vec![0u16; MAX_PATH_CHARS];
    let mut length = buffer.len() as u32;
    let handle = unsafe { FindFirstFileNameW(wide.as_ptr(), 0, &mut length, buffer.as_mut_ptr()) };
    if handle == INVALID_HANDLE_VALUE {
        return Ok(None);
    }

    let mut targets = Vec::new();
    loop {
        let name = string_until_nul(&buffer);
        let relative = name.strip_prefix('\\').unwrap_or(&name);
        targets.push(join_path(&volume, relative));

        length = buffer.len() as u32;
        if unsafe { FindNextFileNameW(handle, &mut length, buffer.as_mut_ptr()) } == 0 {
            break;
        }
    }
    unsafe { FindClose(handle) };

    if targets.len() > 1 {
        Ok(Some(LinkInfo {
            kind: ReparseKind::HardLink,
            target: None,
            absolute: None,
            hard_targets: targets,
        }))
    } else {
        Ok(None)
    }
}

fn owner(path: &str) -> Option<String> {
    let wide = to_wide(path);
    let mut sid: PSID = std::ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = std::ptr::null_mut();

    let status = unsafe {
        GetNamedSecurityInfoW(
            wide.as_ptr(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut sid,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };

    let account = if status == 0 && !sid.is_null() {
        account_name(sid)
    } else {
        None
    };

    if !descriptor.is_null() {
        unsafe { LocalFree(descriptor as HLOCAL) };
    }

    account
}

fn account_name(sid: PSID) -> Option<String> {
    let mut name_length = 0u32;
    let mut domain_length = 0u32;
    let mut sid_type: SID_NAME_USE = 0;

    // First call sizes the buffers; the return value is expected to be false.
    unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            std::ptr::null_mut(),
            &mut name_length,
            std::ptr::null_mut(),
            &mut domain_length,
            &mut sid_type,
        )
    };

    if name_length == 0 {
        return None;
    }

    let mut name = vec![0u16; name_length as usize];
    let mut domain = vec![0u16; domain_length.max(1) as usize];
    let mut name_length = name.len() as u32;
    let mut domain_length = domain.len() as u32;

    let success = unsafe {
        LookupAccountSidW(
            std::ptr::null(),
            sid,
            name.as_mut_ptr(),
            &mut name_length,
            domain.as_mut_ptr(),
            &mut domain_length,
            &mut sid_type,
        )
    };
    if success == 0 {
        return None;
    }

    let name = string_until_nul(&name[..name_length.min(name.len() as u32) as usize]).to_string();
    let domain =
        string_until_nul(&domain[..domain_length.min(domain.len() as u32) as usize]).to_string();

    if domain.is_empty() {
        Some(name)
    } else {
        Some(format!("{domain}\\{name}"))
    }
}

/// `Win32_Share` lookup, matching the `Get-CimInstance` filter in `win_stat`.
fn share_name(path: &str) -> Result<Option<String>, String> {
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let mut entries_read = 0u32;
    let mut total_entries = 0u32;
    let mut resume_handle = 0u32;

    let status = unsafe {
        NetShareEnum(
            std::ptr::null(),
            2,
            &mut buffer,
            u32::MAX,
            &mut entries_read,
            &mut total_entries,
            &mut resume_handle,
        )
    };

    if status != 0 && status != ERROR_MORE_DATA {
        return Err(format!("NetShareEnum failed with error {status}"));
    }

    let mut found = None;
    if !buffer.is_null() {
        let entries = buffer.cast::<SHARE_INFO_2>();
        for index in 0..entries_read as usize {
            let entry = unsafe { &*entries.add(index) };
            if let Some(share_path) = unsafe { wide_ptr_to_string(entry.shi2_path) }
                && share_path.to_lowercase() == path.to_lowercase()
            {
                found = unsafe { wide_ptr_to_string(entry.shi2_netname) };
                break;
            }
        }
        unsafe { NetApiBufferFree(buffer as *const c_void) };
    }

    Ok(found)
}

fn directory_size(path: &Path, depth: usize) -> Option<u64> {
    if depth > MAX_DIRECTORY_DEPTH {
        return None;
    }

    let mut total = 0u64;
    for entry in fs::read_dir(path).ok()? {
        let entry = entry.ok()?;
        let entry_path = entry.path();
        let metadata = fs::symlink_metadata(&entry_path).ok()?;

        // .NET's EnumerateFiles recurses into directory reparse points but a
        // file symlink contributes the length stored in its own metadata.
        if metadata.file_type().is_dir() {
            total = total.saturating_add(directory_size(&entry_path, depth + 1)?);
        } else {
            total = total.saturating_add(metadata.len());
        }
    }

    Some(total)
}

fn parent_directory(path: &str) -> String {
    let trimmed = path.trim_end_matches(['\\', '/']);
    match trimmed.rfind(['\\', '/']) {
        Some(0) => "\\".to_string(),
        Some(index) => trimmed[..index].to_string(),
        None => ".".to_string(),
    }
}

fn join_path(base: &str, target: &str) -> String {
    let rooted =
        target.starts_with('\\') || target.starts_with('/') || target.chars().nth(1) == Some(':');
    if rooted {
        return target.to_string();
    }

    if base.ends_with(['\\', '/']) {
        format!("{base}{target}")
    } else {
        format!("{base}\\{target}")
    }
}

fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

fn string_until_nul(buffer: &[u16]) -> String {
    let length = buffer
        .iter()
        .position(|unit| *unit == 0)
        .unwrap_or(buffer.len());
    String::from_utf16_lossy(&buffer[..length])
}

unsafe fn wide_ptr_to_string(pointer: *const u16) -> Option<String> {
    if pointer.is_null() {
        return None;
    }

    let mut length = 0usize;
    while unsafe { *pointer.add(length) } != 0 {
        length += 1;
    }

    Some(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(pointer, length)
    }))
}
