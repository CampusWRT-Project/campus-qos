//! Shared, bounded tmpfs transport for the producer and its trusted readers.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
};

pub const DIR: &str = "/tmp/campus-qos";
pub const SAFE_MS: u64 = (1 << 53) - 1;

pub fn now_ms() -> u64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: ts is initialized and writable for clock_gettime.
    if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut ts) } != 0 {
        return 0;
    }
    (ts.tv_sec as u64) * 1000 + (ts.tv_nsec as u64) / 1_000_000
}
pub fn boot() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/boot_id")?
        .trim()
        .to_owned())
}
pub fn nonce() -> io::Result<String> {
    Ok(fs::read_to_string("/proc/sys/kernel/random/uuid")?
        .trim()
        .replace('-', ""))
}
pub fn valid_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
pub fn digest(raw: &str) -> String {
    format!("{:x}", Sha256::digest(raw.as_bytes()))
}
pub fn number(v: &Value) -> Option<u32> {
    v.as_u64()?.try_into().ok()
}
fn private_dir(path: &Path) -> io::Result<()> {
    let dir = fs::symlink_metadata(path.parent().ok_or(io::ErrorKind::InvalidInput)?)?;
    if !dir.is_dir() || dir.mode() & 0o777 != 0o700 || dir.uid() != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(())
}
fn private_file(m: &fs::Metadata) -> bool {
    m.is_file() && m.uid() == 0 && m.mode() & 0o777 == 0o600 && m.nlink() == 1
}
pub fn read(path: &Path, limit: usize) -> io::Result<(String, fs::Metadata)> {
    private_dir(path)?;
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let m = file.metadata()?;
    if !private_file(&m) || m.len() > limit as u64 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    let mut data = String::with_capacity(m.len() as usize);
    file.take(limit as u64 + 1).read_to_string(&mut data)?;
    if data.len() as u64 != m.len() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok((data, m))
}
pub fn json_file(path: &str, limit: usize) -> Option<Value> {
    let (data, _) = read(Path::new(path), limit).ok()?;
    serde_json::from_str(&data).ok()
}
// Allow simultaneous replacement of receipts, obligations, admission,
// lease, mirror and minimum snapshots. Also leave space for metadata,
// independent writers and the optional file currently being composed.
pub fn detail_space(dir: &Path) -> bool {
    use std::{ffi::CString, os::unix::ffi::OsStrExt};
    let Ok(dir) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: dir is NUL terminated and the output is a writable statvfs.
    if unsafe { libc::statvfs(dir.as_ptr(), stats.as_mut_ptr()) } != 0 {
        return false;
    }
    // SAFETY: a successful statvfs initializes the output.
    let s = unsafe { stats.assume_init() };
    let block = s.f_frsize.max(1);
    let needed = [4, 4, 4, 4, 4, 4, 32, 32, 32, 16, 64, 64, 64, 64, 64, 64]
        .into_iter()
        .map(|kib| (kib as libc::c_ulong * 1024).div_ceil(block))
        .sum::<libc::c_ulong>();
    s.f_favail >= 20 && s.f_bavail >= needed as _ && s.f_bavail.saturating_sub(needed as _) >= 16
}

pub fn publish(name: &str, value: &Value, limit: usize) -> io::Result<()> {
    write_atomic(&Path::new(DIR).join(name), &value.to_string(), limit)
}
pub fn write_atomic(path: &Path, data: &str, limit: usize) -> io::Result<()> {
    private_dir(path)?;
    if data.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match fs::symlink_metadata(path) {
        Ok(m) if !private_file(&m) => return Err(io::ErrorKind::PermissionDenied.into()),
        Err(e) if e.kind() != io::ErrorKind::NotFound => return Err(e),
        _ => {}
    }
    replace(path, data)
}
fn replace(path: &Path, data: &str) -> io::Result<()> {
    let tmp = path.with_file_name(format!(".tmp-{}", nonce()?));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = file
        .write_all(data.as_bytes())
        .and_then(|()| fs::rename(&tmp, path));
    if result.is_err() {
        if let Err(e) = fs::remove_file(&tmp) {
            eprintln!("failed to clean temporary file: {e}");
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn atomic_write_preserves_destination_and_cleans_up_on_rename_error() {
        let dir = std::env::temp_dir().join(nonce().unwrap());
        fs::create_dir(&dir).unwrap();
        let path = dir.join("stats");
        replace(&path, "first").unwrap();
        replace(&path, "next").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "next");
        assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
        fs::remove_file(&path).unwrap();
        fs::create_dir(&path).unwrap();
        assert!(replace(&path, "unpublished").is_err());
        assert!(path.is_dir());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir(&path).unwrap();
        fs::remove_dir(&dir).unwrap();
    }
}
