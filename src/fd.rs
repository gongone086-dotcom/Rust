//! Per-process file descriptor table over the VFS (v2.32.0).
//!
//! Supports read-only handles (`O_RDONLY`) and write handles (`O_WRONLY`, which create or
//! truncate the file at open time). Writes append to the file content through `vfs::write`
//! (bounded to `MAX_FILE_SIZE`), and reads stream the file from the current offset so
//! repeated reads reach EOF. Handles are owned by the opening PID and are released on close
//! or when the owning process is reaped.

use crate::vfs;
use spin::Mutex;

pub const MAX_FDS: usize = 16;
pub const MAX_PATH: usize = 72;
pub const MAX_FILE_SIZE: usize = 4096;
/// Open for reading only (file must exist).
pub const O_RDONLY: u64 = 0;
/// Open for writing: create the file or truncate it to zero length.
pub const O_WRONLY: u64 = 1;

#[derive(Clone, Copy)]
struct OpenFile {
    pid: u32,
    path: [u8; MAX_PATH],
    path_len: usize,
    flags: u64,
    offset: usize,
}

static FDS: Mutex<[Option<OpenFile>; MAX_FDS]> = Mutex::new([None; MAX_FDS]);

fn copy_path(path: &str) -> Result<([u8; MAX_PATH], usize), &'static str> {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PATH || !path.starts_with('/') {
        return Err("invalid path");
    }
    let mut buf = [0u8; MAX_PATH];
    buf[..bytes.len()].copy_from_slice(bytes);
    Ok((buf, bytes.len()))
}

/// POSIX-style permission check: read access for `(uid, gid)` on a file with `st`.
fn may_read(uid: u32, gid: u32, st: &vfs::VfsStat) -> bool {
    if uid == 0 {
        return true;
    }
    if st.uid == uid {
        return (st.mode & 0o400) != 0;
    }
    if st.gid == gid {
        return (st.mode & 0o040) != 0;
    }
    (st.mode & 0o004) != 0
}

/// POSIX-style permission check: write access for `(uid, gid)`.
fn may_write(uid: u32, gid: u32, st: &vfs::VfsStat) -> bool {
    if uid == 0 {
        return true;
    }
    if st.uid == uid {
        return (st.mode & 0o200) != 0;
    }
    if st.gid == gid {
        return (st.mode & 0o020) != 0;
    }
    (st.mode & 0o002) != 0
}

/// Opens `path` for `pid` (credentials `uid`/`gid`) and returns a file descriptor index.
/// Enforces read/write permission bits; `O_WRONLY` creates a new file owned by the caller
/// (mode 0644) when it does not exist, otherwise truncates it.
pub fn open(pid: u32, uid: u32, gid: u32, path: &str, flags: u64) -> Result<usize, &'static str> {
    let (path_buf, path_len) = copy_path(path)?;
    if flags != O_RDONLY && flags != O_WRONLY {
        return Err("invalid flags");
    }
    match vfs::stat(path) {
        Ok(st) => {
            if st.is_dir {
                return Err("is a directory");
            }
            if flags == O_WRONLY {
                if !may_write(uid, gid, &st) {
                    return Err("permission denied");
                }
                vfs::write(path, &[]).map_err(|e| e.message())?;
            } else {
                if !may_read(uid, gid, &st) {
                    return Err("permission denied");
                }
                let _ = vfs::read(path).map_err(|e| e.message())?;
            }
        }
        Err(vfs::VfsError::NotFound) if flags == O_WRONLY => {
            // Create a new file owned by the caller.
            vfs::write_owned(path, &[], uid, gid).map_err(|e| e.message())?;
        }
        Err(e) => return Err(e.message()),
    }
    let mut table = FDS.lock();
    let Some(slot) = table.iter().position(|e| e.is_none()) else {
        return Err("too many open files");
    };
    table[slot] = Some(OpenFile {
        pid,
        path: path_buf,
        path_len,
        flags,
        offset: 0,
    });
    Ok(slot)
}

/// Reads up to `out.len()` bytes from `fd` starting at its current offset.
/// Returns 0 at end-of-file.
pub fn read(pid: u32, fd: usize, out: &mut [u8]) -> Result<usize, &'static str> {
    let (path_buf, path_len, offset) = {
        let table = FDS.lock();
        let Some(Some(f)) = table.get(fd) else {
            return Err("bad fd");
        };
        if f.pid != pid {
            return Err("bad fd");
        }
        if f.flags != O_RDONLY {
            return Err("not readable");
        }
        (f.path, f.path_len, f.offset)
    };
    let path = core::str::from_utf8(&path_buf[..path_len]).map_err(|_| "invalid path")?;
    let data = vfs::read(path).map_err(|e| e.message())?;
    if offset >= data.len() {
        return Ok(0);
    }
    let n = (data.len() - offset).min(out.len());
    out[..n].copy_from_slice(&data[offset..offset + n]);
    let mut table = FDS.lock();
    if let Some(Some(f)) = table.get_mut(fd) {
        if f.pid == pid && f.offset == offset {
            f.offset = offset + n;
        }
    }
    Ok(n)
}

/// Appends `data` to the file behind write handle `fd`.
pub fn write(pid: u32, fd: usize, data: &[u8]) -> Result<usize, &'static str> {
    let (path_buf, path_len) = {
        let table = FDS.lock();
        let Some(Some(f)) = table.get(fd) else {
            return Err("bad fd");
        };
        if f.pid != pid {
            return Err("bad fd");
        }
        if f.flags != O_WRONLY {
            return Err("not writable");
        }
        (f.path, f.path_len)
    };
    let path = core::str::from_utf8(&path_buf[..path_len]).map_err(|_| "invalid path")?;
    let mut content = vfs::read(path).unwrap_or_default();
    if content.len() + data.len() > MAX_FILE_SIZE {
        return Err("file too large");
    }
    content.extend_from_slice(data);
    vfs::write(path, &content).map_err(|e| e.message())?;
    Ok(data.len())
}

/// Closes descriptor `fd` owned by `pid`.
pub fn close(pid: u32, fd: usize) -> Result<(), &'static str> {
    let mut table = FDS.lock();
    if let Some(slot) = table.get_mut(fd) {
        if let Some(f) = slot {
            if f.pid == pid {
                *slot = None;
                return Ok(());
            }
        }
    }
    Err("bad fd")
}

/// Releases every descriptor owned by `pid` (called when the process is reaped).
pub fn close_all(pid: u32) {
    let mut table = FDS.lock();
    for slot in table.iter_mut() {
        if let Some(f) = slot {
            if f.pid == pid {
                *slot = None;
            }
        }
    }
}

/// Returns the size in bytes of the file at `path`.
pub fn size(path: &str) -> Result<usize, &'static str> {
    vfs::read(path).map(|data| data.len()).map_err(|e| e.message())
}

/// Changes the permission bits of `path`; only the owner or root (uid 0) may chmod.
pub fn chmod(uid: u32, path: &str, mode: u32) -> Result<(), &'static str> {
    let st = vfs::stat(path).map_err(|e| e.message())?;
    if uid != 0 && st.uid != uid {
        return Err("permission denied");
    }
    vfs::set_mode(path, mode).map_err(|e| e.message())
}

/// Self-test exercising open/write/close/open/read/EOF/close plus bad-fd rejection on RamFS.
pub fn self_test() -> bool {
    let pid = 0u32;
    let path = "/ram/fdselftest";
    let Ok(wfd) = open(pid, 0, 0, path, O_WRONLY) else {
        return false;
    };
    let payload = b"fd-selftest-payload";
    let wrote = write(pid, wfd, payload) == Ok(payload.len());
    let closed_w = close(pid, wfd).is_ok();
    let size_ok = size(path) == Ok(payload.len());
    let Ok(rfd) = open(pid, 0, 0, path, O_RDONLY) else {
        return false;
    };
    let mut buf = [0u8; 64];
    let n = read(pid, rfd, &mut buf).unwrap_or(0);
    let content_ok = n == payload.len() && &buf[..n] == payload;
    let eof_ok = read(pid, rfd, &mut buf).unwrap_or(1) == 0;
    let closed_r = close(pid, rfd).is_ok();
    let bad_fd_ok = close(pid, rfd).is_err();
    wrote && closed_w && size_ok && content_ok && eof_ok && closed_r && bad_fd_ok
}

/// Self-test for credentials, permission bits and symlinks: creates a file owned by uid
/// 1000, verifies write/read enforcement for uid 2000, chmod, root bypass, and symlink
/// creation/following/readlink.
pub fn perm_self_test() -> bool {
    let path = "/ram/permtest";
    let link = "/ram/permtest_link";
    let payload = b"owned-by-1000";
    let Ok(wfd) = open(0, 1000, 1000, path, O_WRONLY) else {
        return false;
    };
    let wrote = write(0, wfd, payload) == Ok(payload.len());
    let closed = close(0, wfd).is_ok();
    let stat_ok = matches!(
        vfs::stat(path),
        Ok(s) if s.uid == 1000 && s.gid == 1000 && s.mode == 0o644 && s.size == payload.len()
    );
    let deny_write = open(0, 2000, 2000, path, O_WRONLY).is_err();
    let chmod_ok = chmod(1000, path, 0o600).is_ok();
    let deny_chmod = chmod(2000, path, 0o666).is_err();
    let deny_read = open(0, 2000, 2000, path, O_RDONLY).is_err();
    let owner_ok = match open(0, 1000, 1000, path, O_RDONLY) {
        Ok(fd) => {
            let mut buf = [0u8; 32];
            let n = read(0, fd, &mut buf).unwrap_or(0);
            let ok = n == payload.len() && &buf[..n] == payload;
            let _ = close(0, fd);
            ok
        }
        Err(_) => false,
    };
    let root_ok = match open(0, 0, 0, path, O_RDONLY) {
        Ok(fd) => close(0, fd).is_ok(),
        Err(_) => false,
    };
    let link_ok = vfs::symlink(path, link, 1000, 1000).is_ok();
    let readlink_ok = vfs::readlink(link) == Ok(path.as_bytes().to_vec());
    let follow_ok = match open(0, 1000, 1000, link, O_RDONLY) {
        Ok(fd) => {
            let mut buf = [0u8; 32];
            let n = read(0, fd, &mut buf).unwrap_or(0);
            let ok = n == payload.len() && &buf[..n] == payload;
            let _ = close(0, fd);
            ok
        }
        Err(_) => false,
    };
    let _ = vfs::remove(link);
    wrote
        && closed
        && stat_ok
        && deny_write
        && chmod_ok
        && deny_chmod
        && deny_read
        && owner_ok
        && root_ok
        && link_ok
        && readlink_ok
        && follow_ok
}
