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

/// Opens `path` for `pid` and returns a file descriptor index.
pub fn open(pid: u32, path: &str, flags: u64) -> Result<usize, &'static str> {
    let (path_buf, path_len) = copy_path(path)?;
    if flags != O_RDONLY && flags != O_WRONLY {
        return Err("invalid flags");
    }
    if flags == O_WRONLY {
        // Create or truncate.
        vfs::write(path, &[]).map_err(|e| e.message())?;
    } else {
        // Must exist and be readable.
        let _ = vfs::read(path).map_err(|e| e.message())?;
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

/// Self-test exercising open/write/close/open/read/EOF/close plus bad-fd rejection on RamFS.
pub fn self_test() -> bool {
    let pid = 0u32;
    let path = "/ram/fdselftest";
    let Ok(wfd) = open(pid, path, O_WRONLY) else {
        return false;
    };
    let payload = b"fd-selftest-payload";
    let wrote = write(pid, wfd, payload) == Ok(payload.len());
    let closed_w = close(pid, wfd).is_ok();
    let size_ok = size(path) == Ok(payload.len());
    let Ok(rfd) = open(pid, path, O_RDONLY) else {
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
