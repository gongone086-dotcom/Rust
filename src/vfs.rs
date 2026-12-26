//! Minimal Virtual File System (VFS) layer that unifies the in-memory RamFS and the FAT32
//! volume behind absolute paths:
//!
//! - `/`          virtual root listing the mount points
//! - `/ram`       RamFS mount (read/write)
//! - `/fat`       FAT32 mount (read/write root directory, 8.3 names)
//! - `/ram/name`  or a bare `name` (backwards compatible) -> RamFS file
//! - `/fat/NAME`  -> FAT32 file
//!
//! Only single-component file names below a mount are supported for now; nested directories
//! and per-inode permissions are future work.

use crate::{ext2, fat, ramfs};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VfsError {
    NotFound,
    InvalidPath,
    ReadOnly,
    Unsupported,
    Io,
    NoSpace,
    InvalidName,
    DirectoryFull,
}

impl VfsError {
    pub fn message(self) -> &'static str {
        match self {
            VfsError::NotFound => "not found",
            VfsError::InvalidPath => "invalid path",
            VfsError::ReadOnly => "read-only",
            VfsError::Unsupported => "operation not supported",
            VfsError::Io => "I/O error",
            VfsError::NoSpace => "no space left",
            VfsError::InvalidName => "invalid file name",
            VfsError::DirectoryFull => "directory full",
        }
    }
}

#[derive(Clone)]
pub struct VfsEntry {
    pub name: String,
    pub size: usize,
    pub is_dir: bool,
    pub read_only: bool,
    pub fs: &'static str,
}

/// Metadata returned by [`stat`] (owner/mode are tracked natively on RamFS; FAT32/ext2
/// entries report uid/gid 0 and default permission bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsStat {
    pub size: usize,
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    pub is_dir: bool,
    pub is_symlink: bool,
    /// Stable synthetic inode number for the resolved path (v2.42.0).
    pub ino: u64,
}

// ---------------------------------------------------------------------------------------
// Dentry cache + synthetic inode numbers (v2.42.0)
// ---------------------------------------------------------------------------------------

const DENTRY_SLOTS: usize = 64;
const DENTRY_PATH_MAX: usize = 72;

#[derive(Clone, Copy)]
struct Dentry {
    path: [u8; DENTRY_PATH_MAX],
    path_len: u8,
    valid: bool,
    stat: VfsStat,
    lru: u64,
}

impl Dentry {
    const fn empty() -> Self {
        Self {
            path: [0u8; DENTRY_PATH_MAX],
            path_len: 0,
            valid: false,
            stat: VfsStat {
                size: 0,
                uid: 0,
                gid: 0,
                mode: 0,
                is_dir: false,
                is_symlink: false,
                ino: 0,
            },
            lru: 0,
        }
    }
}

struct DentryCache {
    entries: [Dentry; DENTRY_SLOTS],
    hits: u64,
    misses: u64,
    invalidations: u64,
    clock: u64,
}

impl DentryCache {
    const fn new() -> Self {
        Self {
            entries: [Dentry::empty(); DENTRY_SLOTS],
            hits: 0,
            misses: 0,
            invalidations: 0,
            clock: 0,
        }
    }
}

static DENTRY_CACHE: Mutex<DentryCache> = Mutex::new(DentryCache::new());

/// Deterministic synthetic inode number for a mount + path (FNV-1a 64-bit, never zero).
fn ino_for(mount_tag: u8, name: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in core::iter::once(mount_tag).chain(name.as_bytes().iter().copied()) {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x1000_0000_01b3);
    }
    if hash == 0 {
        1
    } else {
        hash
    }
}

fn cache_lookup(path: &str) -> Option<VfsStat> {
    let bytes = path.as_bytes();
    if bytes.len() > DENTRY_PATH_MAX {
        return None;
    }
    let mut cache = DENTRY_CACHE.lock();
    cache.clock = cache.clock.wrapping_add(1);
    let now = cache.clock;
    for entry in cache.entries.iter_mut() {
        if entry.valid && entry.path_len as usize == bytes.len() && &entry.path[..bytes.len()] == bytes {
            entry.lru = now;
            let stat = entry.stat;
            cache.hits += 1;
            return Some(stat);
        }
    }
    cache.misses += 1;
    None
}

fn cache_store(path: &str, stat: &VfsStat) {
    let bytes = path.as_bytes();
    if bytes.is_empty() || bytes.len() > DENTRY_PATH_MAX {
        return;
    }
    let mut cache = DENTRY_CACHE.lock();
    cache.clock = cache.clock.wrapping_add(1);
    let now = cache.clock;
    let mut slot: Option<usize> = None;
    let mut lru_slot = 0usize;
    let mut lru_val = u64::MAX;
    for (i, entry) in cache.entries.iter().enumerate() {
        if entry.valid && entry.path_len as usize == bytes.len() && &entry.path[..bytes.len()] == bytes {
            slot = Some(i);
            break;
        }
        if !entry.valid && slot.is_none() {
            slot = Some(i);
        }
        if entry.valid && entry.lru < lru_val {
            lru_val = entry.lru;
            lru_slot = i;
        }
    }
    let idx = match slot {
        Some(i) => i,
        None => lru_slot,
    };
    let entry = &mut cache.entries[idx];
    entry.path = [0u8; DENTRY_PATH_MAX];
    entry.path[..bytes.len()].copy_from_slice(bytes);
    entry.path_len = bytes.len() as u8;
    entry.valid = true;
    entry.stat = *stat;
    entry.lru = now;
}

/// Drops cached entries for `path` and everything below it (prefix `path/`).
pub fn cache_invalidate(path: &str) {
    let trimmed = path.trim();
    let bytes = trimmed.as_bytes();
    let mut cache = DENTRY_CACHE.lock();
    let mut removed = 0u64;
    for entry in cache.entries.iter_mut() {
        if !entry.valid {
            continue;
        }
        let len = entry.path_len as usize;
        let ep = &entry.path[..len];
        let same = ep == bytes;
        let child = len > bytes.len() && ep.starts_with(bytes) && ep[bytes.len()] == b'/';
        if same || child {
            entry.valid = false;
            removed += 1;
        }
    }
    cache.invalidations += removed;
}

/// Flushes the whole dentry cache (used by mount-wide mutations).
pub fn cache_flush() {
    let mut cache = DENTRY_CACHE.lock();
    let mut removed = 0u64;
    for entry in cache.entries.iter_mut() {
        if entry.valid {
            entry.valid = false;
            removed += 1;
        }
    }
    cache.invalidations += removed;
}

/// Dentry cache counters: `(hits, misses, invalidations, live_entries)`.
pub fn cache_stats() -> (u64, u64, u64, usize) {
    let cache = DENTRY_CACHE.lock();
    let live = cache.entries.iter().filter(|e| e.valid).count();
    (cache.hits, cache.misses, cache.invalidations, live)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mount {
    Ram,
    Fat,
    Ext2,
}

enum Target {
    Root,
    MountRoot(Mount),
    File(Mount, String),
}

fn resolve(path: &str) -> Result<Target, VfsError> {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return Err(VfsError::InvalidPath);
    }
    let segments: Vec<&str> = trimmed.split('/').filter(|s| !s.is_empty()).collect();
    if segments.is_empty() {
        return Ok(Target::Root);
    }
    if segments.iter().any(|s| *s == "." || *s == "..") {
        return Err(VfsError::InvalidPath);
    }
    let (mount, rest) = match segments[0] {
        "ram" => (Mount::Ram, &segments[1..]),
        "fat" => (Mount::Fat, &segments[1..]),
        "ext2" => (Mount::Ext2, &segments[1..]),
        _ => (Mount::Ram, &segments[..]), // bare name defaults to RamFS (legacy shell usage)
    };
    if rest.is_empty() {
        return Ok(Target::MountRoot(mount));
    }
    // FAT32 and ext2 support nested directories; RamFS is flat.
    if rest.len() > 1 && mount == Mount::Ram {
        return Err(VfsError::InvalidPath);
    }
    Ok(Target::File(mount, String::from(rest.join("/"))))
}

fn map_ramfs_error(err: &'static str) -> VfsError {
    if err.contains("not found") {
        VfsError::NotFound
    } else if err.contains("read-only") {
        VfsError::ReadOnly
    } else if err.contains("invalid filename") || err.contains("invalid file") {
        VfsError::InvalidName
    } else if err.contains("too many files") {
        VfsError::DirectoryFull
    } else if err.contains("full") || err.contains("too large") {
        VfsError::NoSpace
    } else if err.contains("symlink") || err.contains("exists") || err.contains("directory") {
        VfsError::Unsupported
    } else {
        VfsError::Io
    }
}

/// Follows RamFS symbolic links (up to 4 levels) and returns the final VFS path.
fn follow_symlinks(path: &str, depth: usize) -> Result<String, VfsError> {
    if depth > 4 {
        return Err(VfsError::InvalidPath);
    }
    match resolve(path)? {
        Target::File(Mount::Ram, name) => {
            if let Some(target) = ramfs::readlink(&name) {
                let next = if target.starts_with('/') {
                    target
                } else {
                    format!("/ram/{}", target)
                };
                return follow_symlinks(&next, depth + 1);
            }
            Ok(String::from(path.trim()))
        }
        _ => Ok(String::from(path.trim())),
    }
}

fn map_fat_error(err: &'static str) -> VfsError {
    if err.contains("name") {
        VfsError::InvalidName
    } else if err.contains("no free clusters") {
        VfsError::NoSpace
    } else if err.contains("directory full") {
        VfsError::DirectoryFull
    } else if err.contains("directory") {
        VfsError::InvalidPath
    } else if err.contains("too large") {
        VfsError::NoSpace
    } else {
        VfsError::Io
    }
}

/// Lists a directory: `/`, a mount root (`/ram`, `/fat`), or a single mount with trailing `/`.
pub fn list(path: &str) -> Result<Vec<VfsEntry>, VfsError> {
    match resolve(path)? {
        Target::Root => Ok(vec![
            VfsEntry {
                name: String::from("ram"),
                size: 0,
                is_dir: true,
                read_only: false,
                fs: "vfs",
            },
            VfsEntry {
                name: String::from("fat"),
                size: 0,
                is_dir: true,
                read_only: false,
                fs: "vfs",
            },
            VfsEntry {
                name: String::from("ext2"),
                size: 0,
                is_dir: true,
                read_only: true,
                fs: "vfs",
            },
        ]),
        Target::MountRoot(Mount::Ram) => Ok(ramfs::list()
            .into_iter()
            .map(|(name, size, ro)| VfsEntry {
                name,
                size,
                is_dir: false,
                read_only: ro,
                fs: "ramfs",
            })
            .collect()),
        Target::MountRoot(Mount::Fat) => list_fat(&String::new()),
        Target::File(Mount::Fat, path) => list_fat(&path),
        Target::MountRoot(Mount::Ext2) => list_ext2(""),
        Target::File(Mount::Ext2, path) => list_ext2(&path),
        Target::File(Mount::Ram, _) => Err(VfsError::InvalidPath),
    }
}

fn list_ext2(path: &str) -> Result<Vec<VfsEntry>, VfsError> {
    let vol = ext2::volume().ok_or(VfsError::NotFound)?;
    let entries = ext2::list_path(&vol, path).ok_or(VfsError::NotFound)?;
    Ok(entries
        .into_iter()
        .map(|e| VfsEntry {
            name: e.name,
            size: e.size as usize,
            is_dir: e.is_dir,
            read_only: true,
            fs: "ext2",
        })
        .collect())
}

fn list_fat(path: &str) -> Result<Vec<VfsEntry>, VfsError> {
    let vol = fat::volume().ok_or(VfsError::NotFound)?;
    let entries = fat::list_path(&vol, path).ok_or(VfsError::NotFound)?;
    Ok(entries
        .into_iter()
        .map(|e| VfsEntry {
            name: e.name,
            size: e.size as usize,
            is_dir: e.is_dir,
            read_only: false,
            fs: "fat32",
        })
        .collect())
}

/// Reads a whole file into a freshly allocated buffer (follows RamFS symlinks).
pub fn read(path: &str) -> Result<Vec<u8>, VfsError> {
    let resolved = follow_symlinks(path, 0)?;
    let path = resolved.as_str();
    match resolve(path)? {
        Target::File(Mount::Ram, name) => {
            let mut out = Vec::new();
            match ramfs::with_file(&name, |data| out.extend_from_slice(data)) {
                Some(()) => Ok(out),
                None => Err(VfsError::NotFound),
            }
        }
        Target::File(Mount::Fat, name) => {
            let vol = fat::volume().ok_or(VfsError::NotFound)?;
            let entry = fat::find_path(&vol, &name).ok_or(VfsError::NotFound)?;
            if entry.is_dir {
                return Err(VfsError::InvalidPath);
            }
            let mut buf = vec![0u8; entry.size as usize];
            match fat::read_entry(&vol, &entry, &mut buf) {
                Some(n) => {
                    buf.truncate(n);
                    Ok(buf)
                }
                None => Err(VfsError::Io),
            }
        }
        Target::File(Mount::Ext2, name) => {
            let vol = ext2::volume().ok_or(VfsError::NotFound)?;
            let entry = ext2::find_path(&vol, &name).ok_or(VfsError::NotFound)?;
            if entry.is_dir {
                return Err(VfsError::InvalidPath);
            }
            let mut buf = vec![0u8; entry.size as usize];
            match ext2::read_file(&vol, entry.inode, &mut buf) {
                Some(n) => {
                    buf.truncate(n);
                    Ok(buf)
                }
                None => Err(VfsError::Io),
            }
        }
        _ => Err(VfsError::InvalidPath),
    }
}

/// Creates or overwrites a file on the selected mount (follows RamFS symlinks).
pub fn write(path: &str, data: &[u8]) -> Result<usize, VfsError> {
    let resolved = follow_symlinks(path, 0)?;
    let path = resolved.as_str();
    cache_invalidate(path);
    match resolve(path)? {
        Target::File(Mount::Ram, name) => {
            ramfs::write(&name, data).map_err(|e| map_ramfs_error(e))
        }
        Target::File(Mount::Fat, name) => {
            let vol = fat::volume().ok_or(VfsError::NotFound)?;
            fat::write_file_path(&vol, &name, data).map_err(|e| map_fat_error(e))
        }
        Target::File(Mount::Ext2, name) => {
            let vol = ext2::volume().ok_or(VfsError::NotFound)?;
            ext2::write_file_path(&vol, &name, data).map_err(|e| map_ext2_error(e))
        }
        _ => Err(VfsError::InvalidPath),
    }
}

/// Removes a file (RamFS) or a file/empty directory (FAT32 / ext2).
pub fn remove(path: &str) -> Result<(), VfsError> {
    cache_invalidate(path);
    match resolve(path)? {
        Target::File(Mount::Ram, name) => ramfs::remove(&name).map_err(|e| map_ramfs_error(e)),
        Target::File(Mount::Fat, name) => {
            let vol = fat::volume().ok_or(VfsError::NotFound)?;
            fat::delete_path(&vol, &name).map_err(|e| map_fat_error(e))
        }
        Target::File(Mount::Ext2, name) => {
            let vol = ext2::volume().ok_or(VfsError::NotFound)?;
            ext2::delete_path(&vol, &name).map_err(|e| map_ext2_error(e))
        }
        _ => Err(VfsError::InvalidPath),
    }
}

/// Creates a directory (FAT32 / ext2; RamFS is flat).
pub fn mkdir(path: &str) -> Result<(), VfsError> {
    cache_invalidate(path);
    match resolve(path)? {
        Target::File(Mount::Fat, name) => {
            let vol = fat::volume().ok_or(VfsError::NotFound)?;
            fat::mkdir_path(&vol, &name).map_err(|e| map_fat_error(e))
        }
        Target::File(Mount::Ram, _) => Err(VfsError::Unsupported),
        Target::File(Mount::Ext2, name) => {
            let vol = ext2::volume().ok_or(VfsError::NotFound)?;
            ext2::mkdir_path(&vol, &name).map_err(|e| map_ext2_error(e))
        }
        _ => Err(VfsError::InvalidPath),
    }
}

/// Creates/overwrites a file owned by `uid`/`gid` (owner applied only when the file is
/// newly created on RamFS).
pub fn write_owned(path: &str, data: &[u8], uid: u32, gid: u32) -> Result<usize, VfsError> {
    let resolved = follow_symlinks(path, 0)?;
    let p = resolved.as_str();
    cache_invalidate(p);
    match resolve(p)? {
        Target::File(Mount::Ram, name) => {
            ramfs::write_owned(&name, data, uid, gid).map_err(|e| map_ramfs_error(e))
        }
        _ => write(p, data),
    }
}

/// Returns metadata (size, owner, group, mode, type, inode) for `path` (follows symlinks).
/// Served from the dentry cache when possible; mutations invalidate affected entries.
pub fn stat(path: &str) -> Result<VfsStat, VfsError> {
    let resolved = follow_symlinks(path, 0)?;
    let p = resolved.as_str();
    if let Some(st) = cache_lookup(p) {
        return Ok(st);
    }
    let st = stat_uncached(p)?;
    cache_store(p, &st);
    Ok(st)
}

fn stat_uncached(p: &str) -> Result<VfsStat, VfsError> {
    match resolve(p)? {
        Target::Root => Ok(VfsStat {
            size: 0,
            uid: 0,
            gid: 0,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
            ino: 1,
        }),
        Target::MountRoot(mount) => Ok(VfsStat {
            size: 0,
            uid: 0,
            gid: 0,
            mode: 0o755,
            is_dir: true,
            is_symlink: false,
            ino: match mount {
                Mount::Ram => 2,
                Mount::Fat => 3,
                Mount::Ext2 => 4,
            },
        }),
        Target::File(Mount::Ram, name) => match ramfs::stat(&name) {
            Some((size, uid, gid, mode, is_sym)) => Ok(VfsStat {
                size,
                uid,
                gid,
                mode,
                is_dir: false,
                is_symlink: is_sym,
                ino: ino_for(1, &name),
            }),
            None => Err(VfsError::NotFound),
        },
        Target::File(Mount::Fat, name) => {
            let vol = fat::volume().ok_or(VfsError::NotFound)?;
            let entry = fat::find_path(&vol, &name).ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                size: entry.size as usize,
                uid: 0,
                gid: 0,
                mode: if entry.is_dir { 0o755 } else { 0o644 },
                is_dir: entry.is_dir,
                is_symlink: false,
                ino: ino_for(2, &name),
            })
        }
        Target::File(Mount::Ext2, name) => {
            let vol = ext2::volume().ok_or(VfsError::NotFound)?;
            let entry = ext2::find_path(&vol, &name).ok_or(VfsError::NotFound)?;
            Ok(VfsStat {
                size: entry.size as usize,
                uid: 0,
                gid: 0,
                mode: if entry.is_dir { 0o755 } else { 0o644 },
                is_dir: entry.is_dir,
                is_symlink: false,
                ino: ino_for(3, &name),
            })
        }
    }
}

/// Changes the permission bits of a RamFS file (`mode` is masked to 0o777).
pub fn set_mode(path: &str, mode: u32) -> Result<(), VfsError> {
    let resolved = follow_symlinks(path, 0)?;
    cache_invalidate(resolved.as_str());
    match resolve(resolved.as_str())? {
        Target::File(Mount::Ram, name) => {
            ramfs::set_mode(&name, mode).map_err(|e| map_ramfs_error(e))
        }
        _ => Err(VfsError::Unsupported),
    }
}

/// Creates a symbolic link at `link_path` (RamFS only) pointing at `target`.
pub fn symlink(target: &str, link_path: &str, uid: u32, gid: u32) -> Result<(), VfsError> {
    cache_invalidate(link_path);
    match resolve(link_path)? {
        Target::File(Mount::Ram, name) => {
            ramfs::symlink(&name, target, uid, gid).map_err(|e| map_ramfs_error(e))
        }
        _ => Err(VfsError::Unsupported),
    }
}

/// Returns the target of a symbolic link (does not follow the link).
pub fn readlink(path: &str) -> Result<Vec<u8>, VfsError> {
    match resolve(path)? {
        Target::File(Mount::Ram, name) => match ramfs::readlink(&name) {
            Some(target) => Ok(target.into_bytes()),
            None => Err(VfsError::NotFound),
        },
        _ => Err(VfsError::Unsupported),
    }
}

fn map_ext2_error(err: &'static str) -> VfsError {
    if err.contains("not found") {
        VfsError::NotFound
    } else if err.contains("exists") {
        VfsError::Unsupported
    } else if err.contains("not empty") {
        VfsError::DirectoryFull
    } else if err.contains("name") || err.contains("path") {
        VfsError::InvalidName
    } else if err.contains("no free") || err.contains("too large") {
        VfsError::NoSpace
    } else if err.contains("directory") {
        VfsError::InvalidPath
    } else {
        VfsError::Io
    }
}

/// Self-test for the dentry cache and synthetic inode numbers (v2.42.0): repeated `stat`
/// hits the cache and returns a stable inode, mutations invalidate entries so stale data
/// is never served, and inode numbers are stable across flushes.
pub fn cache_self_test() -> bool {
    let Ok(first) = stat("/ram/version") else {
        return false;
    };
    let (h0, _, _, _) = cache_stats();
    let Ok(second) = stat("/ram/version") else {
        return false;
    };
    let (h1, _, _, _) = cache_stats();
    let hit_ok = h1 == h0 + 1 && first == second && first.ino != 0;

    let _ = remove("/ram/_dentry_test");
    let wrote = write("/ram/_dentry_test", b"dentry").is_ok();
    let (_, _, inv0, _) = cache_stats();
    let Ok(st) = stat("/ram/_dentry_test") else {
        return false;
    };
    let (_, _, inv1, _) = cache_stats();
    let ino_ok = st.ino != first.ino && st.size == 6 && st.ino != 0;

    // Growing the file must invalidate the cached size.
    let grew = write("/ram/_dentry_test", b"dentry-cache").is_ok();
    let size_ok = matches!(stat("/ram/_dentry_test"), Ok(s) if s.size == 12);

    let removed = remove("/ram/_dentry_test").is_ok();
    let gone_ok = matches!(stat("/ram/_dentry_test"), Err(VfsError::NotFound));

    cache_flush();
    let stable_ok = matches!(stat("/ram/version"), Ok(s) if s.ino == first.ino);

    wrote && hit_ok && ino_ok && grew && size_ok && removed && gone_ok && stable_ok && inv1 >= inv0
}

/// Self-test: root lists mounts, RamFS round-trip through VFS works, and (when a FAT32
/// volume is mounted) FAT read/write through `/fat` works and is verified by read-back.
pub fn self_test() -> bool {
    // 1. Virtual root exposes the two mounts.
    let root_ok = match list("/") {
        Ok(entries) => {
            entries.len() == 3
                && entries.iter().any(|e| e.name == "ram" && e.is_dir)
                && entries.iter().any(|e| e.name == "fat" && e.is_dir)
                && entries.iter().any(|e| e.name == "ext2" && e.is_dir)
        }
        Err(_) => false,
    };

    // 2. RamFS read/write/remove through VFS paths.
    let ram_read_ok = match read("/ram/version") {
        Ok(data) => data.starts_with(b"RustOS "),
        Err(_) => false,
    };
    let ram_rw_ok = write("/ram/_vfs_test", b"vfs-ok").is_ok()
        && read("/ram/_vfs_test").map(|d| d == b"vfs-ok").unwrap_or(false)
        && remove("/ram/_vfs_test").is_ok()
        && matches!(read("/ram/_vfs_test"), Err(VfsError::NotFound));

    // 3. Invalid paths are rejected.
    let bad_paths_ok = matches!(list("/ram/a/b"), Err(VfsError::InvalidPath))
        && matches!(read("/ram/../fat"), Err(VfsError::InvalidPath))
        && matches!(write("/", b"x"), Err(VfsError::InvalidPath));

    // 4. FAT32 mount (when present): read HELLO.TXT, write/read-back VFS.TXT via /fat.
    let fat_ok = if fat::volume().is_some() {
        let hello_ok = read("/fat/HELLO.TXT")
            .map(|d| d.starts_with(b"Hello from FAT32!"))
            .unwrap_or(false);
        let probe = b"VFS wrote this through /fat\n";
        let rw_ok = write("/fat/VFS.TXT", probe).is_ok()
            && read("/fat/VFS.TXT").map(|d| d == probe).unwrap_or(false)
            && list("/fat")
                .map(|es| es.iter().any(|e| e.name == "VFS.TXT"))
                .unwrap_or(false);
        // Nested directory support: read SUB/NOTE.TXT, write/delete a temp file inside SUB.
        let nested_read_ok = read("/fat/SUB/NOTE.TXT")
            .map(|d| d.starts_with(b"Nested FAT32 note"))
            .unwrap_or(false);
        let nested_probe = b"nested vfs write\n";
        let nested_rw_ok = write("/fat/SUB/VFS2.TXT", nested_probe).is_ok()
            && read("/fat/SUB/VFS2.TXT")
                .map(|d| d == nested_probe)
                .unwrap_or(false)
            && remove("/fat/SUB/VFS2.TXT").is_ok()
            && matches!(read("/fat/SUB/VFS2.TXT"), Err(VfsError::NotFound));
        hello_ok && rw_ok && nested_read_ok && nested_rw_ok
    } else {
        true
    };

    // 5. ext2 mount (when present, read-only): root listing + nested reads + write rejected.
    let ext2_ok = if ext2::volume().is_some() {
        let hello_ok = read("/ext2/HELLO.TXT")
            .map(|d| d.starts_with(b"Hello from ext2!"))
            .unwrap_or(false);
        let nested_ok = read("/ext2/SUB/NOTE.TXT")
            .map(|d| d.starts_with(b"Nested ext2 note"))
            .unwrap_or(false);
        let list_ok = list("/ext2")
            .map(|es| es.iter().any(|e| e.name == "HELLO.TXT"))
            .unwrap_or(false);
        let probe = b"VFS wrote this through /ext2\n";
        let rw_ok = write("/ext2/VFS.TXT", probe).is_ok()
            && read("/ext2/VFS.TXT").map(|d| d == probe).unwrap_or(false)
            && remove("/ext2/VFS.TXT").is_ok()
            && matches!(read("/ext2/VFS.TXT"), Err(VfsError::NotFound));
        hello_ok && nested_ok && list_ok && rw_ok
    } else {
        true
    };

    root_ok && ram_read_ok && ram_rw_ok && bad_paths_ok && fat_ok && ext2_ok
}
