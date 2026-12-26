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
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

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
    } else {
        VfsError::Io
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

/// Reads a whole file into a freshly allocated buffer.
pub fn read(path: &str) -> Result<Vec<u8>, VfsError> {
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

/// Creates or overwrites a file on the selected mount.
pub fn write(path: &str, data: &[u8]) -> Result<usize, VfsError> {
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
