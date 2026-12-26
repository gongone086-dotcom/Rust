extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts;

/// Maximum number of files the RamFS can hold.
pub const MAX_FILES: usize = 64;
/// Maximum size of a single file.
pub const MAX_FILE_SIZE: usize = 16 * 1024;
/// Maximum combined size of all files stored in the RamFS.
pub const MAX_TOTAL_BYTES: usize = 128 * 1024;
/// Maximum file name length.
pub const MAX_NAME_LEN: usize = 64;

/// File entry stored in the in-memory RamFS.
#[derive(Clone)]
pub struct RamFile {
    pub name: String,
    pub read_only: bool,
    pub data: Vec<u8>,
    /// Owner user/group IDs and POSIX-style permission bits (v2.35.0).
    pub uid: u32,
    pub gid: u32,
    pub mode: u32,
    /// Symlink target VFS path when this entry is a symbolic link.
    pub symlink: Option<String>,
}

pub struct RamFs {
    files: Vec<RamFile>,
    total_bytes: usize,
}

fn validate_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > MAX_NAME_LEN {
        return Err("invalid filename");
    }
    if !name
        .bytes()
        .all(|b| (0x21..=0x7E).contains(&b) && b != b'/')
    {
        return Err("invalid filename (printable ASCII without '/' required)");
    }
    Ok(())
}

impl RamFs {
    pub const fn new() -> Self {
        Self {
            files: Vec::new(),
            total_bytes: 0,
        }
    }

    pub fn write(&mut self, name: &str, content: &[u8], read_only: bool) -> Result<usize, &'static str> {
        self.write_owned(name, content, read_only, 0, 0)
    }

    /// Creates or overwrites a file; `uid`/`gid` are applied only when the file is created
    /// (existing files keep their owner and mode).
    pub fn write_owned(
        &mut self,
        name: &str,
        content: &[u8],
        read_only: bool,
        uid: u32,
        gid: u32,
    ) -> Result<usize, &'static str> {
        validate_name(name)?;
        if content.len() > MAX_FILE_SIZE {
            return Err("file too large (max 16 KiB)");
        }
        if let Some(existing) = self.files.iter_mut().find(|f| f.name == name) {
            if existing.read_only {
                return Err("file is read-only");
            }
            if existing.symlink.is_some() {
                return Err("file is a symlink");
            }
            let new_total = self
                .total_bytes
                .saturating_sub(existing.data.len())
                .checked_add(content.len())
                .ok_or("ramfs size overflow")?;
            if new_total > MAX_TOTAL_BYTES {
                return Err("ramfs full (max 128 KiB total)");
            }
            existing.data.clear();
            existing.data.extend_from_slice(content);
            self.total_bytes = new_total;
            return Ok(content.len());
        }
        if self.files.len() >= MAX_FILES {
            return Err("too many files (max 64)");
        }
        let new_total = self
            .total_bytes
            .checked_add(content.len())
            .ok_or("ramfs size overflow")?;
        if new_total > MAX_TOTAL_BYTES {
            return Err("ramfs full (max 128 KiB total)");
        }
        self.files.push(RamFile {
            name: String::from(name),
            read_only,
            data: content.to_vec(),
            uid,
            gid,
            mode: if read_only { 0o444 } else { 0o644 },
            symlink: None,
        });
        self.total_bytes = new_total;
        Ok(content.len())
    }

    /// Returns `(size, uid, gid, mode, is_symlink)` for `name`.
    pub fn stat(&self, name: &str) -> Option<(usize, u32, u32, u32, bool)> {
        self.files
            .iter()
            .find(|f| f.name == name)
            .map(|f| (f.data.len(), f.uid, f.gid, f.mode, f.symlink.is_some()))
    }

    /// Updates the permission bits of a regular RamFS file.
    pub fn set_mode(&mut self, name: &str, mode: u32) -> Result<(), &'static str> {
        let Some(f) = self.files.iter_mut().find(|f| f.name == name) else {
            return Err("file not found");
        };
        if f.read_only {
            return Err("file is read-only");
        }
        if f.symlink.is_some() {
            return Err("file is a symlink");
        }
        f.mode = mode & 0o777;
        Ok(())
    }

    /// Creates a symbolic link `name` pointing at the VFS path `target`.
    pub fn symlink(
        &mut self,
        name: &str,
        target: &str,
        uid: u32,
        gid: u32,
    ) -> Result<(), &'static str> {
        validate_name(name)?;
        if target.is_empty()
            || target.len() > MAX_NAME_LEN
            || !target.bytes().all(|b| (0x21..=0x7E).contains(&b))
        {
            return Err("invalid symlink target");
        }
        if self.files.iter().any(|f| f.name == name) {
            return Err("file exists");
        }
        if self.files.len() >= MAX_FILES {
            return Err("too many files (max 64)");
        }
        self.files.push(RamFile {
            name: String::from(name),
            read_only: false,
            data: Vec::new(),
            uid,
            gid,
            mode: 0o777,
            symlink: Some(String::from(target)),
        });
        Ok(())
    }

    /// Returns the target of a symbolic link.
    pub fn readlink(&self, name: &str) -> Option<&str> {
        self.files
            .iter()
            .find(|f| f.name == name)
            .and_then(|f| f.symlink.as_deref())
    }

    /// Runs `f` with a borrowed view of the file contents, avoiding a heap copy on read.
    pub fn with_file<R>(&self, name: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.files
            .iter()
            .find(|file| file.name == name && file.symlink.is_none())
            .map(|file| f(&file.data))
    }

    pub fn remove(&mut self, name: &str) -> Result<(), &'static str> {
        let Some(pos) = self.files.iter().position(|f| f.name == name) else {
            return Err("file not found");
        };
        if self.files[pos].read_only {
            return Err("cannot remove read-only file");
        }
        let removed = self.files.remove(pos);
        self.total_bytes = self.total_bytes.saturating_sub(removed.data.len());
        Ok(())
    }

    pub fn list(&self) -> Vec<(String, usize, bool)> {
        self.files
            .iter()
            .map(|f| (f.name.clone(), f.data.len(), f.read_only))
            .collect()
    }

    pub fn usage(&self) -> (usize, usize) {
        (self.files.len(), self.total_bytes)
    }
}

pub static RAMFS: Mutex<RamFs> = Mutex::new(RamFs::new());

/// Populates initial read-only system files after the kernel heap is initialized.
pub fn init() {
    interrupts::without_interrupts(|| {
        let mut fs = RAMFS.lock();
        let _ = fs.write(
            "motd",
            b"Welcome to RustOS v2.35.0 RamFS! Try 'ls', 'cat motd', 'write note hello', 'cat note'.\n",
            true,
        );
        let _ = fs.write("version", b"RustOS 2.35.0 x86_64\n", true);
    });
}

pub fn write(name: &str, content: &[u8]) -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().write(name, content, false))
}

/// Creates/overwrites a file owned by `uid`/`gid` (owner applied on creation only).
pub fn write_owned(
    name: &str,
    content: &[u8],
    uid: u32,
    gid: u32,
) -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().write_owned(name, content, false, uid, gid))
}

pub fn stat(name: &str) -> Option<(usize, u32, u32, u32, bool)> {
    interrupts::without_interrupts(|| RAMFS.lock().stat(name))
}

pub fn set_mode(name: &str, mode: u32) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().set_mode(name, mode))
}

pub fn symlink(name: &str, target: &str, uid: u32, gid: u32) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().symlink(name, target, uid, gid))
}

pub fn readlink(name: &str) -> Option<String> {
    interrupts::without_interrupts(|| RAMFS.lock().readlink(name).map(String::from))
}

/// Borrows the file contents for the duration of `f` (zero-copy read path).
pub fn with_file<R>(name: &str, f: impl FnOnce(&[u8]) -> R) -> Option<R> {
    interrupts::without_interrupts(|| RAMFS.lock().with_file(name, f))
}

pub fn remove(name: &str) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().remove(name))
}

pub fn list() -> Vec<(String, usize, bool)> {
    interrupts::without_interrupts(|| RAMFS.lock().list())
}

/// Returns `(file_count, total_bytes)` currently stored in the RamFS.
pub fn usage() -> (usize, usize) {
    interrupts::without_interrupts(|| RAMFS.lock().usage())
}

/// Self-test verifying heap-backed RamFS write/read/RO-protection/remove plus all quotas.
pub fn self_test() -> bool {
    // Basic round-trip through the zero-copy read path.
    if write("_test", b"ramfs-ok").is_err() {
        return false;
    }
    let ok_read = with_file("_test", |data| data == b"ramfs-ok").unwrap_or(false);
    let ok_ro = write("motd", b"overwrite").is_err();
    let ok_name = write("bad name", b"x").is_err() && write("", b"x").is_err();
    let ok_rm = remove("_test").is_ok() && with_file("_test", |_| ()).is_none();
    if !(ok_read && ok_ro && ok_name && ok_rm) {
        return false;
    }

    // Per-file limit.
    let big = [0x55u8; MAX_FILE_SIZE + 1];
    if write("_big", &big).is_ok() {
        return false;
    }

    // Total-bytes quota: 16 KiB files are accepted until MAX_TOTAL_BYTES is reached.
    let base_files = usage().0;
    let chunk = [0x42u8; MAX_FILE_SIZE];
    let mut created = 0usize;
    while created < 16 {
        let name = alloc::format!("_q{}", created);
        if write(&name, &chunk).is_err() {
            break;
        }
        created += 1;
    }
    let total_quota_ok = created >= 1 && created < 16 && write("_overflow", &chunk).is_err();
    for i in 0..created {
        let name = alloc::format!("_q{}", i);
        let _ = remove(&name);
    }
    if !total_quota_ok {
        return false;
    }

    // File-count quota.
    let free_slots = MAX_FILES.saturating_sub(base_files);
    let mut made = 0usize;
    for i in 0..free_slots {
        let name = alloc::format!("_c{}", i);
        if write(&name, b"x").is_err() {
            break;
        }
        made += 1;
    }
    let count_quota_ok = made == free_slots && write("_one_too_many", b"x").is_err();
    for i in 0..made {
        let name = alloc::format!("_c{}", i);
        let _ = remove(&name);
    }
    count_quota_ok && usage().0 == base_files
}
