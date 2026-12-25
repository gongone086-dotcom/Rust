extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts;

/// File entry stored in the in-memory RamFS.
#[derive(Clone)]
pub struct RamFile {
    pub name: String,
    pub read_only: bool,
    pub data: Vec<u8>,
}

pub struct RamFs {
    files: Vec<RamFile>,
}

impl RamFs {
    pub const fn new() -> Self {
        Self { files: Vec::new() }
    }

    pub fn write(&mut self, name: &str, content: &[u8], read_only: bool) -> Result<usize, &'static str> {
        if name.is_empty() || name.len() > 64 {
            return Err("invalid filename");
        }
        if content.len() > 16 * 1024 {
            return Err("file too large (max 16 KiB)");
        }
        if let Some(existing) = self.files.iter_mut().find(|f| f.name == name) {
            if existing.read_only {
                return Err("file is read-only");
            }
            existing.data.clear();
            existing.data.extend_from_slice(content);
            return Ok(content.len());
        }
        self.files.push(RamFile {
            name: String::from(name),
            read_only,
            data: content.to_vec(),
        });
        Ok(content.len())
    }

    pub fn read(&self, name: &str) -> Option<Vec<u8>> {
        self.files
            .iter()
            .find(|f| f.name == name)
            .map(|f| f.data.clone())
    }

    pub fn remove(&mut self, name: &str) -> Result<(), &'static str> {
        let Some(pos) = self.files.iter().position(|f| f.name == name) else {
            return Err("file not found");
        };
        if self.files[pos].read_only {
            return Err("cannot remove read-only file");
        }
        self.files.remove(pos);
        Ok(())
    }

    pub fn list(&self) -> Vec<(String, usize, bool)> {
        self.files
            .iter()
            .map(|f| (f.name.clone(), f.data.len(), f.read_only))
            .collect()
    }
}

pub static RAMFS: Mutex<RamFs> = Mutex::new(RamFs::new());

/// Populates initial read-only system files after the kernel heap is initialized.
pub fn init() {
    interrupts::without_interrupts(|| {
        let mut fs = RAMFS.lock();
        let _ = fs.write(
            "motd",
            b"Welcome to RustOS v2.2.0 RamFS! Try 'ls', 'cat motd', 'write note hello', 'cat note'.\n",
            true,
        );
        let _ = fs.write("version", b"RustOS 2.2.0 x86_64\n", true);
    });
}

pub fn write(name: &str, content: &[u8]) -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().write(name, content, false))
}

pub fn read(name: &str) -> Option<Vec<u8>> {
    interrupts::without_interrupts(|| RAMFS.lock().read(name))
}

pub fn remove(name: &str) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| RAMFS.lock().remove(name))
}

pub fn list() -> Vec<(String, usize, bool)> {
    interrupts::without_interrupts(|| RAMFS.lock().list())
}

/// Self-test verifying heap-backed RamFS write/read/RO-protection/remove.
pub fn self_test() -> bool {
    if write("_test", b"ramfs-ok").is_err() {
        return false;
    }
    let ok_read = read("_test").as_deref() == Some(b"ramfs-ok".as_slice());
    let ok_ro = write("motd", b"overwrite").is_err();
    let ok_rm = remove("_test").is_ok() && read("_test").is_none();
    ok_read && ok_ro && ok_rm
}
