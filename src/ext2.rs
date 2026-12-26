//! Read-only ext2 filesystem driver mounted on an MBR/GPT partition of an AHCI drive.
//! Supports 1 KiB / 2 KiB / 4 KiB blocks, direct + single-indirect + double-indirect block
//! maps, directory iteration and file reads.

extern crate alloc;

use crate::{ahci, partition};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts;

const EXT2_SUPER_MAGIC: u16 = 0xEF53;
const EXT2_ROOT_INO: u32 = 2;
const FT_DIR: u8 = 2;

#[derive(Clone, Copy)]
struct GroupDesc {
    inode_table: u32,
}

#[derive(Clone, Copy)]
pub struct Ext2Volume {
    pub drive: usize,
    pub part_start_lba: u64,
    pub block_size: u32,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub inodes_per_group: u32,
    pub inode_size: u16,
    pub num_groups: u32,
    pub label: [u8; 16],
    groups: [GroupDesc; 8],
}

#[derive(Clone)]
pub struct Ext2Entry {
    pub name: String,
    pub inode: u32,
    pub is_dir: bool,
    pub size: u32,
}

#[derive(Clone, Copy)]
struct Ext2Status {
    volume: Ext2Volume,
    root_entries: usize,
    hello_ok: bool,
    nested_ok: bool,
}

static EXT2: Mutex<Option<Ext2Status>> = Mutex::new(None);
static EXT2_SEEN: Mutex<bool> = Mutex::new(false);

fn rd_u16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

impl Ext2Volume {
    /// Reads `out.len()` bytes starting at `byte_offset` relative to the partition start.
    fn read_bytes(&self, byte_offset: u64, out: &mut [u8]) -> bool {
        let mut done = 0usize;
        while done < out.len() {
            let pos = byte_offset + done as u64;
            let lba = self.part_start_lba + pos / 512;
            let sec_off = (pos % 512) as usize;
            let mut sec = [0u8; 512];
            if ahci::read_sector_at(self.drive, lba, &mut sec).is_none() {
                return false;
            }
            let take = (512 - sec_off).min(out.len() - done);
            out[done..done + take].copy_from_slice(&sec[sec_off..sec_off + take]);
            done += take;
        }
        true
    }

    fn read_block(&self, block: u32, out: &mut [u8]) -> bool {
        if out.len() < self.block_size as usize {
            return false;
        }
        self.read_bytes(block as u64 * self.block_size as u64, &mut out[..self.block_size as usize])
    }

    fn inode_location(&self, ino: u32) -> Option<(u64, usize)> {
        if ino == 0 || ino > self.inodes_count {
            return None;
        }
        let group = (ino - 1) / self.inodes_per_group;
        if group >= self.num_groups {
            return None;
        }
        let index = (ino - 1) % self.inodes_per_group;
        let table_block = self.groups[group as usize].inode_table as u64;
        let offset = table_block * self.block_size as u64
            + index as u64 * self.inode_size as u64;
        Some((offset, self.inode_size as usize))
    }

    /// Reads an inode into `out` (must be at least `inode_size` bytes). Returns `i_mode`,
    /// `i_size` and the 15 block pointers.
    fn read_inode(&self, ino: u32, out: &mut [u8]) -> bool {
        let Some((offset, size)) = self.inode_location(ino) else {
            return false;
        };
        if out.len() < size {
            return false;
        }
        self.read_bytes(offset, &mut out[..size])
    }

    fn inode_block_ptrs(inode: &[u8]) -> [u32; 15] {
        let mut ptrs = [0u32; 15];
        for i in 0..15 {
            ptrs[i] = rd_u32(inode, 40 + i * 4);
        }
        ptrs
    }

    /// Collects the data block numbers of an inode (direct, single and double indirect).
    fn collect_blocks(&self, ptrs: &[u32; 15], max_blocks: usize) -> Vec<u32> {
        let mut blocks: Vec<u32> = Vec::new();
        let per_block = (self.block_size / 4) as usize;
        let mut buf = vec![0u8; self.block_size as usize];
        for &b in &ptrs[0..12] {
            if blocks.len() >= max_blocks {
                return blocks;
            }
            if b != 0 {
                blocks.push(b);
            }
        }
        if blocks.len() >= max_blocks || ptrs[12] == 0 {
            return blocks;
        }
        // Single indirect
        if self.read_block(ptrs[12], &mut buf) {
            for i in 0..per_block {
                if blocks.len() >= max_blocks {
                    return blocks;
                }
                let b = rd_u32(&buf, i * 4);
                if b != 0 {
                    blocks.push(b);
                }
            }
        }
        if blocks.len() >= max_blocks || ptrs[13] == 0 {
            return blocks;
        }
        // Double indirect
        if self.read_block(ptrs[13], &mut buf) {
            let top: Vec<u32> = (0..per_block).map(|i| rd_u32(&buf, i * 4)).collect();
            let mut second = vec![0u8; self.block_size as usize];
            for t in top {
                if t == 0 {
                    continue;
                }
                if !self.read_block(t, &mut second) {
                    continue;
                }
                for i in 0..per_block {
                    if blocks.len() >= max_blocks {
                        return blocks;
                    }
                    let b = rd_u32(&second, i * 4);
                    if b != 0 {
                        blocks.push(b);
                    }
                }
            }
        }
        blocks
    }

    fn list_inode_dir(&self, ino: u32) -> Option<Vec<Ext2Entry>> {
        let mut inode = vec![0u8; self.inode_size as usize];
        if !self.read_inode(ino, &mut inode) {
            return None;
        }
        let mode = rd_u16(&inode, 0);
        if (mode & 0xF000) != 0x4000 {
            return None;
        }
        let size = rd_u32(&inode, 4) as usize;
        let ptrs = Self::inode_block_ptrs(&inode);
        let max_blocks = (size + self.block_size as usize - 1) / self.block_size as usize;
        let blocks = self.collect_blocks(&ptrs, max_blocks);
        let mut out = Vec::new();
        let mut block_buf = vec![0u8; self.block_size as usize];
        for b in blocks {
            if !self.read_block(b, &mut block_buf) {
                break;
            }
            let mut off = 0usize;
            while off + 8 <= block_buf.len() {
                let entry_ino = rd_u32(&block_buf, off);
                let rec_len = rd_u16(&block_buf, off + 4) as usize;
                let name_len = block_buf[off + 6] as usize;
                let file_type = block_buf[off + 7];
                if rec_len < 8 || off + rec_len > block_buf.len() {
                    break;
                }
                if entry_ino != 0 && name_len > 0 && off + 8 + name_len <= block_buf.len() {
                    let name_bytes = &block_buf[off + 8..off + 8 + name_len];
                    let mut name = String::new();
                    for &c in name_bytes {
                        if c.is_ascii_graphic() {
                            name.push(c as char);
                        } else {
                            name.push('?');
                        }
                    }
                    let is_dir = file_type == FT_DIR || name == "." || name == "..";
                    out.push(Ext2Entry {
                        name,
                        inode: entry_ino,
                        is_dir,
                        size: 0,
                    });
                }
                off += rec_len;
            }
        }
        Some(out)
    }
}

fn split_parent(path: &str) -> Option<(&str, &str)> {
    let trimmed = path.trim().trim_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    match trimmed.rsplit_once('/') {
        Some((parent, name)) => {
            if name.is_empty() {
                None
            } else {
                Some((parent, name))
            }
        }
        None => Some(("", trimmed)),
    }
}

fn resolve_inode(volume: &Ext2Volume, path: &str) -> Option<u32> {
    let mut ino = EXT2_ROOT_INO;
    for component in path.split('/').filter(|c| !c.is_empty()) {
        if component == "." {
            continue;
        }
        let entries = volume.list_inode_dir(ino)?;
        let entry = entries.into_iter().find(|e| e.name == component)?;
        ino = entry.inode;
    }
    Some(ino)
}

/// Lists a directory given a slash-separated path relative to the filesystem root.
pub fn list_path(volume: &Ext2Volume, path: &str) -> Option<Vec<Ext2Entry>> {
    let ino = resolve_inode(volume, path)?;
    let mut entries = volume.list_inode_dir(ino)?;
    entries.retain(|e| e.name != "." && e.name != "..");
    Some(entries)
}

/// Finds an entry by slash-separated path relative to the root, filling `size`/`is_dir`.
pub fn find_path(volume: &Ext2Volume, path: &str) -> Option<Ext2Entry> {
    let (parent, name) = split_parent(path)?;
    let dir_ino = resolve_inode(volume, parent)?;
    let entries = volume.list_inode_dir(dir_ino)?;
    let mut entry = entries.into_iter().find(|e| e.name == name)?;
    let mut inode = vec![0u8; volume.inode_size as usize];
    if volume.read_inode(entry.inode, &mut inode) {
        entry.size = rd_u32(&inode, 4);
        entry.is_dir = (rd_u16(&inode, 0) & 0xF000) == 0x4000;
    }
    Some(entry)
}

/// Reads a regular file's contents into `out`. Returns the number of bytes written.
pub fn read_file(volume: &Ext2Volume, ino: u32, out: &mut [u8]) -> Option<usize> {
    let mut inode = vec![0u8; volume.inode_size as usize];
    if !volume.read_inode(ino, &mut inode) {
        return None;
    }
    let mode = rd_u16(&inode, 0);
    if (mode & 0xF000) != 0x8000 {
        return None;
    }
    let size = rd_u32(&inode, 4) as usize;
    let ptrs = Ext2Volume::inode_block_ptrs(&inode);
    let max_blocks = (size + volume.block_size as usize - 1) / volume.block_size as usize;
    let blocks = volume.collect_blocks(&ptrs, max_blocks);
    let mut written = 0usize;
    let mut block_buf = vec![0u8; volume.block_size as usize];
    for b in blocks {
        if written >= size || written >= out.len() {
            break;
        }
        if !volume.read_block(b, &mut block_buf) {
            break;
        }
        let take = (size - written)
            .min(out.len() - written)
            .min(volume.block_size as usize);
        out[written..written + take].copy_from_slice(&block_buf[..take]);
        written += take;
    }
    Some(written)
}

fn probe_partition(drive: usize, part: &partition::Partition) -> Option<Ext2Volume> {
    // Superblock lives at byte offset 1024 from the partition start.
    let lba = part.start_lba + 2;
    let mut sb0 = [0u8; 512];
    let mut sb1 = [0u8; 512];
    ahci::read_sector_at(drive, lba, &mut sb0)?;
    ahci::read_sector_at(drive, lba + 1, &mut sb1)?;
    let mut sb = [0u8; 1024];
    sb[..512].copy_from_slice(&sb0);
    sb[512..].copy_from_slice(&sb1);
    if rd_u16(&sb, 56) != EXT2_SUPER_MAGIC {
        return None;
    }
    let inodes_count = rd_u32(&sb, 0);
    let blocks_count = rd_u32(&sb, 4);
    let first_data_block = rd_u32(&sb, 20);
    let log_block_size = rd_u32(&sb, 24);
    if log_block_size > 2 {
        return None;
    }
    let block_size = 1024u32 << log_block_size;
    let blocks_per_group = rd_u32(&sb, 32);
    let inodes_per_group = rd_u32(&sb, 40);
    let rev_level = rd_u32(&sb, 76);
    let inode_size = if rev_level >= 1 { rd_u16(&sb, 88) } else { 128 };
    if inodes_count == 0
        || blocks_count == 0
        || blocks_per_group == 0
        || inodes_per_group == 0
        || inode_size < 128
        || inode_size as u32 > block_size
    {
        return None;
    }
    let num_groups = (blocks_count + blocks_per_group - 1) / blocks_per_group;
    if num_groups == 0 || num_groups > 8 {
        return None;
    }
    let mut label = [0u8; 16];
    label.copy_from_slice(&sb[120..136]);

    // Group descriptor table starts at the block after the superblock.
    let gdt_offset = (first_data_block as u64 + 1) * block_size as u64;
    let mut groups = [GroupDesc { inode_table: 0 }; 8];
    for g in 0..num_groups as usize {
        let mut gd = [0u8; 32];
        let mut vol = Ext2Volume {
            drive,
            part_start_lba: part.start_lba,
            block_size,
            blocks_count,
            inodes_count,
            inodes_per_group,
            inode_size,
            num_groups,
            label,
            groups,
        };
        if !vol.read_bytes(gdt_offset + g as u64 * 32, &mut gd) {
            return None;
        }
        groups[g] = GroupDesc {
            inode_table: rd_u32(&gd, 8),
        };
        // Store back so later reads in this loop see updated groups.
        vol.groups = groups;
        if g + 1 == num_groups as usize {
            return Some(vol);
        }
    }
    None
}

/// Probes every partition of every AHCI drive for an ext2 superblock and mounts the first
/// one found. Safe to call when no ext2 partition exists.
pub fn init() -> bool {
    let drives = ahci::port_count();
    interrupts::without_interrupts(|| {
        *EXT2_SEEN.lock() = drives > 0;
    });
    for drive in 0..drives {
        for part in partition::scan_drive(drive) {
            if let Some(volume) = probe_partition(drive, &part) {
                let root_entries = list_path(&volume, "")
                    .map(|e| e.len())
                    .unwrap_or(0);
                let hello_ok = match find_path(&volume, "HELLO.TXT") {
                    Some(entry) => {
                        let mut buf = vec![0u8; entry.size as usize];
                        match read_file(&volume, entry.inode, &mut buf) {
                            Some(n) => buf[..n].starts_with(b"Hello from ext2!"),
                            None => false,
                        }
                    }
                    None => false,
                };
                let nested_ok = match find_path(&volume, "SUB/NOTE.TXT") {
                    Some(entry) => {
                        let mut buf = vec![0u8; entry.size as usize];
                        match read_file(&volume, entry.inode, &mut buf) {
                            Some(n) => buf[..n].starts_with(b"Nested ext2 note"),
                            None => false,
                        }
                    }
                    None => false,
                };
                interrupts::without_interrupts(|| {
                    *EXT2.lock() = Some(Ext2Status {
                        volume,
                        root_entries,
                        hello_ok,
                        nested_ok,
                    });
                });
                return true;
            }
        }
    }
    true
}

/// Returns the mounted ext2 volume, if any.
pub fn volume() -> Option<Ext2Volume> {
    interrupts::without_interrupts(|| EXT2.lock().map(|s| s.volume))
}

/// Returns `(mounted, root_entries, hello_ok, nested_ok)`.
pub fn status() -> (bool, usize, bool, bool) {
    interrupts::without_interrupts(|| match *EXT2.lock() {
        Some(s) => (true, s.root_entries, s.hello_ok, s.nested_ok),
        None => (false, 0, false, false),
    })
}


/// Self-test: passes when no ext2 volume is mounted; otherwise requires root entries plus
/// successful `HELLO.TXT` and `SUB/NOTE.TXT` reads.
pub fn self_test() -> bool {
    let (mounted, root_entries, hello_ok, nested_ok) = status();
    if !mounted {
        return true;
    }
    root_entries >= 2 && hello_ok && nested_ok
}
