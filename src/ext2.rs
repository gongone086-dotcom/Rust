//! Read-only ext2 filesystem driver mounted on an MBR/GPT partition of an AHCI drive.
//! Supports 1 KiB / 2 KiB / 4 KiB blocks, direct + single-indirect + double-indirect block
//! maps, directory iteration and file reads.

extern crate alloc;

use crate::{block_cache, partition};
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
    block_bitmap: u32,
    inode_bitmap: u32,
    inode_table: u32,
}

#[derive(Clone, Copy)]
pub struct Ext2Volume {
    pub drive: usize,
    pub part_start_lba: u64,
    pub block_size: u32,
    pub blocks_count: u32,
    pub inodes_count: u32,
    pub blocks_per_group: u32,
    pub inodes_per_group: u32,
    pub first_data_block: u32,
    pub first_ino: u32,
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
    write_ok: bool,
    dir_ops_ok: bool,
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
            if block_cache::read_sector_at(self.drive, lba, &mut sec).is_none() {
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
    block_cache::read_sector_at(drive, lba, &mut sb0)?;
    block_cache::read_sector_at(drive, lba + 1, &mut sb1)?;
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
    let first_ino = if rev_level >= 1 { rd_u32(&sb, 84) } else { 11 };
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
    let groups = [GroupDesc {
        block_bitmap: 0,
        inode_bitmap: 0,
        inode_table: 0,
    }; 8];
    let mut vol = Ext2Volume {
        drive,
        part_start_lba: part.start_lba,
        block_size,
        blocks_count,
        inodes_count,
        blocks_per_group,
        inodes_per_group,
        first_data_block,
        first_ino,
        inode_size,
        num_groups,
        label,
        groups,
    };
    for g in 0..num_groups as usize {
        let mut gd = [0u8; 32];
        if !vol.read_bytes(gdt_offset + g as u64 * 32, &mut gd) {
            return None;
        }
        vol.groups[g] = GroupDesc {
            block_bitmap: rd_u32(&gd, 0),
            inode_bitmap: rd_u32(&gd, 4),
            inode_table: rd_u32(&gd, 8),
        };
    }
    Some(vol)
}

/// Probes every partition of every AHCI drive for an ext2 superblock and mounts the first
/// one found. Safe to call when no ext2 partition exists.
pub fn init() -> bool {
    let drives = crate::ahci::port_count();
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
                // Write self-check: create/overwrite KWRITE.TXT and verify it reads back.
                let probe = b"Written by RustOS ext2!\n";
                let mut write_ok = write_file_path(&volume, "KWRITE.TXT", probe).is_ok();
                if write_ok {
                    write_ok = match find_path(&volume, "KWRITE.TXT") {
                        Some(entry) => {
                            let mut buf = vec![0u8; entry.size as usize];
                            match read_file(&volume, entry.inode, &mut buf) {
                                Some(n) => &buf[..n] == probe,
                                None => false,
                            }
                        }
                        None => false,
                    };
                }
                // Nested directory ops: mkdir -> write -> read -> delete file -> delete dir.
                let mut dir_ops_ok = write_ok;
                if dir_ops_ok {
                    dir_ops_ok = mkdir_path(&volume, "KDIR").is_ok()
                        && write_file_path(&volume, "KDIR/A.TXT", b"nested ext2 write\n").is_ok();
                }
                if dir_ops_ok {
                    dir_ops_ok = match find_path(&volume, "KDIR/A.TXT") {
                        Some(entry) => {
                            let mut buf = vec![0u8; entry.size as usize];
                            match read_file(&volume, entry.inode, &mut buf) {
                                Some(n) => &buf[..n] == b"nested ext2 write\n",
                                None => false,
                            }
                        }
                        None => false,
                    };
                }
                if dir_ops_ok {
                    dir_ops_ok = delete_path(&volume, "KDIR/A.TXT").is_ok()
                        && delete_path(&volume, "KDIR").is_ok();
                }
                let root_entries = list_path(&volume, "").map(|e| e.len()).unwrap_or(root_entries);
                interrupts::without_interrupts(|| {
                    *EXT2.lock() = Some(Ext2Status {
                        volume,
                        root_entries,
                        hello_ok,
                        nested_ok,
                        write_ok,
                        dir_ops_ok,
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

/// Returns `(mounted, root_entries, hello_ok, nested_ok, write_ok, dir_ops_ok)`.
pub fn status() -> (bool, usize, bool, bool, bool, bool) {
    interrupts::without_interrupts(|| match *EXT2.lock() {
        Some(s) => (
            true,
            s.root_entries,
            s.hello_ok,
            s.nested_ok,
            s.write_ok,
            s.dir_ops_ok,
        ),
        None => (false, 0, false, false, false, false),
    })
}

/// Self-test: passes when no ext2 volume is mounted; otherwise requires the read checks
/// plus a successful write/read-back of `KWRITE.TXT` and nested mkdir/delete operations.
pub fn self_test() -> bool {
    let (mounted, root_entries, hello_ok, nested_ok, write_ok, dir_ops_ok) = status();
    if !mounted {
        return true;
    }
    root_entries >= 2 && hello_ok && nested_ok && write_ok && dir_ops_ok
}


fn wr_u16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn wr_u32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

impl Ext2Volume {
    fn write_bytes(&self, byte_offset: u64, data: &[u8]) -> bool {
        let mut done = 0usize;
        while done < data.len() {
            let pos = byte_offset + done as u64;
            let lba = self.part_start_lba + pos / 512;
            let sec_off = (pos % 512) as usize;
            let mut sec = [0u8; 512];
            let take = (512 - sec_off).min(data.len() - done);
            if (sec_off != 0 || take < 512)
                && block_cache::read_sector_at(self.drive, lba, &mut sec).is_none()
            {
                return false;
            }
            sec[sec_off..sec_off + take].copy_from_slice(&data[done..done + take]);
            if block_cache::write_sector_at(self.drive, lba, &sec).is_none() {
                return false;
            }
            done += take;
        }
        true
    }

    fn write_block(&self, block: u32, data: &[u8]) -> bool {
        if data.len() < self.block_size as usize {
            return false;
        }
        self.write_bytes(
            block as u64 * self.block_size as u64,
            &data[..self.block_size as usize],
        )
    }

    fn read_inode_vec(&self, ino: u32) -> Option<Vec<u8>> {
        let mut v = vec![0u8; self.inode_size as usize];
        if self.read_inode(ino, &mut v) {
            Some(v)
        } else {
            None
        }
    }

    fn write_inode_raw(&self, ino: u32, inode: &[u8]) -> bool {
        let Some((offset, size)) = self.inode_location(ino) else {
            return false;
        };
        if inode.len() < size {
            return false;
        }
        self.write_bytes(offset, &inode[..size])
    }

    fn adjust_counts(&self, block_delta: i32, inode_delta: i32) {
        // Superblock free blocks / free inodes (byte offset 1024 + 12 / + 16).
        let mut sb = [0u8; 8];
        if self.read_bytes(1024 + 12, &mut sb) {
            let fb = (rd_u32(&sb, 0) as i32 + block_delta).max(0) as u32;
            let fi = (rd_u32(&sb, 4) as i32 + inode_delta).max(0) as u32;
            let mut out = [0u8; 8];
            wr_u32(&mut out, 0, fb);
            wr_u32(&mut out, 4, fi);
            let _ = self.write_bytes(1024 + 12, &out);
        }
        // Group descriptor free counts (u16 at gdt + 12 / + 14), group 0 only.
        let gdt = (self.first_data_block as u64 + 1) * self.block_size as u64;
        let mut gd = [0u8; 4];
        if self.read_bytes(gdt + 12, &mut gd) {
            let fb = (rd_u16(&gd, 0) as i32 + block_delta).max(0) as u16;
            let fi = (rd_u16(&gd, 2) as i32 + inode_delta).max(0) as u16;
            let mut out = [0u8; 4];
            wr_u16(&mut out, 0, fb);
            wr_u16(&mut out, 2, fi);
            let _ = self.write_bytes(gdt + 12, &out);
        }
    }

    fn alloc_block(&self) -> Option<u32> {
        for g in 0..self.num_groups as usize {
            let gd = self.groups[g];
            let mut bm = vec![0u8; self.block_size as usize];
            if !self.read_block(gd.block_bitmap, &mut bm) {
                return None;
            }
            let group_first = if g == 0 {
                self.first_data_block
            } else {
                self.first_data_block
                    .checked_add(g as u32 * self.blocks_per_group)?
            };
            for bit in 0..self.blocks_per_group as usize {
                let block = group_first.checked_add(bit as u32)?;
                if block >= self.blocks_count {
                    break;
                }
                let byte = bit / 8;
                if byte >= bm.len() {
                    break;
                }
                if (bm[byte] & (1 << (bit % 8))) == 0 {
                    bm[byte] |= 1 << (bit % 8);
                    if !self.write_block(gd.block_bitmap, &bm) {
                        return None;
                    }
                    self.adjust_counts(-1, 0);
                    return Some(block);
                }
            }
        }
        None
    }

    fn free_block(&self, block: u32) {
        if block < self.first_data_block || block >= self.blocks_count {
            return;
        }
        let rel = block - self.first_data_block;
        let g = (rel / self.blocks_per_group) as usize;
        if g >= self.num_groups as usize {
            return;
        }
        let bit = (rel % self.blocks_per_group) as usize;
        let gd = self.groups[g];
        let mut bm = vec![0u8; self.block_size as usize];
        if !self.read_block(gd.block_bitmap, &mut bm) {
            return;
        }
        let byte = bit / 8;
        if byte >= bm.len() {
            return;
        }
        if (bm[byte] & (1 << (bit % 8))) != 0 {
            bm[byte] &= !(1 << (bit % 8));
            if self.write_block(gd.block_bitmap, &bm) {
                self.adjust_counts(1, 0);
            }
        }
    }

    fn alloc_inode(&self) -> Option<u32> {
        let gd = self.groups[0];
        let mut bm = vec![0u8; self.block_size as usize];
        if !self.read_block(gd.inode_bitmap, &mut bm) {
            return None;
        }
        let start = self.first_ino.saturating_sub(1) as usize;
        let limit = (self.inodes_per_group as usize).min(self.inodes_count as usize);
        for bit in start..limit {
            let byte = bit / 8;
            if byte >= bm.len() {
                break;
            }
            if (bm[byte] & (1 << (bit % 8))) == 0 {
                bm[byte] |= 1 << (bit % 8);
                if !self.write_block(gd.inode_bitmap, &bm) {
                    return None;
                }
                self.adjust_counts(0, -1);
                let ino = bit as u32 + 1;
                let zero = vec![0u8; self.inode_size as usize];
                let _ = self.write_inode_raw(ino, &zero);
                return Some(ino);
            }
        }
        None
    }

    fn free_inode(&self, ino: u32) {
        if ino == 0 || ino > self.inodes_count {
            return;
        }
        let g = ((ino - 1) / self.inodes_per_group) as usize;
        if g >= self.num_groups as usize {
            return;
        }
        let bit = ((ino - 1) % self.inodes_per_group) as usize;
        let gd = self.groups[g];
        let mut bm = vec![0u8; self.block_size as usize];
        if !self.read_block(gd.inode_bitmap, &mut bm) {
            return;
        }
        let byte = bit / 8;
        if byte >= bm.len() {
            return;
        }
        if (bm[byte] & (1 << (bit % 8))) != 0 {
            bm[byte] &= !(1 << (bit % 8));
            if self.write_block(gd.inode_bitmap, &bm) {
                self.adjust_counts(0, 1);
            }
        }
        let zero = vec![0u8; self.inode_size as usize];
        let _ = self.write_inode_raw(ino, &zero);
    }

    fn free_inode_blocks(&self, inode: &[u8]) {
        let ptrs = Self::inode_block_ptrs(inode);
        for &b in &ptrs[0..12] {
            if b != 0 {
                self.free_block(b);
            }
        }
        let per_block = (self.block_size / 4) as usize;
        if ptrs[12] != 0 {
            let mut buf = vec![0u8; self.block_size as usize];
            if self.read_block(ptrs[12], &mut buf) {
                for i in 0..per_block {
                    let b = rd_u32(&buf, i * 4);
                    if b != 0 {
                        self.free_block(b);
                    }
                }
            }
            self.free_block(ptrs[12]);
        }
        if ptrs[13] != 0 {
            let mut buf = vec![0u8; self.block_size as usize];
            if self.read_block(ptrs[13], &mut buf) {
                for i in 0..per_block {
                    let t = rd_u32(&buf, i * 4);
                    if t == 0 {
                        continue;
                    }
                    let mut second = vec![0u8; self.block_size as usize];
                    if self.read_block(t, &mut second) {
                        for j in 0..per_block {
                            let b = rd_u32(&second, j * 4);
                            if b != 0 {
                                self.free_block(b);
                            }
                        }
                    }
                    self.free_block(t);
                }
            }
            self.free_block(ptrs[13]);
        }
    }

    fn set_inode_data(
        &self,
        inode: &mut [u8],
        blocks: &[u32],
        size: u32,
    ) -> Result<(), &'static str> {
        for i in 0..15 {
            wr_u32(inode, 40 + i * 4, 0);
        }
        let per_block = (self.block_size / 4) as usize;
        let direct = blocks.len().min(12);
        for i in 0..direct {
            wr_u32(inode, 40 + i * 4, blocks[i]);
        }
        let mut extra = 0u32;
        if blocks.len() > 12 {
            if blocks.len() > 12 + per_block {
                return Err("file too large (max single indirect)");
            }
            let ind = self.alloc_block().ok_or("no free blocks")?;
            let mut buf = vec![0u8; self.block_size as usize];
            for (i, &b) in blocks[12..].iter().enumerate() {
                wr_u32(&mut buf, i * 4, b);
            }
            if !self.write_block(ind, &buf) {
                self.free_block(ind);
                return Err("disk write failed");
            }
            wr_u32(inode, 40 + 12 * 4, ind);
            extra = 1;
        }
        wr_u32(inode, 4, size);
        let sectors = (blocks.len() as u32 + extra) * (self.block_size / 512);
        wr_u32(inode, 28, sectors);
        Ok(())
    }

    fn alloc_zero_block(&self) -> Option<u32> {
        let b = self.alloc_block()?;
        let zero = vec![0u8; self.block_size as usize];
        if !self.write_block(b, &zero) {
            self.free_block(b);
            return None;
        }
        Some(b)
    }
}

fn dir_rec_len(name_len: usize) -> usize {
    (8 + name_len + 3) & !3
}

fn make_dir_entry(ino: u32, name: &str, rec_len: usize, ftype: u8) -> Vec<u8> {
    let mut ent = vec![0u8; rec_len];
    wr_u32(&mut ent, 0, ino);
    wr_u16(&mut ent, 4, rec_len as u16);
    ent[6] = name.len() as u8;
    ent[7] = ftype;
    ent[8..8 + name.len()].copy_from_slice(name.as_bytes());
    ent
}

fn add_dir_entry(
    volume: &Ext2Volume,
    dir_ino: u32,
    name: &str,
    child_ino: u32,
    ftype: u8,
) -> Result<(), &'static str> {
    if name.is_empty() || name.len() > 255 || name.contains('/') {
        return Err("invalid name");
    }
    let needed = dir_rec_len(name.len());
    let mut dir_inode = volume.read_inode_vec(dir_ino).ok_or("inode read failed")?;
    let ptrs = Ext2Volume::inode_block_ptrs(&dir_inode);
    let size = rd_u32(&dir_inode, 4) as usize;
    let max_blocks = (size + volume.block_size as usize - 1) / volume.block_size as usize;
    let blocks = volume.collect_blocks(&ptrs, max_blocks);
    let mut buf = vec![0u8; volume.block_size as usize];
    for &b in &blocks {
        if !volume.read_block(b, &mut buf) {
            break;
        }
        let mut off = 0usize;
        while off + 8 <= buf.len() {
            let e_ino = rd_u32(&buf, off);
            let rec_len = rd_u16(&buf, off + 4) as usize;
            let name_len = buf[off + 6] as usize;
            if rec_len < 8 || off + rec_len > buf.len() {
                break;
            }
            if e_ino == 0 {
                if rec_len >= needed {
                    let ent = make_dir_entry(child_ino, name, rec_len, ftype);
                    buf[off..off + rec_len].copy_from_slice(&ent);
                    if !volume.write_block(b, &buf) {
                        return Err("disk write failed");
                    }
                    return Ok(());
                }
            } else {
                let actual = dir_rec_len(name_len);
                if rec_len >= actual + needed {
                    // Split: shrink existing entry, append new entry in the slack.
                    wr_u16(&mut buf, off + 4, actual as u16);
                    let ent = make_dir_entry(child_ino, name, rec_len - actual, ftype);
                    buf[off + actual..off + rec_len].copy_from_slice(&ent);
                    if !volume.write_block(b, &buf) {
                        return Err("disk write failed");
                    }
                    return Ok(());
                }
            }
            off += rec_len;
        }
    }
    // No space in existing blocks: append a fresh block to the directory.
    let new_block = volume.alloc_zero_block().ok_or("no free blocks")?;
    let ent = make_dir_entry(child_ino, name, volume.block_size as usize, ftype);
    if !volume.write_block(new_block, &ent) {
        volume.free_block(new_block);
        return Err("disk write failed");
    }
    // Attach the block to the inode (first free direct pointer, or single-indirect slot).
    let ptrs2 = Ext2Volume::inode_block_ptrs(&dir_inode);
    let mut attached = false;
    for i in 0..12 {
        if ptrs2[i] == 0 {
            wr_u32(&mut dir_inode, 40 + i * 4, new_block);
            attached = true;
            break;
        }
    }
    if !attached {
        let per_block = (volume.block_size / 4) as usize;
        if ptrs2[12] == 0 {
            let ind = volume.alloc_zero_block().ok_or("no free blocks")?;
            wr_u32(&mut dir_inode, 40 + 12 * 4, ind);
            let mut ibuf = vec![0u8; volume.block_size as usize];
            wr_u32(&mut ibuf, 0, new_block);
            if !volume.write_block(ind, &ibuf) {
                volume.free_block(new_block);
                volume.free_block(ind);
                return Err("disk write failed");
            }
            attached = true;
        } else {
            let mut ibuf = vec![0u8; volume.block_size as usize];
            if volume.read_block(ptrs2[12], &mut ibuf) {
                for i in 0..per_block {
                    if rd_u32(&ibuf, i * 4) == 0 {
                        wr_u32(&mut ibuf, i * 4, new_block);
                        if volume.write_block(ptrs2[12], &ibuf) {
                            attached = true;
                        }
                        break;
                    }
                }
            }
        }
    }
    if !attached {
        volume.free_block(new_block);
        return Err("directory full");
    }
    let new_size = size as u32 + volume.block_size;
    wr_u32(&mut dir_inode, 4, new_size);
    let old_blocks = rd_u32(&dir_inode, 28);
    wr_u32(&mut dir_inode, 28, old_blocks + volume.block_size / 512);
    if !volume.write_inode_raw(dir_ino, &dir_inode) {
        return Err("inode write failed");
    }
    Ok(())
}

fn remove_dir_entry(
    volume: &Ext2Volume,
    dir_ino: u32,
    name: &str,
) -> Result<(u32, u8), &'static str> {
    let dir_inode = volume.read_inode_vec(dir_ino).ok_or("inode read failed")?;
    let ptrs = Ext2Volume::inode_block_ptrs(&dir_inode);
    let size = rd_u32(&dir_inode, 4) as usize;
    let max_blocks = (size + volume.block_size as usize - 1) / volume.block_size as usize;
    let blocks = volume.collect_blocks(&ptrs, max_blocks);
    let mut buf = vec![0u8; volume.block_size as usize];
    for &b in &blocks {
        if !volume.read_block(b, &mut buf) {
            break;
        }
        let mut off = 0usize;
        let mut prev_off: Option<usize> = None;
        while off + 8 <= buf.len() {
            let e_ino = rd_u32(&buf, off);
            let rec_len = rd_u16(&buf, off + 4) as usize;
            let name_len = buf[off + 6] as usize;
            let ftype = buf[off + 7];
            if rec_len < 8 || off + rec_len > buf.len() {
                break;
            }
            if e_ino != 0 && name_len == name.len() && &buf[off + 8..off + 8 + name_len] == name.as_bytes() {
                if let Some(prev) = prev_off {
                    let prev_len = rd_u16(&buf, prev + 4) as usize;
                    wr_u16(&mut buf, prev + 4, (prev_len + rec_len) as u16);
                } else {
                    wr_u32(&mut buf, off, 0);
                }
                if !volume.write_block(b, &buf) {
                    return Err("disk write failed");
                }
                return Ok((e_ino, ftype));
            }
            prev_off = Some(off);
            off += rec_len;
        }
    }
    Err("not found")
}

/// Creates or overwrites a file at a slash-separated path relative to the ext2 root.
pub fn write_file_path(
    volume: &Ext2Volume,
    path: &str,
    data: &[u8],
) -> Result<usize, &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid path")?;
    let parent_ino = resolve_inode(volume, parent).ok_or("parent directory not found")?;
    let pinode = volume.read_inode_vec(parent_ino).ok_or("inode read failed")?;
    if (rd_u16(&pinode, 0) & 0xF000) != 0x4000 {
        return Err("parent is not a directory");
    }
    let block_size = volume.block_size as usize;
    let blocks_needed = (data.len() + block_size - 1) / block_size;
    let max_blocks = 12 + (volume.block_size / 4) as usize;
    if blocks_needed > max_blocks {
        return Err("file too large (max single indirect)");
    }
    // Allocate and fill data blocks.
    let mut data_blocks: Vec<u32> = Vec::new();
    for _ in 0..blocks_needed {
        let Some(b) = volume.alloc_zero_block() else {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            return Err("no free blocks");
        };
        data_blocks.push(b);
    }
    let mut offset = 0usize;
    for &b in &data_blocks {
        let mut buf = vec![0u8; block_size];
        if offset < data.len() {
            let take = (data.len() - offset).min(block_size);
            buf[..take].copy_from_slice(&data[offset..offset + take]);
            offset += take;
        }
        if !volume.write_block(b, &buf) {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            return Err("disk write failed");
        }
    }

    let existing = volume
        .list_inode_dir(parent_ino)
        .and_then(|es| es.into_iter().find(|e| e.name == name));
    if let Some(entry) = existing {
        let mut inode = volume.read_inode_vec(entry.inode).ok_or("inode read failed")?;
        if (rd_u16(&inode, 0) & 0xF000) != 0x8000 {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            return Err("target is not a regular file");
        }
        volume.free_inode_blocks(&inode);
        if let Err(e) = volume.set_inode_data(&mut inode, &data_blocks, data.len() as u32) {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            return Err(e);
        }
        if !volume.write_inode_raw(entry.inode, &inode) {
            return Err("inode write failed");
        }
        Ok(data.len())
    } else {
        let Some(ino) = volume.alloc_inode() else {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            return Err("no free inodes");
        };
        let mut inode = vec![0u8; volume.inode_size as usize];
        wr_u16(&mut inode, 0, 0x81A4); // regular file 0644
        wr_u16(&mut inode, 26, 1); // i_links_count
        if let Err(e) = volume.set_inode_data(&mut inode, &data_blocks, data.len() as u32) {
            for &x in &data_blocks {
                volume.free_block(x);
            }
            volume.free_inode(ino);
            return Err(e);
        }
        if !volume.write_inode_raw(ino, &inode) {
            volume.free_inode(ino);
            return Err("inode write failed");
        }
        if let Err(e) = add_dir_entry(volume, parent_ino, name, ino, 1) {
            volume.free_inode_blocks(&inode);
            volume.free_inode(ino);
            return Err(e);
        }
        Ok(data.len())
    }
}

/// Creates a subdirectory at a slash-separated path relative to the ext2 root.
pub fn mkdir_path(volume: &Ext2Volume, path: &str) -> Result<(), &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid path")?;
    let parent_ino = resolve_inode(volume, parent).ok_or("parent directory not found")?;
    let pinode = volume.read_inode_vec(parent_ino).ok_or("inode read failed")?;
    if (rd_u16(&pinode, 0) & 0xF000) != 0x4000 {
        return Err("parent is not a directory");
    }
    if volume
        .list_inode_dir(parent_ino)
        .map(|es| es.iter().any(|e| e.name == name))
        .unwrap_or(false)
    {
        return Err("entry already exists");
    }
    let Some(ino) = volume.alloc_inode() else {
        return Err("no free inodes");
    };
    let Some(dir_block) = volume.alloc_zero_block() else {
        volume.free_inode(ino);
        return Err("no free blocks");
    };
    let mut buf = vec![0u8; volume.block_size as usize];
    let dot = make_dir_entry(ino, ".", 12, 2);
    buf[0..12].copy_from_slice(&dot);
    let dotdot = make_dir_entry(parent_ino, "..", volume.block_size as usize - 12, 2);
    buf[12..volume.block_size as usize].copy_from_slice(&dotdot);
    if !volume.write_block(dir_block, &buf) {
        volume.free_block(dir_block);
        volume.free_inode(ino);
        return Err("disk write failed");
    }
    let mut inode = vec![0u8; volume.inode_size as usize];
    wr_u16(&mut inode, 0, 0x41ED); // directory 0755
    wr_u16(&mut inode, 26, 2); // links: "." and parent entry
    wr_u32(&mut inode, 4, volume.block_size);
    wr_u32(&mut inode, 28, volume.block_size / 512);
    wr_u32(&mut inode, 40, dir_block);
    if !volume.write_inode_raw(ino, &inode) {
        volume.free_block(dir_block);
        volume.free_inode(ino);
        return Err("inode write failed");
    }
    if let Err(e) = add_dir_entry(volume, parent_ino, name, ino, 2) {
        volume.free_block(dir_block);
        volume.free_inode(ino);
        return Err(e);
    }
    Ok(())
}

/// Deletes a file or an empty directory at a slash-separated path relative to the root.
pub fn delete_path(volume: &Ext2Volume, path: &str) -> Result<(), &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid path")?;
    let parent_ino = resolve_inode(volume, parent).ok_or("parent directory not found")?;
    // Locate entry first to know its inode and type.
    let entry = volume
        .list_inode_dir(parent_ino)
        .and_then(|es| es.into_iter().find(|e| e.name == name))
        .ok_or("not found")?;
    let inode = volume.read_inode_vec(entry.inode).ok_or("inode read failed")?;
    let is_dir = (rd_u16(&inode, 0) & 0xF000) == 0x4000;
    if is_dir {
        if let Some(children) = volume.list_inode_dir(entry.inode) {
            if children
                .iter()
                .any(|c| c.name != "." && c.name != "..")
            {
                return Err("directory not empty");
            }
        }
    }
    let (removed_ino, _) = remove_dir_entry(volume, parent_ino, name)?;
    volume.free_inode_blocks(&inode);
    volume.free_inode(removed_ino);
    Ok(())
}
