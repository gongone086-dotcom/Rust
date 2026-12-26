//! Read-only FAT32 filesystem driver on top of the AHCI block layer.
//!
//! Supports BPB validation, FAT32 cluster-chain traversal, root-directory listing (8.3
//! names), and file reads. Mounted automatically at boot on the first AHCI drive that
//! contains a valid FAT32 volume (the boot disk itself is a raw bootimage, not a filesystem).

use crate::block_cache;
use alloc::string::String;
use alloc::vec::Vec;
use spin::Mutex;
use x86_64::instructions::interrupts;

const SECTOR_SIZE: usize = 512;
const ATTR_VOLUME_ID: u8 = 0x08;
const ATTR_DIRECTORY: u8 = 0x10;
const ATTR_LFN: u8 = 0x0F;

#[derive(Clone)]
pub struct FatEntry {
    /// Display name (long file name when LFN entries are present, otherwise 8.3).
    pub name: String,
    /// Raw 11-byte 8.3 name (used for directory slot lookup / deletion).
    pub short_name: [u8; 11],
    pub size: u32,
    pub first_cluster: u32,
    pub is_dir: bool,
}

#[derive(Clone, Copy)]
pub struct FatVolume {
    pub drive_index: usize,
    pub bytes_per_sector: u16,
    pub sectors_per_cluster: u8,
    pub fat_start_lba: u32,
    pub fat_size_sectors: u32,
    pub num_fats: u8,
    pub data_start_lba: u32,
    pub root_cluster: u32,
    pub cluster_count: u32,
    pub label: [u8; 11],
}

#[derive(Clone, Copy)]
struct FatStatus {
    volume: FatVolume,
    root_entries: usize,
    hello_ok: bool,
    lfn_ok: bool,
    lfn_write_ok: bool,
    write_ok: bool,
    dir_ops_ok: bool,
}

static FAT_VOLUME: Mutex<Option<FatStatus>> = Mutex::new(None);
static AHCI_PRESENT: Mutex<bool> = Mutex::new(false);

fn format_83(raw: &[u8]) -> String {
    let mut base_end = 8usize;
    while base_end > 0 && raw[base_end - 1] == b' ' {
        base_end -= 1;
    }
    let mut ext_end = 3usize;
    while ext_end > 0 && raw[8 + ext_end - 1] == b' ' {
        ext_end -= 1;
    }
    let mut name = String::new();
    for &b in &raw[..base_end] {
        name.push((b as char).to_ascii_uppercase());
    }
    if ext_end > 0 {
        name.push('.');
        for &b in &raw[8..8 + ext_end] {
            name.push((b as char).to_ascii_uppercase());
        }
    }
    name
}

impl FatVolume {
    pub fn cluster_bytes(&self) -> usize {
        self.sectors_per_cluster as usize * self.bytes_per_sector as usize
    }

    fn cluster_to_lba(&self, cluster: u32) -> Option<u32> {
        if cluster < 2 {
            return None;
        }
        let index = cluster.checked_sub(2)?;
        let lba = self
            .data_start_lba
            .checked_add(index.checked_mul(self.sectors_per_cluster as u32)?)?;
        Some(lba)
    }

    fn next_cluster(&self, cluster: u32) -> Option<u32> {
        let fat_offset = cluster.checked_mul(4)?;
        let fat_sector = self
            .fat_start_lba
            .checked_add(fat_offset / self.bytes_per_sector as u32)?;
        let ent_off = (fat_offset % self.bytes_per_sector as u32) as usize;
        let mut sec = [0u8; SECTOR_SIZE];
        block_cache::read_sector_at(self.drive_index, fat_sector as u64, &mut sec)?;
        let raw = u32::from_le_bytes([
            sec[ent_off],
            sec[ent_off + 1],
            sec[ent_off + 2],
            sec[ent_off + 3],
        ]);
        let next = raw & 0x0FFF_FFFF;
        if next >= 0x0FFF_FFF8 || next < 2 {
            None
        } else {
            Some(next)
        }
    }
}

fn lfn_checksum(raw: &[u8; 11]) -> u8 {
    let mut sum = 0u8;
    for &b in raw {
        sum = sum.rotate_right(1).wrapping_add(b);
    }
    sum
}

/// Assembles a long file name from its LFN entries (validated against the 8.3 checksum).
fn decode_lfn(parts: &[(u8, [u16; 13])], checksum: u8, short_raw: &[u8; 11]) -> Option<String> {
    if parts.is_empty() || lfn_checksum(short_raw) != checksum {
        return None;
    }
    let max_seq = parts.iter().map(|(seq, _)| *seq).max()? as usize;
    if max_seq == 0 || max_seq > 20 {
        return None;
    }
    let mut units = [0xFFFFu16; 20 * 13];
    for (seq, chunk) in parts {
        let idx = (*seq as usize - 1) * 13;
        if idx + 13 > units.len() {
            return None;
        }
        units[idx..idx + 13].copy_from_slice(chunk);
    }
    let mut name = String::new();
    for &u in units[..max_seq * 13].iter() {
        if u == 0x0000 || u == 0xFFFF {
            break;
        }
        match core::char::from_u32(u as u32) {
            Some(c) => name.push(c),
            None => name.push('?'),
        }
    }
    if name.is_empty() {
        None
    } else {
        Some(name)
    }
}

fn lfn_chars(chunk: &[u8]) -> [u16; 13] {
    let mut out = [0xFFFFu16; 13];
    let mut idx = 0usize;
    for (start, count) in [(1usize, 5usize), (14usize, 6usize), (28usize, 2usize)] {
        for k in 0..count {
            let off = start + k * 2;
            out[idx] = u16::from_le_bytes([chunk[off], chunk[off + 1]]);
            idx += 1;
        }
    }
    out
}

/// Lists the entries of a directory starting at `dir_cluster`. Long file names are
/// reassembled from their LFN entries (validated with the 8.3 checksum).
pub fn list_dir(volume: &FatVolume, dir_cluster: u32) -> Vec<FatEntry> {
    let mut entries = Vec::new();
    let mut cluster = dir_cluster;
    let mut guard = 0usize;
    let mut lfn_parts: Vec<(u8, [u16; 13])> = Vec::new();
    let mut lfn_checksum = 0u8;
    while cluster >= 2 && guard < 256 {
        guard += 1;
        let Some(lba) = volume.cluster_to_lba(cluster) else {
            break;
        };
        for s in 0..volume.sectors_per_cluster as u32 {
            let mut sec = [0u8; SECTOR_SIZE];
            if block_cache::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec).is_none() {
                return entries;
            }
            for chunk in sec.chunks(32) {
                if chunk[0] == 0x00 {
                    return entries;
                }
                if chunk[0] == 0xE5 {
                    lfn_parts.clear();
                    continue;
                }
                let attr = chunk[11];
                if attr == ATTR_LFN {
                    let seq = chunk[0];
                    if (seq & 0x40) != 0 {
                        lfn_parts.clear();
                        lfn_checksum = chunk[13];
                    }
                    lfn_parts.push((seq & 0x1F, lfn_chars(chunk)));
                    continue;
                }
                if (attr & ATTR_VOLUME_ID) != 0 {
                    lfn_parts.clear();
                    continue;
                }
                let mut short_raw = [0u8; 11];
                short_raw.copy_from_slice(&chunk[0..11]);
                let name = decode_lfn(&lfn_parts, lfn_checksum, &short_raw)
                    .unwrap_or_else(|| format_83(&short_raw));
                lfn_parts.clear();
                let cluster_hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
                let cluster_lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
                let first_cluster = (cluster_hi << 16) | cluster_lo;
                let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
                entries.push(FatEntry {
                    name,
                    short_name: short_raw,
                    size,
                    first_cluster,
                    is_dir: (attr & ATTR_DIRECTORY) != 0,
                });
            }
        }
        match volume.next_cluster(cluster) {
            Some(next) => cluster = next,
            None => break,
        }
    }
    entries
}

/// Finds an entry by long or 8.3 name (case-insensitive) in the given directory cluster.
pub fn find_entry(volume: &FatVolume, dir_cluster: u32, name: &str) -> Option<FatEntry> {
    list_dir(volume, dir_cluster).into_iter().find(|e| {
        e.name.eq_ignore_ascii_case(name) || format_83(&e.short_name).eq_ignore_ascii_case(name)
    })
}

/// Reads the full contents of a file entry into `out`. Returns bytes written (up to `size`).
pub fn read_entry(volume: &FatVolume, entry: &FatEntry, out: &mut [u8]) -> Option<usize> {
    if entry.is_dir {
        return None;
    }
    let mut written = 0usize;
    let mut remaining = entry.size as usize;
    let mut cluster = entry.first_cluster;
    let mut guard = 0usize;
    while remaining > 0 && cluster >= 2 && guard < 4096 {
        guard += 1;
        let lba = volume.cluster_to_lba(cluster)?;
        for s in 0..volume.sectors_per_cluster as u32 {
            if remaining == 0 {
                break;
            }
            let mut sec = [0u8; SECTOR_SIZE];
            block_cache::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec)?;
            let space = out.len().saturating_sub(written);
            let take = remaining.min(SECTOR_SIZE).min(space);
            if take == 0 {
                return Some(written);
            }
            out[written..written + take].copy_from_slice(&sec[..take]);
            written += take;
            remaining -= take;
        }
        if remaining == 0 {
            break;
        }
        cluster = volume.next_cluster(cluster)?;
    }
    Some(written)
}

/// Probes an AHCI drive for a valid FAT32 volume and parses its BPB.
pub fn mount(drive_index: usize) -> Option<FatVolume> {
    let mut sec = [0u8; SECTOR_SIZE];
    block_cache::read_sector_at(drive_index, 0, &mut sec)?;
    if sec[510] != 0x55 || sec[511] != 0xAA {
        return None;
    }
    let bytes_per_sector = u16::from_le_bytes([sec[11], sec[12]]);
    let sectors_per_cluster = sec[13];
    let reserved_sectors = u16::from_le_bytes([sec[14], sec[15]]);
    let num_fats = sec[16];
    let total16 = u16::from_le_bytes([sec[19], sec[20]]) as u32;
    let fat16_size = u16::from_le_bytes([sec[22], sec[23]]) as u32;
    let total32 = u32::from_le_bytes([sec[32], sec[33], sec[34], sec[35]]);
    let fat32_size = u32::from_le_bytes([sec[36], sec[37], sec[38], sec[39]]);
    let root_cluster = u32::from_le_bytes([sec[44], sec[45], sec[46], sec[47]]);

    if bytes_per_sector != 512
        || sectors_per_cluster == 0
        || (sectors_per_cluster & (sectors_per_cluster - 1)) != 0
    {
        return None;
    }
    if num_fats == 0 || reserved_sectors == 0 || fat16_size != 0 || fat32_size == 0 {
        return None;
    }
    if &sec[82..90] != b"FAT32   " || root_cluster < 2 {
        return None;
    }
    let total_sectors = if total16 != 0 { total16 } else { total32 };
    if total_sectors == 0 {
        return None;
    }
    let fat_start_lba = reserved_sectors as u32;
    let data_start_lba = fat_start_lba.checked_add(num_fats as u32 * fat32_size)?;
    if data_start_lba >= total_sectors {
        return None;
    }
    let data_sectors = total_sectors - data_start_lba;
    let cluster_count = data_sectors / sectors_per_cluster as u32;
    if cluster_count == 0 {
        return None;
    }
    let mut label = [b' '; 11];
    label.copy_from_slice(&sec[71..82]);

    Some(FatVolume {
        drive_index,
        bytes_per_sector,
        sectors_per_cluster,
        fat_start_lba,
        fat_size_sectors: fat32_size,
        num_fats,
        data_start_lba,
        root_cluster,
        cluster_count,
        label,
    })
}

#[derive(Clone, Copy)]
struct DirSlot {
    lba: u32,
    offset: usize,
}

fn write_fat_entry(volume: &FatVolume, cluster: u32, value: u32) -> Option<()> {
    let fat_offset = cluster.checked_mul(4)?;
    let fat_sector_rel = fat_offset / volume.bytes_per_sector as u32;
    let ent_off = (fat_offset % volume.bytes_per_sector as u32) as usize;
    for copy in 0..volume.num_fats as u32 {
        let lba = volume
            .fat_start_lba
            .checked_add(copy.checked_mul(volume.fat_size_sectors)?)?
            .checked_add(fat_sector_rel)?;
        let mut sec = [0u8; SECTOR_SIZE];
        block_cache::read_sector_at(volume.drive_index, lba as u64, &mut sec)?;
        let old = u32::from_le_bytes([
            sec[ent_off],
            sec[ent_off + 1],
            sec[ent_off + 2],
            sec[ent_off + 3],
        ]);
        let new = (old & 0xF000_0000) | (value & 0x0FFF_FFFF);
        sec[ent_off..ent_off + 4].copy_from_slice(&new.to_le_bytes());
        block_cache::write_sector_at(volume.drive_index, lba as u64, &sec)?;
    }
    Some(())
}

fn fat_entry(volume: &FatVolume, cluster: u32) -> Option<u32> {
    let fat_offset = cluster.checked_mul(4)?;
    let fat_sector = volume
        .fat_start_lba
        .checked_add(fat_offset / volume.bytes_per_sector as u32)?;
    let ent_off = (fat_offset % volume.bytes_per_sector as u32) as usize;
    let mut sec = [0u8; SECTOR_SIZE];
    block_cache::read_sector_at(volume.drive_index, fat_sector as u64, &mut sec)?;
    Some(
        u32::from_le_bytes([
            sec[ent_off],
            sec[ent_off + 1],
            sec[ent_off + 2],
            sec[ent_off + 3],
        ]) & 0x0FFF_FFFF,
    )
}

fn free_chain(volume: &FatVolume, start: u32) -> Option<()> {
    let mut cluster = start;
    let mut guard = 0usize;
    while cluster >= 2 && guard < 65536 {
        guard += 1;
        let next = volume.next_cluster(cluster);
        write_fat_entry(volume, cluster, 0)?;
        match next {
            Some(n) => cluster = n,
            None => break,
        }
    }
    Some(())
}

fn allocate_chain(volume: &FatVolume, clusters_needed: usize) -> Option<Vec<u32>> {
    let mut chain: Vec<u32> = Vec::new();
    if clusters_needed == 0 {
        return Some(chain);
    }
    let max_cluster = volume.cluster_count.checked_add(2)?;
    let mut cluster = 2u32;
    while cluster < max_cluster && chain.len() < clusters_needed {
        if fat_entry(volume, cluster)? == 0 {
            chain.push(cluster);
        }
        cluster += 1;
    }
    if chain.len() < clusters_needed {
        return None;
    }
    for i in 0..chain.len() {
        let next = if i + 1 < chain.len() {
            chain[i + 1]
        } else {
            0x0FFF_FFFF
        };
        write_fat_entry(volume, chain[i], next)?;
    }
    Some(chain)
}

fn write_chain_data(volume: &FatVolume, chain: &[u32], data: &[u8]) -> Option<()> {
    let mut offset = 0usize;
    for &cluster in chain {
        let lba = volume.cluster_to_lba(cluster)?;
        for s in 0..volume.sectors_per_cluster as u32 {
            let mut sec = [0u8; SECTOR_SIZE];
            if offset < data.len() {
                let take = (data.len() - offset).min(SECTOR_SIZE);
                sec[..take].copy_from_slice(&data[offset..offset + take]);
                offset += take;
            }
            block_cache::write_sector_at(volume.drive_index, (lba + s) as u64, &sec)?;
        }
    }
    Some(())
}

fn parse_83(name: &str) -> Option<[u8; 11]> {
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    let mut parts = name.split('.');
    let base = parts.next()?.to_ascii_uppercase();
    let ext = parts.next().unwrap_or("").to_ascii_uppercase();
    if parts.next().is_some() || base.is_empty() || base.len() > 8 || ext.len() > 3 {
        return None;
    }
    let valid = |c: char| {
        c.is_ascii_uppercase() || c.is_ascii_digit() || "!#$%&'()-@^_`{}~".contains(c)
    };
    if !base.chars().all(valid) || !ext.chars().all(valid) {
        return None;
    }
    let mut out = [b' '; 11];
    for (i, b) in base.bytes().enumerate() {
        out[i] = b;
    }
    for (i, b) in ext.bytes().enumerate() {
        out[8 + i] = b;
    }
    Some(out)
}

fn scan_dir_slots(
    volume: &FatVolume,
    dir_cluster: u32,
    raw: &[u8; 11],
) -> (Option<DirSlot>, Option<DirSlot>) {
    let mut existing = None;
    let mut free = None;
    let mut cluster = dir_cluster;
    let mut guard = 0usize;
    while cluster >= 2 && guard < 64 {
        guard += 1;
        let Some(lba) = volume.cluster_to_lba(cluster) else {
            break;
        };
        for s in 0..volume.sectors_per_cluster as u32 {
            let mut sec = [0u8; SECTOR_SIZE];
            if block_cache::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec).is_none() {
                return (existing, free);
            }
            for i in 0..16usize {
                let off = i * 32;
                let first = sec[off];
                if first == 0x00 {
                    if free.is_none() {
                        free = Some(DirSlot {
                            lba: lba + s,
                            offset: off,
                        });
                    }
                    return (existing, free);
                }
                if first == 0xE5 {
                    if free.is_none() {
                        free = Some(DirSlot {
                            lba: lba + s,
                            offset: off,
                        });
                    }
                    continue;
                }
                let attr = sec[off + 11];
                if attr == ATTR_LFN {
                    continue;
                }
                if &sec[off..off + 11] == raw {
                    existing = Some(DirSlot {
                        lba: lba + s,
                        offset: off,
                    });
                }
            }
        }
        match volume.next_cluster(cluster) {
            Some(next) => cluster = next,
            None => break,
        }
    }
    (existing, free)
}

fn build_dir_entry(raw: &[u8; 11], first_cluster: u32, size: u32) -> [u8; 32] {
    let mut ent = [0u8; 32];
    ent[0..11].copy_from_slice(raw);
    ent[11] = 0x20; // archive attribute
    ent[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
    ent[26..28].copy_from_slice(&((first_cluster & 0xFFFF) as u16).to_le_bytes());
    ent[28..32].copy_from_slice(&size.to_le_bytes());
    ent
}

fn is_83_char(c: char) -> bool {
    c.is_ascii_uppercase() || c.is_ascii_digit() || "!#$%&'()-@^_`{}~".contains(c)
}

fn clean_component(s: &str, max: usize) -> String {
    let mut out = String::new();
    for c in s.chars() {
        if out.len() >= max {
            break;
        }
        let u = c.to_ascii_uppercase();
        if is_83_char(u) {
            out.push(u);
        } else if u != ' ' && u != '.' {
            out.push('_');
        }
    }
    out
}

fn generate_short_alias(
    volume: &FatVolume,
    dir_cluster: u32,
    name: &str,
) -> Option<[u8; 11]> {
    let existing: Vec<[u8; 11]> = list_dir(volume, dir_cluster)
        .into_iter()
        .map(|e| e.short_name)
        .collect();
    let trimmed = name.trim_matches(|c| c == ' ' || c == '.');
    let (base_raw, ext_raw) = match trimmed.rsplit_once('.') {
        Some((b, e)) => (b, e),
        None => (trimmed, ""),
    };
    let base = clean_component(base_raw, 8);
    let ext = clean_component(ext_raw, 3);
    let base = if base.is_empty() { String::from("FILE") } else { base };
    let make = |b: &str, e: &str| -> [u8; 11] {
        let mut raw = [b' '; 11];
        for (i, byte) in b.bytes().take(8).enumerate() {
            raw[i] = byte;
        }
        for (i, byte) in e.bytes().take(3).enumerate() {
            raw[8 + i] = byte;
        }
        raw
    };
    if base_raw.len() <= 8 && ext_raw.len() <= 3 {
        let raw = make(&base, &ext);
        if !existing.contains(&raw) {
            return Some(raw);
        }
    }
    for n in 1..=9999u32 {
        let suffix = alloc::format!("~{}", n);
        let keep = 8usize.saturating_sub(suffix.len());
        let mut b = String::new();
        for c in base.chars().take(keep) {
            b.push(c);
        }
        b.push_str(&suffix);
        let raw = make(&b, &ext);
        if !existing.contains(&raw) {
            return Some(raw);
        }
    }
    None
}

fn build_lfn_entries(name: &str, short_raw: &[u8; 11]) -> Vec<[u8; 32]> {
    let units: Vec<u16> = name.chars().map(|c| c as u32 as u16).collect();
    let chunks: Vec<&[u16]> = units.chunks(13).collect();
    let count = chunks.len();
    let checksum = lfn_checksum(short_raw);
    let mut out = Vec::with_capacity(count);
    for seq in (1..=count).rev() {
        let mut ent = [0u8; 32];
        ent[0] = seq as u8 | if seq == count { 0x40 } else { 0 };
        ent[11] = ATTR_LFN;
        ent[13] = checksum;
        let part = chunks[seq - 1];
        let mut units13 = [0xFFFFu16; 13];
        for (i, &u) in part.iter().enumerate() {
            units13[i] = u;
        }
        if part.len() < 13 {
            units13[part.len()] = 0x0000;
        }
        let mut idx = 0usize;
        for (start, cnt) in [(1usize, 5usize), (14usize, 6usize), (28usize, 2usize)] {
            for k in 0..cnt {
                let off = start + k * 2;
                ent[off..off + 2].copy_from_slice(&units13[idx].to_le_bytes());
                idx += 1;
            }
        }
        out.push(ent);
    }
    out
}

fn find_free_run(volume: &FatVolume, dir_cluster: u32, needed: usize) -> Option<Vec<DirSlot>> {
    let mut cluster = dir_cluster;
    let mut guard = 0usize;
    while cluster >= 2 && guard < 64 {
        guard += 1;
        let lba = volume.cluster_to_lba(cluster)?;
        for s in 0..volume.sectors_per_cluster as u32 {
            let mut sec = [0u8; SECTOR_SIZE];
            block_cache::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec)?;
            let mut run: Vec<DirSlot> = Vec::new();
            for i in 0..16usize {
                let off = i * 32;
                let first = sec[off];
                if first == 0x00 || first == 0xE5 {
                    run.push(DirSlot {
                        lba: lba + s,
                        offset: off,
                    });
                    if run.len() == needed {
                        return Some(run);
                    }
                } else {
                    run.clear();
                }
            }
        }
        match volume.next_cluster(cluster) {
            Some(next) => cluster = next,
            None => break,
        }
    }
    None
}

fn write_dir_slots(volume: &FatVolume, slots: &[DirSlot], entries: &[[u8; 32]]) -> Option<()> {
    for (slot, ent) in slots.iter().zip(entries.iter()) {
        let mut sec = [0u8; SECTOR_SIZE];
        block_cache::read_sector_at(volume.drive_index, slot.lba as u64, &mut sec)?;
        sec[slot.offset..slot.offset + 32].copy_from_slice(ent);
        block_cache::write_sector_at(volume.drive_index, slot.lba as u64, &sec)?;
    }
    Some(())
}

/// Creates or overwrites a file in the root directory of a writable FAT32 volume.
pub fn write_file(volume: &FatVolume, name: &str, data: &[u8]) -> Result<usize, &'static str> {
    write_file_in_dir(volume, volume.root_cluster, name, data)
}

/// Creates or overwrites a file in directory `dir_cluster`.
/// Supports 8.3 names and multi-cluster files; updates every FAT copy and the directory
/// entry, and frees the previous cluster chain when overwriting.
pub fn write_file_in_dir(
    volume: &FatVolume,
    dir_cluster: u32,
    name: &str,
    data: &[u8],
) -> Result<usize, &'static str> {
    if name.is_empty() || name.len() > 255 || name.contains('/') {
        return Err("invalid file name");
    }
    if data.len() > 1024 * 1024 {
        return Err("file too large (max 1 MiB)");
    }
    let cluster_bytes = volume.cluster_bytes();
    let clusters_needed = (data.len() + cluster_bytes - 1) / cluster_bytes;
    let chain = allocate_chain(volume, clusters_needed).ok_or("no free clusters")?;
    if write_chain_data(volume, &chain, data).is_none() {
        if let Some(&first) = chain.first() {
            let _ = free_chain(volume, first);
        }
        return Err("disk write failed");
    }
    let first_cluster = chain.first().copied().unwrap_or(0);
    let build_short = |raw: &[u8; 11]| -> [u8; 32] {
        let mut ent = [0u8; 32];
        ent[0..11].copy_from_slice(raw);
        ent[11] = 0x20;
        ent[20..22].copy_from_slice(&((first_cluster >> 16) as u16).to_le_bytes());
        ent[26..28].copy_from_slice(&((first_cluster & 0xFFFF) as u16).to_le_bytes());
        ent[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());
        ent
    };

    // Existing entry (matched by long or 8.3 name) -> overwrite in place.
    if let Some(entry) = find_entry(volume, dir_cluster, name) {
        if entry.is_dir {
            if let Some(&first) = chain.first() {
                let _ = free_chain(volume, first);
            }
            return Err("target is a directory");
        }
        let raw = entry.short_name;
        let (slot_opt, _) = scan_dir_slots(volume, dir_cluster, &raw);
        let Some(slot) = slot_opt else {
            if let Some(&first) = chain.first() {
                let _ = free_chain(volume, first);
            }
            return Err("directory read failed");
        };
        let mut sec = [0u8; SECTOR_SIZE];
        block_cache::read_sector_at(volume.drive_index, slot.lba as u64, &mut sec)
            .ok_or("directory read failed")?;
        let old_hi = u16::from_le_bytes([sec[slot.offset + 20], sec[slot.offset + 21]]) as u32;
        let old_lo = u16::from_le_bytes([sec[slot.offset + 26], sec[slot.offset + 27]]) as u32;
        let old_cluster = (old_hi << 16) | old_lo;
        let ent = build_short(&raw);
        sec[slot.offset..slot.offset + 32].copy_from_slice(&ent);
        block_cache::write_sector_at(volume.drive_index, slot.lba as u64, &sec)
            .ok_or("directory write failed")?;
        if old_cluster >= 2 {
            let _ = free_chain(volume, old_cluster);
        }
        return Ok(data.len());
    }

    // New file: use a plain 8.3 entry when the name fits, otherwise LFN entries + alias.
    let (short_raw, mut entries) = match parse_83(name) {
        Some(raw) => (raw, Vec::new()),
        None => {
            let Some(raw) = generate_short_alias(volume, dir_cluster, name) else {
                if let Some(&first) = chain.first() {
                    let _ = free_chain(volume, first);
                }
                return Err("no free short name");
            };
            (raw, build_lfn_entries(name, &raw))
        }
    };
    entries.push(build_short(&short_raw));
    let Some(slots) = find_free_run(volume, dir_cluster, entries.len()) else {
        if let Some(&first) = chain.first() {
            let _ = free_chain(volume, first);
        }
        return Err("directory full");
    };
    if write_dir_slots(volume, &slots, &entries).is_none() {
        if let Some(&first) = chain.first() {
            let _ = free_chain(volume, first);
        }
        return Err("directory write failed");
    }
    Ok(data.len())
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

/// Resolves a slash-separated directory path (relative to the volume root) to its first
/// cluster. An empty path refers to the root directory.
pub fn resolve_dir(volume: &FatVolume, path: &str) -> Option<u32> {
    let mut cluster = volume.root_cluster;
    for component in path.split('/').filter(|c| !c.is_empty()) {
        if component == "." {
            continue;
        }
        let entry = find_entry(volume, cluster, component)?;
        if !entry.is_dir || entry.first_cluster < 2 {
            return None;
        }
        cluster = entry.first_cluster;
    }
    Some(cluster)
}

/// Lists a directory given a slash-separated path relative to the root.
pub fn list_path(volume: &FatVolume, path: &str) -> Option<Vec<FatEntry>> {
    let cluster = resolve_dir(volume, path)?;
    Some(list_dir(volume, cluster))
}

/// Finds a file/directory by slash-separated path relative to the root.
pub fn find_path(volume: &FatVolume, path: &str) -> Option<FatEntry> {
    let (parent, name) = split_parent(path)?;
    let dir_cluster = resolve_dir(volume, parent)?;
    find_entry(volume, dir_cluster, name)
}

/// Creates or overwrites a file at a slash-separated path relative to the root.
pub fn write_file_path(
    volume: &FatVolume,
    path: &str,
    data: &[u8],
) -> Result<usize, &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid path")?;
    let dir_cluster = resolve_dir(volume, parent).ok_or("parent directory not found")?;
    write_file_in_dir(volume, dir_cluster, name, data)
}

/// Creates a subdirectory with an 8.3 name under `parent_path` (empty = root).
pub fn mkdir_path(volume: &FatVolume, path: &str) -> Result<(), &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid directory name")?;
    let dir_cluster = resolve_dir(volume, parent).ok_or("parent directory not found")?;
    let raw = parse_83(name).ok_or("invalid 8.3 directory name")?;
    let (existing, free_slot) = scan_dir_slots(volume, dir_cluster, &raw);
    if existing.is_some() {
        return Err("entry already exists");
    }
    let slot = free_slot.ok_or("directory full")?;
    let chain = allocate_chain(volume, 1).ok_or("no free clusters")?;
    let new_cluster = chain[0];
    let lba = volume.cluster_to_lba(new_cluster).ok_or("cluster out of range")?;
    let cluster_bytes = volume.cluster_bytes();

    // Build the new directory cluster: "." -> self, ".." -> parent (0 when parent is root).
    let mut cluster_data = alloc::vec![0u8; cluster_bytes];
    let dot = build_dir_entry(&*b".          ", new_cluster, 0);
    let mut dotdot_raw = [b' '; 11];
    dotdot_raw[0] = b'.';
    dotdot_raw[1] = b'.';
    let dotdot = build_dir_entry(
        &dotdot_raw,
        if dir_cluster == volume.root_cluster { 0 } else { dir_cluster },
        0,
    );
    cluster_data[0..32].copy_from_slice(&dot);
    cluster_data[32..64].copy_from_slice(&dotdot);
    // Directory entries use ATTR_DIRECTORY on the dot entries.
    cluster_data[11] = ATTR_DIRECTORY;
    cluster_data[32 + 11] = ATTR_DIRECTORY;
    for s in 0..volume.sectors_per_cluster as u32 {
        let mut sec = [0u8; SECTOR_SIZE];
        let off = (s as usize) * SECTOR_SIZE;
        sec.copy_from_slice(&cluster_data[off..off + SECTOR_SIZE]);
        block_cache::write_sector_at(volume.drive_index, (lba + s) as u64, &sec)
            .ok_or("disk write failed")?;
    }

    // Insert the directory entry in the parent directory.
    let mut sec = [0u8; SECTOR_SIZE];
    block_cache::read_sector_at(volume.drive_index, slot.lba as u64, &mut sec)
        .ok_or("directory read failed")?;
    let mut ent = build_dir_entry(&raw, new_cluster, 0);
    ent[11] = ATTR_DIRECTORY;
    sec[slot.offset..slot.offset + 32].copy_from_slice(&ent);
    block_cache::write_sector_at(volume.drive_index, slot.lba as u64, &sec)
        .ok_or("directory write failed")?;
    Ok(())
}

/// Deletes a file (or an empty directory) given a slash-separated path relative to root.
/// Frees its cluster chain and marks the directory entry as deleted (0xE5).
pub fn delete_path(volume: &FatVolume, path: &str) -> Result<(), &'static str> {
    let (parent, name) = split_parent(path).ok_or("invalid path")?;
    let dir_cluster = resolve_dir(volume, parent).ok_or("parent directory not found")?;
    // Resolve by long or 8.3 name to obtain the raw 8.3 slot name.
    let raw = match find_entry(volume, dir_cluster, name) {
        Some(entry) => entry.short_name,
        None => parse_83(name).ok_or("invalid 8.3 name")?,
    };
    let (existing, _) = scan_dir_slots(volume, dir_cluster, &raw);
    let slot = existing.ok_or("not found")?;
    let mut sec = [0u8; SECTOR_SIZE];
    block_cache::read_sector_at(volume.drive_index, slot.lba as u64, &mut sec)
        .ok_or("directory read failed")?;
    let attr = sec[slot.offset + 11];
    let hi = u16::from_le_bytes([sec[slot.offset + 20], sec[slot.offset + 21]]) as u32;
    let lo = u16::from_le_bytes([sec[slot.offset + 26], sec[slot.offset + 27]]) as u32;
    let first_cluster = (hi << 16) | lo;

    if (attr & ATTR_DIRECTORY) != 0 {
        if first_cluster >= 2 {
            // Refuse to remove a non-empty directory (only "." / ".." entries allowed).
            let lba = volume.cluster_to_lba(first_cluster).ok_or("cluster out of range")?;
            for s in 0..volume.sectors_per_cluster as u32 {
                let mut dsec = [0u8; SECTOR_SIZE];
                block_cache::read_sector_at(volume.drive_index, (lba + s) as u64, &mut dsec)
                    .ok_or("directory read failed")?;
                for chunk in dsec.chunks(32) {
                    if chunk[0] == 0x00 {
                        break;
                    }
                    if chunk[0] == 0xE5 {
                        continue;
                    }
                    let a = chunk[11];
                    if a == ATTR_LFN || (a & ATTR_VOLUME_ID) != 0 {
                        continue;
                    }
                    let is_dot = chunk[0] == b'.' && (chunk[1] == b' ' || chunk[1] == b'.');
                    if !is_dot {
                        return Err("directory not empty");
                    }
                }
            }
            let _ = free_chain(volume, first_cluster);
        }
    } else if first_cluster >= 2 {
        let _ = free_chain(volume, first_cluster);
    }

    // Mark the entry deleted and clear the rest of the 32-byte record.
    sec[slot.offset] = 0xE5;
    for b in &mut sec[slot.offset + 1..slot.offset + 32] {
        *b = 0;
    }
    block_cache::write_sector_at(volume.drive_index, slot.lba as u64, &sec)
        .ok_or("directory write failed")?;
    Ok(())
}

/// Mounts the first FAT32 volume found on any initialized AHCI drive and runs a quick
/// self-check (`HELLO.TXT` content). Safe to call when no AHCI/FAT disk is attached.
pub fn init() -> bool {
    let drives = crate::ahci::port_count();
    interrupts::without_interrupts(|| {
        *AHCI_PRESENT.lock() = drives > 0;
    });
    for drive in 0..drives {
        if let Some(volume) = mount(drive) {
            let hello_ok = match find_entry(&volume, volume.root_cluster, "HELLO.TXT") {
                Some(entry) => {
                    let mut buf = [0u8; 64];
                    match read_entry(&volume, &entry, &mut buf) {
                        Some(n) => buf[..n].starts_with(b"Hello from FAT32!"),
                        None => false,
                    }
                }
                None => false,
            };
            // Long file name self-check: read the LFN-named file from the test image.
            let lfn_ok = match find_path(&volume, "LongFileName.txt") {
                Some(entry) => {
                    let mut buf = [0u8; 64];
                    match read_entry(&volume, &entry, &mut buf) {
                        Some(n) => buf[..n].starts_with(b"Long file name content"),
                        None => false,
                    }
                }
                None => false,
            };
            // Write self-check: create/overwrite KWRITE.TXT and verify it reads back.
            let probe = b"Written by RustOS FAT32!\n";
            let mut write_ok = write_file(&volume, "KWRITE.TXT", probe).is_ok();
            if write_ok {
                write_ok = match find_entry(&volume, volume.root_cluster, "KWRITE.TXT") {
                    Some(entry) => {
                        let mut buf = [0u8; 64];
                        match read_entry(&volume, &entry, &mut buf) {
                            Some(n) => &buf[..n] == probe,
                            None => false,
                        }
                    }
                    None => false,
                };
            }
            // Nested directory self-check: read SUB/NOTE.TXT, then mkdir -> write -> read ->
            // delete file -> delete empty directory.
            let dir_ops_ok = {
                let nested_read = match find_path(&volume, "SUB/NOTE.TXT") {
                    Some(entry) => {
                        let mut buf = [0u8; 64];
                        match read_entry(&volume, &entry, &mut buf) {
                            Some(n) => buf[..n].starts_with(b"Nested FAT32 note"),
                            None => false,
                        }
                    }
                    None => false,
                };
                let mut ops_ok = nested_read;
                if ops_ok {
                    ops_ok = mkdir_path(&volume, "KTEST").is_ok()
                        && write_file_path(&volume, "KTEST/A.TXT", b"nested write\n").is_ok();
                }
                if ops_ok {
                    ops_ok = match find_path(&volume, "KTEST/A.TXT") {
                        Some(entry) => {
                            let mut buf = [0u8; 32];
                            match read_entry(&volume, &entry, &mut buf) {
                                Some(n) => &buf[..n] == b"nested write\n",
                                None => false,
                            }
                        }
                        None => false,
                    };
                }
                if ops_ok {
                    ops_ok = delete_path(&volume, "KTEST/A.TXT").is_ok()
                        && delete_path(&volume, "KTEST").is_ok();
                }
                ops_ok
            };
            // Long file name creation check: write + read back a long-named file.
            let long_probe = b"Created with a long FAT name\n";
            let mut lfn_write_ok = write_file(&volume, "KernelLongFile.txt", long_probe).is_ok();
            if lfn_write_ok {
                lfn_write_ok = match find_path(&volume, "KernelLongFile.txt") {
                    Some(entry) => {
                        let mut buf = [0u8; 64];
                        match read_entry(&volume, &entry, &mut buf) {
                            Some(n) => &buf[..n] == long_probe,
                            None => false,
                        }
                    }
                    None => false,
                };
            }
            let entries = list_dir(&volume, volume.root_cluster);
            interrupts::without_interrupts(|| {
                *FAT_VOLUME.lock() = Some(FatStatus {
                    volume,
                    root_entries: entries.len(),
                    hello_ok,
                    lfn_ok,
                    lfn_write_ok,
                    write_ok,
                    dir_ops_ok,
                });
            });
            return true;
        }
    }
    true
}

/// Returns the mounted FAT32 volume, if any.
pub fn volume() -> Option<FatVolume> {
    interrupts::without_interrupts(|| FAT_VOLUME.lock().map(|s| s.volume))
}

/// Returns `(mounted, root_entries, hello_ok, lfn_ok, lfn_write_ok, write_ok, dir_ops_ok)`.
pub fn status() -> (bool, usize, bool, bool, bool, bool, bool) {
    interrupts::without_interrupts(|| match *FAT_VOLUME.lock() {
        Some(s) => (
            true,
            s.root_entries,
            s.hello_ok,
            s.lfn_ok,
            s.lfn_write_ok,
            s.write_ok,
            s.dir_ops_ok,
        ),
        None => (false, 0, false, false, false, false, false),
    })
}

/// Self-test: passes when no FAT32 disk is attached; otherwise requires valid
/// `HELLO.TXT`/LFN read+create/`KWRITE.TXT` checks and successful nested directory ops.
pub fn self_test() -> bool {
    let (mounted, root_entries, hello_ok, lfn_ok, lfn_write_ok, write_ok, dir_ops_ok) = status();
    if !mounted {
        return true;
    }
    root_entries >= 3 && hello_ok && lfn_ok && lfn_write_ok && write_ok && dir_ops_ok
}
