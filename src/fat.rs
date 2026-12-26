//! Read-only FAT32 filesystem driver on top of the AHCI block layer.
//!
//! Supports BPB validation, FAT32 cluster-chain traversal, root-directory listing (8.3
//! names), and file reads. Mounted automatically at boot on the first AHCI drive that
//! contains a valid FAT32 volume (the boot disk itself is a raw bootimage, not a filesystem).

use crate::ahci;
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
    pub name: String,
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
        ahci::read_sector_at(self.drive_index, fat_sector as u64, &mut sec)?;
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

/// Lists the entries of a directory starting at `dir_cluster` (8.3 names only).
pub fn list_dir(volume: &FatVolume, dir_cluster: u32) -> Vec<FatEntry> {
    let mut entries = Vec::new();
    let mut cluster = dir_cluster;
    let mut guard = 0usize;
    while cluster >= 2 && guard < 256 {
        guard += 1;
        let Some(lba) = volume.cluster_to_lba(cluster) else {
            break;
        };
        for s in 0..volume.sectors_per_cluster as u32 {
            let mut sec = [0u8; SECTOR_SIZE];
            if ahci::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec).is_none() {
                return entries;
            }
            for chunk in sec.chunks(32) {
                if chunk[0] == 0x00 {
                    return entries;
                }
                if chunk[0] == 0xE5 {
                    continue;
                }
                let attr = chunk[11];
                if attr == ATTR_LFN || (attr & ATTR_VOLUME_ID) != 0 {
                    continue;
                }
                let cluster_hi = u16::from_le_bytes([chunk[20], chunk[21]]) as u32;
                let cluster_lo = u16::from_le_bytes([chunk[26], chunk[27]]) as u32;
                let first_cluster = (cluster_hi << 16) | cluster_lo;
                let size = u32::from_le_bytes([chunk[28], chunk[29], chunk[30], chunk[31]]);
                entries.push(FatEntry {
                    name: format_83(&chunk[0..11]),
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

/// Finds an entry by 8.3 name (case-insensitive) in the given directory cluster.
pub fn find_entry(volume: &FatVolume, dir_cluster: u32, name: &str) -> Option<FatEntry> {
    list_dir(volume, dir_cluster)
        .into_iter()
        .find(|e| e.name.eq_ignore_ascii_case(name))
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
            ahci::read_sector_at(volume.drive_index, (lba + s) as u64, &mut sec)?;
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
    ahci::read_sector_at(drive_index, 0, &mut sec)?;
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
        data_start_lba,
        root_cluster,
        cluster_count,
        label,
    })
}

/// Mounts the first FAT32 volume found on any initialized AHCI drive and runs a quick
/// self-check (`HELLO.TXT` content). Safe to call when no AHCI/FAT disk is attached.
pub fn init() -> bool {
    let drives = ahci::port_count();
    interrupts::without_interrupts(|| {
        *AHCI_PRESENT.lock() = drives > 0;
    });
    for drive in 0..drives {
        if let Some(volume) = mount(drive) {
            let entries = list_dir(&volume, volume.root_cluster);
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
            interrupts::without_interrupts(|| {
                *FAT_VOLUME.lock() = Some(FatStatus {
                    volume,
                    root_entries: entries.len(),
                    hello_ok,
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

/// Returns `(root_entries, hello_ok)` for the mounted volume.
pub fn status() -> (bool, usize, bool) {
    interrupts::without_interrupts(|| match *FAT_VOLUME.lock() {
        Some(s) => (true, s.root_entries, s.hello_ok),
        None => (false, 0, false),
    })
}

/// Self-test: passes when no FAT32 disk is attached; otherwise requires a mounted volume
/// with at least one root entry and a valid `HELLO.TXT` read.
pub fn self_test() -> bool {
    let (mounted, root_entries, hello_ok) = status();
    if !mounted {
        return true;
    }
    root_entries > 0 && hello_ok
}
