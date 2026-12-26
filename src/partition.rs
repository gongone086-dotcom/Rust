//! MBR / GPT partition table parser over the unified block device layer.

use crate::blockdev;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone)]
pub struct Partition {
    pub drive: usize,
    pub index: usize,
    pub scheme: &'static str,
    pub start_lba: u64,
    pub sector_count: u64,
    /// MBR partition type byte (0 for GPT entries).
    pub type_id: u32,
    pub label: String,
}

fn read_sector(drive: usize, lba: u64) -> Option<[u8; 512]> {
    let mut sec = [0u8; 512];
    blockdev::read_sector(drive, lba, &mut sec)?;
    Some(sec)
}

/// Scans the partition table of block device `drive` (MBR, or GPT when a protective MBR with
/// type `0xEE` is present). Returns an empty list when no table or no entries are found.
pub fn scan_drive(drive: usize) -> Vec<Partition> {
    let mut out: Vec<Partition> = Vec::new();
    let Some(mbr) = read_sector(drive, 0) else {
        return out;
    };
    if mbr[510] != 0x55 || mbr[511] != 0xAA {
        return out;
    }
    let mut protective = false;
    for i in 0..4 {
        if mbr[446 + i * 16 + 4] == 0xEE {
            protective = true;
        }
    }
    if protective {
        if let Some(gpt) = parse_gpt(drive) {
            if !gpt.is_empty() {
                return gpt;
            }
        }
    }
    for i in 0..4 {
        let off = 446 + i * 16;
        let ptype = mbr[off + 4];
        if ptype == 0 {
            continue;
        }
        let start = u32::from_le_bytes([mbr[off + 8], mbr[off + 9], mbr[off + 10], mbr[off + 11]])
            as u64;
        let count = u32::from_le_bytes([mbr[off + 12], mbr[off + 13], mbr[off + 14], mbr[off + 15]])
            as u64;
        if start == 0 || count == 0 {
            continue;
        }
        out.push(Partition {
            drive,
            index: i,
            scheme: "mbr",
            start_lba: start,
            sector_count: count,
            type_id: ptype as u32,
            label: String::new(),
        });
    }
    out
}

fn parse_gpt(drive: usize) -> Option<Vec<Partition>> {
    let hdr = read_sector(drive, 1)?;
    if &hdr[0..8] != b"EFI PART" {
        return None;
    }
    let entries_lba = u64::from_le_bytes([
        hdr[72], hdr[73], hdr[74], hdr[75], hdr[76], hdr[77], hdr[78], hdr[79],
    ]);
    let num_entries =
        u32::from_le_bytes([hdr[80], hdr[81], hdr[82], hdr[83]]) as usize;
    let entry_size = u32::from_le_bytes([hdr[84], hdr[85], hdr[86], hdr[87]]) as usize;
    if entry_size < 128 || entry_size > 512 || num_entries == 0 || num_entries > 128 {
        return None;
    }
    let mut out = Vec::new();
    for i in 0..num_entries.min(32) {
        let byte_off = (i * entry_size) as u64;
        let sec = read_sector(drive, entries_lba + byte_off / 512)?;
        let off = (byte_off % 512) as usize;
        if off + 128 > 512 {
            continue;
        }
        let e = &sec[off..off + 128];
        let mut type_guid = [0u8; 16];
        type_guid.copy_from_slice(&e[0..16]);
        if type_guid.iter().all(|b| *b == 0) {
            continue;
        }
        let first_lba = u64::from_le_bytes([
            e[32], e[33], e[34], e[35], e[36], e[37], e[38], e[39],
        ]);
        let last_lba = u64::from_le_bytes([
            e[40], e[41], e[42], e[43], e[44], e[45], e[46], e[47],
        ]);
        if last_lba < first_lba {
            continue;
        }
        let mut label = String::new();
        for chunk in e[56..128].chunks(2) {
            let ch = u16::from_le_bytes([chunk[0], chunk[1]]);
            if ch == 0 {
                break;
            }
            if ch < 128 {
                label.push(ch as u8 as char);
            }
        }
        out.push(Partition {
            drive,
            index: i,
            scheme: "gpt",
            start_lba: first_lba,
            sector_count: last_lba - first_lba + 1,
            type_id: 0,
            label,
        });
    }
    Some(out)
}
