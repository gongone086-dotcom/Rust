//! Write-through page cache (LRU eviction, 256 × 512-byte sectors = 128 KiB) shared by
//! the filesystem drivers (FAT32, ext2) and the partition scanner on top of the unified
//! block device layer (`blockdev`: AHCI + NVMe).

use crate::blockdev;
use spin::Mutex;
use x86_64::instructions::interrupts;

const CACHE_LINES: usize = 256;

#[derive(Clone, Copy)]
struct CacheLine {
    valid: bool,
    drive: usize,
    lba: u64,
    data: [u8; 512],
    stamp: u64,
}

const EMPTY_LINE: CacheLine = CacheLine {
    valid: false,
    drive: 0,
    lba: 0,
    data: [0u8; 512],
    stamp: 0,
};

struct BlockCache {
    lines: [CacheLine; CACHE_LINES],
    clock: u64,
    hits: u64,
    misses: u64,
}

impl BlockCache {
    const fn new() -> Self {
        Self {
            lines: [EMPTY_LINE; CACHE_LINES],
            clock: 0,
            hits: 0,
            misses: 0,
        }
    }

    fn find(&self, drive: usize, lba: u64) -> Option<usize> {
        self.lines
            .iter()
            .position(|l| l.valid && l.drive == drive && l.lba == lba)
    }

    fn victim(&self) -> usize {
        if let Some(i) = self.lines.iter().position(|l| !l.valid) {
            return i;
        }
        let mut best = 0usize;
        for i in 1..CACHE_LINES {
            if self.lines[i].stamp < self.lines[best].stamp {
                best = i;
            }
        }
        best
    }
}

static CACHE: Mutex<BlockCache> = Mutex::new(BlockCache::new());

/// Cached sector read. On a miss the sector is fetched through the block device layer
/// and inserted (evicting the least recently used line when full).
pub fn read_sector_at(drive: usize, lba: u64, out: &mut [u8; 512]) -> Option<()> {
    interrupts::without_interrupts(|| {
        let mut cache = CACHE.lock();
        cache.clock = cache.clock.wrapping_add(1);
        let stamp = cache.clock;
        if let Some(i) = cache.find(drive, lba) {
            cache.hits += 1;
            cache.lines[i].stamp = stamp;
            out.copy_from_slice(&cache.lines[i].data);
            return Some(());
        }
        let mut data = [0u8; 512];
        blockdev::read_sector(drive, lba, &mut data)?;
        cache.misses += 1;
        let slot = cache.victim();
        cache.lines[slot] = CacheLine {
            valid: true,
            drive,
            lba,
            data,
            stamp,
        };
        out.copy_from_slice(&data);
        Some(())
    })
}

/// Write-through sector write: updates the device first, then refreshes/inserts the line.
pub fn write_sector_at(drive: usize, lba: u64, data: &[u8; 512]) -> Option<()> {
    interrupts::without_interrupts(|| {
        blockdev::write_sector(drive, lba, data)?;
        let mut cache = CACHE.lock();
        cache.clock = cache.clock.wrapping_add(1);
        let stamp = cache.clock;
        if let Some(i) = cache.find(drive, lba) {
            cache.lines[i].data = *data;
            cache.lines[i].stamp = stamp;
        } else {
            let slot = cache.victim();
            cache.lines[slot] = CacheLine {
                valid: true,
                drive,
                lba,
                data: *data,
                stamp,
            };
        }
        Some(())
    })
}

/// Returns `(hits, misses, valid_entries)`.
pub fn stats() -> (u64, u64, usize) {
    interrupts::without_interrupts(|| {
        let cache = CACHE.lock();
        (
            cache.hits,
            cache.misses,
            cache.lines.iter().filter(|l| l.valid).count(),
        )
    })
}

/// Self-test: reading the same sector twice must hit the cache on the second read (skipped
/// when no block device exists).
pub fn self_test() -> bool {
    if blockdev::device_count() == 0 {
        return true;
    }
    let (hits0, misses0, _) = stats();
    let mut a = [0u8; 512];
    let mut b = [0u8; 512];
    if read_sector_at(0, 0, &mut a).is_none() || read_sector_at(0, 0, &mut b).is_none() {
        return false;
    }
    let (hits1, misses1, _) = stats();
    a == b && hits1 > hits0 && misses1 <= misses0 + 1
}
