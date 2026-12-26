//! Unified block device registry (v2.37.0): exposes every AHCI drive (index = AHCI slot)
//! followed by the NVMe namespace (when present) as a flat list of 512-byte-sector devices.
//! The block cache, the partition scanner and the shell go through this layer instead of
//! talking to a storage controller directly.

use crate::{ahci, nvme};

#[derive(Clone, Copy)]
pub struct BlockDevInfo {
    pub index: usize,
    pub kind: &'static str,
    pub model: [u8; 40],
    pub model_len: usize,
    pub sectors: u64,
    pub sector_size: u32,
}

/// Total number of registered block devices (AHCI drives + optional NVMe namespace).
pub fn device_count() -> usize {
    ahci::port_count() + if nvme::present() { 1 } else { 0 }
}

/// True when `index` refers to the NVMe namespace.
pub fn is_nvme(index: usize) -> bool {
    nvme::present() && index == ahci::port_count()
}

/// Reads one 512-byte sector from device `index`.
pub fn read_sector(index: usize, lba: u64, out: &mut [u8; 512]) -> Option<()> {
    if index < ahci::port_count() {
        ahci::read_sector_at(index, lba, out)
    } else if is_nvme(index) {
        let info = nvme::info()?;
        if info.lba_size != 512 || lba >= info.nsze {
            return None;
        }
        if nvme::read_block(lba, out) {
            Some(())
        } else {
            None
        }
    } else {
        None
    }
}

/// Writes one 512-byte sector to device `index`.
pub fn write_sector(index: usize, lba: u64, data: &[u8; 512]) -> Option<()> {
    if index < ahci::port_count() {
        ahci::write_sector_at(index, lba, data)
    } else if is_nvme(index) {
        let info = nvme::info()?;
        if info.lba_size != 512 || lba >= info.nsze {
            return None;
        }
        if nvme::write_block(lba, data) {
            Some(())
        } else {
            None
        }
    } else {
        None
    }
}

/// Returns metadata for device `index`.
pub fn info(index: usize) -> Option<BlockDevInfo> {
    if index < ahci::port_count() {
        let dev = ahci::info_at(index)?;
        let mut model = [0u8; 40];
        let n = dev.model_len.min(40);
        model[..n].copy_from_slice(&dev.model[..n]);
        Some(BlockDevInfo {
            index,
            kind: "ahci",
            model,
            model_len: n,
            sectors: dev.sectors_lba48,
            sector_size: 512,
        })
    } else if is_nvme(index) {
        let info = nvme::info()?;
        let mut model = [0u8; 40];
        let n = info.model_len.min(40);
        model[..n].copy_from_slice(&info.model[..n]);
        Some(BlockDevInfo {
            index,
            kind: "nvme",
            model,
            model_len: n,
            sectors: info.nsze,
            sector_size: info.lba_size,
        })
    } else {
        None
    }
}

/// Self-test: every registered 512-byte-sector device answers two consistent reads of
/// sector 0; the NVMe namespace must also expose the `RUSTOS_NVME` marker at LBA 16 through
/// the unified block layer. Returns true when no device is present.
pub fn self_test() -> bool {
    let count = device_count();
    if count == 0 {
        return true;
    }
    let mut saw_any = false;
    for dev in 0..count {
        let Some(info) = info(dev) else {
            continue;
        };
        if info.sectors == 0 || info.sector_size != 512 {
            continue;
        }
        let mut first = [0u8; 512];
        let mut second = [0u8; 512];
        if read_sector(dev, 0, &mut first).is_none() || read_sector(dev, 0, &mut second).is_none()
        {
            return false;
        }
        if first != second {
            return false;
        }
        saw_any = true;
        if info.kind == "nvme" {
            let mut marker = [0u8; 512];
            if info.sectors <= 16 || read_sector(dev, 16, &mut marker).is_none() {
                return false;
            }
            if !marker.windows(11).any(|w| w == b"RUSTOS_NVME") {
                return false;
            }
        }
    }
    saw_any
}
