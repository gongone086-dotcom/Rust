//! ACPI table discovery (RSDP → RSDT/XSDT) and minimal parsing of MADT (APIC), HPET, and
//! MCFG (PCIe ECAM) tables. Physical memory is accessed through the bootloader's
//! `physical_memory_offset` mapping (`memory::phys_mem_offset()`).

use crate::memory;
use spin::Mutex;
use x86_64::instructions::interrupts;

pub const MAX_TABLES: usize = 32;

#[derive(Clone, Copy)]
pub struct AcpiTable {
    pub signature: [u8; 4],
    pub address: u64,
    pub length: u32,
}

#[derive(Clone, Copy)]
pub struct AcpiInfo {
    pub rsdp_address: u64,
    pub revision: u8,
    pub table_count: usize,
    pub tables: [AcpiTable; MAX_TABLES],
    pub has_fadt: bool,
    pub has_madt: bool,
    pub has_hpet: bool,
    pub has_mcfg: bool,
    pub local_apic_count: usize,
    /// Local APIC IDs of enabled processors from MADT entries (v2.38.0).
    pub lapic_ids: [u8; 16],
    pub io_apic_count: usize,
    pub local_apic_address: u64,
    pub io_apic_address: u32,
    pub hpet_address: u64,
    pub ecam_base: u64,
    pub ecam_start_bus: u8,
    pub ecam_end_bus: u8,
    pub pm1a_cnt_blk: u32,
    pub pm1b_cnt_blk: u32,
    pub reset_reg_space: u8,
    pub reset_reg_addr: u64,
    pub reset_value: u8,
    pub has_reset_reg: bool,
}

const EMPTY_TABLE: AcpiTable = AcpiTable {
    signature: *b"    ",
    address: 0,
    length: 0,
};

const EMPTY_INFO: AcpiInfo = AcpiInfo {
    rsdp_address: 0,
    revision: 0,
    table_count: 0,
    tables: [EMPTY_TABLE; MAX_TABLES],
    has_fadt: false,
    has_madt: false,
    has_hpet: false,
    has_mcfg: false,
    local_apic_count: 0,
    lapic_ids: [0; 16],
    io_apic_count: 0,
    local_apic_address: 0,
    io_apic_address: 0,
    hpet_address: 0,
    ecam_base: 0,
    ecam_start_bus: 0,
    ecam_end_bus: 0,
    pm1a_cnt_blk: 0,
    pm1b_cnt_blk: 0,
    reset_reg_space: 0,
    reset_reg_addr: 0,
    reset_value: 0,
    has_reset_reg: false,
};

static ACPI_STATE: Mutex<Option<AcpiInfo>> = Mutex::new(None);

#[inline]
fn rd_u16(bytes: &[u8], off: usize) -> Option<u16> {
    let s = bytes.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn rd_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let s = bytes.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn rd_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let s = bytes.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

/// Returns a byte slice over physical memory `[addr, addr + len)` using the bootloader's
/// complete physical-memory mapping.
fn phys_slice(addr: u64, len: usize) -> Option<&'static [u8]> {
    let offset = memory::phys_mem_offset();
    if offset.as_u64() == 0 || len == 0 || len > 1024 * 1024 {
        return None;
    }
    let start = offset
        .as_u64()
        .checked_add(addr)?;
    let virt = x86_64::VirtAddr::try_new(start).ok()?;
    Some(unsafe { core::slice::from_raw_parts(virt.as_ptr::<u8>(), len) })
}

fn checksum_ok(bytes: &[u8]) -> bool {
    bytes.iter().fold(0u8, |acc, b| acc.wrapping_add(*b)) == 0
}

fn signature_str(sig: &[u8; 4]) -> [u8; 4] {
    *sig
}

/// Scans a 16-byte-aligned physical range for a valid `RSD PTR ` RSDP structure.
fn scan_rsdp(start: u64, length: u64) -> Option<(u64, &'static [u8])> {
    let mut addr = start;
    let end = start.checked_add(length)?;
    while addr.checked_add(20)? <= end {
        if let Some(head) = phys_slice(addr, 20) {
            if &head[0..8] == b"RSD PTR " && checksum_ok(head) {
                let revision = head[15];
                let len = if revision >= 2 {
                    let full = phys_slice(addr, 36)?;
                    let total = rd_u32(full, 20)? as usize;
                    if total < 36 || total > 4096 {
                        return None;
                    }
                    let bytes = phys_slice(addr, total)?;
                    if !checksum_ok(bytes) {
                        return None;
                    }
                    total
                } else {
                    20
                };
                let bytes = phys_slice(addr, len)?;
                return Some((addr, bytes));
            }
        }
        addr += 16;
    }
    None
}

fn find_rsdp() -> Option<(u64, &'static [u8])> {
    // 1. Extended BIOS Data Area (segment stored at BDA offset 0x40E).
    if let Some(bda) = phys_slice(0x400, 0x100) {
        if let Some(seg) = rd_u16(bda, 0x0E) {
            let ebda = (seg as u64) << 4;
            if (0x80000..0xA0000).contains(&ebda) {
                if let Some(found) = scan_rsdp(ebda, 1024) {
                    return Some(found);
                }
            }
        }
    }
    // 2. BIOS ROM area 0xE0000..0x100000.
    scan_rsdp(0xE0000, 0x20000)
}

fn parse_madt(table: &[u8], info: &mut AcpiInfo) {
    info.has_madt = true;
    info.local_apic_address = rd_u32(table, 36).unwrap_or(0) as u64;
    let mut pos = 44usize;
    while pos + 2 <= table.len() {
        let rec_type = table[pos];
        let rec_len = table[pos + 1] as usize;
        if rec_len < 2 || pos + rec_len > table.len() {
            break;
        }
        let rec = &table[pos..pos + rec_len];
        match rec_type {
            // Processor Local APIC (type 0): APIC ID at +3, flags at +4 (bit 0 = enabled).
            0 if rec.len() >= 8 => {
                let apic_id = rec[3];
                let flags = rd_u32(rec, 4).unwrap_or(0);
                let slot = info.local_apic_count;
                if slot < info.lapic_ids.len() && (flags & 1) != 0 {
                    info.lapic_ids[slot] = apic_id;
                }
                info.local_apic_count += 1;
            }
            // I/O APIC
            1 if rec.len() >= 12 => {
                info.io_apic_count += 1;
                if info.io_apic_address == 0 {
                    info.io_apic_address = rd_u32(rec, 4).unwrap_or(0);
                }
            }
            // Local APIC Address Override
            5 if rec.len() >= 12 => {
                if let Some(addr) = rd_u64(rec, 4) {
                    info.local_apic_address = addr;
                }
            }
            _ => {}
        }
        pos += rec_len;
    }
}

fn parse_hpet(table: &[u8], info: &mut AcpiInfo) {
    info.has_hpet = true;
    // Header (36) + Event Timer Block ID (4) + Generic Address Structure (12, address at +4).
    if let Some(addr) = rd_u64(table, 44) {
        info.hpet_address = addr & !0x3;
    }
}

fn parse_fadt(table: &[u8], info: &mut AcpiInfo) {
    info.has_fadt = true;
    // PM1a_CNT_BLK at offset 64, PM1b_CNT_BLK at 68 (FADT >= 72 bytes).
    if let Some(v) = rd_u32(table, 64) {
        info.pm1a_cnt_blk = v;
    }
    if let Some(v) = rd_u32(table, 68) {
        info.pm1b_cnt_blk = v;
    }
    // RESET_REG (Generic Address Structure at 116..128) and RESET_VALUE at 128.
    if table.len() >= 129 {
        let space = table[116];
        let addr = rd_u64(table, 120).unwrap_or(0);
        let value = table[128];
        if space == 1 && addr != 0 && value != 0 {
            info.has_reset_reg = true;
            info.reset_reg_space = space;
            info.reset_reg_addr = addr;
            info.reset_value = value;
        }
    }
}

fn parse_mcfg(table: &[u8], info: &mut AcpiInfo) {
    info.has_mcfg = true;
    // Header (36) + reserved (8) + first allocation entry (16 bytes).
    if let Some(base) = rd_u64(table, 44) {
        info.ecam_base = base;
        info.ecam_start_bus = table.get(54).copied().unwrap_or(0);
        info.ecam_end_bus = table.get(55).copied().unwrap_or(0);
    }
}

fn parse_all() -> Option<AcpiInfo> {
    let (rsdp_addr, rsdp) = find_rsdp()?;
    let revision = rsdp[15];
    let rsdt_addr = rd_u32(rsdp, 16)? as u64;
    let xsdt_addr = if revision >= 2 { rd_u64(rsdp, 24).unwrap_or(0) } else { 0 };
    let (root_addr, use_xsdt) = if xsdt_addr != 0 {
        (xsdt_addr, true)
    } else {
        (rsdt_addr, false)
    };

    let root_header = phys_slice(root_addr, 36)?;
    let root_len = rd_u32(root_header, 4)? as usize;
    if root_len < 36 || root_len > 1024 * 1024 {
        return None;
    }
    let root = phys_slice(root_addr, root_len)?;
    if !checksum_ok(root) {
        return None;
    }

    let mut info = EMPTY_INFO;
    info.rsdp_address = rsdp_addr;
    info.revision = revision;

    let entry_size = if use_xsdt { 8usize } else { 4usize };
    let mut off = 36usize;
    while off + entry_size <= root.len() && info.table_count < MAX_TABLES {
        let entry_addr = if use_xsdt {
            rd_u64(root, off)?
        } else {
            rd_u32(root, off)? as u64
        };
        off += entry_size;
        if entry_addr == 0 {
            continue;
        }
        let Some(header) = phys_slice(entry_addr, 36) else {
            continue;
        };
        let length = rd_u32(header, 4)? as usize;
        if length < 36 || length > 1024 * 1024 {
            continue;
        }
        let Some(table) = phys_slice(entry_addr, length) else {
            continue;
        };
        if !checksum_ok(table) {
            continue;
        }
        let mut sig = [0u8; 4];
        sig.copy_from_slice(&table[0..4]);
        info.tables[info.table_count] = AcpiTable {
            signature: signature_str(&sig),
            address: entry_addr,
            length: length as u32,
        };
        info.table_count += 1;
        match &sig {
            b"FACP" => parse_fadt(table, &mut info),
            b"APIC" => parse_madt(table, &mut info),
            b"HPET" => parse_hpet(table, &mut info),
            b"MCFG" => parse_mcfg(table, &mut info),
            _ => {}
        }
    }

    if info.table_count == 0 {
        return None;
    }
    Some(info)
}

/// Discovers and parses ACPI tables once at boot. Returns `true` when a valid RSDP and at
/// least one ACPI table were found.
pub fn init() -> bool {
    let parsed = interrupts::without_interrupts(|| parse_all());
    let ok = parsed.is_some();
    interrupts::without_interrupts(|| {
        *ACPI_STATE.lock() = parsed;
    });
    ok
}

/// Returns the cached ACPI discovery results.
pub fn info() -> Option<AcpiInfo> {
    interrupts::without_interrupts(|| *ACPI_STATE.lock())
}

/// Self-test: a valid RSDP must exist with FADT + MADT tables, at least one CPU LAPIC and
/// one I/O APIC (true on QEMU and modern x86_64 hardware).
pub fn self_test() -> bool {
    match info() {
        Some(i) => {
            i.table_count >= 2
                && i.has_fadt
                && i.has_madt
                && i.local_apic_count >= 1
                && i.io_apic_count >= 1
                && i.io_apic_address != 0
                && i.local_apic_address != 0
        }
        None => false,
    }
}
