//! Minimal AHCI (SATA) driver: discovers the controller through PCI, maps the HBA MMIO
//! registers, initializes up to `MAX_AHCI_PORTS` SATA ports (each with its own DMA command
//! list/FIS/command-table/data buffer), issues `IDENTIFY DEVICE` and `READ DMA EXT`, and
//! exposes 512-byte sector reads per port.

use crate::{memory, pci};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const AHCI_MMIO_VA: u64 = 0x4444_D000_0000;
const AHCI_DMA_VA: u64 = 0x4444_E000_0000;
const AHCI_MMIO_PAGES: usize = 2;
/// Each port slot reserves 2 DMA pages (command structures + 512-byte data buffer).
const DMA_SLOT_STRIDE: u64 = 0x2000;
pub const MAX_AHCI_PORTS: usize = 4;

const HBA_GHC: u64 = 0x04;
const HBA_PI: u64 = 0x0C;
const HBA_PORTS_OFFSET: u64 = 0x100;
const PORT_STRIDE: u64 = 0x80;

const PX_CLB: u64 = 0x00;
const PX_CLBU: u64 = 0x04;
const PX_FB: u64 = 0x08;
const PX_FBU: u64 = 0x0C;
const PX_IS: u64 = 0x10;
const PX_CMD: u64 = 0x18;
const PX_TFD: u64 = 0x20;
const PX_SIG: u64 = 0x24;
const PX_SSTS: u64 = 0x28;
const PX_SERR: u64 = 0x30;
const PX_CI: u64 = 0x38;

const SATA_SIG_ATA: u32 = 0x0000_0101;

const ATA_CMD_READ_DMA_EXT: u8 = 0x25;
const ATA_CMD_WRITE_DMA_EXT: u8 = 0x35;
const ATA_CMD_IDENTIFY: u8 = 0xEC;

const DMA_FIS_OFFSET: u64 = 0x400;
const DMA_TABLE_OFFSET: u64 = 0x500;
const DMA_DATA_OFFSET: u64 = 0x1000;

#[derive(Clone, Copy)]
pub struct AhciDevice {
    pub port: u8,
    pub signature: u32,
    pub model: [u8; 40],
    pub model_len: usize,
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub sectors_lba48: u64,
    pub lba48_supported: bool,
    /// Sector (within the first 512 scanned) containing the ASCII marker `RustOS`, if found.
    pub marker_sector: Option<u64>,
}

#[derive(Clone, Copy)]
struct PortRuntime {
    port: u8,
    dma_va: u64,
    dma_phys0: u64,
    dma_phys1: u64,
    device: AhciDevice,
}

#[derive(Clone, Copy)]
struct AhciState {
    ports: [Option<PortRuntime>; MAX_AHCI_PORTS],
    count: usize,
}

static AHCI: Mutex<Option<AhciState>> = Mutex::new(None);
static CONTROLLER_SEEN: Mutex<bool> = Mutex::new(false);

#[inline]
fn reg_read(addr: u64) -> u32 {
    unsafe { core::ptr::read_volatile(VirtAddr::new(addr).as_ptr::<u32>()) }
}

#[inline]
fn reg_write(addr: u64, value: u32) {
    unsafe { core::ptr::write_volatile(VirtAddr::new(addr).as_mut_ptr::<u32>(), value) }
}

fn port_base(mmio_va: u64, port: u8) -> u64 {
    mmio_va + HBA_PORTS_OFFSET + (port as u64) * PORT_STRIDE
}

fn wait_bits_clear(addr: u64, mask: u32, timeout: u32) -> bool {
    for _ in 0..timeout {
        if (reg_read(addr) & mask) == 0 {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

fn wait_bits_set(addr: u64, mask: u32, timeout: u32) -> bool {
    for _ in 0..timeout {
        if (reg_read(addr) & mask) == mask {
            return true;
        }
        core::hint::spin_loop();
    }
    false
}

/// Extracts an ATA IDENTIFY string (byte-swapped per 16-bit word, space padded).
fn ata_string(raw: &[u8], out: &mut [u8]) -> usize {
    let mut n = 0usize;
    for chunk in raw.chunks(2) {
        if chunk.len() < 2 || n + 2 > out.len() {
            break;
        }
        out[n] = chunk[1];
        out[n + 1] = chunk[0];
        n += 2;
    }
    while n > 0 && (out[n - 1] == b' ' || out[n - 1] == 0) {
        n -= 1;
    }
    n
}

/// Builds and issues a single-slot AHCI command (non-queued, one PRDT entry of 512 bytes).
/// When `write` is true the DMA data buffer is sent to the drive (must be filled by the
/// caller beforehand) and the command-header W bit is set; otherwise the buffer is zeroed
/// and filled by the drive.
fn issue_command_ex(
    mmio_va: u64,
    port: u8,
    dma_va: u64,
    dma_phys0: u64,
    dma_phys1: u64,
    command: u8,
    lba: u64,
    count: u16,
    write: bool,
) -> bool {
    let p = port_base(mmio_va, port);
    let clb = dma_va;
    let table = dma_va + DMA_TABLE_OFFSET;
    let buf = dma_va + DMA_DATA_OFFSET;

    unsafe {
        core::ptr::write_bytes(clb as *mut u8, 0, 32);
        core::ptr::write_bytes(table as *mut u8, 0, 160);
        if !write {
            core::ptr::write_bytes(buf as *mut u8, 0, 512);
        }

        let cfis = table as *mut u8;
        core::ptr::write_volatile(cfis.add(0), 0x27); // FIS_TYPE_REG_H2D
        core::ptr::write_volatile(cfis.add(1), 0x80); // C = 1 (command)
        core::ptr::write_volatile(cfis.add(2), command);
        if command == ATA_CMD_READ_DMA_EXT || command == ATA_CMD_WRITE_DMA_EXT {
            core::ptr::write_volatile(cfis.add(4), (lba & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(5), ((lba >> 8) & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(6), ((lba >> 16) & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(7), 0x40); // LBA mode
            core::ptr::write_volatile(cfis.add(8), ((lba >> 24) & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(9), ((lba >> 32) & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(10), ((lba >> 40) & 0xFF) as u8);
            core::ptr::write_volatile(cfis.add(12), count as u8);
            core::ptr::write_volatile(cfis.add(13), (count >> 8) as u8);
        } else {
            core::ptr::write_volatile(cfis.add(7), 0);
            core::ptr::write_volatile(cfis.add(12), 1);
        }

        let prdt = table + 128;
        core::ptr::write_volatile(prdt as *mut u32, (dma_phys1 & 0xFFFF_FFFF) as u32);
        core::ptr::write_volatile((prdt + 4) as *mut u32, (dma_phys1 >> 32) as u32);
        core::ptr::write_volatile((prdt + 8) as *mut u32, 0);
        let dbc: u32 = (512 - 1) | (1 << 31);
        core::ptr::write_volatile((prdt + 12) as *mut u32, dbc);

        let table_phys = dma_phys0 + DMA_TABLE_OFFSET;
        let dw0: u32 = 5 | (1 << 16) | if write { 1 << 6 } else { 0 };
        core::ptr::write_volatile(clb as *mut u32, dw0);
        core::ptr::write_volatile((clb + 4) as *mut u32, 0);
        core::ptr::write_volatile((clb + 8) as *mut u32, (table_phys & 0xFFFF_FFFF) as u32);
        core::ptr::write_volatile((clb + 12) as *mut u32, (table_phys >> 32) as u32);
    }

    reg_write(p + PX_IS, 0xFFFF_FFFF);
    reg_write(p + PX_SERR, 0xFFFF_FFFF);
    reg_write(p + PX_CI, 1);

    let mut completed = false;
    for _ in 0..20_000_000u32 {
        if (reg_read(p + PX_CI) & 1) == 0 {
            completed = true;
            break;
        }
        core::hint::spin_loop();
    }
    if !completed {
        return false;
    }
    let is = reg_read(p + PX_IS);
    if (is & (1 << 30)) != 0 {
        return false;
    }
    let tfd = reg_read(p + PX_TFD);
    if (tfd & 0x01) != 0 || (tfd & 0x80) != 0 {
        return false;
    }
    true
}

fn issue_command(
    mmio_va: u64,
    port: u8,
    dma_va: u64,
    dma_phys0: u64,
    dma_phys1: u64,
    command: u8,
    lba: u64,
    count: u16,
) -> bool {
    issue_command_ex(
        mmio_va, port, dma_va, dma_phys0, dma_phys1, command, lba, count, false,
    )
}

fn configure_port(mmio_va: u64, port: u8, dma_phys0: u64) -> bool {
    let p = port_base(mmio_va, port);

    let cmd = reg_read(p + PX_CMD);
    reg_write(p + PX_CMD, cmd & !((1 << 0) | (1 << 4)));
    if !wait_bits_clear(p + PX_CMD, (1 << 15) | (1 << 14), 10_000_000) {
        return false;
    }

    let clb_phys = dma_phys0;
    let fis_phys = dma_phys0 + DMA_FIS_OFFSET;
    reg_write(p + PX_CLB, (clb_phys & 0xFFFF_FFFF) as u32);
    reg_write(p + PX_CLBU, (clb_phys >> 32) as u32);
    reg_write(p + PX_FB, (fis_phys & 0xFFFF_FFFF) as u32);
    reg_write(p + PX_FBU, (fis_phys >> 32) as u32);
    reg_write(p + PX_IS, 0xFFFF_FFFF);
    reg_write(p + PX_SERR, 0xFFFF_FFFF);

    let cmd = reg_read(p + PX_CMD);
    reg_write(p + PX_CMD, cmd | (1 << 4));
    if !wait_bits_set(p + PX_CMD, 1 << 14, 10_000_000) {
        return false;
    }
    let cmd = reg_read(p + PX_CMD);
    reg_write(p + PX_CMD, cmd | (1 << 0));
    if !wait_bits_set(p + PX_CMD, 1 << 15, 10_000_000) {
        return false;
    }
    true
}

fn find_controller() -> Option<(u8, u8, u8, u64)> {
    let mut found: Option<(u8, u8, u8, u64)> = None;
    pci::scan(|dev| {
        if found.is_some() {
            return;
        }
        if dev.class == 0x01 && dev.subclass == 0x06 && dev.prog_if == 0x01 {
            if let Some(bar) = pci::read_bar(dev.bus, dev.device, dev.function, 5) {
                if !bar.is_io && bar.address != 0 {
                    found = Some((dev.bus, dev.device, dev.function, bar.address));
                }
            }
        }
    });
    found
}

fn bring_up_port(
    mmio_va: u64,
    port: u8,
    slot: usize,
    scan_marker: bool,
) -> Option<PortRuntime> {
    let dma_va = AHCI_DMA_VA + (slot as u64) * DMA_SLOT_STRIDE;
    memory::alloc_dma_region(dma_va, 2)?;
    let dma_phys0 = memory::translate_addr(VirtAddr::new(dma_va))?.as_u64();
    let dma_phys1 = memory::translate_addr(VirtAddr::new(dma_va + DMA_DATA_OFFSET))?.as_u64();

    if !configure_port(mmio_va, port, dma_phys0) {
        return None;
    }
    if !issue_command(
        mmio_va,
        port,
        dma_va,
        dma_phys0,
        dma_phys1,
        ATA_CMD_IDENTIFY,
        0,
        0,
    ) {
        return None;
    }

    let data = unsafe { core::slice::from_raw_parts((dma_va + DMA_DATA_OFFSET) as *const u8, 512) };
    let mut model = [0u8; 40];
    let mut serial = [0u8; 20];
    let model_len = ata_string(&data[54..94], &mut model);
    let serial_len = ata_string(&data[20..40], &mut serial);
    let lba48_supported = (u16::from_le_bytes([data[166], data[167]]) & (1 << 10)) != 0;
    let sectors_lba48 = u64::from_le_bytes([
        data[200], data[201], data[202], data[203], data[204], data[205], data[206], data[207],
    ]);

    let mut runtime = PortRuntime {
        port,
        dma_va,
        dma_phys0,
        dma_phys1,
        device: AhciDevice {
            port,
            signature: SATA_SIG_ATA,
            model,
            model_len,
            serial,
            serial_len,
            sectors_lba48,
            lba48_supported,
            marker_sector: None,
        },
    };

    if scan_marker {
        for lba in 0..512u64 {
            if !issue_command(
                mmio_va,
                port,
                dma_va,
                dma_phys0,
                dma_phys1,
                ATA_CMD_READ_DMA_EXT,
                lba,
                1,
            ) {
                break;
            }
            let buf = unsafe {
                core::slice::from_raw_parts((dma_va + DMA_DATA_OFFSET) as *const u8, 512)
            };
            if buf.windows(6).any(|w| w == b"RustOS") {
                runtime.device.marker_sector = Some(lba);
                break;
            }
        }
    }
    Some(runtime)
}

/// Initializes the AHCI controller (if present), bringing up every attached SATA drive
/// (up to `MAX_AHCI_PORTS`). Returns `true` when no controller exists or at least one drive
/// was initialized successfully.
pub fn init() -> bool {
    let Some((bus, device, function, abar)) = find_controller() else {
        return true; // No AHCI controller on this platform (e.g. QEMU i440fx IDE).
    };
    interrupts::without_interrupts(|| {
        *CONTROLLER_SEEN.lock() = true;
    });

    pci::enable_memory_space(bus, device, function);
    pci::enable_bus_master(bus, device, function);

    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(AHCI_MMIO_VA, abar, AHCI_MMIO_PAGES, flags) {
        return false;
    }

    let ghc = reg_read(AHCI_MMIO_VA + HBA_GHC);
    reg_write(AHCI_MMIO_VA + HBA_GHC, ghc | (1 << 31));

    let pi = reg_read(AHCI_MMIO_VA + HBA_PI);
    let mut state = AhciState {
        ports: [None; MAX_AHCI_PORTS],
        count: 0,
    };

    for port in 0..32u8 {
        if state.count >= MAX_AHCI_PORTS {
            break;
        }
        if (pi & (1 << port)) == 0 {
            continue;
        }
        let p = port_base(AHCI_MMIO_VA, port);
        if (reg_read(p + PX_SSTS) & 0x0F) != 3 {
            continue;
        }
        if reg_read(p + PX_SIG) != SATA_SIG_ATA {
            continue;
        }
        let slot = state.count;
        let scan_marker = slot == 0;
        if let Some(runtime) = bring_up_port(AHCI_MMIO_VA, port, slot, scan_marker) {
            state.ports[slot] = Some(runtime);
            state.count += 1;
        }
    }

    let any = state.count > 0;
    interrupts::without_interrupts(|| {
        *AHCI.lock() = Some(state);
    });
    any
}

fn read_sector_runtime(runtime: &PortRuntime, lba: u64, out: &mut [u8; 512]) -> Option<()> {
    if !issue_command(
        AHCI_MMIO_VA,
        runtime.port,
        runtime.dma_va,
        runtime.dma_phys0,
        runtime.dma_phys1,
        ATA_CMD_READ_DMA_EXT,
        lba,
        1,
    ) {
        return None;
    }
    let src = unsafe {
        core::slice::from_raw_parts((runtime.dma_va + DMA_DATA_OFFSET) as *const u8, 512)
    };
    out.copy_from_slice(src);
    Some(())
}

/// Reads one 512-byte sector from drive slot `index` (0 = first initialized SATA drive).
pub fn read_sector_at(index: usize, lba: u64, out: &mut [u8; 512]) -> Option<()> {
    interrupts::without_interrupts(|| {
        let state = (*AHCI.lock())?;
        let runtime = state.ports.get(index).copied().flatten()?;
        read_sector_runtime(&runtime, lba, out)
    })
}

/// Reads one 512-byte sector from the primary drive (slot 0).
pub fn read_sector(lba: u64, out: &mut [u8; 512]) -> Option<()> {
    read_sector_at(0, lba, out)
}

/// Writes one 512-byte sector to drive slot `index` using ATA WRITE DMA EXT.
pub fn write_sector_at(index: usize, lba: u64, data: &[u8; 512]) -> Option<()> {
    interrupts::without_interrupts(|| {
        let state = (*AHCI.lock())?;
        let runtime = state.ports.get(index).copied().flatten()?;
        let dst = runtime.dma_va + DMA_DATA_OFFSET;
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), dst as *mut u8, 512);
        }
        if !issue_command_ex(
            AHCI_MMIO_VA,
            runtime.port,
            runtime.dma_va,
            runtime.dma_phys0,
            runtime.dma_phys1,
            ATA_CMD_WRITE_DMA_EXT,
            lba,
            1,
            true,
        ) {
            return None;
        }
        Some(())
    })
}


/// Number of initialized SATA drives.
pub fn port_count() -> usize {
    interrupts::without_interrupts(|| AHCI.lock().map(|s| s.count).unwrap_or(0))
}

/// Returns the discovered AHCI device information for drive slot `index`.
pub fn info_at(index: usize) -> Option<AhciDevice> {
    interrupts::without_interrupts(|| {
        AHCI.lock()
            .and_then(|s| s.ports.get(index).copied().flatten())
            .map(|r| r.device)
    })
}

/// Returns the primary drive information (slot 0).
pub fn info() -> Option<AhciDevice> {
    info_at(0)
}

/// True when an AHCI controller was found on the PCI bus (regardless of init success).
pub fn controller_seen() -> bool {
    interrupts::without_interrupts(|| *CONTROLLER_SEEN.lock())
}

/// Self-test: passes when no AHCI controller exists (i440fx IDE); otherwise requires at
/// least one initialized drive whose IDENTIFY succeeded, two identical non-trivial sector-0
/// reads, and the kernel marker found in the scanned sectors.
pub fn self_test() -> bool {
    if !controller_seen() {
        return true;
    }
    if port_count() == 0 {
        return false;
    }
    let Some(device) = info() else {
        return false;
    };
    if device.model_len == 0 || device.sectors_lba48 == 0 {
        return false;
    }
    let mut first = [0u8; 512];
    let mut second = [0u8; 512];
    if read_sector(0, &mut first).is_none() || read_sector(0, &mut second).is_none() {
        return false;
    }
    if first != second {
        return false;
    }
    if first.iter().all(|b| *b == first[0]) {
        return false;
    }
    device.marker_sector.is_some()
}
