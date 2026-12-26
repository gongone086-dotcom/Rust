//! Intel 8254x (e1000) NIC driver — polling mode (v2.28.0).
//!
//! Discovers the NIC on the PCI bus (QEMU `-device e1000`), maps BAR0 (128 KiB MMIO),
//! resets the controller, reads the MAC address (RAL/RAH with EEPROM fallback), and sets up
//! legacy RX/TX descriptor rings in DMA-coherent memory. Frames are transmitted and received
//! synchronously with HPET-bounded polling; no interrupts are used yet.

use crate::{hpet, memory, pci};
use core::sync::atomic::Ordering;
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const E1000_MMIO_VA: u64 = 0x4444_F400_0000;
const E1000_MMIO_PAGES: usize = 32; // 128 KiB BAR0
const DMA_RX_VA: u64 = 0x4444_E400_0000;
const DMA_RX_PAGES: usize = 5;
const DMA_TX_VA: u64 = 0x4444_E500_0000;
const DMA_TX_PAGES: usize = 4;

// Register offsets
const REG_CTRL: u64 = 0x0000;
const REG_STATUS: u64 = 0x0008;
const REG_EERD: u64 = 0x0014;
const REG_ICR: u64 = 0x00C0;
const REG_IMC: u64 = 0x00D8;
const REG_RCTL: u64 = 0x0100;
const REG_TCTL: u64 = 0x0400;
const REG_TIPG: u64 = 0x0410;
const REG_RDBAL: u64 = 0x2800;
const REG_RDBAH: u64 = 0x2804;
const REG_RDLEN: u64 = 0x2808;
const REG_RDH: u64 = 0x2810;
const REG_RDT: u64 = 0x2818;
const REG_TDBAL: u64 = 0x3800;
const REG_TDBAH: u64 = 0x3804;
const REG_TDLEN: u64 = 0x3808;
const REG_TDH: u64 = 0x3810;
const REG_TDT: u64 = 0x3818;
const REG_RAL: u64 = 0x5400;
const REG_RAH: u64 = 0x5404;

const CTRL_RST: u32 = 1 << 26;
const CTRL_SLU: u32 = 1 << 6;
const STATUS_LU: u32 = 1 << 1;

const RCTL_EN: u32 = 1 << 1;
const RCTL_SBP: u32 = 1 << 2;
const RCTL_UPE: u32 = 1 << 3;
const RCTL_MPE: u32 = 1 << 4;
const RCTL_LPE: u32 = 1 << 5;
const RCTL_BAM: u32 = 1 << 15;
const RCTL_SECRC: u32 = 1 << 26;

const TCTL_EN: u32 = 1 << 1;
const TCTL_PSP: u32 = 1 << 3;
const TCTL_CT_SHIFT: u32 = 4;
const TCTL_COLD_SHIFT: u32 = 12;

const TX_CMD_EOP: u8 = 1 << 0;
const TX_CMD_IFCS: u8 = 1 << 1;
const TX_CMD_RS: u8 = 1 << 3;
const TX_STATUS_DD: u8 = 1 << 0;
const RX_STATUS_DD: u8 = 1 << 0;

const RING_SIZE: usize = 8;
const RX_BUF_SIZE: usize = 2048;
const TX_BUF_SIZE: usize = 2048;
const RX_RING_OFF: u64 = 0x000;
const TX_RING_OFF: u64 = 0x080;
const RX_BUF_OFF: u64 = 0x800;
const TX_BUF_OFF: u64 = 0x000;
/// Maximum Ethernet frame size accepted by `send_frame` (without FCS).
pub const MAX_FRAME: usize = 1518;

#[repr(C)]
#[derive(Clone, Copy)]
struct RxDesc {
    addr: u64,
    length: u16,
    checksum: u16,
    status: u8,
    errors: u8,
    special: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TxDesc {
    addr: u64,
    length: u16,
    cso: u8,
    cmd: u8,
    status: u8,
    css: u8,
    special: u16,
}

#[derive(Clone, Copy)]
struct E1000 {
    mac: [u8; 6],
    link_up: bool,
    rx_next: usize,
    tx_next: usize,
    rx_phys: [u64; RING_SIZE],
    tx_phys: [u64; RING_SIZE],
    tx_count: u64,
    rx_count: u64,
    tx_errors: u64,
    rx_errors: u64,
}

static DEV: Mutex<Option<E1000>> = Mutex::new(None);

fn mmio_read(offset: u64) -> u32 {
    unsafe {
        core::ptr::read_volatile(VirtAddr::new(E1000_MMIO_VA + offset).as_ptr::<u32>())
    }
}

fn mmio_write(offset: u64, value: u32) {
    unsafe {
        core::ptr::write_volatile(
            VirtAddr::new(E1000_MMIO_VA + offset).as_mut_ptr::<u32>(),
            value,
        );
    }
}

fn rx_desc_ptr(idx: usize) -> *mut RxDesc {
    (DMA_RX_VA + RX_RING_OFF + (idx as u64) * 16) as *mut RxDesc
}

fn tx_desc_ptr(idx: usize) -> *mut TxDesc {
    (DMA_RX_VA + TX_RING_OFF + (idx as u64) * 16) as *mut TxDesc
}

fn eeprom_read(word: u32) -> Option<u16> {
    for _ in 0..2000 {
        mmio_write(REG_EERD, (word << 8) | 1);
        for _ in 0..2000 {
            let val = mmio_read(REG_EERD);
            if (val & (1 << 4)) != 0 {
                return Some((val >> 16) as u16);
            }
            core::hint::spin_loop();
        }
    }
    None
}

fn elapsed_ms(start_ns: u64) -> u64 {
    hpet::uptime_ns().saturating_sub(start_ns) / 1_000_000
}

/// Probes for a legacy e1000 NIC on the PCI bus, brings it up, and initializes its RX/TX
/// rings. Returns true when a device was found and configured.
pub fn init() -> bool {
    let mut found: Option<pci::PciDevice> = None;
    pci::scan(|dev| {
        if found.is_none()
            && dev.vendor_id == 0x8086
            && matches!(dev.device_id, 0x100E | 0x100F | 0x1010 | 0x1012)
        {
            found = Some(dev);
        }
    });
    let Some(dev) = found else {
        return false;
    };
    let Some(bar) = pci::read_bar(dev.bus, dev.device, dev.function, 0) else {
        return false;
    };
    if bar.is_io || bar.address == 0 {
        return false;
    }
    pci::enable_memory_space(dev.bus, dev.device, dev.function);
    pci::enable_bus_master(dev.bus, dev.device, dev.function);
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(E1000_MMIO_VA, bar.address, E1000_MMIO_PAGES, flags) {
        return false;
    }
    if memory::alloc_dma_region(DMA_RX_VA, DMA_RX_PAGES).is_none() {
        return false;
    }
    if memory::alloc_dma_region(DMA_TX_VA, DMA_TX_PAGES).is_none() {
        return false;
    }
    let Some(rx_ring_phys) = memory::translate_addr(VirtAddr::new(DMA_RX_VA + RX_RING_OFF)) else {
        return false;
    };
    let Some(tx_ring_phys) = memory::translate_addr(VirtAddr::new(DMA_RX_VA + TX_RING_OFF)) else {
        return false;
    };

    // Reset the controller and wait for the reset bit to self-clear.
    mmio_write(REG_IMC, 0xFFFF_FFFF);
    mmio_write(REG_CTRL, mmio_read(REG_CTRL) | CTRL_RST);
    let start = hpet::uptime_ns();
    while (mmio_read(REG_CTRL) & CTRL_RST) != 0 {
        if elapsed_ms(start) > 200 {
            return false;
        }
        core::hint::spin_loop();
    }
    let _ = mmio_read(REG_ICR);
    mmio_write(REG_IMC, 0xFFFF_FFFF);
    // Set Link Up (legacy descriptors: ASDE stays cleared).
    mmio_write(REG_CTRL, (mmio_read(REG_CTRL) & !(1 << 5)) | CTRL_SLU);

    // MAC address: RAL/RAH (loaded from EEPROM by reset), with EEPROM fallback.
    let ral = mmio_read(REG_RAL);
    let rah = mmio_read(REG_RAH);
    let mut mac = [
        ral as u8,
        (ral >> 8) as u8,
        (ral >> 16) as u8,
        (ral >> 24) as u8,
        rah as u8,
        (rah >> 8) as u8,
    ];
    if mac == [0u8; 6] || mac == [0xFFu8; 6] {
        for i in 0..3u32 {
            let Some(word) = eeprom_read(i) else {
                return false;
            };
            mac[i as usize * 2] = word as u8;
            mac[i as usize * 2 + 1] = (word >> 8) as u8;
        }
    }

    // RX ring: 8 descriptors, each pointing at a 2048-byte buffer.
    let mut rx_phys = [0u64; RING_SIZE];
    for i in 0..RING_SIZE {
        let va = DMA_RX_VA + RX_BUF_OFF + (i as u64) * RX_BUF_SIZE as u64;
        let Some(p) = memory::translate_addr(VirtAddr::new(va)) else {
            return false;
        };
        rx_phys[i] = p.as_u64();
        let desc = RxDesc {
            addr: rx_phys[i],
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        };
        unsafe {
            core::ptr::write_volatile(rx_desc_ptr(i), desc);
        }
    }
    mmio_write(REG_RDBAL, (rx_ring_phys.as_u64() & 0xFFFF_FFFF) as u32);
    mmio_write(REG_RDBAH, (rx_ring_phys.as_u64() >> 32) as u32);
    mmio_write(REG_RDLEN, (RING_SIZE * 16) as u32);
    mmio_write(REG_RDH, 0);
    mmio_write(REG_RDT, (RING_SIZE - 1) as u32);
    mmio_write(
        REG_RCTL,
        RCTL_EN | RCTL_SBP | RCTL_UPE | RCTL_MPE | RCTL_LPE | RCTL_BAM | RCTL_SECRC,
    );

    // TX ring: 8 descriptors, each pointing at a 2048-byte buffer.
    let mut tx_phys = [0u64; RING_SIZE];
    for i in 0..RING_SIZE {
        let va = DMA_TX_VA + TX_BUF_OFF + (i as u64) * TX_BUF_SIZE as u64;
        let Some(p) = memory::translate_addr(VirtAddr::new(va)) else {
            return false;
        };
        tx_phys[i] = p.as_u64();
        let desc = TxDesc {
            addr: tx_phys[i],
            length: 0,
            cso: 0,
            cmd: 0,
            status: TX_STATUS_DD,
            css: 0,
            special: 0,
        };
        unsafe {
            core::ptr::write_volatile(tx_desc_ptr(i), desc);
        }
    }
    mmio_write(REG_TDBAL, (tx_ring_phys.as_u64() & 0xFFFF_FFFF) as u32);
    mmio_write(REG_TDBAH, (tx_ring_phys.as_u64() >> 32) as u32);
    mmio_write(REG_TDLEN, (RING_SIZE * 16) as u32);
    mmio_write(REG_TDH, 0);
    mmio_write(REG_TDT, 0);
    mmio_write(REG_TIPG, 0x0060_200A);
    mmio_write(
        REG_TCTL,
        TCTL_EN | TCTL_PSP | (0x10 << TCTL_CT_SHIFT) | (0x40 << TCTL_COLD_SHIFT),
    );

    let link_up = (mmio_read(REG_STATUS) & STATUS_LU) != 0;
    let state = E1000 {
        mac,
        link_up,
        rx_next: 0,
        tx_next: 0,
        rx_phys,
        tx_phys,
        tx_count: 0,
        rx_count: 0,
        tx_errors: 0,
        rx_errors: 0,
    };
    interrupts::without_interrupts(|| {
        *DEV.lock() = Some(state);
    });
    true
}

pub fn present() -> bool {
    interrupts::without_interrupts(|| DEV.lock().is_some())
}

pub fn mac() -> [u8; 6] {
    interrupts::without_interrupts(|| DEV.lock().as_ref().map(|d| d.mac).unwrap_or([0u8; 6]))
}

pub fn link_up() -> bool {
    interrupts::without_interrupts(|| DEV.lock().as_ref().map(|d| d.link_up).unwrap_or(false))
}

/// Returns `(tx_frames, rx_frames, tx_errors, rx_errors)`.
pub fn stats() -> (u64, u64, u64, u64) {
    interrupts::without_interrupts(|| {
        DEV.lock()
            .as_ref()
            .map(|d| (d.tx_count, d.rx_count, d.tx_errors, d.rx_errors))
            .unwrap_or((0, 0, 0, 0))
    })
}

/// Transmits one Ethernet frame (without FCS) and waits for the descriptor to complete.
pub fn send_frame(frame: &[u8]) -> bool {
    if frame.len() < 14 || frame.len() > MAX_FRAME {
        return false;
    }
    interrupts::without_interrupts(|| {
        let mut guard = match DEV.try_lock() {
            Some(g) => g,
            None => return false,
        };
        let Some(dev) = guard.as_mut() else {
            return false;
        };
        let idx = dev.tx_next;
        let desc_ptr = tx_desc_ptr(idx);
        // Wait until the descriptor is owned by software again (DD set).
        let start = hpet::uptime_ns();
        loop {
            let status = unsafe {
                core::ptr::read_volatile(core::ptr::addr_of!((*desc_ptr).status))
            };
            if (status & TX_STATUS_DD) != 0 {
                break;
            }
            if elapsed_ms(start) > 50 {
                dev.tx_errors += 1;
                return false;
            }
            core::hint::spin_loop();
        }
        let buf_va = DMA_TX_VA + TX_BUF_OFF + (idx as u64) * TX_BUF_SIZE as u64;
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), buf_va as *mut u8, frame.len());
        }
        let desc = TxDesc {
            addr: dev.tx_phys[idx],
            length: frame.len() as u16,
            cso: 0,
            cmd: TX_CMD_EOP | TX_CMD_IFCS | TX_CMD_RS,
            status: 0,
            css: 0,
            special: 0,
        };
        unsafe {
            core::ptr::write_volatile(desc_ptr, desc);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        dev.tx_next = (idx + 1) % RING_SIZE;
        mmio_write(REG_TDT, dev.tx_next as u32);
        // Wait for transmission completion (DD status bit).
        let start = hpet::uptime_ns();
        loop {
            let status = unsafe {
                core::ptr::read_volatile(core::ptr::addr_of!((*desc_ptr).status))
            };
            if (status & TX_STATUS_DD) != 0 {
                break;
            }
            if elapsed_ms(start) > 50 {
                dev.tx_errors += 1;
                return false;
            }
            core::hint::spin_loop();
        }
        dev.tx_count += 1;
        true
    })
}

/// Polls the RX ring; if a valid frame is available it is copied into `out` and its length
/// returned, and the descriptor is recycled to the NIC. Returns `None` when the ring is empty.
pub fn poll_frame(out: &mut [u8]) -> Option<usize> {
    interrupts::without_interrupts(|| {
        let mut guard = DEV.try_lock()?;
        let dev = guard.as_mut()?;
        let idx = dev.rx_next;
        let desc_ptr = rx_desc_ptr(idx);
        let status = unsafe {
            core::ptr::read_volatile(core::ptr::addr_of!((*desc_ptr).status))
        };
        if (status & RX_STATUS_DD) == 0 {
            return None;
        }
        let desc = unsafe { core::ptr::read_volatile(desc_ptr) };
        let len = desc.length as usize;
        let mut result = None;
        if desc.errors == 0 && len >= 14 && len <= RX_BUF_SIZE && len <= out.len() {
            let buf_va = DMA_RX_VA + RX_BUF_OFF + (idx as u64) * RX_BUF_SIZE as u64;
            unsafe {
                core::ptr::copy_nonoverlapping(buf_va as *const u8, out.as_mut_ptr(), len);
            }
            result = Some(len);
            dev.rx_count += 1;
        } else {
            dev.rx_errors += 1;
        }
        // Recycle: clear status, fence, then hand the descriptor back via RDT.
        let recycled = RxDesc {
            addr: dev.rx_phys[idx],
            length: 0,
            checksum: 0,
            status: 0,
            errors: 0,
            special: 0,
        };
        unsafe {
            core::ptr::write_volatile(desc_ptr, recycled);
        }
        core::sync::atomic::fence(Ordering::SeqCst);
        mmio_write(REG_RDT, idx as u32);
        dev.rx_next = (idx + 1) % RING_SIZE;
        result
    })
}

