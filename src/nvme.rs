//! NVMe driver (v2.31.0): PCI discovery, controller reset/enable, admin queues, IDENTIFY
//! Controller/Namespace, I/O CQ/SQ creation, and synchronous 512B/4KB block read/write.
//!
//! Uses polling (no interrupts yet) with HPET-bounded timeouts and DMA-coherent buffers
//! allocated from the kernel page tables (same scheme as the AHCI driver).

use crate::{hpet, memory, pci};
use core::sync::atomic::{fence, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const NVME_MMIO_VA: u64 = 0x4444_F500_0000;
const NVME_MMIO_PAGES: usize = 4; // 16 KiB BAR0
const NVME_DMA_VA: u64 = 0x4444_E600_0000;
const NVME_DMA_PAGES: usize = 6;
const NVME_DATA_VA: u64 = 0x4444_E700_0000;
const NVME_DATA_PAGES: usize = 2;

const REG_CAP: u64 = 0x00;
const REG_VS: u64 = 0x08;
const REG_CC: u64 = 0x14;
const REG_CSTS: u64 = 0x1C;
const REG_AQA: u64 = 0x24;
const REG_ASQ: u64 = 0x28;
const REG_ACQ: u64 = 0x30;
const REG_DOORBELL: u64 = 0x1000;

const ADMIN_SQ_OFF: u64 = 0x0000;
const ADMIN_CQ_OFF: u64 = 0x1000;
const IDENTIFY_OFF: u64 = 0x2000;
const IO_SQ_OFF: u64 = 0x3000;
const IO_CQ_OFF: u64 = 0x4000;

const QSIZE: u16 = 8;

const OP_IO_WRITE: u8 = 0x01;
const OP_IO_READ: u8 = 0x02;
const OP_CREATE_SQ: u8 = 0x01;
const OP_CREATE_CQ: u8 = 0x05;
const OP_IDENTIFY: u8 = 0x06;

#[derive(Clone, Copy)]
pub struct NvmeInfo {
    pub model: [u8; 40],
    pub model_len: usize,
    pub serial: [u8; 20],
    pub serial_len: usize,
    pub nsze: u64,
    pub lba_size: u32,
    pub reads: u64,
    pub writes: u64,
    pub errors: u64,
    pub marker_ok: bool,
    pub write_ok: bool,
}

#[derive(Clone, Copy)]
struct Nvme {
    model: [u8; 40],
    model_len: usize,
    serial: [u8; 20],
    serial_len: usize,
    nsze: u64,
    lba_size: u32,
    dstrd: u32,
    admin_sq_tail: u16,
    admin_cq_head: u16,
    admin_phase: u8,
    admin_cid: u16,
    io_sq_tail: u16,
    io_cq_head: u16,
    io_phase: u8,
    io_cid: u16,
    io_created: bool,
    data_phys: u64,
    reads: u64,
    writes: u64,
    errors: u64,
    marker_ok: bool,
    write_ok: bool,
}

static DEV: Mutex<Option<Nvme>> = Mutex::new(None);

fn mmio_read32(off: u64) -> u32 {
    unsafe { core::ptr::read_volatile(VirtAddr::new(NVME_MMIO_VA + off).as_ptr::<u32>()) }
}

fn mmio_write32(off: u64, val: u32) {
    unsafe {
        core::ptr::write_volatile(VirtAddr::new(NVME_MMIO_VA + off).as_mut_ptr::<u32>(), val);
    }
}

fn mmio_read64(off: u64) -> u64 {
    let lo = mmio_read32(off) as u64;
    let hi = mmio_read32(off + 4) as u64;
    lo | (hi << 32)
}

fn mmio_write64(off: u64, val: u64) {
    mmio_write32(off, val as u32);
    mmio_write32(off + 4, (val >> 32) as u32);
}

fn elapsed_ms(start_ns: u64) -> u64 {
    hpet::uptime_ns().saturating_sub(start_ns) / 1_000_000
}

/// Fills a 64-byte NVMe Submission Queue Entry (CID is assigned by the submit helper).
#[allow(clippy::too_many_arguments)]
fn build_sqe(
    sqe: &mut [u8; 64],
    opcode: u8,
    nsid: u32,
    prp1: u64,
    cdw10: u32,
    cdw11: u32,
    cdw12: u32,
) {
    for b in sqe.iter_mut() {
        *b = 0;
    }
    sqe[0] = opcode;
    sqe[4..8].copy_from_slice(&nsid.to_le_bytes());
    sqe[24..32].copy_from_slice(&prp1.to_le_bytes());
    sqe[40..44].copy_from_slice(&cdw10.to_le_bytes());
    sqe[44..48].copy_from_slice(&cdw11.to_le_bytes());
    sqe[48..52].copy_from_slice(&cdw12.to_le_bytes());
}

/// Polls a Completion Queue for one entry, advancing the head and toggling the phase on
/// wrap. Returns `(cid, status, result_dw0)`.
fn poll_cq(
    cq_va: u64,
    head: &mut u16,
    phase: &mut u8,
    timeout_ms: u64,
) -> Option<(u16, u16, u32)> {
    let deadline = hpet::uptime_ns().saturating_add(timeout_ms * 1_000_000);
    loop {
        let ptr = (cq_va + (*head as u64) * 16) as *const u8;
        let dw3 = unsafe { core::ptr::read_volatile(ptr.add(12) as *const u32) };
        let status_field = (dw3 >> 16) as u16;
        if (status_field & 1) as u8 == *phase {
            let cid = (dw3 & 0xFFFF) as u16;
            let status = (status_field >> 1) & 0x7FF;
            let dw0 = unsafe { core::ptr::read_volatile(ptr as *const u32) };
            *head += 1;
            if *head >= QSIZE {
                *head = 0;
                *phase ^= 1;
            }
            return Some((cid, status, dw0));
        }
        if hpet::uptime_ns() >= deadline {
            return None;
        }
        core::hint::spin_loop();
    }
}

impl Nvme {
    fn sq_ptr(&self, base_va: u64, idx: u16) -> *mut u8 {
        (base_va + (idx as u64) * 64) as *mut u8
    }

    fn ring_sq(&self, qid: u16, tail: u16) {
        let stride = 4u64 << self.dstrd;
        mmio_write32(
            REG_DOORBELL + (2 * qid as u64) * stride,
            tail as u32,
        );
    }

    fn ring_cq(&self, qid: u16, head: u16) {
        let stride = 4u64 << self.dstrd;
        mmio_write32(
            REG_DOORBELL + (2 * qid as u64 + 1) * stride,
            head as u32,
        );
    }

    fn admin_cmd(&mut self, sqe: &mut [u8; 64], timeout_ms: u64) -> Option<(u16, u32)> {
        let cid = self.admin_cid;
        self.admin_cid = self.admin_cid.wrapping_add(1);
        sqe[2..4].copy_from_slice(&cid.to_le_bytes());
        let idx = self.admin_sq_tail;
        unsafe {
            core::ptr::copy_nonoverlapping(
                sqe.as_ptr(),
                self.sq_ptr(NVME_DMA_VA + ADMIN_SQ_OFF, idx),
                64,
            );
        }
        fence(Ordering::SeqCst);
        self.admin_sq_tail = (idx + 1) % QSIZE;
        self.ring_sq(0, self.admin_sq_tail);
        let (rcid, status, result) = poll_cq(
            NVME_DMA_VA + ADMIN_CQ_OFF,
            &mut self.admin_cq_head,
            &mut self.admin_phase,
            timeout_ms,
        )?;
        self.ring_cq(0, self.admin_cq_head);
        if rcid != cid {
            return None;
        }
        Some((status, result))
    }

    fn io_cmd(&mut self, sqe: &mut [u8; 64], timeout_ms: u64) -> Option<(u16, u32)> {
        let cid = self.io_cid;
        self.io_cid = self.io_cid.wrapping_add(1);
        sqe[2..4].copy_from_slice(&cid.to_le_bytes());
        let idx = self.io_sq_tail;
        unsafe {
            core::ptr::copy_nonoverlapping(
                sqe.as_ptr(),
                self.sq_ptr(NVME_DMA_VA + IO_SQ_OFF, idx),
                64,
            );
        }
        fence(Ordering::SeqCst);
        self.io_sq_tail = (idx + 1) % QSIZE;
        self.ring_sq(1, self.io_sq_tail);
        let (rcid, status, result) = poll_cq(
            NVME_DMA_VA + IO_CQ_OFF,
            &mut self.io_cq_head,
            &mut self.io_phase,
            timeout_ms,
        )?;
        self.ring_cq(1, self.io_cq_head);
        if rcid != cid {
            return None;
        }
        Some((status, result))
    }

    fn submit_io(&mut self, opcode: u8, lba: u64, blocks: u16) -> bool {
        if !self.io_created || lba >= self.nsze || blocks == 0 || lba + blocks as u64 > self.nsze
        {
            return false;
        }
        let mut sqe = [0u8; 64];
        build_sqe(
            &mut sqe,
            opcode,
            1,
            self.data_phys,
            lba as u32,
            (lba >> 32) as u32,
            (blocks - 1) as u32,
        );
        match self.io_cmd(&mut sqe, 2000) {
            Some((0, _)) => true,
            _ => {
                self.errors += 1;
                false
            }
        }
    }
}

fn copy_trimmed(src: &[u8], dst: &mut [u8]) -> usize {
    let mut len = 0usize;
    for (i, b) in src.iter().enumerate() {
        if *b == 0 || i >= dst.len() {
            break;
        }
        dst[i] = *b;
        len = i + 1;
    }
    while len > 0 && dst[len - 1] == b' ' {
        len -= 1;
    }
    len
}

/// Probes for an NVMe controller (PCI class 01:08:02), brings it up, reads controller and
/// namespace identify data, and creates the I/O queue pair. Returns false if not present.
pub fn init() -> bool {
    let mut found: Option<pci::PciDevice> = None;
    pci::scan(|dev| {
        if found.is_none() && dev.class == 0x01 && dev.subclass == 0x08 && dev.prog_if == 0x02 {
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
    if !memory::map_mmio_region(NVME_MMIO_VA, bar.address, NVME_MMIO_PAGES, flags) {
        return false;
    }
    let cap = mmio_read64(REG_CAP);
    let vs = mmio_read32(REG_VS);
    let mqes = (cap & 0xFFFF) as u16;
    let dstrd = ((cap >> 32) & 0xF) as u32;
    let css = (cap >> 37) & 0xFF;
    let mpsmin = ((cap >> 48) & 0xF) as u32;
    if vs == 0xFFFF_FFFF || mqes < QSIZE - 1 || (css & 1) == 0 || mpsmin > 0 {
        return false;
    }

    // Disable the controller before reprogramming queues.
    let cc = mmio_read32(REG_CC);
    if (cc & 1) != 0 {
        mmio_write32(REG_CC, cc & !1);
        let start = hpet::uptime_ns();
        while (mmio_read32(REG_CSTS) & 1) != 0 {
            if elapsed_ms(start) > 2000 {
                return false;
            }
            core::hint::spin_loop();
        }
    }

    if memory::alloc_dma_region(NVME_DMA_VA, NVME_DMA_PAGES).is_none() {
        return false;
    }
    if memory::alloc_dma_region(NVME_DATA_VA, NVME_DATA_PAGES).is_none() {
        return false;
    }
    let phys = |off: u64| memory::translate_addr(VirtAddr::new(NVME_DMA_VA + off)).map(|p| p.as_u64());
    let (Some(admin_sq_phys), Some(admin_cq_phys), Some(identify_phys), Some(io_sq_phys), Some(io_cq_phys)) = (
        phys(ADMIN_SQ_OFF),
        phys(ADMIN_CQ_OFF),
        phys(IDENTIFY_OFF),
        phys(IO_SQ_OFF),
        phys(IO_CQ_OFF),
    ) else {
        return false;
    };
    let Some(data_phys) = memory::translate_addr(VirtAddr::new(NVME_DATA_VA)).map(|p| p.as_u64())
    else {
        return false;
    };

    mmio_write32(
        REG_AQA,
        ((QSIZE - 1) as u32) | (((QSIZE - 1) as u32) << 16),
    );
    mmio_write64(REG_ASQ, admin_sq_phys);
    mmio_write64(REG_ACQ, admin_cq_phys);
    // Enable: EN=1, CSS=NVM, MPS=4KiB, IOSQES=6 (64B), IOCQES=4 (16B).
    mmio_write32(REG_CC, 1 | (6 << 16) | (4 << 20));
    let start = hpet::uptime_ns();
    loop {
        let csts = mmio_read32(REG_CSTS);
        if (csts & 1) != 0 {
            break;
        }
        if (csts & 2) != 0 || elapsed_ms(start) > 2000 {
            return false;
        }
        core::hint::spin_loop();
    }

    let mut nvme = Nvme {
        model: [0; 40],
        model_len: 0,
        serial: [0; 20],
        serial_len: 0,
        nsze: 0,
        lba_size: 512,
        dstrd,
        admin_sq_tail: 0,
        admin_cq_head: 0,
        admin_phase: 1,
        admin_cid: 1,
        io_sq_tail: 0,
        io_cq_head: 0,
        io_phase: 1,
        io_cid: 1,
        io_created: false,
        data_phys,
        reads: 0,
        writes: 0,
        errors: 0,
        marker_ok: false,
        write_ok: false,
    };

    // IDENTIFY Controller (CNS = 1).
    let mut sqe = [0u8; 64];
    build_sqe(&mut sqe, OP_IDENTIFY, 0, identify_phys, 1, 0, 0);
    match nvme.admin_cmd(&mut sqe, 1000) {
        Some((0, _)) => {}
        _ => return false,
    }
    {
        let buf = unsafe {
            core::slice::from_raw_parts((NVME_DMA_VA + IDENTIFY_OFF) as *const u8, 4096)
        };
        let mut serial = [0u8; 20];
        let mut model = [0u8; 40];
        nvme.serial_len = copy_trimmed(&buf[4..24], &mut serial);
        nvme.model_len = copy_trimmed(&buf[24..64], &mut model);
        nvme.serial = serial;
        nvme.model = model;
    }

    // IDENTIFY Namespace 1 (CNS = 0, NSID = 1).
    build_sqe(&mut sqe, OP_IDENTIFY, 1, identify_phys, 0, 0, 0);
    match nvme.admin_cmd(&mut sqe, 1000) {
        Some((0, _)) => {}
        _ => return false,
    }
    {
        let buf = unsafe {
            core::slice::from_raw_parts((NVME_DMA_VA + IDENTIFY_OFF) as *const u8, 4096)
        };
        nvme.nsze = u64::from_le_bytes([
            buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
        ]);
        let lbads = buf[130];
        if !(9..=12).contains(&lbads) {
            return false;
        }
        nvme.lba_size = 1u32 << lbads;
    }
    if nvme.nsze == 0 {
        return false;
    }

    // Create I/O Completion Queue (QID 1, PC = 1).
    build_sqe(
        &mut sqe,
        OP_CREATE_CQ,
        0,
        io_cq_phys,
        1 | (((QSIZE - 1) as u32) << 16),
        1,
        0,
    );
    match nvme.admin_cmd(&mut sqe, 1000) {
        Some((0, _)) => {}
        _ => return false,
    }
    // Create I/O Submission Queue (QID 1, PC = 1, CQID = 1).
    build_sqe(
        &mut sqe,
        OP_CREATE_SQ,
        0,
        io_sq_phys,
        1 | (((QSIZE - 1) as u32) << 16),
        1 | (1 << 16),
        0,
    );
    match nvme.admin_cmd(&mut sqe, 1000) {
        Some((0, _)) => {}
        _ => return false,
    }
    nvme.io_created = true;
    *DEV.lock() = Some(nvme);
    true
}

pub fn present() -> bool {
    interrupts::without_interrupts(|| DEV.lock().is_some())
}

pub fn info() -> Option<NvmeInfo> {
    interrupts::without_interrupts(|| {
        DEV.lock().as_ref().map(|d| NvmeInfo {
            model: d.model,
            model_len: d.model_len,
            serial: d.serial,
            serial_len: d.serial_len,
            nsze: d.nsze,
            lba_size: d.lba_size,
            reads: d.reads,
            writes: d.writes,
            errors: d.errors,
            marker_ok: d.marker_ok,
            write_ok: d.write_ok,
        })
    })
}

/// Reads one logical block (`lba_size` bytes) into `out`.
pub fn read_block(lba: u64, out: &mut [u8]) -> bool {
    interrupts::without_interrupts(|| {
        let mut guard = DEV.lock();
        let Some(dev) = guard.as_mut() else {
            return false;
        };
        let bs = dev.lba_size as usize;
        if bs == 0 || bs > 4096 || out.len() < bs {
            return false;
        }
        if !dev.submit_io(OP_IO_READ, lba, 1) {
            return false;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(NVME_DATA_VA as *const u8, out.as_mut_ptr(), bs);
        }
        dev.reads += 1;
        true
    })
}

/// Writes one logical block (`lba_size` bytes) from `data`.
pub fn write_block(lba: u64, data: &[u8]) -> bool {
    interrupts::without_interrupts(|| {
        let mut guard = DEV.lock();
        let Some(dev) = guard.as_mut() else {
            return false;
        };
        let bs = dev.lba_size as usize;
        if bs == 0 || bs > 4096 || data.len() < bs {
            return false;
        }
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr(), NVME_DATA_VA as *mut u8, bs);
        }
        fence(Ordering::SeqCst);
        if !dev.submit_io(OP_IO_WRITE, lba, 1) {
            return false;
        }
        dev.writes += 1;
        true
    })
}

/// Boot self-test: reads the `RUSTOS_NVME` marker at LBA 16 and verifies a write/read-back
/// pattern at LBA 32. Returns true when no NVMe controller is present.
pub fn self_test() -> bool {
    if !present() {
        return true;
    }
    let Some(info) = info() else {
        return false;
    };
    if info.nsze == 0 || info.lba_size == 0 || info.lba_size > 4096 {
        return false;
    }
    let bs = info.lba_size as usize;
    let mut buf = [0u8; 4096];
    let mut marker_ok = false;
    if info.nsze > 16 && read_block(16, &mut buf) {
        marker_ok = buf[..bs]
            .windows(b"RUSTOS_NVME".len())
            .any(|w| w == b"RUSTOS_NVME");
    }
    let mut pattern = [0u8; 4096];
    for (i, b) in pattern[..bs].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7).wrapping_add(0x5A);
    }
    let write_ok = if info.nsze > 32 {
        write_block(32, &pattern) && read_block(32, &mut buf) && buf[..bs] == pattern[..bs]
    } else {
        false
    };
    {
        let mut guard = DEV.lock();
        if let Some(dev) = guard.as_mut() {
            dev.marker_ok = marker_ok;
            dev.write_ok = write_ok;
        }
    }
    marker_ok && write_ok
}
