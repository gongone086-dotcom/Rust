extern crate alloc;

use crate::{allocator, cpu_security};
use alloc::vec::Vec;
use bootloader::bootinfo::{MemoryMap, MemoryRegionType};
use core::sync::atomic::{AtomicU64, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::instructions::tlb;
use x86_64::registers::control::{Cr0, Cr0Flags, Cr3, Cr3Flags};
use x86_64::registers::model_specific::{Efer, EferFlags};
use x86_64::structures::paging::mapper::{MappedFrame, TranslateResult};
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
    Translate,
};
use x86_64::{PhysAddr, VirtAddr};

pub const PAGE_SIZE: u64 = 4096;

/// `mmap` protection bits (Linux-compatible subset).
pub const PROT_READ: u64 = 0x1;
pub const PROT_WRITE: u64 = 0x2;
pub const PROT_EXEC: u64 = 0x4;
pub const PROT_VALID_MASK: u64 = PROT_READ | PROT_WRITE | PROT_EXEC;
/// Maximum size of a single `mmap` request (256 KiB).
pub const MAX_MMAP_LEN: usize = 256 * 1024;

/// Kernel memory protection test pages.
pub const READ_ONLY_TEST_PAGE: u64 = 0x4444_0000_0000;
pub const NX_DATA_PAGE: u64 = 0x4444_0001_0000;

/// Kernel stack arena with unmapped guard pages between slots.
/// Each slot occupies 32 KiB: [guard 4KiB | mapped stack 16KiB | guard 12KiB].
pub const KERNEL_STACK_ARENA_BASE: u64 = 0x4444_8000_0000;
pub const KERNEL_STACK_SLOT_STRIDE: u64 = 0x1_0000; // 64 KiB slot: 4 KiB guard + 32 KiB stack
pub const KERNEL_STACK_GUARD_SIZE: u64 = 0x1000;
pub const KERNEL_STACK_MAPPED_PAGES: usize = 8; // 32 KiB per process kernel stack (v2.40.0: SYS_SPAWN → ELF loader needs >16 KiB)
pub const KERNEL_STACK_SIZE: u64 = (KERNEL_STACK_MAPPED_PAGES as u64) * PAGE_SIZE;

/// Legacy kernel-PML4 user demo pages (used for self-test policy verification).
pub const USER_CODE_PAGE: u64 = 0x0000_4000_0000;
pub const USER_STACK_GUARD_PAGE: u64 = 0x0000_4001_0000;
pub const USER_STACK_PAGE: u64 = 0x0000_4001_1000;

/// Per-process private virtual address layout (all inside PML4[0], PDPT[1]: 0x4000_0000..0x7FFF_FFFF).
pub const USER_SPACE_START: u64 = 0x0000_4000_0000;
pub const USER_SPACE_END: u64 = 0x0000_8000_0000;
pub const USER_HEAP_BASE: u64 = 0x0000_4020_0000;
pub const USER_HEAP_LIMIT: u64 = 0x0000_4040_0000;
pub const USER_MMAP_BASE: u64 = 0x0000_4050_0000;
pub const USER_MMAP_LIMIT: u64 = 0x0000_4100_0000;
/// Arena used for position-independent executables (`ET_DYN`) with a randomized load base.
pub const USER_PIE_BASE: u64 = 0x0000_4110_0000;
pub const USER_PIE_LIMIT: u64 = 0x0000_41C0_0000;
pub const USER_PROC_STACK_TOP_BASE: u64 = 0x0000_41FF_0000;
pub const USER_PROC_STACK_PAGES: usize = 4; // 16 KiB user stack per process
/// Region for kernel-allocated thread stacks (v2.40.0): one 64 KiB slot per process-table
/// slot; the 16 KiB stack sits at the top of the slot with an unmapped guard page below.
pub const USER_THREAD_STACK_BASE: u64 = 0x0000_5000_0000;
pub const USER_THREAD_STACK_STRIDE: u64 = 0x0001_0000;

/// Top of the kernel-managed thread stack belonging to process-table `slot`.
pub fn thread_stack_top(slot: usize) -> u64 {
    USER_THREAD_STACK_BASE + ((slot as u64) + 1) * USER_THREAD_STACK_STRIDE
}

/// PML4/PDPT indices of the kernel image, heap, stack arena and MMIO arenas (all under
/// 0x4444_0000_0000). Used to build the restricted Ring 3 page tables (KPTI-lite).
const KERNEL_PML4_INDEX: usize = 0x88;
const KERNEL_IMAGE_PDPT_INDEX: usize = 0x110;
const KERNEL_STACKS_PDPT_INDEX: usize = 0x112;

/// CR3 pair for the currently running process: `CURRENT_KERNEL_CR3` is the full kernel
/// address space (all mappings), `CURRENT_USER_CR3` is the restricted Ring 3 address space
/// (user pages + kernel image + kernel stacks only; heap/physmap/MMIO unmapped).
#[no_mangle]
pub static CURRENT_KERNEL_CR3: AtomicU64 = AtomicU64::new(0);
#[no_mangle]
pub static CURRENT_USER_CR3: AtomicU64 = AtomicU64::new(0);

/// Updates the current CR3 pair on every context switch.
pub fn set_current_cr3_pair(kernel_cr3: u64, user_cr3: u64) {
    CURRENT_KERNEL_CR3.store(kernel_cr3, Ordering::Release);
    CURRENT_USER_CR3.store(
        if user_cr3 != 0 { user_cr3 } else { kernel_cr3 },
        Ordering::Release,
    );
}

/// Loads the full kernel CR3 for the current process (no-op when already active).
pub fn enter_kernel_cr3() {
    let target = CURRENT_KERNEL_CR3.load(Ordering::Acquire);
    if target != 0 && current_cr3_phys().as_u64() != target {
        unsafe {
            Cr3::write(
                PhysFrame::containing_address(PhysAddr::new(target)),
                Cr3Flags::empty(),
            );
        }
    }
}

/// Restores the restricted Ring 3 CR3 before returning to user mode.
pub fn leave_kernel_cr3() {
    let target = CURRENT_USER_CR3.load(Ordering::Acquire);
    if target != 0 && current_cr3_phys().as_u64() != target {
        unsafe {
            Cr3::write(
                PhysFrame::containing_address(PhysAddr::new(target)),
                Cr3Flags::empty(),
            );
        }
    }
}

/// Central kernel page manager and global physical frame allocator.
static PAGE_MANAGER: Mutex<Option<OffsetPageTable<'static>>> = Mutex::new(None);
pub static FRAME_ALLOCATOR: Mutex<Option<BootInfoFrameAllocator>> = Mutex::new(None);
static PHYSICAL_MEMORY_OFFSET: AtomicU64 = AtomicU64::new(0);
static KERNEL_CR3_PHYS: AtomicU64 = AtomicU64::new(0);
/// End of the currently mapped kernel-heap region (grows on demand up to HEAP_MAX_SIZE).
static HEAP_MAPPED_END: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy)]
pub struct MemoryPolicyReport {
    pub ro_verified: bool,
    pub nx_verified: bool,
    pub user_code_verified: bool,
    pub user_stack_verified: bool,
    pub guard_unmapped: bool,
    pub heap_mapped: bool,
}

impl MemoryPolicyReport {
    pub fn all_verified(&self) -> bool {
        self.ro_verified
            && self.nx_verified
            && self.user_code_verified
            && self.user_stack_verified
            && self.guard_unmapped
            && self.heap_mapped
    }
}

#[derive(Debug, Clone, Copy)]
pub struct FrameStats {
    pub total_usable: usize,
    pub allocated_live: usize,
    pub total_allocs: usize,
    pub total_frees: usize,
    pub reusable_free_list: usize,
}

/// A virtual memory area reserved by `SYS_MMAP` inside a process address space.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MmapRegion {
    pub start: u64,
    /// Length in bytes (always a non-zero multiple of `PAGE_SIZE`).
    pub len: u64,
    pub prot: u64,
}

/// Owned per-process isolated address space (`CR3` PML4 + private `PDPT[1]` + tracked frames).
#[derive(Debug)]
pub struct UserAddressSpace {
    pub pml4_phys: PhysAddr,
    /// Restricted Ring 3 PML4 used while the process runs in user mode (KPTI-lite).
    pub user_pml4_phys: PhysAddr,
    pdpt_phys: PhysAddr,
    /// All physical frames allocated for user pages and private page tables (freed on drop/reap).
    owned_frames: Vec<PhysFrame<Size4KiB>>,
    /// Mapped user page virtual addresses (kept for unmap/MUNMAP tracking).
    mapped_user_pages: Vec<(VirtAddr, PhysFrame<Size4KiB>)>,
    /// Registry of active `mmap` regions so `munmap` can only release pages it owns.
    mmap_regions: Vec<MmapRegion>,
    pub heap_break: u64,
    pub mmap_cursor: u64,
}

#[inline]
fn align_up_page(addr: u64) -> Option<u64> {
    addr.checked_add(PAGE_SIZE - 1)
        .map(|v| v & !(PAGE_SIZE - 1))
}

fn page_flags_for_prot(prot: u64) -> PageTableFlags {
    let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    if (prot & PROT_WRITE) != 0 {
        flags |= PageTableFlags::WRITABLE;
    }
    if (prot & PROT_EXEC) == 0 {
        flags |= PageTableFlags::NO_EXECUTE;
    }
    flags
}

impl UserAddressSpace {
    pub fn owned_frame_count(&self) -> usize {
        self.owned_frames.len()
    }

    /// Number of active `mmap` regions tracked for this address space.
    pub fn mmap_region_count(&self) -> usize {
        self.mmap_regions.len()
    }

    /// Translates a virtual address using this address space's page tables (even when not active).
    pub fn translate_in_space(&self, virt: VirtAddr) -> Option<PhysAddr> {
        let phys_offset = phys_mem_offset();
        if phys_offset.as_u64() == 0 {
            return None;
        }
        interrupts::without_interrupts(|| {
            let user_pml4 = unsafe {
                &mut *((phys_offset + self.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
            };
            let mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };
            mapper.translate_addr(virt)
        })
    }

    /// Translates a virtual address using the restricted Ring 3 page tables (KPTI-lite),
    /// even when this address space is not active.
    pub fn translate_in_user_space(&self, virt: VirtAddr) -> Option<PhysAddr> {
        let phys_offset = phys_mem_offset();
        if phys_offset.as_u64() == 0 {
            return None;
        }
        interrupts::without_interrupts(|| {
            let user_pml4 = unsafe {
                &mut *((phys_offset + self.user_pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
            };
            let mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };
            mapper.translate_addr(virt)
        })
    }

    /// True when no mapped user page or `mmap` region intersects `[start, start + len)`.
    fn range_is_free(&self, start: u64, len: u64) -> bool {
        let Some(end) = start.checked_add(len) else {
            return false;
        };
        if self
            .mmap_regions
            .iter()
            .any(|r| start < r.start.saturating_add(r.len) && r.start < end)
        {
            return false;
        }
        !self.mapped_user_pages.iter().any(|(v, _)| {
            let va = v.as_u64();
            va >= start && va < end
        })
    }

    fn scan_free_range(&self, from: u64, map_bytes: u64) -> Option<u64> {
        let mut candidate = align_up_page(from)?;
        loop {
            let end = candidate.checked_add(map_bytes)?;
            if end > USER_MMAP_LIMIT {
                return None;
            }
            if self.range_is_free(candidate, map_bytes) {
                return Some(candidate);
            }
            let mut next = candidate.checked_add(PAGE_SIZE)?;
            for r in &self.mmap_regions {
                let r_end = r.start.saturating_add(r.len);
                if candidate < r_end && r.start < end {
                    next = next.min(r_end.saturating_add(PAGE_SIZE));
                }
            }
            for (v, _) in &self.mapped_user_pages {
                let va = v.as_u64();
                if va >= candidate && va < end {
                    next = next.min(va.saturating_add(PAGE_SIZE));
                }
            }
            candidate = align_up_page(next)?;
        }
    }

    /// Reserves and maps a private anonymous mapping inside the mmap arena.
    ///
    /// - `addr_hint == 0` picks a free range automatically (with a guard page gap).
    /// - A non-zero hint must be page-aligned, inside `[USER_MMAP_BASE, USER_MMAP_LIMIT)`,
    ///   overflow-free, and completely unmapped; otherwise the call fails instead of
    ///   aliasing an existing mapping.
    /// - `PROT_WRITE | PROT_EXEC` is always rejected (`W^X`).
    pub fn mmap(&mut self, addr_hint: u64, len: usize, prot: u64) -> Result<u64, &'static str> {
        if len == 0 || len > MAX_MMAP_LEN {
            return Err("invalid mmap length");
        }
        if (prot & !PROT_VALID_MASK) != 0 {
            return Err("invalid mmap protection flags");
        }
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return Err("W^X violation: mmap forbids PROT_WRITE | PROT_EXEC");
        }
        let pages = (len as u64)
            .checked_add(PAGE_SIZE - 1)
            .ok_or("mmap length overflow")?
            / PAGE_SIZE;
        let map_bytes = pages.checked_mul(PAGE_SIZE).ok_or("mmap length overflow")?;
        if map_bytes == 0 || map_bytes > USER_MMAP_LIMIT - USER_MMAP_BASE {
            return Err("invalid mmap length");
        }

        let start = if addr_hint != 0 {
            if (addr_hint & (PAGE_SIZE - 1)) != 0 {
                return Err("mmap hint must be page-aligned");
            }
            if addr_hint < USER_MMAP_BASE {
                return Err("mmap hint outside mmap arena");
            }
            let end = addr_hint
                .checked_add(map_bytes)
                .ok_or("mmap hint address overflow")?;
            if end > USER_MMAP_LIMIT {
                return Err("mmap hint outside mmap arena");
            }
            if !self.range_is_free(addr_hint, map_bytes) {
                return Err("mmap hint range already mapped");
            }
            addr_hint
        } else {
            let found = self
                .scan_free_range(self.mmap_cursor.max(USER_MMAP_BASE), map_bytes)
                .or_else(|| self.scan_free_range(USER_MMAP_BASE, map_bytes))
                .ok_or("user mmap arena exhausted")?;
            self.mmap_cursor = found
                .saturating_add(map_bytes)
                .saturating_add(PAGE_SIZE); // 1 guard page between mappings
            found
        };

        let flags = page_flags_for_prot(prot);
        let mut mapped = 0u64;
        while mapped < pages {
            let va = start + mapped * PAGE_SIZE;
            if let Err(e) = map_user_page_in_space(self, va, flags, None, 0) {
                if mapped > 0 {
                    // Roll back partially mapped pages so a failed request leaks nothing.
                    let _ = unmap_user_range_in_space(self, start, (mapped * PAGE_SIZE) as usize);
                }
                return Err(e);
            }
            mapped += 1;
        }
        self.mmap_regions.push(MmapRegion {
            start,
            len: map_bytes,
            prot,
        });
        Ok(start)
    }

    /// Releases pages previously reserved by [`Self::mmap`].
    ///
    /// Every page in `[addr, addr + len)` must belong to an active `mmap` region; ranges that
    /// touch ELF images, heap, stacks, or other non-mmap pages are rejected untouched.
    pub fn munmap(&mut self, addr: u64, len: usize) -> Result<usize, &'static str> {
        if len == 0 || (addr & (PAGE_SIZE - 1)) != 0 {
            return Err("invalid munmap range (page-aligned addr and non-zero len required)");
        }
        let end = addr.checked_add(len as u64).ok_or("munmap range overflow")?;
        if addr < USER_MMAP_BASE || end > USER_MMAP_LIMIT {
            return Err("munmap range outside mmap arena");
        }

        // Validate ownership before unmapping anything.
        let mut page = addr;
        while page < end {
            let owned = self
                .mmap_regions
                .iter()
                .any(|r| page >= r.start && page < r.start.saturating_add(r.len));
            if !owned {
                return Err("munmap range contains pages not owned by mmap");
            }
            page += PAGE_SIZE;
        }

        let freed = unmap_user_range_in_space(self, addr, len)?;

        // Trim or split the tracked regions to match the unmapped sub-range.
        let mut remaining = Vec::with_capacity(self.mmap_regions.len() + 1);
        for region in self.mmap_regions.drain(..) {
            let region_end = region.start.saturating_add(region.len);
            if region_end <= addr || region.start >= end {
                remaining.push(region);
                continue;
            }
            if region.start < addr {
                remaining.push(MmapRegion {
                    start: region.start,
                    len: addr - region.start,
                    prot: region.prot,
                });
            }
            if region_end > end {
                remaining.push(MmapRegion {
                    start: end,
                    len: region_end - end,
                    prot: region.prot,
                });
            }
        }
        self.mmap_regions = remaining;
        Ok(freed)
    }

    /// Adjusts the program break (heap) with `W^X` (`RW+NX`) pages and rollback on failure.
    pub fn brk(&mut self, requested_end: u64) -> Result<u64, &'static str> {
        if requested_end == 0 {
            return Ok(self.heap_break);
        }
        if requested_end < USER_HEAP_BASE || requested_end > USER_HEAP_LIMIT {
            return Err("brk outside user heap bounds");
        }
        let target_aligned = align_up_page(requested_end).ok_or("brk overflow")?;
        let current_aligned = align_up_page(self.heap_break).ok_or("brk overflow")?;

        if target_aligned > current_aligned {
            let flags = PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::NO_EXECUTE;
            let mut addr = current_aligned;
            let mut mapped = 0u64;
            while addr < target_aligned {
                if let Err(e) = map_user_page_in_space(self, addr, flags, None, 0) {
                    if mapped > 0 {
                        let _ =
                            unmap_user_range_in_space(self, current_aligned, (mapped * PAGE_SIZE) as usize);
                    }
                    return Err(e);
                }
                mapped += 1;
                addr += PAGE_SIZE;
            }
        } else if target_aligned < current_aligned {
            let len = (current_aligned - target_aligned) as usize;
            let _ = unmap_user_range_in_space(self, target_aligned, len);
        }
        self.heap_break = requested_end;
        Ok(self.heap_break)
    }
}

/// Enables hardware page protections: `EFER.NXE` and `CR0.WP`.
pub fn enable_memory_protections() {
    unsafe {
        Efer::update(|flags| {
            flags.insert(EferFlags::NO_EXECUTE_ENABLE);
        });
        Cr0::update(|flags| {
            flags.insert(Cr0Flags::WRITE_PROTECT);
        });
    }
}

/// Initializes the central kernel page manager and stores the kernel `CR3`.
///
/// # Safety
/// Must be called once at boot with the bootloader-provided `physical_memory_offset`.
pub unsafe fn init_central_mapper(physical_memory_offset: VirtAddr) {
    PHYSICAL_MEMORY_OFFSET.store(physical_memory_offset.as_u64(), Ordering::Release);
    let (cr3_frame, _) = Cr3::read();
    KERNEL_CR3_PHYS.store(cr3_frame.start_address().as_u64(), Ordering::Release);
    let level_4_table = unsafe { active_level_4_table(physical_memory_offset) };
    let mapper = unsafe { OffsetPageTable::new(level_4_table, physical_memory_offset) };
    interrupts::without_interrupts(|| {
        *PAGE_MANAGER.lock() = Some(mapper);
    });
}

/// Initializes the global physical frame allocator with free-frame reclamation tracking.
///
/// # Safety
/// Must be called once at boot with the bootloader's valid `MemoryMap`.
pub unsafe fn init_global_frame_allocator(memory_map: &'static MemoryMap) {
    let allocator = unsafe { BootInfoFrameAllocator::init(memory_map) };
    interrupts::without_interrupts(|| {
        *FRAME_ALLOCATOR.lock() = Some(allocator);
    });
}

pub fn phys_mem_offset() -> VirtAddr {
    VirtAddr::new(PHYSICAL_MEMORY_OFFSET.load(Ordering::Acquire))
}

pub fn kernel_cr3_phys() -> PhysAddr {
    PhysAddr::new(KERNEL_CR3_PHYS.load(Ordering::Acquire))
}

/// Flushes the calling CPU's TLB by reloading CR3.
pub fn flush_tlb_local() {
    let (frame, _flags) = Cr3::read();
    unsafe {
        Cr3::write(frame, Cr3Flags::empty());
    }
}

pub fn current_cr3_phys() -> PhysAddr {
    Cr3::read().0.start_address()
}

/// Switches `CR3` only when the target PML4 differs from the currently loaded one.
///
/// # Safety
/// `target_pml4_phys` must be a valid, 4KiB-aligned PML4 mapping all kernel structures.
pub unsafe fn switch_address_space(target_pml4_phys: PhysAddr) {
    let current = Cr3::read().0.start_address();
    if current != target_pml4_phys {
        let frame = PhysFrame::containing_address(target_pml4_phys);
        unsafe {
            Cr3::write(frame, Cr3Flags::empty());
        }
    }
}

unsafe fn active_level_4_table(physical_memory_offset: VirtAddr) -> &'static mut PageTable {
    let (level_4_table_frame, _) = Cr3::read();
    let phys = level_4_table_frame.start_address();
    let virt = physical_memory_offset + phys.as_u64();
    let page_table_ptr: *mut PageTable = virt.as_mut_ptr();
    unsafe { &mut *page_table_ptr }
}

unsafe fn zero_frame(frame: PhysFrame<Size4KiB>, phys_mem_offset: VirtAddr) {
    let frame_virt = phys_mem_offset + frame.start_address().as_u64();
    unsafe {
        core::ptr::write_bytes(frame_virt.as_mut_ptr::<u8>(), 0, PAGE_SIZE as usize);
    }
}

pub fn frame_stats() -> FrameStats {
    interrupts::without_interrupts(|| {
        FRAME_ALLOCATOR
            .lock()
            .as_ref()
            .map(|a| a.stats())
            .unwrap_or(FrameStats {
                total_usable: 0,
                allocated_live: 0,
                total_allocs: 0,
                total_frees: 0,
                reusable_free_list: 0,
            })
    })
}

/// Translates a virtual address using the currently active `CR3` page tables.
pub fn translate_addr(virt: VirtAddr) -> Option<PhysAddr> {
    let offset = phys_mem_offset();
    if offset.as_u64() == 0 {
        return None;
    }
    interrupts::without_interrupts(|| {
        let p4 = unsafe { active_level_4_table(offset) };
        let mapper = unsafe { OffsetPageTable::new(p4, offset) };
        mapper.translate_addr(virt)
    })
}

/// Sets up core memory policies (RO, NX, legacy user policy pages, and kernel heap pages).
pub fn setup_memory_policies() -> Result<MemoryPolicyReport, &'static str> {
    let phys_offset = phys_mem_offset();
    if phys_offset.as_u64() == 0 {
        return Err("physical memory offset not initialized");
    }

    interrupts::without_interrupts(|| {
        let mut mapper_guard = PAGE_MANAGER
            .try_lock()
            .ok_or("page manager lock busy")?;
        let mapper = mapper_guard.as_mut().ok_or("page manager not initialized")?;

        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("global frame allocator not initialized")?;

        // 1. Read-Only kernel test page (Present + NoExecute, no Writable).
        let ro_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for RO page")?;
        unsafe { zero_frame(ro_frame, phys_offset) };
        map_protected_page(
            Page::containing_address(VirtAddr::new(READ_ONLY_TEST_PAGE)),
            ro_frame,
            PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE,
            mapper,
            frame_allocator,
        )?;

        // 2. Non-Executable kernel data page (Present + Writable + NoExecute).
        let nx_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for NX page")?;
        unsafe { zero_frame(nx_frame, phys_offset) };
        map_protected_page(
            Page::containing_address(VirtAddr::new(NX_DATA_PAGE)),
            nx_frame,
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
            mapper,
            frame_allocator,
        )?;

        // 3. Policy check user code page (Present + UserAccessible, no Writable, no NX).
        let ucode_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for user code page")?;
        unsafe { zero_frame(ucode_frame, phys_offset) };
        map_protected_page(
            Page::containing_address(VirtAddr::new(USER_CODE_PAGE)),
            ucode_frame,
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
            mapper,
            frame_allocator,
        )?;

        // 4. Policy check user stack page (Present + Writable + UserAccessible + NoExecute).
        let ustack_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for user stack page")?;
        unsafe { zero_frame(ustack_frame, phys_offset) };
        map_protected_page(
            Page::containing_address(VirtAddr::new(USER_STACK_PAGE)),
            ustack_frame,
            PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::NO_EXECUTE,
            mapper,
            frame_allocator,
        )?;

        // 5. Kernel heap pages (Present + Writable + NoExecute).
        let heap_flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        let mut heap_mapped = true;
        let mut page_addr = allocator::HEAP_START as u64;
        let heap_end = (allocator::HEAP_START + allocator::HEAP_SIZE) as u64;
        while page_addr < heap_end {
            let page = Page::containing_address(VirtAddr::new(page_addr));
            let frame = frame_allocator
                .allocate_frame()
                .ok_or("out of frames for kernel heap")?;
            unsafe { zero_frame(frame, phys_offset) };
            if map_protected_page(page, frame, heap_flags, mapper, frame_allocator).is_err() {
                heap_mapped = false;
                break;
            }
            page_addr += PAGE_SIZE;
        }
        if heap_mapped {
            HEAP_MAPPED_END.store(heap_end, Ordering::Release);
        }

        let ro_verified = verify_effective_flags_p4(
            mapper.level_4_table(),
            phys_offset,
            READ_ONLY_TEST_PAGE,
            PageTableFlags::PRESENT | PageTableFlags::NO_EXECUTE,
            PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE,
        );
        let nx_verified = verify_effective_flags_p4(
            mapper.level_4_table(),
            phys_offset,
            NX_DATA_PAGE,
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
            PageTableFlags::USER_ACCESSIBLE,
        );
        let user_code_verified = verify_effective_flags_p4(
            mapper.level_4_table(),
            phys_offset,
            USER_CODE_PAGE,
            PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE,
            PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE,
        );
        let user_stack_verified = verify_effective_flags_p4(
            mapper.level_4_table(),
            phys_offset,
            USER_STACK_PAGE,
            PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::NO_EXECUTE,
            PageTableFlags::empty(),
        );
        let guard_unmapped = matches!(
            mapper.translate(VirtAddr::new(USER_STACK_GUARD_PAGE)),
            TranslateResult::NotMapped
        );

        Ok(MemoryPolicyReport {
            ro_verified,
            nx_verified,
            user_code_verified,
            user_stack_verified,
            guard_unmapped,
            heap_mapped,
        })
    })
}

/// Maps a guard-paged kernel stack for scheduler slot `slot`.
/// The lowest 4 KiB page at `slot_base` stays unmapped as a real hardware Guard Page.
/// Returns the 16-byte-aligned stack top address. On failure any pages mapped by this
/// call are rolled back so no frames leak.
pub fn map_kernel_stack(slot: usize) -> Result<u64, &'static str> {
    let phys_offset = phys_mem_offset();
    let slot_base = KERNEL_STACK_ARENA_BASE + (slot as u64) * KERNEL_STACK_SLOT_STRIDE;
    let mapped_start = slot_base + KERNEL_STACK_GUARD_SIZE;
    let stack_top = mapped_start + KERNEL_STACK_SIZE;

    interrupts::without_interrupts(|| {
        let mut mapper_guard = PAGE_MANAGER.lock();
        let mapper = mapper_guard.as_mut().ok_or("page manager not initialized")?;
        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("frame allocator not initialized")?;

        let flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;

        let mut mapped_now = 0usize;
        for i in 0..KERNEL_STACK_MAPPED_PAGES {
            let page_addr = mapped_start + (i as u64) * PAGE_SIZE;
            let page = Page::containing_address(VirtAddr::new(page_addr));
            if matches!(mapper.translate(VirtAddr::new(page_addr)), TranslateResult::NotMapped) {
                let Some(frame) = frame_allocator.allocate_frame() else {
                    // Roll back pages mapped by this call.
                    for j in 0..mapped_now {
                        let addr = mapped_start + (j as u64) * PAGE_SIZE;
                        let p = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
                        if let Ok((f, flush)) = mapper.unmap(p) {
                            flush.flush();
                            frame_allocator.deallocate_frame(f);
                        }
                    }
                    return Err("out of frames for kernel stack");
                };
                unsafe { zero_frame(frame, phys_offset) };
                if map_protected_page(page, frame, flags, mapper, frame_allocator).is_err() {
                    frame_allocator.deallocate_frame(frame);
                    for j in 0..mapped_now {
                        let addr = mapped_start + (j as u64) * PAGE_SIZE;
                        let p = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
                        if let Ok((f, flush)) = mapper.unmap(p) {
                            flush.flush();
                            frame_allocator.deallocate_frame(f);
                        }
                    }
                    return Err("failed to map kernel stack page");
                }
                mapped_now += 1;
            }
        }
        Ok(stack_top & !0xFu64)
    })
}

/// Unmaps the mapped pages of the kernel stack for scheduler slot `slot`, returning their
/// physical frames to the global allocator. Used on failed process creation and when a
/// terminated process is reaped so kernel-stack frames never leak.
pub fn unmap_kernel_stack(slot: usize) -> Result<usize, &'static str> {
    let slot_base = KERNEL_STACK_ARENA_BASE + (slot as u64) * KERNEL_STACK_SLOT_STRIDE;
    let mapped_start = slot_base + KERNEL_STACK_GUARD_SIZE;

    interrupts::without_interrupts(|| {
        let mut mapper_guard = PAGE_MANAGER.lock();
        let mapper = mapper_guard.as_mut().ok_or("page manager not initialized")?;
        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("frame allocator not initialized")?;

        let mut freed = 0usize;
        for i in 0..KERNEL_STACK_MAPPED_PAGES {
            let addr = mapped_start + (i as u64) * PAGE_SIZE;
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
            if let Ok((frame, flush)) = mapper.unmap(page) {
                flush.flush();
                frame_allocator.deallocate_frame(frame);
                freed += 1;
            }
        }
        Ok(freed)
    })
}

/// Checks if a kernel stack guard page for `slot` is genuinely unmapped.
pub fn is_kernel_stack_guard_unmapped(slot: usize) -> bool {
    let guard_addr = KERNEL_STACK_ARENA_BASE + (slot as u64) * KERNEL_STACK_SLOT_STRIDE;
    interrupts::without_interrupts(|| {
        PAGE_MANAGER
            .lock()
            .as_ref()
            .map(|m| matches!(m.translate(VirtAddr::new(guard_addr)), TranslateResult::NotMapped))
            .unwrap_or(false)
    })
}

/// Creates a fresh isolated user address space (`CR3`) copying kernel mappings only.
/// `PDPT[1]` (`0x4000_0000..0x7FFF_FFFF`) is cleared so each process owns an isolated
/// private user address space.
pub fn create_user_address_space() -> Result<UserAddressSpace, &'static str> {
    let phys_offset = phys_mem_offset();
    let k_cr3 = kernel_cr3_phys();
    if phys_offset.as_u64() == 0 || k_cr3.as_u64() == 0 {
        return Err("memory manager not initialized");
    }

    interrupts::without_interrupts(|| {
        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("frame allocator not initialized")?;

        let pml4_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for user PML4")?;
        let pdpt_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for user PDPT")?;
        let user_pml4_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for restricted user PML4")?;
        let kpdpt_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of frames for restricted kernel PDPT")?;
        unsafe {
            zero_frame(pml4_frame, phys_offset);
            zero_frame(pdpt_frame, phys_offset);
            zero_frame(user_pml4_frame, phys_offset);
            zero_frame(kpdpt_frame, phys_offset);
        }

        let kernel_pml4 = unsafe { &*((phys_offset + k_cr3.as_u64()).as_ptr::<PageTable>()) };
        let user_pml4 = unsafe { &mut *((phys_offset + pml4_frame.start_address().as_u64()).as_mut_ptr::<PageTable>()) };

        // Copy all kernel PML4 entries (high/kernel heap/stack arena/phys_mem_offset).
        for i in 0..512 {
            user_pml4[i] = kernel_pml4[i].clone();
        }

        // Deep-clone PDPT referenced by PML4[0], clearing slot 1 (0x4000_0000..0x7FFF_FFFF)
        // so user mappings are completely private per process.
        let k_pdpt_phys = kernel_pml4[0].addr();
        let k_pdpt = unsafe { &*((phys_offset + k_pdpt_phys.as_u64()).as_ptr::<PageTable>()) };
        let u_pdpt = unsafe { &mut *((phys_offset + pdpt_frame.start_address().as_u64()).as_mut_ptr::<PageTable>()) };
        for i in 0..512 {
            u_pdpt[i] = k_pdpt[i].clone();
        }
        u_pdpt[1].set_unused();

        user_pml4[0].set_frame(
            pdpt_frame,
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::USER_ACCESSIBLE,
        );

        // KPTI-lite: build the restricted Ring 3 PML4. It maps only:
        //   - PML4[0] -> the per-process user PDPT (user pages + low identity mappings),
        //   - PML4[KERNEL_PML4_INDEX] -> a private PDPT that keeps ONLY the kernel image
        //     (PDPT 0x110) and the kernel stack arena (PDPT 0x112). The kernel heap (0x111),
        //     the MMIO/DMA arena (0x113) and every other PML4 entry (physical memory map,
        //     etc.) are left unmapped while Ring 3 code runs.
        let user_pml4_entry = user_pml4[0].clone();
        let kernel_entry_flags = {
            let mut f = kernel_pml4[KERNEL_PML4_INDEX].flags();
            f.remove(PageTableFlags::USER_ACCESSIBLE);
            f
        };
        let kernel_pdpt_phys = kernel_pml4[KERNEL_PML4_INDEX].addr();
        {
            let k_kernel_pdpt = unsafe {
                &*((phys_offset + kernel_pdpt_phys.as_u64()).as_ptr::<PageTable>())
            };
            let u_kernel_pdpt = unsafe {
                &mut *((phys_offset + kpdpt_frame.start_address().as_u64())
                    .as_mut_ptr::<PageTable>())
            };
            for i in 0..512 {
                if i == KERNEL_IMAGE_PDPT_INDEX || i == KERNEL_STACKS_PDPT_INDEX {
                    u_kernel_pdpt[i] = k_kernel_pdpt[i].clone();
                } else {
                    u_kernel_pdpt[i].set_unused();
                }
            }
        }
        {
            let u_pml4 = unsafe {
                &mut *((phys_offset + user_pml4_frame.start_address().as_u64())
                    .as_mut_ptr::<PageTable>())
            };
            u_pml4[0] = user_pml4_entry;
            u_pml4[KERNEL_PML4_INDEX].set_frame(kpdpt_frame, kernel_entry_flags);
        }

        let mut owned_frames = Vec::new();
        owned_frames.push(pml4_frame);
        owned_frames.push(pdpt_frame);
        owned_frames.push(user_pml4_frame);
        owned_frames.push(kpdpt_frame);

        Ok(UserAddressSpace {
            pml4_phys: pml4_frame.start_address(),
            user_pml4_phys: user_pml4_frame.start_address(),
            pdpt_phys: pdpt_frame.start_address(),
            owned_frames,
            mapped_user_pages: Vec::new(),
            mmap_regions: Vec::new(),
            heap_break: USER_HEAP_BASE,
            mmap_cursor: USER_MMAP_BASE,
        })
    })
}

/// Internal tracking frame allocator that records every allocated intermediate page-table
/// frame so `destroy_user_address_space` can reclaim 100% of them.
struct TrackingAllocator<'a> {
    inner: &'a mut BootInfoFrameAllocator,
    tracked: &'a mut Vec<PhysFrame<Size4KiB>>,
    phys_offset: VirtAddr,
}

unsafe impl<'a> FrameAllocator<Size4KiB> for TrackingAllocator<'a> {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let frame = self.inner.allocate_frame()?;
        unsafe { zero_frame(frame, self.phys_offset) };
        self.tracked.push(frame);
        Some(frame)
    }
}

/// Validates strict `W^X` policy for a user page mapping.
pub fn enforce_wx(flags: PageTableFlags) -> Result<(), &'static str> {
    let is_writable = flags.contains(PageTableFlags::WRITABLE);
    let is_exec = !flags.contains(PageTableFlags::NO_EXECUTE);
    if is_writable && is_exec {
        return Err("W^X violation: user page cannot be both writable and executable");
    }
    Ok(())
}

/// Allocates a zeroed frame, copies optional initial data, and maps it into `space`
/// with strict `W^X` enforcement.
///
/// Strict: if `virt_addr`'s page is already mapped in `space`, the call fails instead of
/// aliasing/overwriting the existing mapping. (ELF segment page-sharing uses
/// [`map_elf_page_in_space`], which merges permissions explicitly.)
pub fn map_user_page_in_space(
    space: &mut UserAddressSpace,
    virt_addr: u64,
    flags: PageTableFlags,
    init_data: Option<&[u8]>,
    init_offset: usize,
) -> Result<PhysFrame<Size4KiB>, &'static str> {
    if virt_addr < USER_SPACE_START || virt_addr >= USER_SPACE_END {
        return Err("user page virtual address outside private user space");
    }
    let page_flags = flags | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    enforce_wx(page_flags)?;
    if let Some(bytes) = init_data {
        if init_offset
            .checked_add(bytes.len())
            .map_or(true, |end| end > PAGE_SIZE as usize)
        {
            return Err("init_data exceeds page boundary");
        }
    }

    let phys_offset = phys_mem_offset();
    let page_virt = VirtAddr::new(virt_addr & !0xFFF);
    let page = Page::<Size4KiB>::containing_address(page_virt);

    interrupts::without_interrupts(|| {
        // Refuse to silently alias an existing mapping before allocating any frame.
        {
            let user_pml4 = unsafe {
                &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
            };
            let mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };
            if mapper.translate_addr(page_virt).is_some() {
                return Err("user page already mapped");
            }
        }

        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("frame allocator not initialized")?;

        let data_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of physical frames for user page")?;
        unsafe { zero_frame(data_frame, phys_offset) };

        if let Some(bytes) = init_data {
            let dst = (phys_offset + data_frame.start_address().as_u64()).as_mut_ptr::<u8>();
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(init_offset), bytes.len());
            }
        }

        let user_pml4 = unsafe {
            &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
        };
        let mut mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };

        let mut tracker = TrackingAllocator {
            inner: frame_allocator,
            tracked: &mut space.owned_frames,
            phys_offset,
        };

        let map_res = unsafe { mapper.map_to(page, data_frame, page_flags, &mut tracker) };
        match map_res {
            Ok(flush) => {
                if current_cr3_phys() == space.pml4_phys {
                    flush.flush();
                } else {
                    flush.ignore();
                }
                space.owned_frames.push(data_frame);
                space.mapped_user_pages.push((page_virt, data_frame));
                Ok(data_frame)
            }
            Err(_) => {
                tracker.inner.deallocate_frame(data_frame);
                Err("failed to map user page in process address space")
            }
        }
    })
}

/// Maps (or merges into) an ELF `PT_LOAD` page inside `space`.
///
/// Two segments may legitimately share one page when their virtual ranges overlap at a page
/// boundary. In that case the page's effective permissions become the **union** of both
/// segments, and the merge is rejected if the union would be writable *and* executable
/// (`W^X`). Initial file bytes from the later segment are copied into the shared frame.
pub fn map_elf_page_in_space(
    space: &mut UserAddressSpace,
    virt_addr: u64,
    flags: PageTableFlags,
    init_data: Option<&[u8]>,
    init_offset: usize,
) -> Result<PhysFrame<Size4KiB>, &'static str> {
    if virt_addr < USER_SPACE_START || virt_addr >= USER_SPACE_END {
        return Err("user page virtual address outside private user space");
    }
    let page_flags = flags | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
    enforce_wx(page_flags)?;
    if let Some(bytes) = init_data {
        if init_offset
            .checked_add(bytes.len())
            .map_or(true, |end| end > PAGE_SIZE as usize)
        {
            return Err("init_data exceeds page boundary");
        }
    }

    let phys_offset = phys_mem_offset();
    let page_virt = VirtAddr::new(virt_addr & !0xFFF);
    let page = Page::<Size4KiB>::containing_address(page_virt);

    // Fast path: page already mapped by an earlier segment → merge permissions and data.
    let existing: Option<PhysFrame<Size4KiB>> = interrupts::without_interrupts(|| {
        let user_pml4 = unsafe {
            &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
        };
        let mut mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };
        match mapper.translate(page_virt) {
            TranslateResult::Mapped {
                frame: MappedFrame::Size4KiB(frame),
                flags: existing_flags,
                ..
            } => {
                // Permission union: writable if either segment writes; executable if either
                // segment executes (NO_EXECUTE is a negative flag, so it must be AND-merged).
                let merged_writable = existing_flags.contains(PageTableFlags::WRITABLE)
                    || page_flags.contains(PageTableFlags::WRITABLE);
                let merged_exec = !existing_flags.contains(PageTableFlags::NO_EXECUTE)
                    || !page_flags.contains(PageTableFlags::NO_EXECUTE);
                if merged_writable && merged_exec {
                    return Err(
                        "ELF W^X violation: overlapping segments share a page with W+X permissions",
                    );
                }
                let mut merged = existing_flags | page_flags | PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
                merged.set(PageTableFlags::WRITABLE, merged_writable);
                merged.set(PageTableFlags::NO_EXECUTE, !merged_exec);
                if merged != existing_flags {
                    let flush = unsafe { mapper.update_flags(page, merged) }
                        .map_err(|_| "failed to merge ELF page permissions")?;
                    if current_cr3_phys() == space.pml4_phys {
                        flush.flush();
                    } else {
                        flush.ignore();
                    }
                }
                if let Some(bytes) = init_data {
                    let dst = (phys_offset + frame.start_address().as_u64()).as_mut_ptr::<u8>();
                    unsafe {
                        core::ptr::copy_nonoverlapping(
                            bytes.as_ptr(),
                            dst.add(init_offset),
                            bytes.len(),
                        );
                    }
                }
                Ok(Some(frame))
            }
            TranslateResult::Mapped { .. } => Err("unexpected huge page in user address space"),
            TranslateResult::InvalidFrameAddress(_) => Err("invalid frame address in user page table"),
            TranslateResult::NotMapped => Ok(None),
        }
    })?;

    if let Some(frame) = existing {
        return Ok(frame);
    }
    map_user_page_in_space(space, virt_addr, flags, init_data, init_offset)
}

/// Unmaps a user virtual page range in `space` and returns its data frames to the free list.
pub fn unmap_user_range_in_space(
    space: &mut UserAddressSpace,
    start_addr: u64,
    len: usize,
) -> Result<usize, &'static str> {
    if len == 0 || start_addr < USER_SPACE_START {
        return Err("invalid munmap range");
    }
    let end = start_addr
        .checked_add(len as u64)
        .ok_or("munmap range overflow")?;
    if end > USER_SPACE_END {
        return Err("munmap range outside user space");
    }

    let first_page = start_addr & !0xFFF;
    let last_page = (end - 1) & !0xFFF;
    let phys_offset = phys_mem_offset();
    let is_active = current_cr3_phys() == space.pml4_phys;

    interrupts::without_interrupts(|| {
        let user_pml4 = unsafe {
            &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
        };
        let mut mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };
        let mut freed = 0usize;

        let mut addr = first_page;
        while addr <= last_page {
            let virt = VirtAddr::new(addr);
            let page = Page::<Size4KiB>::containing_address(virt);
            if let Ok((frame, flush)) = mapper.unmap(page) {
                if is_active {
                    flush.flush();
                } else {
                    flush.ignore();
                }
                space.mapped_user_pages.retain(|(v, _)| *v != virt);
                space.owned_frames.retain(|f| *f != frame);
                if let Some(alloc) = FRAME_ALLOCATOR.lock().as_mut() {
                    alloc.deallocate_frame(frame);
                }
                freed += 1;
            }
            match addr.checked_add(PAGE_SIZE) {
                Some(next) => addr = next,
                None => break,
            }
        }
        if is_active {
            tlb::flush_all();
        }
        Ok(freed)
    })
}

/// Maps a fresh private user stack with an unmapped guard page directly below it.
/// Returns the 16-byte-aligned initial user `RSP`.
pub fn map_user_stack_in_space(
    space: &mut UserAddressSpace,
    stack_top_hint: u64,
) -> Result<u64, &'static str> {
    let stack_top = stack_top_hint & !0xFFF;
    let stack_bytes = (USER_PROC_STACK_PAGES as u64) * PAGE_SIZE;
    let stack_bottom = stack_top
        .checked_sub(stack_bytes)
        .ok_or("user stack underflow")?;
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::NO_EXECUTE;

    for i in 0..USER_PROC_STACK_PAGES {
        let addr = stack_bottom + (i as u64) * PAGE_SIZE;
        map_user_page_in_space(space, addr, flags, None, 0)?;
    }
    Ok(stack_top - 16)
}

/// Self-test for the KPTI-lite Ring 3 page tables: the kernel image and kernel stacks stay
/// mapped (supervisor-only) so entry stubs and interrupt handlers can run, while the kernel
/// heap, the MMIO/DMA arena and the physical memory map are absent from the user CR3.
pub fn kpti_self_test() -> bool {
    let Ok(space) = create_user_address_space() else {
        return false;
    };
    let kernel_fn = kpti_self_test as *const () as u64;
    let heap = crate::allocator::HEAP_START as u64;
    let mmio = 0x4444_F000_0000u64;
    let physmap = phys_mem_offset().as_u64();
    let stack_page = KERNEL_STACK_ARENA_BASE + KERNEL_STACK_SLOT_STRIDE + KERNEL_STACK_GUARD_SIZE;
    let user_ok = space.translate_in_user_space(VirtAddr::new(kernel_fn)).is_some()
        && space.translate_in_user_space(VirtAddr::new(stack_page)).is_some();
    let hidden_ok = space.translate_in_user_space(VirtAddr::new(heap)).is_none()
        && space.translate_in_user_space(VirtAddr::new(mmio)).is_none()
        && (physmap == 0 || space.translate_in_user_space(VirtAddr::new(physmap)).is_none());
    let kernel_ok = space.translate_in_space(VirtAddr::new(heap)).is_some()
        && space.translate_in_space(VirtAddr::new(mmio)).is_some();
    let _ = unsafe { destroy_user_address_space(space) };
    user_ok && hidden_ok && kernel_ok
}


/// Destroys a user address space and returns all owned frames (data + PT/PD + PDPT + PML4)
/// to the global `FRAME_ALLOCATOR`. Returns the number of reclaimed physical frames.
///
/// # Safety
/// Must NEVER be called while `CR3` points to `space.pml4_phys`.
pub unsafe fn destroy_user_address_space(space: UserAddressSpace) -> usize {
    debug_assert!(current_cr3_phys() != space.pml4_phys);
    let _ = space.pdpt_phys;
    let count = space.owned_frames.len();
    interrupts::without_interrupts(|| {
        if let Some(alloc) = FRAME_ALLOCATOR.lock().as_mut() {
            for frame in space.owned_frames {
                alloc.deallocate_frame(frame);
            }
        }
    });
    count
}

/// Copies a byte slice from kernel memory into an arbitrary user page inside `space`
/// (useful during ELF loading when `space` is not active).
#[allow(dead_code)]
pub fn write_user_bytes_in_space(
    space: &UserAddressSpace,
    user_addr: u64,
    data: &[u8],
) -> Result<(), &'static str> {
    let phys_offset = phys_mem_offset();
    let user_pml4 = unsafe {
        &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
    };
    let mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };

    let mut written = 0usize;
    while written < data.len() {
        let cur_va = user_addr.checked_add(written as u64).ok_or("VA overflow")?;
        let page_off = (cur_va & 0xFFF) as usize;
        let chunk = (PAGE_SIZE as usize - page_off).min(data.len() - written);
        let phys = mapper
            .translate_addr(VirtAddr::new(cur_va & !0xFFF))
            .ok_or("user VA not mapped")?;
        let dst = (phys_offset + phys.as_u64() + page_off as u64).as_mut_ptr::<u8>();
        unsafe {
            core::ptr::copy_nonoverlapping(data.as_ptr().add(written), dst, chunk);
        }
        written += chunk;
    }
    Ok(())
}

/// Walks all 4 page-table levels (PML4 -> PDPT -> PD -> PT) to compute effective flags
/// (intersection of `WRITABLE`/`USER_ACCESSIBLE`, union of `NO_EXECUTE`).
fn effective_page_flags_p4(
    p4: &PageTable,
    phys_offset: VirtAddr,
    virt: VirtAddr,
) -> Option<PageTableFlags> {
    let e4 = &p4[virt.p4_index()];
    if !e4.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    let mut writable = e4.flags().contains(PageTableFlags::WRITABLE);
    let mut user = e4.flags().contains(PageTableFlags::USER_ACCESSIBLE);
    let mut no_exec = e4.flags().contains(PageTableFlags::NO_EXECUTE);

    let p3 = unsafe { &*((phys_offset + e4.addr().as_u64()).as_ptr::<PageTable>()) };
    let e3 = &p3[virt.p3_index()];
    if !e3.flags().contains(PageTableFlags::PRESENT) {
        return None;
    }
    writable &= e3.flags().contains(PageTableFlags::WRITABLE);
    user &= e3.flags().contains(PageTableFlags::USER_ACCESSIBLE);
    no_exec |= e3.flags().contains(PageTableFlags::NO_EXECUTE);

    if !e3.flags().contains(PageTableFlags::HUGE_PAGE) {
        let p2 = unsafe { &*((phys_offset + e3.addr().as_u64()).as_ptr::<PageTable>()) };
        let e2 = &p2[virt.p2_index()];
        if !e2.flags().contains(PageTableFlags::PRESENT) {
            return None;
        }
        writable &= e2.flags().contains(PageTableFlags::WRITABLE);
        user &= e2.flags().contains(PageTableFlags::USER_ACCESSIBLE);
        no_exec |= e2.flags().contains(PageTableFlags::NO_EXECUTE);

        if !e2.flags().contains(PageTableFlags::HUGE_PAGE) {
            let p1 = unsafe { &*((phys_offset + e2.addr().as_u64()).as_ptr::<PageTable>()) };
            let e1 = &p1[virt.p1_index()];
            if !e1.flags().contains(PageTableFlags::PRESENT) {
                return None;
            }
            writable &= e1.flags().contains(PageTableFlags::WRITABLE);
            user &= e1.flags().contains(PageTableFlags::USER_ACCESSIBLE);
            no_exec |= e1.flags().contains(PageTableFlags::NO_EXECUTE);
        }
    }

    let mut eff = PageTableFlags::PRESENT;
    if writable {
        eff.insert(PageTableFlags::WRITABLE);
    }
    if user {
        eff.insert(PageTableFlags::USER_ACCESSIBLE);
    }
    if no_exec {
        eff.insert(PageTableFlags::NO_EXECUTE);
    }
    Some(eff)
}

fn verify_effective_flags_p4(
    p4: &PageTable,
    phys_offset: VirtAddr,
    virt_addr: u64,
    required: PageTableFlags,
    forbidden: PageTableFlags,
) -> bool {
    let Ok(virt) = VirtAddr::try_new(virt_addr) else {
        return false;
    };
    match effective_page_flags_p4(p4, phys_offset, virt) {
        Some(flags) => flags.contains(required) && !flags.intersects(forbidden),
        None => false,
    }
}

fn validate_user_range(addr: u64, len: usize, require_writable: bool) -> bool {
    if len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len as u64) else {
        return false;
    };
    if VirtAddr::try_new(addr).is_err() || VirtAddr::try_new(end - 1).is_err() {
        return false;
    }
    let phys_offset = phys_mem_offset();
    if phys_offset.as_u64() == 0 {
        return false;
    }

    interrupts::without_interrupts(|| {
        let p4 = unsafe { active_level_4_table(phys_offset) };
        let mut required = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if require_writable {
            required |= PageTableFlags::WRITABLE;
        }
        let first_page = addr & !0xFFF;
        let last_page = (end - 1) & !0xFFF;

        let mut page_addr = first_page;
        loop {
            let Ok(page_virt) = VirtAddr::try_new(page_addr) else {
                return false;
            };
            match effective_page_flags_p4(p4, phys_offset, page_virt) {
                Some(flags) if flags.contains(required) => {}
                _ => return false,
            }
            if page_addr == last_page {
                break;
            }
            match page_addr.checked_add(PAGE_SIZE) {
                Some(next) => page_addr = next,
                None => return false,
            }
        }
        true
    })
}

pub fn validate_user_read_range(addr: u64, len: usize) -> bool {
    validate_user_range(addr, len, false)
}

pub fn validate_user_write_range(addr: u64, len: usize) -> bool {
    validate_user_range(addr, len, true)
}

/// Safely copies bytes from validated user memory into a kernel buffer with SMAP `STAC`/`CLAC`.
pub fn copy_from_user(user_addr: u64, dest: &mut [u8]) -> Result<usize, &'static str> {
    let len = dest.len();
    interrupts::without_interrupts(|| {
        if !validate_user_read_range(user_addr, len) {
            return Err("invalid, non-canonical, or unmapped user read range");
        }
        unsafe {
            cpu_security::smap_begin();
            core::ptr::copy_nonoverlapping(user_addr as *const u8, dest.as_mut_ptr(), len);
            cpu_security::smap_end();
        }
        Ok(len)
    })
}

/// Safely copies bytes from a kernel buffer into validated writable user memory with SMAP `STAC`/`CLAC`.
pub fn copy_to_user(user_addr: u64, src: &[u8]) -> Result<usize, &'static str> {
    let len = src.len();
    interrupts::without_interrupts(|| {
        if !validate_user_write_range(user_addr, len) {
            return Err("invalid, non-canonical, or read-only user write range");
        }
        unsafe {
            cpu_security::smap_begin();
            core::ptr::copy_nonoverlapping(src.as_ptr(), user_addr as *mut u8, len);
            cpu_security::smap_end();
        }
        Ok(len)
    })
}

/// Computes `(usable_regions, usable_bytes)`.
pub fn memory_stats(memory_map: &MemoryMap) -> (usize, u64) {
    let mut regions = 0usize;
    let mut total_bytes = 0u64;

    for region in memory_map.iter() {
        if region.region_type == MemoryRegionType::Usable {
            regions += 1;
            total_bytes += region.range.end_addr() - region.range.start_addr();
        }
    }

    (regions, total_bytes)
}

/// Physical frame bitmap covering up to 512 MiB (131,072 x 4 KiB frames) in 16 KiB RAM.
const BITMAP_WORDS: usize = 2048;
const BITMAP_FRAMES: usize = BITMAP_WORDS * 64;

/// Bitmap-backed physical frame allocator with double-free protection and O(1) word scanning.
/// Bit = `1` means the 4 KiB frame is free & usable; `0` means allocated or reserved.
pub struct BootInfoFrameAllocator {
    bitmap: [u64; BITMAP_WORDS],
    search_hint: usize,
    total_usable: usize,
    total_allocs: usize,
    total_frees: usize,
}

impl BootInfoFrameAllocator {
    pub unsafe fn init(memory_map: &'static MemoryMap) -> Self {
        let mut bitmap = [0u64; BITMAP_WORDS];
        let mut total_usable = 0usize;

        for r in memory_map.iter() {
            if r.region_type != MemoryRegionType::Usable {
                continue;
            }
            let start = match r.range.start_addr().checked_add(PAGE_SIZE - 1) {
                Some(v) => v & !(PAGE_SIZE - 1),
                None => continue,
            };
            let end = r.range.end_addr() & !(PAGE_SIZE - 1);
            let mut addr = start;
            while addr + PAGE_SIZE <= end {
                let idx = (addr / PAGE_SIZE) as usize;
                if idx >= BITMAP_FRAMES {
                    break;
                }
                let word = idx / 64;
                let bit = idx % 64;
                if (bitmap[word] & (1u64 << bit)) == 0 {
                    bitmap[word] |= 1u64 << bit;
                    total_usable += 1;
                }
                addr += PAGE_SIZE;
            }
        }

        BootInfoFrameAllocator {
            bitmap,
            search_hint: 0,
            total_usable,
            total_allocs: 0,
            total_frees: 0,
        }
    }

    pub fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        let idx = (frame.start_address().as_u64() / PAGE_SIZE) as usize;
        if idx >= BITMAP_FRAMES {
            return;
        }
        let word = idx / 64;
        let bit = idx % 64;
        // Guard against double-free.
        if (self.bitmap[word] & (1u64 << bit)) == 0 {
            self.bitmap[word] |= 1u64 << bit;
            if word < self.search_hint {
                self.search_hint = word;
            }
            self.total_frees += 1;
        }
    }

    pub fn stats(&self) -> FrameStats {
        let live = self.total_allocs.saturating_sub(self.total_frees);
        FrameStats {
            total_usable: self.total_usable,
            allocated_live: live,
            total_allocs: self.total_allocs,
            total_frees: self.total_frees,
            reusable_free_list: self.total_usable.saturating_sub(live),
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        for offset in 0..BITMAP_WORDS {
            let w = (self.search_hint + offset) % BITMAP_WORDS;
            let word = self.bitmap[w];
            if word != 0 {
                let bit = word.trailing_zeros() as usize;
                self.bitmap[w] = word & !(1u64 << bit);
                self.search_hint = w;
                self.total_allocs += 1;
                let phys = ((w * 64 + bit) as u64) * PAGE_SIZE;
                return Some(PhysFrame::containing_address(PhysAddr::new(phys)));
            }
        }
        None
    }
}

/// Maps a virtual page to a physical frame with explicit flags.
pub fn map_protected_page(
    page: Page<Size4KiB>,
    frame: PhysFrame<Size4KiB>,
    flags: PageTableFlags,
    mapper: &mut OffsetPageTable,
    frame_allocator: &mut impl FrameAllocator<Size4KiB>,
) -> Result<(), &'static str> {
    unsafe {
        mapper
            .map_to(page, frame, flags, frame_allocator)
            .map_err(|_| "failed to map virtual page")?
            .flush();
    }
    Ok(())
}

/// Maps `pages` 4 KiB MMIO physical pages starting at `phys_base` into the kernel virtual
/// address space at `va_base` (page-aligned, unused range) with the given flags (typically
/// PRESENT | WRITABLE | NO_EXECUTE | NO_CACHE | WRITE_THROUGH). Intermediate page tables are
/// allocated from the global frame allocator. Returns `true` if the whole range is mapped.
pub fn map_mmio_region(va_base: u64, phys_base: u64, pages: usize, flags: PageTableFlags) -> bool {
    if pages == 0
        || (va_base & (PAGE_SIZE - 1)) != 0
        || (phys_base & (PAGE_SIZE - 1)) != 0
    {
        return false;
    }
    interrupts::without_interrupts(|| {
        let mut mapper_guard = match PAGE_MANAGER.try_lock() {
            Some(g) => g,
            None => return false,
        };
        let mapper = match mapper_guard.as_mut() {
            Some(m) => m,
            None => return false,
        };
        let mut alloc_guard = match FRAME_ALLOCATOR.try_lock() {
            Some(g) => g,
            None => return false,
        };
        let frame_allocator = match alloc_guard.as_mut() {
            Some(a) => a,
            None => return false,
        };
        for i in 0..pages {
            let Some(va) = va_base.checked_add((i as u64) * PAGE_SIZE) else {
                return false;
            };
            let Some(pa) = phys_base.checked_add((i as u64) * PAGE_SIZE) else {
                return false;
            };
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(va));
            let frame = PhysFrame::containing_address(PhysAddr::new(pa));
            // Skip pages that are already mapped (idempotent re-configuration).
            if mapper.translate_addr(VirtAddr::new(va)).is_some() {
                continue;
            }
            match unsafe { mapper.map_to(page, frame, flags, frame_allocator) } {
                Ok(flush) => flush.flush(),
                Err(_) => return false,
            }
        }
        true
    })
}

/// Allocates `pages` (1..=8) zeroed frames and maps them contiguously into the kernel at
/// `va_base` for DMA-coherent device buffers. Returns the virtual base; each page's physical
/// address can be obtained via [`translate_addr`].
pub fn alloc_dma_region(va_base: u64, pages: usize) -> Option<u64> {
    if pages == 0 || pages > 8 || (va_base & (PAGE_SIZE - 1)) != 0 {
        return None;
    }
    interrupts::without_interrupts(|| {
        let mut mapper_guard = PAGE_MANAGER.try_lock()?;
        let mapper = mapper_guard.as_mut()?;
        let mut alloc_guard = FRAME_ALLOCATOR.try_lock()?;
        let frame_allocator = alloc_guard.as_mut()?;
        let flags =
            PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        for i in 0..pages {
            let va = va_base.checked_add((i as u64) * PAGE_SIZE)?;
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(va));
            if mapper.translate_addr(VirtAddr::new(va)).is_some() {
                continue;
            }
            let frame = frame_allocator.allocate_frame()?;
            unsafe { zero_frame(frame, phys_mem_offset()) };
            match unsafe { mapper.map_to(page, frame, flags, frame_allocator) } {
                Ok(flush) => flush.flush(),
                Err(_) => return None,
            }
        }
        Some(va_base)
    })
}

/// Dynamically grows the kernel heap by up to `allocator::HEAP_GROW_CHUNK` bytes (capped at
/// `allocator::HEAP_MAX_SIZE`) by mapping fresh RW+NX zeroed pages right after the current
/// heap end and adding them to the allocator free list. Returns `true` if the heap grew.
///
/// Called from the allocator slow path on allocation failure (OOM handler). Partially mapped
/// chunks are rolled back so a failed expansion never leaks frames.
pub fn grow_kernel_heap() -> bool {
    let phys_offset = phys_mem_offset();
    if phys_offset.as_u64() == 0 {
        return false;
    }
    let mapped = interrupts::without_interrupts(|| -> Option<(usize, usize)> {
        let current_end = HEAP_MAPPED_END.load(Ordering::Acquire);
        if current_end == 0 {
            return None;
        }
        let limit = (allocator::HEAP_START + allocator::HEAP_MAX_SIZE) as u64;
        if current_end >= limit {
            return None;
        }
        let chunk = allocator::HEAP_GROW_CHUNK.min((limit - current_end) as usize)
            & !(PAGE_SIZE as usize - 1);
        if chunk == 0 {
            return None;
        }
        let mut mapper_guard = PAGE_MANAGER.try_lock()?;
        let mapper = mapper_guard.as_mut()?;
        let mut alloc_guard = FRAME_ALLOCATOR.try_lock()?;
        let frame_allocator = alloc_guard.as_mut()?;

        let flags = PageTableFlags::PRESENT | PageTableFlags::WRITABLE | PageTableFlags::NO_EXECUTE;
        let chunk_end = current_end + chunk as u64;
        let mut addr = current_end;
        let mut mapped_pages = 0usize;
        while addr < chunk_end {
            let Some(frame) = frame_allocator.allocate_frame() else {
                break;
            };
            unsafe { zero_frame(frame, phys_offset) };
            let page = Page::<Size4KiB>::containing_address(VirtAddr::new(addr));
            if map_protected_page(page, frame, flags, mapper, frame_allocator).is_ok() {
                mapped_pages += 1;
                addr += PAGE_SIZE;
            } else {
                frame_allocator.deallocate_frame(frame);
                break;
            }
        }
        if mapped_pages == 0 {
            return None;
        }
        // Roll back a short chunk (frame exhaustion mid-way) so the heap stays contiguous.
        if addr < chunk_end {
            let mut unmap_addr = addr;
            while unmap_addr > current_end {
                unmap_addr -= PAGE_SIZE;
                let page = Page::<Size4KiB>::containing_address(VirtAddr::new(unmap_addr));
                if let Ok((frame, flush)) = mapper.unmap(page) {
                    flush.flush();
                    frame_allocator.deallocate_frame(frame);
                    mapped_pages -= 1;
                }
            }
            if mapped_pages == 0 {
                return None;
            }
            // Re-map only the successful prefix? Simpler: if any rollback happened, treat the
            // whole expansion as failed (all pages were unmapped above).
            return None;
        }
        let added = mapped_pages * PAGE_SIZE as usize;
        HEAP_MAPPED_END.store(current_end + added as u64, Ordering::Release);
        Some((current_end as usize, added))
    });

    match mapped {
        Some((start, added)) => {
            allocator::extend_region(start, added);
            true
        }
        None => false,
    }
}

/// Self-test for VMA-based `mmap`/`munmap`: overlap rejection, hint overflow/alignment,
/// ownership checks (cannot unmap non-mmap pages), partial unmap/split, remap after free,
/// interleaved allocations in two address spaces (isolation), `brk` grow/shrink, W^X,
/// and full frame reclamation on destroy.
pub fn self_test_user_memory() -> bool {
    let baseline = frame_stats().allocated_live;

    let (mut a, mut b) = match (create_user_address_space(), create_user_address_space()) {
        (Ok(a), Ok(b)) => (a, b),
        _ => return false,
    };
    let rw = PROT_READ | PROT_WRITE;
    let page = PAGE_SIZE as usize;

    // 1. Auto-addressed RW mapping inside the mmap arena.
    let Ok(a1) = a.mmap(0, page, rw) else {
        return false;
    };
    let a1_ok = (a1 & (PAGE_SIZE - 1)) == 0
        && a1 >= USER_MMAP_BASE
        && a1 + PAGE_SIZE <= USER_MMAP_LIMIT
        && a.translate_in_space(VirtAddr::new(a1)).is_some();

    // 2. Re-mapping an already-mapped hint must fail (no silent aliasing).
    let overlap_rejected = a.mmap(a1, page, rw).is_err();

    // 3. Second auto mapping must land at a different address.
    let Ok(a2) = a.mmap(0, page, rw) else {
        return false;
    };
    let distinct = a2 != a1 && a.translate_in_space(VirtAddr::new(a2)).is_some();

    // 4. Overflowing, unaligned, and out-of-arena hints must be rejected.
    let bad_hints_rejected = a.mmap(u64::MAX - 100, page, PROT_READ).is_err()
        && a.mmap(a1 + 0x800, page, PROT_READ).is_err()
        && a.mmap(USER_SPACE_START, page, PROT_READ).is_err();

    // 5. A page mapped directly (not through mmap) is not owned by mmap: munmap must reject it.
    let raw_page = USER_MMAP_BASE + 0x20_0000;
    let raw_flags = PageTableFlags::PRESENT
        | PageTableFlags::USER_ACCESSIBLE
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE;
    let raw_ok = map_user_page_in_space(&mut a, raw_page, raw_flags, None, 0).is_ok()
        && a.munmap(raw_page, page).is_err()
        && a.translate_in_space(VirtAddr::new(raw_page)).is_some();
    let _ = unmap_user_range_in_space(&mut a, raw_page, page);

    // 6. munmap outside the mmap arena (heap/stack) must be rejected.
    let outside_rejected = a.munmap(USER_HEAP_BASE, page).is_err()
        && a.munmap(USER_PROC_STACK_TOP_BASE - PAGE_SIZE, page).is_err();

    // 7. Partial munmap splits the region and releases exactly the requested page.
    let Ok(two) = a.mmap(0, 2 * page, rw) else {
        return false;
    };
    let partial_ok = a.munmap(two + PAGE_SIZE, page) == Ok(1)
        && a.translate_in_space(VirtAddr::new(two)).is_some()
        && a.translate_in_space(VirtAddr::new(two + PAGE_SIZE)).is_none();

    // 8. Unmapping a full region frees the hint for reuse.
    let remap_ok = a.munmap(a1, page) == Ok(1) && a.mmap(a1, page, rw) == Ok(a1);

    // 9. Isolation + interleaved allocation: B maps the same VA as A but gets its own frame.
    let Ok(b1) = b.mmap(a2, page, rw) else {
        return false;
    };
    let isolation_ok = b1 == a2
        && a.translate_in_space(VirtAddr::new(a2)).is_some()
        && b.translate_in_space(VirtAddr::new(a2)).is_some()
        && a.translate_in_space(VirtAddr::new(a2)) != b.translate_in_space(VirtAddr::new(a2))
        && a.mmap(0, page, rw).is_ok()
        && b.munmap(b1, page) == Ok(1)
        && a.translate_in_space(VirtAddr::new(a2)).is_some();

    // 10. brk grows and shrinks heap pages with exact accounting.
    let brk_ok = a.brk(USER_HEAP_BASE + 2 * PAGE_SIZE) == Ok(USER_HEAP_BASE + 2 * PAGE_SIZE)
        && a.translate_in_space(VirtAddr::new(USER_HEAP_BASE)).is_some()
        && a.translate_in_space(VirtAddr::new(USER_HEAP_BASE + PAGE_SIZE)).is_some()
        && a.brk(USER_HEAP_BASE) == Ok(USER_HEAP_BASE)
        && a.translate_in_space(VirtAddr::new(USER_HEAP_BASE)).is_none();

    // 11. W^X and unknown protection bits are rejected.
    let prot_rejected = a.mmap(0, page, PROT_WRITE | PROT_EXEC).is_err()
        && a.mmap(0, page, 0x80).is_err();

    let regions_ok = a.mmap_region_count() == 4;

    unsafe {
        let _ = destroy_user_address_space(a);
        let _ = destroy_user_address_space(b);
    }
    let reclaimed = frame_stats().allocated_live == baseline;

    a1_ok && overlap_rejected
        && distinct
        && bad_hints_rejected
        && raw_ok
        && outside_rejected
        && partial_ok
        && remap_ok
        && isolation_ok
        && brk_ok
        && prot_rejected
        && regions_ok
        && reclaimed
}
