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
use x86_64::structures::paging::mapper::TranslateResult;
use x86_64::structures::paging::{
    FrameAllocator, Mapper, OffsetPageTable, Page, PageTable, PageTableFlags, PhysFrame, Size4KiB,
    Translate,
};
use x86_64::{PhysAddr, VirtAddr};

pub const PAGE_SIZE: u64 = 4096;

/// Kernel memory protection test pages.
pub const READ_ONLY_TEST_PAGE: u64 = 0x4444_0000_0000;
pub const NX_DATA_PAGE: u64 = 0x4444_0001_0000;

/// Kernel stack arena with unmapped guard pages between slots.
/// Each slot occupies 32 KiB: [guard 4KiB | mapped stack 16KiB | guard 12KiB].
pub const KERNEL_STACK_ARENA_BASE: u64 = 0x4444_8000_0000;
pub const KERNEL_STACK_SLOT_STRIDE: u64 = 0x8000;
pub const KERNEL_STACK_GUARD_SIZE: u64 = 0x1000;
pub const KERNEL_STACK_MAPPED_PAGES: usize = 4; // 16 KiB per process kernel stack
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
pub const USER_PROC_STACK_TOP_BASE: u64 = 0x0000_41FF_0000;
pub const USER_PROC_STACK_PAGES: usize = 4; // 16 KiB user stack per process

/// Central kernel page manager and global physical frame allocator.
static PAGE_MANAGER: Mutex<Option<OffsetPageTable<'static>>> = Mutex::new(None);
pub static FRAME_ALLOCATOR: Mutex<Option<BootInfoFrameAllocator>> = Mutex::new(None);
static PHYSICAL_MEMORY_OFFSET: AtomicU64 = AtomicU64::new(0);
static KERNEL_CR3_PHYS: AtomicU64 = AtomicU64::new(0);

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

/// Owned per-process isolated address space (`CR3` PML4 + private `PDPT[1]` + tracked frames).
#[derive(Debug)]
pub struct UserAddressSpace {
    pub pml4_phys: PhysAddr,
    pdpt_phys: PhysAddr,
    /// All physical frames allocated for user pages and private page tables (freed on drop/reap).
    owned_frames: Vec<PhysFrame<Size4KiB>>,
    /// Mapped user page virtual addresses (kept for unmap/MUNMAP tracking).
    mapped_user_pages: Vec<(VirtAddr, PhysFrame<Size4KiB>)>,
    pub heap_break: u64,
    pub mmap_cursor: u64,
}

impl UserAddressSpace {
    pub fn owned_frame_count(&self) -> usize {
        self.owned_frames.len()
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
/// Returns the 16-byte-aligned stack top address.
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

        for i in 0..KERNEL_STACK_MAPPED_PAGES {
            let page_addr = mapped_start + (i as u64) * PAGE_SIZE;
            let page = Page::containing_address(VirtAddr::new(page_addr));
            if matches!(mapper.translate(VirtAddr::new(page_addr)), TranslateResult::NotMapped) {
                let frame = frame_allocator
                    .allocate_frame()
                    .ok_or("out of frames for kernel stack")?;
                unsafe { zero_frame(frame, phys_offset) };
                map_protected_page(page, frame, flags, mapper, frame_allocator)?;
            }
        }
        Ok(stack_top & !0xFu64)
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
        unsafe {
            zero_frame(pml4_frame, phys_offset);
            zero_frame(pdpt_frame, phys_offset);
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

        let mut owned_frames = Vec::new();
        owned_frames.push(pml4_frame);
        owned_frames.push(pdpt_frame);

        Ok(UserAddressSpace {
            pml4_phys: pml4_frame.start_address(),
            pdpt_phys: pdpt_frame.start_address(),
            owned_frames,
            mapped_user_pages: Vec::new(),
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

    let phys_offset = phys_mem_offset();
    let page_virt = VirtAddr::new(virt_addr & !0xFFF);
    let page = Page::<Size4KiB>::containing_address(page_virt);

    interrupts::without_interrupts(|| {
        let mut alloc_guard = FRAME_ALLOCATOR.lock();
        let frame_allocator = alloc_guard
            .as_mut()
            .ok_or("frame allocator not initialized")?;

        let data_frame = frame_allocator
            .allocate_frame()
            .ok_or("out of physical frames for user page")?;
        unsafe { zero_frame(data_frame, phys_offset) };

        if let Some(bytes) = init_data {
            if init_offset + bytes.len() > PAGE_SIZE as usize {
                frame_allocator.deallocate_frame(data_frame);
                return Err("init_data exceeds page boundary");
            }
            let dst = (phys_offset + data_frame.start_address().as_u64()).as_mut_ptr::<u8>();
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(init_offset), bytes.len());
            }
        }

        let user_pml4 = unsafe {
            &mut *((phys_offset + space.pml4_phys.as_u64()).as_mut_ptr::<PageTable>())
        };
        let mut mapper = unsafe { OffsetPageTable::new(user_pml4, phys_offset) };

        // If already mapped (e.g. two ELF segments sharing a page boundary), merge data into existing frame.
        if let Some(existing_phys) = mapper.translate_addr(page_virt) {
            if let Some(bytes) = init_data {
                let dst = (phys_offset + existing_phys.as_u64()).as_mut_ptr::<u8>();
                unsafe {
                    core::ptr::copy_nonoverlapping(bytes.as_ptr(), dst.add(init_offset), bytes.len());
                }
            }
            frame_allocator.deallocate_frame(data_frame);
            return Ok(PhysFrame::containing_address(existing_phys));
        }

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

/// Maximum number of freed physical frames tracked directly in the O(1) free-list stack.
const FREE_LIST_CAPACITY: usize = 4096;

/// O(1) physical frame allocator with free-frame reclamation.
pub struct BootInfoFrameAllocator {
    memory_map: &'static MemoryMap,
    region_idx: usize,
    next_addr: u64,
    total_usable: usize,
    total_allocs: usize,
    total_frees: usize,
    free_stack: [u64; FREE_LIST_CAPACITY],
    free_top: usize,
}

impl BootInfoFrameAllocator {
    pub unsafe fn init(memory_map: &'static MemoryMap) -> Self {
        let mut total_usable = 0usize;
        for r in memory_map.iter() {
            if r.region_type == MemoryRegionType::Usable {
                let start = match r.range.start_addr().checked_add(PAGE_SIZE - 1) {
                    Some(v) => v & !(PAGE_SIZE - 1),
                    None => continue,
                };
                let end = r.range.end_addr() & !(PAGE_SIZE - 1);
                if start < end {
                    total_usable += ((end - start) / PAGE_SIZE) as usize;
                }
            }
        }
        BootInfoFrameAllocator {
            memory_map,
            region_idx: 0,
            next_addr: 0,
            total_usable,
            total_allocs: 0,
            total_frees: 0,
            free_stack: [0; FREE_LIST_CAPACITY],
            free_top: 0,
        }
    }

    fn bump_allocate(&mut self) -> Option<PhysFrame<Size4KiB>> {
        let regions = self.memory_map.iter();
        let slice_len = regions.len();
        while self.region_idx < slice_len {
            let r = self.memory_map.iter().nth(self.region_idx)?;
            if r.region_type != MemoryRegionType::Usable {
                self.region_idx += 1;
                self.next_addr = 0;
                continue;
            }
            let start = r.range.start_addr().checked_add(PAGE_SIZE - 1)? & !(PAGE_SIZE - 1);
            let end = r.range.end_addr() & !(PAGE_SIZE - 1);
            let cur = if self.next_addr < start {
                start
            } else {
                self.next_addr
            };
            if cur + PAGE_SIZE <= end {
                self.next_addr = cur + PAGE_SIZE;
                return Some(PhysFrame::containing_address(PhysAddr::new(cur)));
            }
            self.region_idx += 1;
            self.next_addr = 0;
        }
        None
    }

    pub fn deallocate_frame(&mut self, frame: PhysFrame<Size4KiB>) {
        let addr = frame.start_address().as_u64();
        if self.free_top < FREE_LIST_CAPACITY {
            self.free_stack[self.free_top] = addr;
            self.free_top += 1;
        }
        self.total_frees += 1;
    }

    pub fn stats(&self) -> FrameStats {
        FrameStats {
            total_usable: self.total_usable,
            allocated_live: self.total_allocs.saturating_sub(self.total_frees),
            total_allocs: self.total_allocs,
            total_frees: self.total_frees,
            reusable_free_list: self.free_top,
        }
    }
}

unsafe impl FrameAllocator<Size4KiB> for BootInfoFrameAllocator {
    fn allocate_frame(&mut self) -> Option<PhysFrame<Size4KiB>> {
        // Reuse freed frames first (LIFO for warm CPU cache).
        if self.free_top > 0 {
            self.free_top -= 1;
            let addr = self.free_stack[self.free_top];
            self.total_allocs += 1;
            return Some(PhysFrame::containing_address(PhysAddr::new(addr)));
        }
        let frame = self.bump_allocate()?;
        self.total_allocs += 1;
        Some(frame)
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
