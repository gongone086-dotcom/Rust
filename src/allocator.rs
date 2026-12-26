use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;

/// Virtual address range reserved for the kernel heap.
pub const HEAP_START: usize = 0x4444_4444_0000;
/// 2 MiB initial kernel heap (512 x 4 KiB pages) to leave headroom for RamFS + IPC + process metadata.
pub const HEAP_SIZE: usize = 2 * 1024 * 1024;
/// Maximum size the kernel heap may grow to on demand (16 MiB virtual arena).
pub const HEAP_MAX_SIZE: usize = 16 * 1024 * 1024;
/// Growth granularity when the heap is expanded on allocation pressure (256 KiB = 64 pages).
pub const HEAP_GROW_CHUNK: usize = 256 * 1024;

static HEAP_TOTAL: AtomicUsize = AtomicUsize::new(0);
static HEAP_USED: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

/// Per-allocation header stored immediately before the returned payload.
///
/// `size` records the *exact* number of bytes owned by the allocation (header + payload +
/// any small tail that was absorbed because it could not hold a `FreeNode`). `deallocate`
/// reads this value so absorbed tail bytes are returned to the free list instead of leaking.
#[repr(C)]
struct AllocHeader {
    size: usize,
    magic: usize,
}

const ALLOC_MAGIC: usize = 0x5255_5354_4F53_414C; // "RUSTOSAL"

const _: () = assert!(core::mem::size_of::<AllocHeader>() == core::mem::size_of::<FreeNode>());

/// Coalescing address-ordered free-list allocator for `no_std` kernel `alloc`.
pub struct LinkedListAllocator {
    head: *mut FreeNode,
    initialized: bool,
}

unsafe impl Send for LinkedListAllocator {}

impl LinkedListAllocator {
    pub const fn empty() -> Self {
        Self {
            head: null_mut(),
            initialized: false,
        }
    }

    /// Initializes the free list over `[heap_start, heap_start + heap_size)`.
    ///
    /// # Safety
    /// Caller must ensure the region is mapped, writable, unaliased, and large
    /// enough to hold a `FreeNode`.
    pub unsafe fn init(&mut self, heap_start: usize, heap_size: usize) {
        let align = core::mem::align_of::<FreeNode>();
        let aligned_start = (heap_start + align - 1) & !(align - 1);
        let lost = aligned_start.saturating_sub(heap_start);
        if heap_size <= lost + core::mem::size_of::<FreeNode>() {
            return;
        }
        let usable = heap_size - lost;
        let node = aligned_start as *mut FreeNode;
        unsafe {
            (*node).size = usable;
            (*node).next = null_mut();
        }
        self.head = node;
        self.initialized = true;
        HEAP_TOTAL.store(usable, Ordering::Release);
        HEAP_USED.store(0, Ordering::Release);
    }

    /// Appends a newly mapped contiguous region `[region_start, region_start + region_size)`
    /// to the free list (coalescing with adjacent blocks) and updates the heap total.
    pub fn extend(&mut self, region_start: usize, region_size: usize) {
        let node_size = core::mem::size_of::<FreeNode>();
        if !self.initialized || region_size < node_size {
            return;
        }
        let align = core::mem::align_of::<FreeNode>();
        let aligned_start = (region_start + align - 1) & !(align - 1);
        let lost = aligned_start.saturating_sub(region_start);
        if region_size <= lost + node_size {
            return;
        }
        let usable = region_size - lost;
        let node = aligned_start as *mut FreeNode;
        unsafe {
            (*node).size = usable;
            (*node).next = null_mut();

            // Insert keeping the free list sorted by address and coalesce both neighbours.
            let mut prev: *mut FreeNode = null_mut();
            let mut curr = self.head;
            while !curr.is_null() && (curr as usize) < aligned_start {
                prev = curr;
                curr = (*curr).next;
            }
            if !curr.is_null() && aligned_start.saturating_add(usable) == curr as usize {
                (*node).size = usable.saturating_add((*curr).size);
                (*node).next = (*curr).next;
            } else {
                (*node).next = curr;
            }
            if !prev.is_null() {
                let prev_end = (prev as usize).saturating_add((*prev).size);
                if prev_end == aligned_start {
                    (*prev).size = (*prev).size.saturating_add((*node).size);
                    (*prev).next = (*node).next;
                } else {
                    (*prev).next = node;
                }
            } else {
                self.head = node;
            }
        }
        HEAP_TOTAL.fetch_add(usable, Ordering::Release);
    }

    fn alloc_align_and_size(layout: Layout) -> Option<(usize, usize)> {
        let min_align = core::mem::align_of::<FreeNode>();
        let min_size = core::mem::size_of::<FreeNode>();
        let align = layout.align().max(min_align);
        let size = layout.size().max(min_size);
        let aligned_size = size.checked_add(min_align - 1)? & !(min_align - 1);
        Some((aligned_size, align))
    }

    fn allocate(&mut self, layout: Layout) -> *mut u8 {
        if !self.initialized {
            return null_mut();
        }
        let Some((req_size, req_align)) = Self::alloc_align_and_size(layout) else {
            return null_mut();
        };
        let node_size = core::mem::size_of::<FreeNode>();
        let header_size = core::mem::size_of::<AllocHeader>();

        let mut prev: *mut FreeNode = null_mut();
        let mut curr = self.head;

        unsafe {
            while !curr.is_null() {
                let block_start = curr as usize;
                let block_size = (*curr).size;
                let block_end = block_start.saturating_add(block_size);

                // Layout inside the block:
                //   [front free node][header][payload ...][back free node]
                // The header sits immediately before the aligned payload. The front remainder
                // (block_start .. header_start) can stay as a free node only if it is at least
                // `node_size`; otherwise the payload is bumped to the next aligned slot so the
                // front remainder is either zero (absorbed) or large enough for a FreeNode.
                let Some(header_min) = block_start.checked_add(header_size) else {
                    prev = curr;
                    curr = (*curr).next;
                    continue;
                };
                let Some(align_bump) = header_min.checked_add(req_align - 1) else {
                    prev = curr;
                    curr = (*curr).next;
                    continue;
                };
                let mut payload = align_bump & !(req_align - 1);
                let mut front_rem = payload - header_size - block_start;
                if front_rem > 0 && front_rem < node_size {
                    let Some(min_payload) = block_start
                        .checked_add(header_size)
                        .and_then(|v| v.checked_add(node_size))
                    else {
                        prev = curr;
                        curr = (*curr).next;
                        continue;
                    };
                    let Some(bump) = min_payload.checked_add(req_align - 1) else {
                        prev = curr;
                        curr = (*curr).next;
                        continue;
                    };
                    payload = bump & !(req_align - 1);
                    front_rem = payload - header_size - block_start;
                }

                let Some(payload_end) = payload.checked_add(req_size) else {
                    prev = curr;
                    curr = (*curr).next;
                    continue;
                };

                if payload_end <= block_end {
                    let back_padding = block_end - payload_end;
                    let next = (*curr).next;
                    let header_start = payload - header_size;

                    // Split off the back remainder only if it can hold a FreeNode; otherwise the
                    // tiny tail is absorbed into this allocation and recorded in its header so
                    // `deallocate` can return it later.
                    let (owned_size, back_node) = if back_padding >= node_size {
                        let bnode = payload_end as *mut FreeNode;
                        (*bnode).size = back_padding;
                        (*bnode).next = next;
                        (header_size + req_size, bnode)
                    } else {
                        (block_end - header_start, next)
                    };

                    let header_ptr = header_start as *mut AllocHeader;
                    (*header_ptr).size = owned_size;
                    (*header_ptr).magic = ALLOC_MAGIC;

                    if front_rem >= node_size {
                        (*curr).size = front_rem;
                        (*curr).next = back_node;
                    } else if prev.is_null() {
                        self.head = back_node;
                    } else {
                        (*prev).next = back_node;
                    }

                    HEAP_USED.fetch_add(owned_size, Ordering::Relaxed);
                    return payload as *mut u8;
                }

                prev = curr;
                curr = (*curr).next;
            }
        }

        null_mut()
    }

    fn deallocate(&mut self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() || !self.initialized {
            return;
        }
        let header_size = core::mem::size_of::<AllocHeader>();
        let node_size = core::mem::size_of::<FreeNode>();
        let payload = ptr as usize;
        if payload < HEAP_START + header_size {
            return;
        }
        let freed_start = payload - header_size;

        unsafe {
            let header_ptr = freed_start as *mut AllocHeader;
            if (*header_ptr).magic != ALLOC_MAGIC {
                // Double free or foreign pointer: fail closed without corrupting the free list.
                return;
            }
            let freed_size = (*header_ptr).size;
            (*header_ptr).magic = 0;
            if freed_size < node_size || freed_start.saturating_add(freed_size) > HEAP_START + HEAP_TOTAL.load(Ordering::Relaxed) {
                return;
            }

            // Find insertion position keeping the free list sorted by address.
            let mut prev: *mut FreeNode = null_mut();
            let mut curr = self.head;
            while !curr.is_null() && (curr as usize) < freed_start {
                prev = curr;
                curr = (*curr).next;
            }

            let new_node = freed_start as *mut FreeNode;
            (*new_node).size = freed_size;
            (*new_node).next = curr;

            // Coalesce with next block if adjacent.
            if !curr.is_null() && freed_start.saturating_add((*new_node).size) == curr as usize {
                (*new_node).size = (*new_node).size.saturating_add((*curr).size);
                (*new_node).next = (*curr).next;
            }

            // Coalesce with previous block if adjacent.
            if !prev.is_null() {
                let prev_end = (prev as usize).saturating_add((*prev).size);
                if prev_end == freed_start {
                    (*prev).size = (*prev).size.saturating_add((*new_node).size);
                    (*prev).next = (*new_node).next;
                } else {
                    (*prev).next = new_node;
                }
            } else {
                self.head = new_node;
            }

            let prev_used = HEAP_USED.load(Ordering::Relaxed);
            HEAP_USED.store(prev_used.saturating_sub(freed_size), Ordering::Relaxed);
        }
    }
}

pub struct LockedHeap(Mutex<LinkedListAllocator>);

impl LockedHeap {
    pub const fn empty() -> Self {
        Self(Mutex::new(LinkedListAllocator::empty()))
    }

    pub unsafe fn init(&self, heap_start: usize, heap_size: usize) {
        interrupts::without_interrupts(|| unsafe {
            self.0.lock().init(heap_start, heap_size);
        });
    }
}

unsafe impl GlobalAlloc for LockedHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        interrupts::without_interrupts(|| loop {
            // Fast path: allocate from the current free list (lock released immediately).
            let ptr = self.0.lock().allocate(layout);
            if !ptr.is_null() {
                return ptr;
            }
            // Slow path: OOM handler expands the heap on demand (up to HEAP_MAX_SIZE) by
            // mapping another chunk of RW+NX pages, then retries the allocation.
            if !crate::memory::grow_kernel_heap() {
                return null_mut();
            }
        })
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        interrupts::without_interrupts(|| self.0.lock().deallocate(ptr, layout))
    }
}

#[global_allocator]
static ALLOCATOR: LockedHeap = LockedHeap::empty();

/// Initializes the global kernel heap over already-mapped RW+NX pages.
pub unsafe fn init() {
    unsafe {
        ALLOCATOR.init(HEAP_START, HEAP_SIZE);
    }
}

/// Adds a freshly mapped region to the global heap free list (called by
/// `memory::grow_kernel_heap` after the pages are mapped).
pub fn extend_region(start: usize, size: usize) {
    interrupts::without_interrupts(|| {
        ALLOCATOR.0.lock().extend(start, size);
    });
}

/// Returns `(used_bytes, free_bytes, total_bytes)`.
pub fn stats() -> (usize, usize, usize) {
    let total = HEAP_TOTAL.load(Ordering::Acquire);
    let used = HEAP_USED.load(Ordering::Acquire).min(total);
    (used, total.saturating_sub(used), total)
}

/// Self-test verifying `Box`, `Vec`, `String`, alignment, reuse after free, and exact
/// accounting across many allocation sizes (including tail-absorbing splits).
pub fn self_test() -> bool {
    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec::Vec;

    let baseline = stats().0;

    let b = Box::new(0x1234_5678_9ABC_DEF0u64);
    if *b != 0x1234_5678_9ABC_DEF0 {
        return false;
    }
    let mut v = Vec::new();
    for i in 0..64u32 {
        v.push(i.wrapping_mul(3));
    }
    if v.len() != 64 || v[63] != 63 * 3 {
        return false;
    }
    let mut s = String::from("RustOS");
    s.push_str("-alloc-ok");
    if s != "RustOS-alloc-ok" {
        return false;
    }
    drop(s);
    drop(v);
    drop(b);

    // Ensure coalescing works by allocating a larger contiguous block afterwards.
    let big: Vec<u8> = alloc::vec![0xAA; 4096];
    let big_ok = big.len() == 4096 && big[0] == 0xAA && big[4095] == 0xAA;
    drop(big);
    if !big_ok {
        return false;
    }

    // Stress mixed sizes and alignments, then verify the heap accounting returns exactly
    // to the baseline (any absorbed tail byte would leak and make `used` drift upward).
    let mut ok = true;
    for size in 1..=192usize {
        let mut block: Vec<u8> = Vec::with_capacity(size);
        block.resize(size, (size & 0xFF) as u8);
        if block.len() != size || block[0] != (size & 0xFF) as u8 {
            ok = false;
        }
        drop(block);
    }
    #[repr(align(64))]
    struct Aligned64([u8; 64]);
    let aligned = Box::new(Aligned64([0x5A; 64]));
    let aligned_ok =
        (aligned.0.as_ptr() as usize) % 64 == 0 && aligned.0[0] == 0x5A && aligned.0[63] == 0x5A;
    drop(aligned);
    ok && aligned_ok && stats().0 == baseline
}

/// Self-test for dynamic kernel heap expansion: requests a block larger than the initial
/// heap, verifies the heap grew by whole chunks, the block is fully usable, and all bytes
/// are accounted back after free.
pub fn self_test_heap_growth() -> bool {
    extern crate alloc;
    let (used_before, _, total_before) = stats();
    let request = HEAP_SIZE + 4096;
    let big: alloc::vec::Vec<u8> = alloc::vec![0x5A; request];
    let data_ok = big.len() == request && big[0] == 0x5A && big[request - 1] == 0x5A;
    let (_, _, total_after_alloc) = stats();
    drop(big);
    let (used_after, _, total_after) = stats();
    data_ok
        && total_after_alloc > total_before
        && total_after == total_after_alloc
        && total_after <= HEAP_MAX_SIZE
        && total_after % HEAP_GROW_CHUNK == 0
        && used_after == used_before
}
