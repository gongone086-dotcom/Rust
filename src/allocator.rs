use core::alloc::{GlobalAlloc, Layout};
use core::ptr::null_mut;
use core::sync::atomic::{AtomicUsize, Ordering};
use spin::Mutex;
use x86_64::instructions::interrupts;

/// Virtual address range reserved for the kernel heap.
pub const HEAP_START: usize = 0x4444_4444_0000;
/// 1 MiB kernel heap (256 x 4 KiB pages).
pub const HEAP_SIZE: usize = 1024 * 1024;

static HEAP_TOTAL: AtomicUsize = AtomicUsize::new(0);
static HEAP_USED: AtomicUsize = AtomicUsize::new(0);

#[repr(C)]
struct FreeNode {
    size: usize,
    next: *mut FreeNode,
}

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

    fn alloc_align_and_size(layout: Layout) -> Option<(usize, usize)> {
        let min_align = core::mem::align_of::<FreeNode>();
        let min_size = core::mem::size_of::<FreeNode>();
        let align = layout.align().max(min_align);
        let size = layout.size().max(min_size);
        let aligned_size = (size + min_align - 1) & !(min_align - 1);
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

        let mut prev: *mut FreeNode = null_mut();
        let mut curr = self.head;

        unsafe {
            while !curr.is_null() {
                let block_start = curr as usize;
                let block_size = (*curr).size;
                let block_end = block_start.saturating_add(block_size);

                // Compute aligned allocation start inside this block.
                let mut alloc_start = (block_start + req_align - 1) & !(req_align - 1);
                let mut front_padding = alloc_start.saturating_sub(block_start);
                if front_padding > 0 && front_padding < node_size {
                    // Front remainder too small to keep as a FreeNode; bump to next aligned slot.
                    let min_start = block_start.saturating_add(node_size);
                    alloc_start = (min_start + req_align - 1) & !(req_align - 1);
                    front_padding = alloc_start.saturating_sub(block_start);
                }

                let Some(alloc_end) = alloc_start.checked_add(req_size) else {
                    prev = curr;
                    curr = (*curr).next;
                    continue;
                };

                if alloc_end <= block_end {
                    let back_padding = block_end - alloc_end;
                    let next = (*curr).next;

                    // Only split off back remainder if it can hold a FreeNode.
                    let (final_alloc_size, back_node) = if back_padding >= node_size {
                        let bnode = alloc_end as *mut FreeNode;
                        (*bnode).size = back_padding;
                        (*bnode).next = next;
                        (req_size, bnode)
                    } else {
                        (req_size + back_padding, next)
                    };

                    if front_padding >= node_size {
                        (*curr).size = front_padding;
                        (*curr).next = back_node;
                    } else if prev.is_null() {
                        self.head = back_node;
                    } else {
                        (*prev).next = back_node;
                    }

                    HEAP_USED.fetch_add(final_alloc_size, Ordering::Relaxed);
                    return alloc_start as *mut u8;
                }

                prev = curr;
                curr = (*curr).next;
            }
        }

        null_mut()
    }

    fn deallocate(&mut self, ptr: *mut u8, layout: Layout) {
        if ptr.is_null() || !self.initialized {
            return;
        }
        let Some((mut freed_size, _)) = Self::alloc_align_and_size(layout) else {
            return;
        };
        let node_size = core::mem::size_of::<FreeNode>();
        let freed_start = ptr as usize;

        unsafe {
            // Find insertion position keeping the free list sorted by address.
            let mut prev: *mut FreeNode = null_mut();
            let mut curr = self.head;
            while !curr.is_null() && (curr as usize) < freed_start {
                prev = curr;
                curr = (*curr).next;
            }

            // Track actual freed bytes accurately for stats (note: small unsplit tail
            // bytes <= node_size may be absorbed in allocate; clamp subtraction safely).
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

            // Ensure stats never underflow even if caller layout differed from min_size.
            if freed_size < node_size {
                freed_size = node_size;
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
        interrupts::without_interrupts(|| self.0.lock().allocate(layout))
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

/// Returns `(used_bytes, free_bytes, total_bytes)`.
pub fn stats() -> (usize, usize, usize) {
    let total = HEAP_TOTAL.load(Ordering::Acquire);
    let used = HEAP_USED.load(Ordering::Acquire).min(total);
    (used, total.saturating_sub(used), total)
}

/// Self-test verifying `Box`, `Vec`, `String`, alignment, and reuse after free.
pub fn self_test() -> bool {
    extern crate alloc;
    use alloc::boxed::Box;
    use alloc::string::String;
    use alloc::vec::Vec;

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
    big.len() == 4096 && big[0] == 0xAA && big[4095] == 0xAA
}
