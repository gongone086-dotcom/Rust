use crate::context::{self, CpuContext};
use crate::memory::{self, UserAddressSpace, PAGE_SIZE};
use crate::{cpu_security, elf, gdt, syscall_msr};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

/// Maximum concurrent processes in the scheduler table.
pub const MAX_PROCESSES: usize = 16;

/// Timer ticks per round-robin preemptive quantum.
pub const TIME_SLICE_TICKS: u64 = 5;

/// Per-process syscall capability bitmask (allowlist similar to seccomp/pledge).
pub const CAP_WRITE: u64 = 1 << 1;
pub const CAP_GETPID: u64 = 1 << 2;
pub const CAP_YIELD: u64 = 1 << 3;
pub const CAP_EXIT: u64 = 1 << 4;
pub const CAP_READ: u64 = 1 << 5;
pub const CAP_BRK: u64 = 1 << 6;
pub const CAP_MMAP: u64 = 1 << 7;
pub const CAP_IPC_SEND: u64 = 1 << 8;
pub const CAP_IPC_RECV: u64 = 1 << 9;
pub const CAP_IPC_CREATE: u64 = 1 << 10;
pub const CAP_MUNMAP: u64 = 1 << 11;

pub const CAPS_ALL: u64 = u64::MAX;
pub const CAPS_STANDARD_USER: u64 = CAP_WRITE
    | CAP_GETPID
    | CAP_YIELD
    | CAP_EXIT
    | CAP_READ
    | CAP_BRK
    | CAP_MMAP
    | CAP_IPC_SEND
    | CAP_IPC_RECV
    | CAP_IPC_CREATE
    | CAP_MUNMAP;
/// Restricted sandbox profile (deliberately denies mmap/brk/ipc/read).
pub const CAPS_SANDBOX_USER: u64 = CAP_WRITE | CAP_GETPID | CAP_EXIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId(pub u32);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
pub enum ProcessState {
    Ready,
    Running,
    Blocked,
    Terminated,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProcessPrivilege {
    KernelRing0,
    UserRing3,
}

#[derive(Debug, Clone, Copy)]
pub struct ProcessSnapshot {
    pub pid: ProcessId,
    pub name: &'static str,
    pub state: ProcessState,
    pub privilege: ProcessPrivilege,
    pub cpu_ticks: u64,
    pub caps: u64,
    pub cr3_phys: u64,
    pub exit_code: i64,
    pub owned_frames: usize,
}

pub struct ProcessControlBlock {
    pub pid: ProcessId,
    pub name: &'static str,
    pub state: ProcessState,
    pub privilege: ProcessPrivilege,
    pub cpu_ticks: u64,
    pub kernel_stack_top: u64,
    pub cr3_phys: u64,
    pub caps: u64,
    pub exit_code: i64,
    pub context: CpuContext,
    pub address_space: Option<UserAddressSpace>,
}

pub struct Scheduler {
    processes: [Option<ProcessControlBlock>; MAX_PROCESSES],
    next_pid: u32,
    current_index: Option<usize>,
    ticks_in_slice: u64,
    need_reschedule: bool,
    total_reaped_frames: usize,
    total_reaped_procs: usize,
}

impl Scheduler {
    pub const fn new() -> Self {
        const NONE: Option<ProcessControlBlock> = None;
        Self {
            processes: [NONE; MAX_PROCESSES],
            next_pid: 0,
            current_index: None,
            ticks_in_slice: 0,
            need_reschedule: false,
            total_reaped_frames: 0,
            total_reaped_procs: 0,
        }
    }

    fn find_free_slot(&self) -> Option<usize> {
        self.processes.iter().position(|e| e.is_none())
    }

    pub fn spawn_kernel(
        &mut self,
        name: &'static str,
        entry_point: Option<fn() -> !>,
    ) -> Result<ProcessId, &'static str> {
        let slot = self.find_free_slot().ok_or("process table full")?;
        let pid = ProcessId(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1);

        // PID 0 is the bootstrap context running on the bootloader stack.
        // All spawned worker tasks receive a dedicated guard-paged kernel stack.
        let stack_top = if entry_point.is_some() {
            memory::map_kernel_stack(slot)?
        } else {
            // Keep TSS default stack for bootstrap fallback before first switch.
            0
        };

        let mut ctx = CpuContext::empty();
        if let Some(entry_fn) = entry_point {
            unsafe {
                let mut sp = stack_top as usize;
                sp -= core::mem::size_of::<u64>();
                *(sp as *mut u64) = 0; // sentinel return addr (rsp % 16 == 8 on entry)
                sp -= core::mem::size_of::<u64>();
                *(sp as *mut u64) = entry_fn as usize as u64;
                ctx.rsp = sp as u64;
            }
        }

        let initial_state = if self.current_index.is_none() {
            self.current_index = Some(slot);
            ProcessState::Running
        } else {
            ProcessState::Ready
        };

        let k_cr3 = memory::kernel_cr3_phys().as_u64();

        self.processes[slot] = Some(ProcessControlBlock {
            pid,
            name,
            state: initial_state,
            privilege: ProcessPrivilege::KernelRing0,
            cpu_ticks: 0,
            kernel_stack_top: stack_top,
            cr3_phys: k_cr3,
            caps: CAPS_ALL,
            exit_code: 0,
            context: ctx,
            address_space: None,
        });

        Ok(pid)
    }

    pub fn spawn_user_elf(
        &mut self,
        name: &'static str,
        elf_bytes: &[u8],
        caps: u64,
        use_aslr: bool,
    ) -> Result<(ProcessId, u64, u64), &'static str> {
        let slot = self.find_free_slot().ok_or("process table full")?;
        let pid = ProcessId(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1);

        // 1. Allocate a fresh guard-paged kernel stack for this Ring 3 process.
        let kstack_top = memory::map_kernel_stack(slot)?;

        // 2. Create an isolated CR3 address space copying kernel maps only.
        let mut space = memory::create_user_address_space()?;

        // 3. Load ELF64 PT_LOAD segments with strict W^X enforcement.
        let loaded = match elf::load_elf64(elf_bytes, &mut space) {
            Ok(info) => info,
            Err(e) => {
                unsafe {
                    let _ = memory::destroy_user_address_space(space);
                }
                return Err(e);
            }
        };

        // 4. Map private user stack with optional ASLR slide (0..16 pages down) and unmapped guard page below.
        let stack_slide = if use_aslr {
            cpu_security::aslr_page_slide(16)
        } else {
            0
        };
        let stack_top_addr = memory::USER_PROC_STACK_TOP_BASE - stack_slide;
        let user_rsp = match memory::map_user_stack_in_space(&mut space, stack_top_addr) {
            Ok(rsp) => rsp,
            Err(e) => {
                unsafe {
                    let _ = memory::destroy_user_address_space(space);
                }
                return Err(e);
            }
        };

        // 5. Build initial iretq frame on the process's kernel stack for `user_mode_trampoline`.
        let sel = gdt::selectors();
        let user_cs = sel.user_code_selector.0 as u64;
        let user_ss = sel.user_data_selector.0 as u64;
        let user_rflags: u64 = 0x202; // IF=1, reserved bit 1=1

        let mut ctx = CpuContext::empty();
        unsafe {
            let mut sp = kstack_top as usize;
            // Push 5-qword iretq frame: [ss, rsp, rflags, cs, rip]
            for val in [user_ss, user_rsp, user_rflags, user_cs, loaded.entry_point] {
                sp -= core::mem::size_of::<u64>();
                *(sp as *mut u64) = val;
            }
            // Push trampoline entry address popped by switch_context's `ret`.
            sp -= core::mem::size_of::<u64>();
            *(sp as *mut u64) = context::user_mode_trampoline as *const () as usize as u64;
            ctx.rsp = sp as u64;
        }

        let cr3_phys = space.pml4_phys.as_u64();

        self.processes[slot] = Some(ProcessControlBlock {
            pid,
            name,
            state: ProcessState::Ready,
            privilege: ProcessPrivilege::UserRing3,
            cpu_ticks: 0,
            kernel_stack_top: kstack_top,
            cr3_phys,
            caps,
            exit_code: 0,
            context: ctx,
            address_space: Some(space),
        });

        Ok((pid, loaded.entry_point, user_rsp))
    }

    pub fn terminate(&mut self, pid: ProcessId, exit_code: i64) -> Result<(), &'static str> {
        if pid.0 == 0 {
            return Err("cannot terminate bootstrap context (PID 0)");
        }
        for entry in self.processes.iter_mut() {
            if let Some(pcb) = entry {
                if pcb.pid == pid && pcb.state != ProcessState::Terminated {
                    pcb.state = ProcessState::Terminated;
                    pcb.exit_code = exit_code;
                    self.need_reschedule = true;
                    return Ok(());
                }
            }
        }
        Err("process not found")
    }

    pub fn current_pid(&self) -> Option<ProcessId> {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.pid)
    }

    pub fn current_has_cap(&self, syscall_num: u64) -> bool {
        if syscall_num >= 64 {
            return false;
        }
        let Some(idx) = self.current_index else {
            return true;
        };
        let Some(pcb) = self.processes[idx].as_ref() else {
            return false;
        };
        if pcb.caps == CAPS_ALL {
            return true;
        }
        (pcb.caps & (1u64 << syscall_num)) != 0
    }

    /// Reaps terminated processes (never the currently running slot or active `CR3`),
    /// returning all owned user frames and page tables to the global `FRAME_ALLOCATOR`.
    pub fn reap_terminated(&mut self) -> (usize, usize) {
        let active_cr3 = memory::current_cr3_phys().as_u64();
        let mut reaped_procs = 0usize;
        let mut reaped_frames = 0usize;

        for idx in 0..MAX_PROCESSES {
            if Some(idx) == self.current_index {
                continue;
            }
            let can_reap = matches!(
                self.processes[idx].as_ref(),
                Some(p) if p.state == ProcessState::Terminated && p.cr3_phys != active_cr3
            );
            if can_reap {
                if let Some(mut pcb) = self.processes[idx].take() {
                    if let Some(space) = pcb.address_space.take() {
                        let freed = unsafe { memory::destroy_user_address_space(space) };
                        reaped_frames += freed;
                    }
                    reaped_procs += 1;
                }
            }
        }

        self.total_reaped_procs += reaped_procs;
        self.total_reaped_frames += reaped_frames;
        (reaped_procs, reaped_frames)
    }

    pub fn on_timer_tick(&mut self) -> bool {
        if let Some(idx) = self.current_index {
            if let Some(pcb) = self.processes[idx].as_mut() {
                pcb.cpu_ticks = pcb.cpu_ticks.saturating_add(1);
            }
        }
        self.ticks_in_slice = self.ticks_in_slice.saturating_add(1);
        if self.ticks_in_slice >= TIME_SLICE_TICKS {
            self.ticks_in_slice = 0;
            self.need_reschedule = true;
            return true;
        }
        false
    }

    pub fn take_need_reschedule(&mut self) -> bool {
        let flag = self.need_reschedule;
        self.need_reschedule = false;
        flag
    }

    fn prepare_switch(&mut self) -> Option<(*mut CpuContext, *const CpuContext, u64, u64)> {
        let curr_idx = self.current_index?;
        let start = (curr_idx + 1) % MAX_PROCESSES;

        let mut next_idx = None;
        for offset in 0..MAX_PROCESSES {
            let idx = (start + offset) % MAX_PROCESSES;
            if idx == curr_idx {
                continue;
            }
            if let Some(pcb) = self.processes[idx].as_ref() {
                if pcb.state == ProcessState::Ready && pcb.context.rsp != 0 {
                    next_idx = Some(idx);
                    break;
                }
            }
        }

        // PID 0 is the saved bootstrap fallback context so exiting/faulting workers
        // always return cleanly to kernel_main / shell.
        let next_idx = next_idx.or_else(|| {
            self.processes.iter().position(|entry| {
                matches!(entry, Some(p)
                    if p.pid.0 == 0
                    && p.state == ProcessState::Ready
                    && p.context.rsp != 0)
            })
        })?;

        if let Some(curr) = self.processes[curr_idx].as_mut() {
            if curr.state == ProcessState::Running {
                curr.state = ProcessState::Ready;
            }
        }
        if let Some(next) = self.processes[next_idx].as_mut() {
            next.state = ProcessState::Running;
        }
        self.current_index = Some(next_idx);
        self.need_reschedule = false;

        let next_pcb = self.processes[next_idx].as_ref()?;
        let next_kstack = next_pcb.kernel_stack_top;
        let next_cr3 = next_pcb.cr3_phys;
        let old_ctx = &mut self.processes[curr_idx].as_mut()?.context as *mut CpuContext;
        let new_ctx = &self.processes[next_idx].as_ref()?.context as *const CpuContext;
        Some((old_ctx, new_ctx, next_kstack, next_cr3))
    }

    pub fn stats(&self) -> (usize, usize, Option<ProcessId>) {
        let mut active = 0usize;
        let mut ready = 0usize;
        for pcb in self.processes.iter().flatten() {
            if pcb.state != ProcessState::Terminated {
                active += 1;
                if pcb.state == ProcessState::Ready {
                    ready += 1;
                }
            }
        }
        (active, ready, self.current_pid())
    }

    pub fn reap_stats(&self) -> (usize, usize) {
        (self.total_reaped_procs, self.total_reaped_frames)
    }

    pub fn snapshots(&self, out: &mut [Option<ProcessSnapshot>; MAX_PROCESSES]) -> usize {
        let mut n = 0usize;
        for slot in out.iter_mut() {
            *slot = None;
        }
        for pcb in self.processes.iter().flatten() {
            if n < MAX_PROCESSES {
                out[n] = Some(ProcessSnapshot {
                    pid: pcb.pid,
                    name: pcb.name,
                    state: pcb.state,
                    privilege: pcb.privilege,
                    cpu_ticks: pcb.cpu_ticks,
                    caps: pcb.caps,
                    cr3_phys: pcb.cr3_phys,
                    exit_code: pcb.exit_code,
                    owned_frames: pcb
                        .address_space
                        .as_ref()
                        .map(|s| s.owned_frame_count())
                        .unwrap_or(0),
                });
                n += 1;
            }
        }
        n
    }

    pub fn current_brk(&mut self, requested_end: u64) -> Result<u64, &'static str> {
        let idx = self.current_index.ok_or("no current process")?;
        let pcb = self.processes[idx].as_mut().ok_or("missing PCB")?;
        let space = pcb.address_space.as_mut().ok_or("not a user process")?;

        if requested_end == 0 {
            return Ok(space.heap_break);
        }
        if requested_end < memory::USER_HEAP_BASE || requested_end > memory::USER_HEAP_LIMIT {
            return Err("brk outside user heap bounds");
        }
        let target_aligned = (requested_end + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);
        let current_aligned = (space.heap_break + PAGE_SIZE - 1) & !(PAGE_SIZE - 1);

        if target_aligned > current_aligned {
            let flags = PageTableFlags::PRESENT
                | PageTableFlags::WRITABLE
                | PageTableFlags::USER_ACCESSIBLE
                | PageTableFlags::NO_EXECUTE;
            let mut addr = current_aligned;
            while addr < target_aligned {
                memory::map_user_page_in_space(space, addr, flags, None, 0)?;
                addr += PAGE_SIZE;
            }
        } else if target_aligned < current_aligned {
            let len = (current_aligned - target_aligned) as usize;
            let _ = memory::unmap_user_range_in_space(space, target_aligned, len);
        }
        space.heap_break = requested_end;
        Ok(space.heap_break)
    }

    pub fn current_mmap(&mut self, addr_hint: u64, len: usize, prot: u64) -> Result<u64, &'static str> {
        const PROT_WRITE: u64 = 0x2;
        const PROT_EXEC: u64 = 0x4;

        if len == 0 || len > 256 * 1024 {
            return Err("invalid mmap length");
        }
        // Mandatory W^X enforcement.
        if (prot & PROT_WRITE) != 0 && (prot & PROT_EXEC) != 0 {
            return Err("W^X violation: mmap forbids PROT_WRITE | PROT_EXEC");
        }

        let idx = self.current_index.ok_or("no current process")?;
        let pcb = self.processes[idx].as_mut().ok_or("missing PCB")?;
        let space = pcb.address_space.as_mut().ok_or("not a user process")?;

        let pages = (len as u64 + PAGE_SIZE - 1) / PAGE_SIZE;
        let map_bytes = pages * PAGE_SIZE;
        let start = if addr_hint >= memory::USER_MMAP_BASE
            && addr_hint + map_bytes <= memory::USER_MMAP_LIMIT
            && (addr_hint & 0xFFF) == 0
        {
            addr_hint
        } else {
            let base = space.mmap_cursor;
            if base + map_bytes > memory::USER_MMAP_LIMIT {
                return Err("user mmap arena exhausted");
            }
            space.mmap_cursor = base + map_bytes + PAGE_SIZE; // 1 guard page between mappings
            base
        };

        let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if (prot & PROT_WRITE) != 0 {
            flags |= PageTableFlags::WRITABLE;
        }
        if (prot & PROT_EXEC) == 0 {
            flags |= PageTableFlags::NO_EXECUTE;
        }

        for i in 0..pages {
            memory::map_user_page_in_space(space, start + i * PAGE_SIZE, flags, None, 0)?;
        }
        Ok(start)
    }

    pub fn current_munmap(&mut self, addr: u64, len: usize) -> Result<usize, &'static str> {
        let idx = self.current_index.ok_or("no current process")?;
        let pcb = self.processes[idx].as_mut().ok_or("missing PCB")?;
        let space = pcb.address_space.as_mut().ok_or("not a user process")?;
        memory::unmap_user_range_in_space(space, addr, len)
    }
}

pub static SCHEDULER: Mutex<Scheduler> = Mutex::new(Scheduler::new());

pub fn init() {
    interrupts::without_interrupts(|| {
        let mut sched = SCHEDULER.lock();
        let _ = sched.spawn_kernel("kernel_idle", None);
    });
}

pub fn spawn(name: &'static str, entry_point: Option<fn() -> !>) -> Result<ProcessId, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().spawn_kernel(name, entry_point))
}

pub fn spawn_user_elf(
    name: &'static str,
    elf_bytes: &[u8],
    caps: u64,
    use_aslr: bool,
) -> Result<(ProcessId, u64, u64), &'static str> {
    interrupts::without_interrupts(|| {
        SCHEDULER
            .lock()
            .spawn_user_elf(name, elf_bytes, caps, use_aslr)
    })
}

pub fn terminate(pid: ProcessId, exit_code: i64) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().terminate(pid, exit_code))
}

pub fn reap_terminated() -> (usize, usize) {
    interrupts::without_interrupts(|| SCHEDULER.lock().reap_terminated())
}

pub fn reap_stats() -> (usize, usize) {
    interrupts::without_interrupts(|| SCHEDULER.lock().reap_stats())
}

pub fn current_pid() -> Option<ProcessId> {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_pid())
}

pub fn current_has_cap(syscall_num: u64) -> bool {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_has_cap(syscall_num))
}

pub fn current_brk(requested_end: u64) -> Result<u64, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_brk(requested_end))
}

pub fn current_mmap(addr_hint: u64, len: usize, prot: u64) -> Result<u64, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_mmap(addr_hint, len, prot))
}

pub fn current_munmap(addr: u64, len: usize) -> Result<usize, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_munmap(addr, len))
}

pub fn reschedule_if_needed() {
    let should = interrupts::without_interrupts(|| SCHEDULER.lock().take_need_reschedule());
    if should {
        yield_now();
    }
}

#[inline]
fn apply_switch_hardware(next_kstack: u64, next_cr3: u64) {
    if next_kstack != 0 {
        gdt::set_ring0_stack(VirtAddr::new(next_kstack));
        syscall_msr::set_kernel_stack(next_kstack);
    }
    if next_cr3 != 0 {
        unsafe {
            memory::switch_address_space(x86_64::PhysAddr::new(next_cr3));
        }
    }
}

/// Protected cooperative context switch with `IF=0` spanning `prepare_switch`,
/// `TSS.RSP0` / `SYSCALL` stack update, `CR3` switch, and `switch_context`.
pub fn yield_now() {
    let was_enabled = interrupts::are_enabled();
    interrupts::disable();

    let switch_pair = {
        let mut sched = SCHEDULER.lock();
        sched.prepare_switch()
    };

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3);
        unsafe {
            context::switch_context(old_ctx, new_ctx);
        }
    }

    if was_enabled {
        interrupts::enable();
    }
}

/// Terminates the currently running non-bootstrap process and switches away immediately.
pub fn exit_current(exit_code: i64) -> ! {
    interrupts::disable();
    let switch_pair = {
        let mut sched = SCHEDULER.lock();
        if let Some(pid) = sched.current_pid() {
            if pid.0 != 0 {
                let _ = sched.terminate(pid, exit_code);
            }
        }
        sched.prepare_switch()
    };

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3);
        unsafe {
            context::switch_context(old_ctx, new_ctx);
        }
    }

    crate::hlt_loop()
}

/// Preemptive timer scheduler hook called from `timer_interrupt_handler` after EOI.
pub fn preempt_from_timer() {
    let switch_pair = if let Some(mut sched) = SCHEDULER.try_lock() {
        if sched.on_timer_tick() {
            sched.prepare_switch()
        } else {
            None
        }
    } else {
        None
    };

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3);
        unsafe {
            context::switch_context(old_ctx, new_ctx);
        }
    }
}

pub fn stats() -> (usize, usize, Option<ProcessId>) {
    interrupts::without_interrupts(|| SCHEDULER.lock().stats())
}

pub fn snapshots(out: &mut [Option<ProcessSnapshot>; MAX_PROCESSES]) -> usize {
    interrupts::without_interrupts(|| SCHEDULER.lock().snapshots(out))
}
