use crate::context::{self, CpuContext};
use crate::memory::{self, UserAddressSpace};
use crate::{cpu_security, elf, gdt, syscall_msr};
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::VirtAddr;

/// Maximum concurrent processes in the scheduler table.
pub const MAX_PROCESSES: usize = 32;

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
pub const CAP_CLONE: u64 = 1 << 12;
pub const CAP_KILL: u64 = 1 << 13;
pub const CAP_FUTEX: u64 = 1 << 14;
pub const CAP_WAITPID: u64 = 1 << 15;
pub const CAP_SET_TLS: u64 = 1 << 16;
pub const CAP_SIGACTION: u64 = 1 << 17;
pub const CAP_SIGRETURN: u64 = 1 << 18;
pub const CAP_SIGPROCMASK: u64 = 1 << 19;
pub const CAP_UDP_SEND: u64 = 1 << 20;
pub const CAP_UDP_RECV: u64 = 1 << 21;
pub const CAP_DNS_RESOLVE: u64 = 1 << 22;
pub const CAP_NET_INFO: u64 = 1 << 23;
pub const CAP_FS_OPEN: u64 = 1 << 24;
pub const CAP_FS_READ: u64 = 1 << 25;
pub const CAP_FS_WRITE: u64 = 1 << 26;
pub const CAP_FS_CLOSE: u64 = 1 << 27;
pub const CAP_FS_SIZE: u64 = 1 << 28;
pub const CAP_TCP_CONNECT: u64 = 1 << 29;
pub const CAP_TCP_SEND: u64 = 1 << 30;
pub const CAP_TCP_RECV: u64 = 1 << 31;
pub const CAP_TCP_CLOSE: u64 = 1 << 32;
pub const CAP_GETUID: u64 = 1 << 33;
pub const CAP_SETUID: u64 = 1 << 34;
pub const CAP_GETGID: u64 = 1 << 35;
pub const CAP_SETGID: u64 = 1 << 36;
pub const CAP_FS_STAT: u64 = 1 << 37;
pub const CAP_FS_CHMOD: u64 = 1 << 38;
pub const CAP_FS_SYMLINK: u64 = 1 << 39;
pub const CAP_FS_READLINK: u64 = 1 << 40;
pub const CAP_LOGIN: u64 = 1 << 41;
pub const CAP_SPAWN: u64 = 1 << 42;
pub const CAP_DETACH: u64 = 1 << 43;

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
    | CAP_MUNMAP
    | CAP_CLONE
    | CAP_KILL
    | CAP_FUTEX
    | CAP_WAITPID
    | CAP_SET_TLS
    | CAP_SIGACTION
    | CAP_SIGRETURN
    | CAP_SIGPROCMASK
    | CAP_UDP_SEND
    | CAP_UDP_RECV
    | CAP_DNS_RESOLVE
    | CAP_NET_INFO
    | CAP_FS_OPEN
    | CAP_FS_READ
    | CAP_FS_WRITE
    | CAP_FS_CLOSE
    | CAP_FS_SIZE
    | CAP_TCP_CONNECT
    | CAP_TCP_SEND
    | CAP_TCP_RECV
    | CAP_TCP_CLOSE
    | CAP_GETUID
    | CAP_SETUID
    | CAP_GETGID
    | CAP_SETGID
    | CAP_FS_STAT
    | CAP_FS_CHMOD
    | CAP_FS_SYMLINK
    | CAP_FS_READLINK
    | CAP_LOGIN
    | CAP_SPAWN
    | CAP_DETACH;
/// Restricted sandbox profile (deliberately denies mmap/brk/ipc/read).
pub const CAPS_SANDBOX_USER: u64 = CAP_WRITE | CAP_GETPID | CAP_EXIT;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcessId(pub u32);

#[derive(Clone, Copy)]
struct FutexWaiter {
    addr: u64,
    pid: ProcessId,
}

static FUTEX_WAITERS: Mutex<[Option<FutexWaiter>; 16]> = Mutex::new([None; 16]);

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
    /// Restricted Ring 3 CR3 (KPTI-lite); 0 for kernel-only processes.
    pub user_cr3_phys: u64,
    pub caps: u64,
    pub exit_code: i64,
    pub context: CpuContext,
    pub address_space: Option<UserAddressSpace>,
    /// Slot index of the PCB that owns the shared `UserAddressSpace` (self for processes).
    pub owner_slot: usize,
    /// Pending signal bitmask (bit N = signal N, signals 1..=31).
    pub pending_signals: u64,
    /// Per-thread TLS base (IA32_FS_BASE), restored on every context switch.
    pub fs_base: u64,
    /// User-space signal handlers (index = signal 1..=31; 0 = SIG_DFL, 1 = SIG_IGN).
    pub sig_handlers: [u64; 32],
    /// Blocked-signal bitmask (bit N = signal N blocked).
    pub sig_mask: u64,
    /// Process credentials (v2.35.0): 0 = root, 1000+ = regular users.
    pub uid: u32,
    pub gid: u32,
    /// Detached thread/daemon (v2.40.0): cannot be joined and is reaped automatically.
    pub detached: bool,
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
            user_cr3_phys: 0,
            caps: CAPS_ALL,
            exit_code: 0,
            context: ctx,
            address_space: None,
            owner_slot: slot,
            pending_signals: 0,
            fs_base: 0,
            sig_handlers: [0u64; 32],
            sig_mask: 0,
            uid: 0,
            gid: 0,
            detached: false,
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
        self.spawn_user_elf_ex(name, elf_bytes, caps, use_aslr, 0, 0)
    }

    /// Spawns a Ring 3 ELF with explicit credentials (used by `SYS_SPAWN`, which makes the
    /// child inherit its parent's UID/GID).
    pub fn spawn_user_elf_ex(
        &mut self,
        name: &'static str,
        elf_bytes: &[u8],
        caps: u64,
        use_aslr: bool,
        uid: u32,
        gid: u32,
    ) -> Result<(ProcessId, u64, u64), &'static str> {
        let slot = self.find_free_slot().ok_or("process table full")?;
        let pid = ProcessId(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1);

        // 1. Allocate a fresh guard-paged kernel stack for this Ring 3 process.
        let kstack_top = memory::map_kernel_stack(slot)?;

        // From here on every failure path must release the kernel stack (and any address
        // space) so repeated failed spawns cannot exhaust kernel-stack frames.
        // 2. Create an isolated CR3 address space copying kernel maps only.
        let mut space = match memory::create_user_address_space() {
            Ok(space) => space,
            Err(e) => {
                let _ = memory::unmap_kernel_stack(slot);
                return Err(e);
            }
        };

        // 3. Load ELF64 PT_LOAD segments with strict W^X enforcement.
        let loaded = match elf::load_elf64(elf_bytes, &mut space) {
            Ok(info) => info,
            Err(e) => {
                unsafe {
                    let _ = memory::destroy_user_address_space(space);
                }
                let _ = memory::unmap_kernel_stack(slot);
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
                let _ = memory::unmap_kernel_stack(slot);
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
        let user_cr3_phys = space.user_pml4_phys.as_u64();

        self.processes[slot] = Some(ProcessControlBlock {
            pid,
            name,
            state: ProcessState::Ready,
            privilege: ProcessPrivilege::UserRing3,
            cpu_ticks: 0,
            kernel_stack_top: kstack_top,
            cr3_phys,
            user_cr3_phys,
            caps,
            exit_code: 0,
            context: ctx,
            address_space: Some(space),
            owner_slot: slot,
            pending_signals: 0,
            fs_base: 0,
            sig_handlers: [0u64; 32],
            sig_mask: 0,
            uid,
            gid,
            detached: false,
        });

        Ok((pid, loaded.entry_point, user_rsp))
    }

    /// Creates a new Ring 3 thread in the current process's address space (`SYS_CLONE`).
    /// The thread starts at `entry` with user stack pointer `stack_top` (16-byte aligned)
    /// and shares the owner's `CR3`, memory, capabilities and open IPC access.
    pub fn spawn_thread(&mut self, entry: u64, stack_top: u64) -> Result<ProcessId, &'static str> {
        let cur = self.current_index.ok_or("no current process")?;
        let (owner_slot, cr3_phys, caps, user_cr3_phys, uid, gid) = {
            let pcb = self.processes[cur].as_ref().ok_or("missing current PCB")?;
            let owner = if pcb.address_space.is_some() {
                cur
            } else {
                pcb.owner_slot
            };
            (owner, pcb.cr3_phys, pcb.caps, pcb.user_cr3_phys, pcb.uid, pcb.gid)
        };
        {
            let owner = self.processes[owner_slot].as_ref().ok_or("missing owner PCB")?;
            if owner.address_space.is_none() {
                return Err("owner has no user address space");
            }
        }
        let slot = self.find_free_slot().ok_or("process table full")?;
        let pid = ProcessId(self.next_pid);
        self.next_pid = self.next_pid.wrapping_add(1);
        let kstack_top = memory::map_kernel_stack(slot)?;

        // stack_top == 0: the kernel allocates a fresh 16 KiB user stack (with guard page)
        // for this thread in the shared address space (v2.40.0).
        let stack_top = if stack_top == 0 {
            let owner = self.processes[owner_slot].as_mut().ok_or("missing owner PCB")?;
            let space = owner.address_space.as_mut().ok_or("owner has no user address space")?;
            match memory::map_user_stack_in_space(space, memory::thread_stack_top(slot)) {
                Ok(rsp) => rsp,
                Err(e) => {
                    let _ = memory::unmap_kernel_stack(slot);
                    return Err(e);
                }
            }
        } else {
            stack_top
        };

        let sel = gdt::selectors();
        let mut ctx = CpuContext::empty();
        unsafe {
            let mut sp = kstack_top as usize;
            for val in [
                sel.user_data_selector.0 as u64,
                stack_top,
                0x202u64,
                sel.user_code_selector.0 as u64,
                entry,
            ] {
                sp -= core::mem::size_of::<u64>();
                *(sp as *mut u64) = val;
            }
            sp -= core::mem::size_of::<u64>();
            *(sp as *mut u64) = context::user_mode_trampoline as *const () as usize as u64;
            ctx.rsp = sp as u64;
        }

        self.processes[slot] = Some(ProcessControlBlock {
            pid,
            name: "thread",
            state: ProcessState::Ready,
            privilege: ProcessPrivilege::UserRing3,
            cpu_ticks: 0,
            kernel_stack_top: kstack_top,
            cr3_phys,
            user_cr3_phys,
            caps,
            exit_code: 0,
            context: ctx,
            address_space: None,
            owner_slot,
            pending_signals: 0,
            fs_base: 0,
            sig_handlers: [0u64; 32],
            sig_mask: 0,
            uid,
            gid,
            detached: false,
        });
        Ok(pid)
    }

    /// Marks `pid` as detached (cannot be joined with `SYS_WAITPID`; reaped automatically).
    /// The address-space owner, a thread in the same address space, or the kernel may detach.
    pub fn detach(&mut self, pid: ProcessId) -> Result<(), &'static str> {
        let cur = self.current_index.ok_or("no current process")?;
        let (cur_owner, cur_caps) = {
            let p = self.processes[cur].as_ref().ok_or("no current process")?;
            let owner = if p.address_space.is_some() {
                cur
            } else {
                p.owner_slot
            };
            (owner, p.caps)
        };
        for entry in self.processes.iter_mut() {
            if let Some(pcb) = entry {
                if pcb.pid == pid {
                    if pcb.detached {
                        return Ok(());
                    }
                    if cur_caps != CAPS_ALL && pcb.owner_slot != cur_owner {
                        return Err("not owner of thread");
                    }
                    pcb.detached = true;
                    return Ok(());
                }
            }
        }
        Err("process not found")
    }

    pub fn is_detached(&self, pid: ProcessId) -> bool {
        self.processes
            .iter()
            .flatten()
            .any(|p| p.pid == pid && p.detached)
    }

    pub fn current_caps(&self) -> u64 {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.caps)
            .unwrap_or(0)
    }

    /// Blocks the current thread on futex word at `addr` (state -> Blocked) and registers
    /// it in the waiter table. Returns false for the kernel bootstrap context (PID 0).
    pub fn block_current_futex(&mut self, addr: u64) -> bool {
        let Some(idx) = self.current_index else {
            return false;
        };
        let (pid, is_bootstrap) = match self.processes[idx].as_ref() {
            Some(p) => (p.pid, p.pid.0 == 0),
            None => return false,
        };
        if is_bootstrap {
            return false;
        }
        let mut table = FUTEX_WAITERS.lock();
        let mut slot = None;
        for (i, entry) in table.iter().enumerate() {
            if entry.is_none() {
                slot = Some(i);
                break;
            }
        }
        let Some(i) = slot else {
            return false;
        };
        table[i] = Some(FutexWaiter { addr, pid });
        drop(table);
        if let Some(pcb) = self.processes[idx].as_mut() {
            pcb.state = ProcessState::Blocked;
        }
        self.need_reschedule = true;
        true
    }

    /// Wakes up to `count` blocked threads waiting on futex word `addr`.
    pub fn wake_futex(&mut self, addr: u64, count: u32) -> usize {
        let mut woken = 0usize;
        let mut table = FUTEX_WAITERS.lock();
        for entry in table.iter_mut() {
            if woken >= count as usize {
                break;
            }
            let Some(w) = *entry else {
                continue;
            };
            if w.addr != addr {
                continue;
            }
            for pcb_entry in self.processes.iter_mut() {
                if let Some(pcb) = pcb_entry {
                    if pcb.pid == w.pid && pcb.state == ProcessState::Blocked {
                        pcb.state = ProcessState::Ready;
                        woken += 1;
                        break;
                    }
                }
            }
            *entry = None;
        }
        if woken > 0 {
            self.need_reschedule = true;
        }
        woken
    }

    /// Sets the current thread's TLS base (IA32_FS_BASE) and programs the MSR immediately.
    pub fn set_current_fs_base(&mut self, base: u64) -> bool {
        let Some(idx) = self.current_index else {
            return false;
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return false;
        };
        pcb.fs_base = base;
        unsafe {
            x86_64::registers::model_specific::Msr::new(0xC000_0100).write(base);
        }
        true
    }

    /// True when the current process runs in Ring 3 (user space).
    pub fn current_is_user(&self) -> bool {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.privilege == ProcessPrivilege::UserRing3)
            .unwrap_or(false)
    }

    /// Installs `handler` (SIG_DFL=0, SIG_IGN=1, or a mapped user address) for `sig` and
    /// returns the previous handler.
    pub fn set_signal_handler(&mut self, sig: u64, handler: u64) -> Result<u64, &'static str> {
        if sig == 0 || sig > 31 {
            return Err("invalid signal number");
        }
        if handler > crate::signal::SIG_IGN {
            if !(memory::USER_SPACE_START..memory::USER_SPACE_END).contains(&handler) {
                return Err("handler outside user space");
            }
            if memory::translate_addr(VirtAddr::new(handler & !0xFFF)).is_none() {
                return Err("handler page not mapped");
            }
        }
        let Some(idx) = self.current_index else {
            return Err("no current process");
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return Err("no current process");
        };
        let old = pcb.sig_handlers[sig as usize];
        pcb.sig_handlers[sig as usize] = handler;
        Ok(old)
    }

    /// Current process UID (0 = root, default for kernel-spawned processes).
    pub fn current_uid(&self) -> u32 {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.uid)
            .unwrap_or(0)
    }

    /// Current process GID.
    pub fn current_gid(&self) -> u32 {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.gid)
            .unwrap_or(0)
    }

    /// Sets the current process UID: root (uid 0) may switch to any UID; other users may
    /// only "change" to their existing UID.
    pub fn set_current_uid(&mut self, uid: u32) -> Result<(), &'static str> {
        let Some(idx) = self.current_index else {
            return Err("no current process");
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return Err("no current process");
        };
        if pcb.uid != 0 && pcb.uid != uid {
            return Err("permission denied");
        }
        pcb.uid = uid;
        Ok(())
    }

    /// Sets the current process GID: root (uid 0) or a process already in `gid` may set it.
    pub fn set_current_gid(&mut self, gid: u32) -> Result<(), &'static str> {
        let Some(idx) = self.current_index else {
            return Err("no current process");
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return Err("no current process");
        };
        if pcb.uid != 0 && pcb.gid != gid {
            return Err("permission denied");
        }
        pcb.gid = gid;
        Ok(())
    }

    /// Replaces the current process credentials without restriction (used by `SYS_LOGIN`
    /// after successful password authentication).
    pub fn set_current_credentials(&mut self, uid: u32, gid: u32) {
        if let Some(idx) = self.current_index {
            if let Some(pcb) = self.processes[idx].as_mut() {
                pcb.uid = uid;
                pcb.gid = gid;
            }
        }
    }

    pub fn current_sig_mask(&self) -> u64 {
        self.current_index
            .and_then(|idx| self.processes[idx].as_ref())
            .map(|p| p.sig_mask)
            .unwrap_or(0)
    }

    /// Replaces the blocked-signal mask (bits 1..=31 only) and returns the old mask.
    pub fn set_current_sig_mask(&mut self, mask: u64) -> u64 {
        let Some(idx) = self.current_index else {
            return 0;
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return 0;
        };
        let old = pcb.sig_mask;
        pcb.sig_mask = mask & 0xFFFF_FFFE;
        old
    }

    /// Returns `(signal, handler)` for the lowest pending signal that is not blocked and has
    /// a user-space handler installed, without consuming it.
    pub fn peek_deliverable_signal(&self) -> Option<(u64, u64)> {
        let idx = self.current_index?;
        let pcb = self.processes[idx].as_ref()?;
        let mut deliverable = 0u64;
        for sig in 1..32usize {
            let bit = 1u64 << sig;
            if (pcb.pending_signals & bit) != 0
                && (pcb.sig_mask & bit) == 0
                && pcb.sig_handlers[sig] > crate::signal::SIG_IGN
            {
                deliverable |= bit;
            }
        }
        if deliverable == 0 {
            return None;
        }
        let sig = deliverable.trailing_zeros() as u64;
        Some((sig, pcb.sig_handlers[sig as usize]))
    }

    /// Consumes pending signal `sig` and blocks it while the handler runs; returns the mask
    /// from before the delivery.
    pub fn take_signal(&mut self, sig: u64) -> u64 {
        let Some(idx) = self.current_index else {
            return 0;
        };
        let Some(pcb) = self.processes[idx].as_mut() else {
            return 0;
        };
        let old = pcb.sig_mask;
        pcb.pending_signals &= !(1u64 << sig);
        pcb.sig_mask |= 1u64 << sig;
        old
    }

    /// Undoes a failed delivery attempt (restores the pending bit and the old mask).
    pub fn rollback_signal(&mut self, sig: u64, old_mask: u64) {
        if let Some(idx) = self.current_index {
            if let Some(pcb) = self.processes[idx].as_mut() {
                pcb.pending_signals |= 1u64 << sig;
                pcb.sig_mask = old_mask;
            }
        }
    }

    /// Restores the blocked-signal mask saved by `SYS_SIGRETURN`.
    pub fn restore_sig_mask(&mut self, mask: u64) {
        if let Some(idx) = self.current_index {
            if let Some(pcb) = self.processes[idx].as_mut() {
                pcb.sig_mask = mask & 0xFFFF_FFFE;
            }
        }
    }

    /// Returns `Some(Some(exit_code))` when `pid` is terminated, `Some(None)` while alive,
    /// or `None` when no such process exists.
    pub fn process_exit_status(&self, pid: ProcessId) -> Option<Option<i64>> {
        for entry in self.processes.iter() {
            if let Some(pcb) = entry {
                if pcb.pid == pid {
                    return Some(if pcb.state == ProcessState::Terminated {
                        Some(pcb.exit_code)
                    } else {
                        None
                    });
                }
            }
        }
        None
    }

    /// Delivers signal `sig` (1..=31) to process `pid`. Default actions: terminate with exit
    /// code `128 + sig` (SIGCHLD=17 is ignored). Returns `Ok(true)` if the target was
    /// terminated, `Ok(false)` if the signal was queued without immediate termination.
    pub fn send_signal(&mut self, pid: ProcessId, sig: u64) -> Result<bool, &'static str> {
        if pid.0 == 0 {
            return Err("cannot signal PID 0");
        }
        if sig == 0 || sig > 31 {
            return Err("invalid signal number");
        }
        for entry in self.processes.iter_mut() {
            if let Some(pcb) = entry {
                if pcb.pid == pid {
                    if pcb.state == ProcessState::Terminated {
                        return Err("process not found");
                    }
                    let handler = pcb.sig_handlers[sig as usize];
                    if sig == 17 || handler == crate::signal::SIG_IGN {
                        return Ok(false); // SIGCHLD default ignore / SIG_IGN
                    }
                    pcb.pending_signals |= 1u64 << sig;
                    if handler > crate::signal::SIG_IGN {
                        // User handler installed: queue only; delivered on return to Ring 3
                        // (syscall exit or timer interrupt).
                        self.need_reschedule = true;
                        crate::security_log::record(
                            crate::security_log::Severity::Info,
                            crate::security_log::EventKind::ProcessEvent,
                            ((pid.0 as u64) << 32) | sig,
                            "Signal queued for user handler",
                        );
                        return Ok(false);
                    }
                    pcb.state = ProcessState::Terminated;
                    pcb.exit_code = 128 + sig as i64;
                    self.need_reschedule = true;
                    crate::security_log::record(
                        crate::security_log::Severity::Info,
                        crate::security_log::EventKind::ProcessEvent,
                        ((pid.0 as u64) << 32) | sig,
                        "Signal delivered (default terminate)",
                    );
                    crate::serial::_print_panic(format_args!(
                        "[SIGNAL] PID {} terminated by signal {} (exit={})\n",
                        pid.0,
                        sig,
                        128 + sig
                    ));
                    return Ok(true);
                }
            }
        }
        Err("process not found")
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
            let can_reap = match self.processes[idx].as_ref() {
                Some(p)
                    if p.state == ProcessState::Terminated
                        && (p.cr3_phys != active_cr3 || p.address_space.is_none()) =>
                {
                    if p.address_space.is_some() {
                        // Defer reaping an address-space owner while any thread sharing it is
                        // still runnable.
                        !self.processes.iter().enumerate().any(|(j, e)| {
                            j != idx
                                && matches!(e, Some(q) if q.owner_slot == idx
                                    && q.state != ProcessState::Terminated)
                        })
                    } else {
                        true
                    }
                }
                _ => false,
            };
            if can_reap {
                if let Some(mut pcb) = self.processes[idx].take() {
                    crate::fd::close_all(pcb.pid.0);
                    crate::tcp::close_all(pcb.pid.0);
                    if let Some(space) = pcb.address_space.take() {
                        let freed = unsafe { memory::destroy_user_address_space(space) };
                        reaped_frames += freed;
                    }
                    // Release the per-slot kernel stack frames too (PID 0 has none).
                    if pcb.kernel_stack_top != 0 {
                        if let Ok(freed) = memory::unmap_kernel_stack(idx) {
                            reaped_frames += freed;
                        }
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

    fn prepare_switch(&mut self) -> Option<(*mut CpuContext, *const CpuContext, u64, u64, u64, u64)> {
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
        let next_fs_base = next_pcb.fs_base;
        let next_user_cr3 = next_pcb.user_cr3_phys;
        let old_ctx = &mut self.processes[curr_idx].as_mut()?.context as *mut CpuContext;
        let new_ctx = &self.processes[next_idx].as_ref()?.context as *const CpuContext;
        Some((old_ctx, new_ctx, next_kstack, next_cr3, next_fs_base, next_user_cr3))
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

    /// Returns the address space of the current PCB, or of its owner for threads.
    fn current_space_mut(&mut self) -> Option<&mut UserAddressSpace> {
        let idx = self.current_index?;
        let owner = match self.processes[idx].as_ref()? {
            pcb if pcb.address_space.is_some() => idx,
            pcb => pcb.owner_slot,
        };
        self.processes
            .get_mut(owner)?
            .as_mut()?
            .address_space
            .as_mut()
    }

    pub fn current_brk(&mut self, requested_end: u64) -> Result<u64, &'static str> {
        let space = self.current_space_mut().ok_or("not a user process")?;
        space.brk(requested_end)
    }

    pub fn current_mmap(&mut self, addr_hint: u64, len: usize, prot: u64) -> Result<u64, &'static str> {
        let space = self.current_space_mut().ok_or("not a user process")?;
        space.mmap(addr_hint, len, prot)
    }

    pub fn current_munmap(&mut self, addr: u64, len: usize) -> Result<usize, &'static str> {
        let space = self.current_space_mut().ok_or("not a user process")?;
        space.munmap(addr, len)
    }
}

pub static SCHEDULER: Mutex<Scheduler> = Mutex::new(Scheduler::new());

pub fn init() {
    interrupts::without_interrupts(|| {
        let mut sched = SCHEDULER.lock();
        let _ = sched.spawn_kernel("kernel_idle", None);
    });
    let k = memory::kernel_cr3_phys().as_u64();
    memory::set_current_cr3_pair(k, k);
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

pub fn spawn_thread(entry: u64, stack_top: u64) -> Result<ProcessId, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().spawn_thread(entry, stack_top))
}

/// Spawns a Ring 3 ELF with explicit credentials (used by `SYS_SPAWN`).
pub fn spawn_user_elf_owned(
    name: &'static str,
    elf_bytes: &[u8],
    caps: u64,
    use_aslr: bool,
    uid: u32,
    gid: u32,
) -> Result<(ProcessId, u64, u64), &'static str> {
    interrupts::without_interrupts(|| {
        SCHEDULER
            .lock()
            .spawn_user_elf_ex(name, elf_bytes, caps, use_aslr, uid, gid)
    })
}

pub fn detach(pid: ProcessId) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().detach(pid))
}

pub fn is_detached(pid: ProcessId) -> bool {
    interrupts::without_interrupts(|| SCHEDULER.lock().is_detached(pid))
}

pub fn current_caps() -> u64 {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_caps())
}

pub fn set_current_fs_base(base: u64) -> bool {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_current_fs_base(base))
}

pub fn futex_block(addr: u64) -> bool {
    interrupts::without_interrupts(|| SCHEDULER.lock().block_current_futex(addr))
}

pub fn futex_wake(addr: u64, count: u32) -> usize {
    interrupts::without_interrupts(|| SCHEDULER.lock().wake_futex(addr, count))
}

/// Waits until process/thread `pid` terminates and returns its exit code (yields while the
/// target is still alive). Used by `SYS_WAITPID` for thread join.
pub fn wait_pid(pid: ProcessId) -> Result<i64, &'static str> {
    if is_detached(pid) {
        return Err("detached thread cannot be joined");
    }
    loop {
        let status = interrupts::without_interrupts(|| SCHEDULER.lock().process_exit_status(pid));
        match status {
            Some(Some(code)) => return Ok(code),
            Some(None) => yield_now(),
            None => return Err("process not found"),
        }
    }
}

pub fn send_signal(pid: ProcessId, sig: u64) -> Result<bool, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().send_signal(pid, sig))
}

pub fn current_is_user() -> bool {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_is_user())
}

pub fn set_signal_handler(sig: u64, handler: u64) -> Result<u64, &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_signal_handler(sig, handler))
}

pub fn current_uid() -> u32 {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_uid())
}

pub fn current_gid() -> u32 {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_gid())
}

pub fn set_current_uid(uid: u32) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_current_uid(uid))
}

pub fn set_current_gid(gid: u32) -> Result<(), &'static str> {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_current_gid(gid))
}

pub fn set_current_credentials(uid: u32, gid: u32) {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_current_credentials(uid, gid));
}

pub fn current_sig_mask() -> u64 {
    interrupts::without_interrupts(|| SCHEDULER.lock().current_sig_mask())
}

pub fn set_current_sig_mask(mask: u64) -> u64 {
    interrupts::without_interrupts(|| SCHEDULER.lock().set_current_sig_mask(mask))
}

pub fn peek_deliverable_signal() -> Option<(u64, u64)> {
    interrupts::without_interrupts(|| SCHEDULER.lock().peek_deliverable_signal())
}

pub fn take_signal(sig: u64) -> u64 {
    interrupts::without_interrupts(|| SCHEDULER.lock().take_signal(sig))
}

pub fn rollback_signal(sig: u64, old_mask: u64) {
    interrupts::without_interrupts(|| SCHEDULER.lock().rollback_signal(sig, old_mask))
}

pub fn restore_sig_mask(mask: u64) {
    interrupts::without_interrupts(|| SCHEDULER.lock().restore_sig_mask(mask))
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
fn apply_switch_hardware(next_kstack: u64, next_cr3: u64, next_fs_base: u64, next_user_cr3: u64) {
    if next_kstack != 0 {
        gdt::set_ring0_stack(VirtAddr::new(next_kstack));
        syscall_msr::set_kernel_stack(next_kstack);
    }
    if next_cr3 != 0 {
        let user_cr3 = if next_user_cr3 != 0 {
            next_user_cr3
        } else {
            next_cr3
        };
        memory::set_current_cr3_pair(next_cr3, user_cr3);
        unsafe {
            memory::switch_address_space(x86_64::PhysAddr::new(next_cr3));
        }
    }
    // Restore the per-thread TLS base (IA32_FS_BASE) for the incoming context.
    unsafe {
        x86_64::registers::model_specific::Msr::new(0xC000_0100).write(next_fs_base);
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

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3, next_fs_base, next_user_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3, next_fs_base, next_user_cr3);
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

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3, next_fs_base, next_user_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3, next_fs_base, next_user_cr3);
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

    if let Some((old_ctx, new_ctx, next_kstack, next_cr3, next_fs_base, next_user_cr3)) = switch_pair {
        apply_switch_hardware(next_kstack, next_cr3, next_fs_base, next_user_cr3);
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

/// Self-test verifying that failed Ring 3 spawns release all frames (kernel stack + address
/// space) and that reaping a terminated process also reclaims its kernel-stack frames.
pub fn self_test_spawn_cleanup() -> bool {
    let baseline_frames = memory::frame_stats().allocated_live;
    let baseline_procs = stats().0;

    // 1. Repeated invalid-ELF spawn attempts must all fail without leaking frames or slots.
    let bad_elf = [0u8; 32];
    let mut all_failed = true;
    for _ in 0..8 {
        if spawn_user_elf("bad_elf", &bad_elf, CAPS_STANDARD_USER, false).is_ok() {
            all_failed = false;
        }
    }
    let failures_clean = all_failed
        && memory::frame_stats().allocated_live == baseline_frames
        && stats().0 == baseline_procs;

    // 2. A valid ELF that is terminated and reaped must return every frame it owned.
    let Some((fname, bytes)) = crate::initrd::lookup("hello") else {
        return false;
    };
    let Ok((pid, _entry, _rsp)) = spawn_user_elf(fname, bytes, CAPS_STANDARD_USER, false) else {
        return false;
    };
    let grew = memory::frame_stats().allocated_live > baseline_frames;
    let _ = terminate(pid, 0);
    let (reaped_procs, _) = reap_terminated();
    let reclaimed = reaped_procs == 1
        && memory::frame_stats().allocated_live == baseline_frames
        && stats().0 == baseline_procs;

    failures_clean && grew && reclaimed
}

/// Self-test for detached processes (v2.40.0): a detached process rejects `wait_pid`, is
/// reaped without being joined, and returns all of its frames.
pub fn self_test_detach() -> bool {
    let baseline_frames = memory::frame_stats().allocated_live;
    let baseline_procs = stats().0;
    let Some((fname, bytes)) = crate::initrd::lookup("hello") else {
        return false;
    };
    let Ok((pid, _entry, _rsp)) = spawn_user_elf(fname, bytes, CAPS_STANDARD_USER, false) else {
        return false;
    };
    let detached_ok = detach(pid).is_ok() && is_detached(pid);
    let wait_rejected = wait_pid(pid).is_err();
    let _ = terminate(pid, 0);
    let (reaped, _) = reap_terminated();
    let reclaimed = reaped == 1
        && memory::frame_stats().allocated_live == baseline_frames
        && stats().0 == baseline_procs;
    detached_ok && wait_rejected && reclaimed
}
