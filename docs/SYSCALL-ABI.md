# RustOS Syscall ABI (v2.42.0)

## Calling convention
Two entry points share the same dispatcher (`src/syscall.rs`):

| Gate | Instruction | Notes |
|---|---|---|
| Legacy | `int 0x80` | Ring-3 IDT gate (`DPL=3`); `rcx`/`r11` preserved via `iretq`. |
| Fast | `syscall` / `sysret` | `IA32_STAR`/`LSTAR`/`FMASK` configured in `syscall_msr.rs`; masks IF/DF/TF/AC. |

- **Syscall number:** `rax`
- **Arguments:** `rdi` (arg1), `rsi` (arg2), `rdx` (arg3), `r10` (arg4; reserved)
- **Return:** `rax` — non-negative value on success, or a negative `SyscallError` code.
- **Preserved:** all registers except `rax` (and `rcx`/`r11` clobbered by `syscall` itself).
  Both entry paths save/restore the full user register set (`rdi/rsi/rdx/r8/r9/r10/rbx/rbp/r12-r15`).
- **Interrupts:** disabled on entry; kernel re-enables user `IF` on return.

## Error codes (`#[repr(i64)] enum SyscallError`)
| Value | Name | Meaning |
|---|---|---|
| -1 | `InvalidSyscall` | Unknown syscall number |
| -2 | `InvalidAddress` | User pointer not canonical / unmapped / not user-accessible / read-only target / non-canonical |
| -3 | `InvalidLength` | Zero or oversized length, or IPC receive buffer smaller than message |
| -4 | `PermissionDenied` | Capability allowlist denial, W^X violation, or IPC channel ownership violation |
| -5 | `IoError` | IPC channel inactive/full/invalid |
| -6 | `OutOfMemory` | Frame/heap/arena exhaustion |
| -7 | `Again` | `SYS_FUTEX` WAIT value mismatch (retry) |

## Per-process capabilities (`SyscallCaps` bitmask, bit = syscall number)
`CAPS_STANDARD_USER` = all syscalls below. `CAPS_SANDBOX_USER` = `WRITE | GETPID | EXIT` only.
The kernel shell (PID 0) runs with `CAPS_ALL`. Denied calls are recorded in the HMAC audit log.

## Syscall table
| # | Name | Args (rdi, rsi, rdx) | Returns | Cap |
|---|---|---|---|---|
| 1 | `SYS_WRITE` | ptr, len, – | bytes written | `CAP_WRITE` |
| 2 | `SYS_GETPID` | – | current PID | `CAP_GETPID` |
| 3 | `SYS_YIELD` | – | 0 | `CAP_YIELD` |
| 4 | `SYS_EXIT` | code, –, – | does not return | `CAP_EXIT` |
| 5 | `SYS_READ` | ptr, max_len, – | bytes read (0 if none) | `CAP_READ` |
| 6 | `SYS_BRK` | new_end, –, – | new break (or current if 0) | `CAP_BRK` |
| 7 | `SYS_MMAP` | addr_hint, len, prot | mapped address | `CAP_MMAP` |
| 8 | `SYS_IPC_SEND` | channel_id, ptr, len | bytes sent | `CAP_IPC_SEND` |
| 9 | `SYS_IPC_RECV` | channel_id, ptr, max_len | bytes received (0 = empty) | `CAP_IPC_RECV` |
| 10 | `SYS_IPC_CREATE` | – | channel id | `CAP_IPC_CREATE` |
| 11 | `SYS_MUNMAP` | addr, len, – | pages unmapped | `CAP_MUNMAP` |
| 12 | `SYS_CLONE` | entry, stack_top, – | new thread PID | `CAP_CLONE` |
| 13 | `SYS_KILL` | pid, sig, – | 0 (or terminates caller) | `CAP_KILL` |
| 14 | `SYS_FUTEX` | addr, op, val | 0 / woken count / -7 Again | `CAP_FUTEX` |
| 15 | `SYS_WAITPID` | pid, –, – | exit code of terminated target | `CAP_WAITPID` |
| 16 | `SYS_SET_TLS` | base, –, – | 0 | `CAP_SET_TLS` |
| 17 | `SYS_SIGACTION` | sig, handler, – | previous handler | `CAP_SIGACTION` |
| 18 | `SYS_SIGRETURN` | – | 0 (restores saved context) | `CAP_SIGRETURN` |
| 19 | `SYS_SIGPROCMASK` | mask, –, – | previous mask | `CAP_SIGPROCMASK` |
| 20 | `SYS_UDP_SEND` | dst_ip, dst_port, ptr (arg4 = len) | bytes sent | `CAP_UDP_SEND` |
| 21 | `SYS_UDP_RECV` | port, ptr, max_len | bytes received (or `-7 Again`) | `CAP_UDP_RECV` |
| 22 | `SYS_DNS_RESOLVE` | name_ptr, name_len, out_ip_ptr | 0 (writes 4-byte IPv4) | `CAP_DNS_RESOLVE` |
| 23 | `SYS_NET_INFO` | out_ptr, out_len | 32 | `CAP_NET_INFO` |
| 24 | `SYS_FS_OPEN` | path_ptr, path_len, flags | fd (0..15) | `CAP_FS_OPEN` |
| 25 | `SYS_FS_READ` | fd, buf_ptr, max_len | bytes read (0 = EOF) | `CAP_FS_READ` |
| 26 | `SYS_FS_WRITE` | fd, buf_ptr, len | bytes written | `CAP_FS_WRITE` |
| 27 | `SYS_FS_CLOSE` | fd, –, – | 0 | `CAP_FS_CLOSE` |
| 28 | `SYS_FS_SIZE` | path_ptr, path_len, – | file size in bytes | `CAP_FS_SIZE` |
| 29 | `SYS_TCP_CONNECT` | dst_ip, dst_port, – | connection handle | `CAP_TCP_CONNECT` |
| 30 | `SYS_TCP_SEND` | handle, ptr, len | bytes sent | `CAP_TCP_SEND` |
| 31 | `SYS_TCP_RECV` | handle, ptr, max_len | bytes received (0 = peer closed, `-7 Again`) | `CAP_TCP_RECV` |
| 32 | `SYS_TCP_CLOSE` | handle, –, – | 0 | `CAP_TCP_CLOSE` |
| 33 | `SYS_GETUID` | – | process UID | `CAP_GETUID` |
| 34 | `SYS_SETUID` | uid, –, – | 0 (root only, or same uid) | `CAP_SETUID` |
| 35 | `SYS_GETGID` | – | process GID | `CAP_GETGID` |
| 36 | `SYS_SETGID` | gid, –, – | 0 (root, or same gid) | `CAP_SETGID` |
| 37 | `SYS_FS_STAT` | path_ptr, path_len, out_ptr | 0 (writes 32-byte stat) | `CAP_FS_STAT` |
| 38 | `SYS_FS_CHMOD` | path_ptr, path_len, mode | 0 (owner or root) | `CAP_FS_CHMOD` |
| 39 | `SYS_FS_SYMLINK` | target_ptr, target_len, link_ptr (arg4 = link_len) | 0 | `CAP_FS_SYMLINK` |
| 40 | `SYS_FS_READLINK` | path_ptr, path_len, out_ptr (arg4 = out_len) | bytes written | `CAP_FS_READLINK` |
| 41 | `SYS_LOGIN` | name_ptr, name_len, pass_ptr (arg4 = pass_len) | uid (or `-4` on failure) | `CAP_LOGIN` |
| 42 | `SYS_SPAWN` | name_ptr, name_len, flags | child PID | `CAP_SPAWN` |
| 43 | `SYS_DETACH` | tid (0 = self), –, – | 0 | `CAP_DETACH` |

### Semantics
- **Pointer validation:** every user buffer is validated page-by-page (`PRESENT|USER_ACCESSIBLE`,
  `WRITABLE` for outputs) with `checked_add` overflow checks and SMAP `stac`/`clac` guards.
- **`SYS_WRITE`:** `1..=256` bytes, must be valid UTF-8; echoed on serial as `[USER] …`.
- **`SYS_READ`:** unified input (PS/2 keyboard + COM1 IRQ4/poll), up to 256 bytes, non-blocking.
- **`SYS_BRK`:** heap range `0x4020_0000..0x4040_0000`, RW+NX pages, rollback on failure.
- **`SYS_MMAP`:** `len <= 256 KiB`; `prot` bits: `PROT_READ=1`, `PROT_WRITE=2`, `PROT_EXEC=4`
  (`PROT_WRITE|PROT_EXEC` always rejected). `addr_hint == 0` picks a free range in
  `0x4050_0000..0x4100_0000` with a guard page; non-zero hints must be page-aligned, inside
  the arena, overflow-free and completely unmapped.
- **`SYS_MUNMAP`:** page-aligned `addr`; every page must belong to an `mmap` region (ELF, heap,
  stack pages are rejected untouched). Partial unmaps split the region.
- **IPC:** `MAX_MSG_SIZE=128`, 8 channels, queue depth 8. Channel 0 is shared; channels created
  with `SYS_IPC_CREATE` are owned by the calling PID (only owner/kernel may use them).
  `SYS_IPC_RECV` is lossless: the message is dequeued only after the full payload is copied to
  user memory; a too-small buffer returns `InvalidLength` and keeps the message queued.
- **`SYS_CLONE`:** creates a Ring 3 thread sharing the caller's address space, CR3 and
  capabilities. `entry` must be a mapped user address; `stack_top` must be 16-byte aligned
  inside user space. The thread has its own kernel stack and runs until `SYS_EXIT` (which
  terminates only that thread); the owner's address space is released only after all
  threads sharing it have terminated.
- **`SYS_KILL`:** sends signal `sig` (`1..=31`) to `pid` (PID 0 cannot be signalled).
  Default action (no user handler): terminate the target with exit code `128 + sig`
  (SIGCHLD=17 is ignored); self-signals with a terminating action switch away immediately.
  When the target has a user handler installed (`SYS_SIGACTION`), the signal is only queued
  in `pending_signals` and delivered on return to Ring 3 (syscall exit or timer IRQ) unless
  blocked by `SYS_SIGPROCMASK`.
- **`SYS_SIGACTION`:** `handler == 0` (`SIG_DFL`) restores the default action, `handler == 1`
  (`SIG_IGN`) ignores the signal, any other value must be a mapped user-space address. The
  signal is auto-blocked while its handler runs.
- **Signal delivery ABI:** before returning to Ring 3 the kernel writes a 48-byte frame
  below the user stack pointer — `[0] saved RIP`, `[8] saved RSP`, `[16] saved RFLAGS`,
  `[24] previous mask`, `[32] signal number`, `[40] saved RDI` — and resumes at the handler
  with `RDI = signal` and `RSP = (old_rsp - 48) & !0xF`. No return address is pushed: the
  handler must end with `SYS_SIGRETURN` (e.g. `rustos_sdk::sigreturn()`).
- **`SYS_SIGRETURN`:** reads the frame at the current user `RSP` and restores
  RIP/RSP/RFLAGS/RDI plus the previous blocked-signal mask (TF cleared, IF forced on).
- **`SYS_FUTEX`:** `op=0` WAIT compares the user `u32` at `addr` with `val`; mismatch returns
  `-7 (Again)`, otherwise the calling thread becomes `Blocked` on the futex word and yields.
  `op=1` WAKE marks up to `val` blocked waiters on `addr` as `Ready` and returns the count.
- **`SYS_WAITPID`:** yields until process/thread `pid` is `Terminated`, then returns its exit
  code (used for thread join before the target is reaped).
- **`SYS_SET_TLS`:** sets the calling thread's `IA32_FS_BASE` (must be 0 or inside user space).
  The scheduler saves the value per PCB and reloads the MSR on every context switch, giving
  each thread an isolated TLS pointer (`fs:[0]` in user space).
- **`SYS_UDP_SEND` / `SYS_UDP_RECV`:** `dst_ip` is an IPv4 address in network byte order as a `u32`
  (e.g. `0x7F00_0001` = 127.0.0.1). Sends use the per-process source port `50000 + (PID & 0x0FFF)`.
  `SYS_UDP_RECV` polls up to ~100 ms and returns `-7 (Again)` when no datagram arrived.
  `127.0.0.1:7777` is an in-kernel UDP echo service (payload echoed back to the sender port).
- **`SYS_DNS_RESOLVE`:** resolves a DNS A record via the configured server (DHCP option 6) and
  writes the 4-byte IPv4 address in network byte order to `out_ip_ptr`; `IoError` on failure.
- **`SYS_NET_INFO`:** copies a 32-byte snapshot: `[0..4] ip, [4..8] gateway, [8..12] dns,
  [12..18] mac, [18] link_up, [19] dhcp_ok, [20] arp_ok, [21] icmp_ok, [22] dns_ok, [23] present,
  [24..28] lease_secs, [28..32] dns_ip` (u32 fields big-endian).
- **`SYS_FS_OPEN` / `SYS_FS_READ` / `SYS_FS_WRITE` / `SYS_FS_CLOSE`:** per-process file
  descriptor table (16 slots) over the VFS (`/ram/...`, `/fat/...`, `/ext2/...`). Flags:
  `0 = O_RDONLY` (file must exist), `1 = O_WRONLY` (create or truncate). Write handles append
  through `vfs::write` up to 4096 bytes; read handles stream from the current offset and
  return 0 at EOF. Descriptors are owned by the opening PID and released on close or when the
  process is reaped.
- **`SYS_FS_SIZE`:** returns the size in bytes of the VFS file at `path`.
- **`SYS_TCP_CONNECT` / `SYS_TCP_SEND` / `SYS_TCP_RECV` / `SYS_TCP_CLOSE`:** minimal TCP
  connections (4 slots per table, owned by PID, released on close or process reap). Active
  open performs SYN → SYN-ACK → ACK; `SEND` transmits a PSH|ACK segment (up to 1400 bytes) and
  advances `snd_nxt`; `RECV` returns buffered stream data (up to 1024 bytes, `-7 Again` after a
  ~500 ms poll, 0 once the peer closed); `CLOSE` exchanges FIN|ACK. The current transport is the
  in-kernel loopback: `127.0.0.1:8080` runs a TCP echo service and `127.0.0.1:8081` a lossy
  echo service that drops the first data segment once (retransmission test); non-loopback
  destinations use the IPv4 transmit path and incoming TCP segments from the NIC are
  demultiplexed by `net::poll_tcp_rx` into the TCP stack (v2.41.0). Unacknowledged data is
  retransmitted by the RTO timer (120 ms base, exponential backoff up to 2 s); three duplicate
  ACKs trigger a fast retransmit; `SEND` is bounded by the peer's advertised window and
  rejects a second segment while one is still in flight (`IoError`).
- **Credentials:** every process has a UID/GID (default 0 = root). `SYS_SETUID` lets root
  switch to any UID; non-root processes may only set their current UID. `SYS_SETGID` is
  allowed for root or when the target GID equals the current one.
- **Permissions:** RamFS files carry owner uid/gid and POSIX mode bits (0644 for new files,
  0444 for read-only system files, 0777 for symlinks). `SYS_FS_OPEN` enforces read/write
  permission bits (root bypasses); newly created files are owned by the caller. `SYS_FS_STAT`
  returns a 32-byte snapshot: `[0..8] size u64 LE, [8] is_dir, [9] is_symlink, [12..16] uid,
  [16..20] gid, [20..24] mode` (u32 LE), `[24..32] ino u64 LE` (synthetic inode, v2.42.0). `SYS_FS_CHMOD` changes mode bits (owner or root,
  RamFS only).
- **Symlinks (RamFS):** `SYS_FS_SYMLINK` creates a link to a VFS path; `open`/`read`/`stat`
  follow links (up to 4 levels) and `SYS_FS_READLINK` returns the target.
- **`SYS_LOGIN`:** authenticates `name`/`password` against the static user account table
  (root/root uid 0, user/user uid 1000, guest/guest uid 1001). Passwords are stored only as
  salted SHA-256 digests (`SHA-256("rustos-v1:" || name || password)`) and compared in
  constant time. On success the calling process's UID/GID are switched to the account and
  the UID is returned; failures return `-4 (PermissionDenied)` and are recorded in the audit
  log. The shell provides `login <name> <password>` and `whoami`.
- **`SYS_CLONE` (v2.40.0):** `stack_top == 0` asks the kernel to allocate a private 16 KiB
  user stack with an unmapped guard page inside the caller's address space (per-slot arena
  at `0x5000_0000 + (slot + 1) * 0x1_0000`); the thread inherits the caller's UID/GID.
- **`SYS_SPAWN`:** spawns an initrd ELF (`"hello"`, `"fast"`, ...) as a new child process
  with its own address space, inheriting the caller's capabilities and UID/GID. `flags` bit 0
  (`SPAWN_DETACHED`) marks the child as a background daemon that cannot be joined and is
  reaped automatically. Returns the child PID (join with `SYS_WAITPID` when not detached).
- **`SYS_DETACH`:** detaches a thread (`tid`, or 0 for the calling thread); the owner, a
  thread of the same address space, or root may detach. A detached thread can no longer be
  joined (`SYS_WAITPID` returns `IoError`) and is reaped automatically when it exits.
- **PIE/ELF:** `ET_EXEC` loads at link addresses; `ET_DYN` loads at a randomized page-aligned
  base in `0x4110_0000..0x41C0_0000` (ChaCha20 DRBG). Entry must be inside a file-backed
  executable `PT_LOAD`; overlapping segments sharing a page are merged with strict W^X.

## Userland example (Rust, `no_std`)
```rust
#[inline(always)]
unsafe fn syscall3(num: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let ret: i64;
    asm!("syscall",
        inlateout("rax") num as i64 => ret,
        in("rdi") a1, in("rsi") a2, in("rdx") a3,
        lateout("rcx") _, lateout("r11") _, options(nostack));
    ret
}
let n = unsafe { syscall3(1 /* SYS_WRITE */, msg.as_ptr() as u64, msg.len() as u64, 0) };
```
See `userland/rust_app/src/main.rs` for a complete Ring-3 program (GETPID, BRK, WRITE, EXIT).
