# RustOS Secure Kernel v2.40.0

## Additions (user-space process creation, daemons, detached threads, kernel thread stacks)
- **`SYS_SPAWN (42)`** (`CAP_SPAWN`): `(name_ptr, name_len, flags)` spawns an initrd ELF as a
  child process with its own address space, inheriting the caller's capabilities and UID/GID.
  `flags` bit 0 (`SPAWN_DETACHED`) makes the child a background daemon (auto-reaped, no
  `waitpid`). Logs `[SPAWN] parent=N spawned 'name' pid=M detached=bool`.
- **`SYS_DETACH (43)`** (`CAP_DETACH`): detaches a thread (`tid`, 0 = self) so it cannot be
  joined (`SYS_WAITPID` returns `IoError`) and is reaped automatically on exit; allowed for
  the address-space owner, a thread in the same address space, or the kernel.
- **Kernel-allocated thread stacks**: `SYS_CLONE(entry, 0)` allocates a private 16 KiB user
  stack (4 pages + unmapped guard page) in a dedicated per-slot arena
  (`memory::USER_THREAD_STACK_BASE = 0x5000_0000`, 64 KiB stride) inside the owner's address
  space; threads inherit the owner's UID/GID.
- **Process table**: PCB gains `detached: bool`; `wait_pid` rejects detached pids;
  `process::self_test_detach()` verifies detach + waitpid rejection + auto-reap + frame
  reclamation (`spawn_ok=true` in `hardening_ok` and the boot line).
- **SDK**: `spawn(name, flags)`, `detach(tid)`, `SPAWN_DETACHED`.
- **New Ring 3 program `spawn_app.elf`** (`userland/spawn_app`): spawns `hello` and joins it
  (`SPAWN_WAIT_OK`), spawns a detached `hello` daemon (`SPAWN_DAEMON_OK`), clones a thread
  with a kernel stack and joins it (`KSTACK_JOIN_OK`), clones another thread, detaches it and
  verifies `waitpid` fails (`DETACH_OK`), then exits (`SPAWNAPP_DONE`).
- **Fixes found by the new test**:
  - The fast `SYSCALL/SYSRET` stub used `r9` as scratch for the user RSP, clobbering the
    user's `r9` after every syscall. The saved user RSP is now the deepest kernel-stack slot
    and is restored with `pop rsp`, so all user registers except `rax`/`rcx`/`r11` survive.
  - Kernel stacks raised from 16 KiB (4 pages, 32 KiB slot) to 32 KiB (8 pages, 64 KiB slot):
    `SYS_SPAWN` → `elf::load_elf64_at` needs more than 16 KiB and previously overflowed into
    the guard page (double fault).
- **Observed in `test-ring3`**: `spawned=22 reaped_now=29 total_reaped=31` with
  `SPAWNAPP_START`, `SPAWN_WAIT_OK`, `SPAWN_DAEMON_OK`, `KSTACK_JOIN_OK`, `DETACH_OK`,
  `SPAWNAPP_DONE`; CI greps the markers, `spawn_ok=true` and `total_reaped=31`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`
  test-boot exits 33; q35 (e1000 + FAT32 + ext2 + NVMe) exits 33; CI grep simulation:
  127/127 pass.
