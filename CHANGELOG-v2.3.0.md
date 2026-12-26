# RustOS Secure Kernel v2.3.0

## Changes
- `SYS_READ` now reads from the unified input source (`keyboard::pop_input_byte()`), so Ring 3
  programs receive COM1 serial input exactly like the kernel shell.
- `mmap`/`munmap` are now VMA-based per address space: overlapping hints are rejected, address
  arithmetic is overflow-checked, partially failed mappings are rolled back, `munmap` can only
  release pages owned by an `mmap` region (partial unmaps split the region), and
  `map_user_page_in_space` is strict (no silent aliasing).
- ELF64 loader validates headers (ident/version/sizes/phdr table bounds), requires the entry
  point inside a file-backed executable `PT_LOAD`, validates `p_align` (power of two and
  `p_vaddr`/`p_offset` congruence), merges permissions for segments sharing a page while
  rejecting any `W+X` union, and caps total mapped pages. `scripts/build_initrd.py` now emits
  spec-congruent `p_align` values and the embedded initrd ELFs were updated accordingly.
- Kernel heap allocator stores a per-allocation header with the exact owned size, so absorbed
  tails are returned on free and heap accounting is exact. Kernel heap enlarged to 2 MiB.
- RamFS enforces quotas (64 files, 128 KiB total, 16 KiB per file), validates names, and reads
  through the zero-copy `with_file` API.
- HMAC key and ASLR now use a ChaCha20 DRBG seeded from `RDRAND` (with retries) mixed with
  `RDTSC`, rekeyed after every request, instead of raw `RDTSC` output.
- IPC receive is lossless: messages are dequeued only after the full payload is copied to user
  memory; invalid user pointers or too-small buffers keep the message queued (no truncation).
  Channels carry an `owner_pid` for access control.
- Failed Ring 3 process creation releases the kernel stack (and address space); `reap` also
  unmaps the per-slot kernel stack.
- Keyboard: arrow/Home/End/Delete escape sequences, Arabic 101 layout (UTF-8, Right Alt toggle
  or `layout` shell command), 1024-byte ring buffer with dropped-byte accounting, blocking lock
  in IRQ paths (no dropped keys on lock contention). Shell supports cursor editing with
  UTF-8-aware redraw on VGA and serial.
- New kernel self-tests wired into `test-boot` and CI (`hardening_ok=true`): ELF overlaps /
  entry / `p_align`, VMA mmap/munmap isolation, IPC invalid-pointer preservation through the
  real syscall dispatcher, spawn-failure/reap frame reclamation, RamFS quotas, heap accounting,
  and keyboard decoding.

## Verification
Built with `RUSTFLAGS="-D warnings" cargo bootimage` for the default configuration and all
`test-*` feature sets, and exercised on QEMU with `isa-debug-exit` (see CI workflow).
