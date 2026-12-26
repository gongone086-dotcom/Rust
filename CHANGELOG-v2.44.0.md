# RustOS Secure Kernel v2.44.0

## Additions (stack canaries for kernel and userland)
- **Compiler stack protector**: kernel builds now use `-Z stack-protector=strong` (in
  `.cargo/config.toml` rustflags and CI `RUSTFLAGS`), and every Rust userland crate enables
  it in its `.cargo/config.toml`, so rustc emits canary prologue/epilogue checks in functions
  with local arrays/buffers.
- **Kernel support (`src/canary.rs`)**:
  - `__stack_chk_guard`: global 64-bit canary (`.data`), randomized at boot from the CSPRNG
    via `canary::init()` (never zero; fallback constant).
  - `__stack_chk_fail`: records a Critical `SecurityViolation` in the audit log, prints
    `[CANARY] kernel stack smashing detected — halting`, and halts (`cli; hlt`).
  - `self_test()`: verifies the guard is non-zero and probes a canary-protected frame to
    confirm the compiler placed the current guard above its local buffer
    (`canary_ok=true` in `hardening_ok` and the boot line;
    `[CANARY] guard=0x… protector=strong ok=true`).
  - `init()` is `#[inline(always)]` because a protected frame that updates the guard would
    load the old value in its prologue and compare against the new one in its epilogue,
    tripping itself (found and fixed during bring-up).
- **Userland support (`userland/rustos-sdk`)**: `__stack_chk_guard` (static guard) and
  `__stack_chk_fail` — writes `STACK_CANARY_TRIPPED` and exits with code 134 using raw
  syscalls (no recursion).
- **New Ring 3 program `canary_app.elf`** (`userland/canary_app`): prints `CANARY_ARMED`,
  then a `#[inline(never)]` helper overflows a 16-byte stack buffer with 64 volatile writes;
  the compiler epilogue detects the modified canary, calls `__stack_chk_fail`, prints
  `STACK_CANARY_TRIPPED` and terminates with exit code 134 (`CANARY_NOT_TRIPPED` is never
  printed). Observed in `test-ring3`: `spawned=24 reaped_now=31 total_reaped=33`; CI greps
  `CANARY_ARMED`, `STACK_CANARY_TRIPPED`, `canary_ok=true`, `[CANARY] guard=0x` and
  `total_reaped=33`.

## Verification
- `RUSTFLAGS="-D warnings -Z stack-protector=strong" cargo bootimage` for default + all
  `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33 (Ring 3 suite also passes with `-smp 2`); `-smp 2`
  test-boot exits 33 with `[CANARY] ... ok=true`; q35 (e1000 + e1000e + FAT32 + ext2 + NVMe)
  exits 33; CI grep simulation: 141/141 pass.
