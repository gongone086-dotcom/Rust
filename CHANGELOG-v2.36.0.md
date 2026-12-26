# RustOS Secure Kernel v2.36.0

## Additions (user accounts + login)
- **`src/users.rs`**: static user account table (`root` uid/gid 0, `user` 1000, `guest` 1001)
  with salted SHA-256 password digests (`SHA-256("rustos-v1:" || name || password)`);
  `authenticate(name, password)` compares digests in constant time and returns `(uid, gid)`;
  `name_of(uid)` maps back to the account name; `users::self_test()` (`users_ok=true` in
  `hardening_ok` and the boot line).
- **`SYS_LOGIN (41)`** (`CAP_LOGIN`): `(name_ptr, name_len, pass_ptr, pass_len)` — on success
  switches the calling process's UID/GID to the authenticated account and returns the UID;
  failed attempts return `-4 (PermissionDenied)` and are logged to the audit trail as a
  security violation. Success is logged as `[LOGIN] uid=N (name) logged in`.
- **Process**: `process::set_current_credentials(uid, gid)` for the authenticated switch.
- **Shell**: `whoami` (uid/gid + account name) and `login <name> <password>` commands.
- **SDK**: `login(name, password) -> Result<u32, i64>`.
- **New Ring 3 program `login_app.elf`** (`userland/login_app`): wrong password rejected
  (`LOGIN_DENY_OK`), `user`/`user` switches to uid/gid 1000 (`LOGIN_USER_OK`), `root`/`root`
  restores uid/gid 0 (`LOGIN_ROOT_OK`), unknown account rejected (`LOGIN_UNKNOWN_OK`).
- **Observed in `test-ring3`**: `spawned=21 reaped_now=24 total_reaped=25` with all `LOGIN_*`
  markers; CI greps the markers, `users_ok=true` and `total_reaped=25`.

## Verification
- `RUSTFLAGS="-D warnings" cargo bootimage` for default + all `test-*` features: clean.
- QEMU i440fx: all 6 suites exit 33; q35 (e1000 + FAT32 + ext2 + NVMe) `test-boot` exits 33;
  CI grep simulation: 115/115 checks pass.
