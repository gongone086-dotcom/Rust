# RustOS Secure Kernel (x86_64) — v2.2.0

نواة `no_std` مكتوبة بلغة Rust لمعمارية `x86_64`، تم التحقق من بنائها بدون تحذيرات (`RUSTFLAGS="-D warnings"`) وتشغيلها فعليًا على QEMU وGitHub Actions مع 6 حزم اختبار سريعة عبر `isa-debug-exit`.

## أبرز المميزات المنفّذة (`v2.2.0`)

1. **Quick Wins & CI**:
   - تثبيت نسخة Rust على `nightly-2026-12-22` في `rust-toolchain.toml` و`.github/workflows/check.yml`.
   - إنهاء اختبارات QEMU فورًا باستخدام جهاز `isa-debug-exit` (`port 0xf4`, exit code `33` للنجاح).
   - بناء خالٍ تمامًا من التحذيرات (`RUSTFLAGS="-D warnings"`) لكل الأوضاع.
   - `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"` في CI.

2. **Multi-Process Ring 3 حقيقي (`v2.0.8`+)**:
   - مساحة عناوين مستقلة لكل عملية (`CR3`) تنسخ خرائط النواة فقط وتُخفي `PDPT[1]` (`0x4000_0000..0x7FFF_FFFF`).
   - **إثبات عزل `CR3` صريح**: `iso_a.elf` و`iso_b.elf` بيشتغلوا في نفس الوقت على نفس العنوان الافتراضي `0x4000_2000` (`ISO_A_INTACT` و`ISO_B_ISOLATED`).
   - إطارات `iretq` ومكدسات مستخدم خاصة لكل عملية، مع `user_mode_trampoline` وتحديث `TSS.RSP0` و`CURRENT_KERNEL_RSP` عند كل تبديل سياق.
   - تفعيل `SYS_GETPID` و`SYS_YIELD` و`SYS_EXIT` + `reap_terminated()` لاسترجاع الإطارات الفيزيائية وجداول الصفحات.
   - عزل أخطاء Ring 3 (`fault_pf.elf` `#PF` و`fault_gp.elf` `#GP`) مع بقاء النواة وباقي العمليات سليمة واسترجاع 118 إطارًا فيزيائيًا في `test-ring3`.
   - Guard Pages حقيقية غير مربوطة بين مكدسات النواة ومُختبرة صراحةً بـ `test-kguard-fault`.

3. **إدارة الذاكرة (Memory & Heap)**:
   - تفعيل `alloc` ومخصص Kernel Heap (`LinkedListAllocator` متماسك/coalescing بمساحة 1 MiB) مع اختبار ذاتي لـ `Box`/`Vec`/`String`.
   - **Bitmap كامل للإطارات الفيزيائية** (يغطي حتى 512 MiB / 131,072 إطار في 16 KiB فقط مع حماية ضد double-free).
   - استدعاءات `SYS_BRK` و`SYS_MMAP` و`SYS_MUNMAP` للمستخدم مع فرض `W^X` صارم.

4. **الأمان والحماية (Hardening)**:
   - فحص `CPUID` وتفعيل `CR4.SMEP` و`CR4.SMAP` (مع حراس `stac`/`clac` في `copy_from_user`/`copy_to_user` + اختبار سلبي صريح `test-smap-fault`) و`CR4.UMIP`.
   - صلاحيات لكل عملية (`SyscallCaps` bitmask allowlist) تمنع أي syscall غير مصرح به (`sandbox.elf`).
   - ترقية سجل التدقيق الأمني (`src/security_log.rs`) إلى **HMAC-SHA256** بمفتاح إقلاع عشوائي (`RDRAND`/`RDTSC`) مع `anchor_hash` عند لفّ الـ ring buffer واختبارات **NIST** و**RFC 4231**.
   - مسار `SYSCALL`/`SYSRET` السريع عبر MSRs مع فحص canonical `RCX`، إلى جانب `int 0x80` و`SYS_READ` و`copy_to_user`.
   - ASLR مبسط لمكدسات المستخدم عبر `RDRAND` مع `RDTSC` وSplitMix64.

5. **التفاعل ونظام الملفات وبرامج Rust**:
   - Driver كامل للكيبورد PS/2 + استقبال COM1 عبر مقاطعة **IRQ4** مع ring buffer + دعم **Backspace مرئي على VGA**.
   - **RamFS** في الذاكرة مبني على `alloc` مع أوامر `ls`, `cat`, `write`, `rm` وحماية ملفات read-only (`motd`, `version`).
   - Shell تفاعلي يعمل على VGA وSerial بالأوامر: `help`, `ps`, `mem`, `log`, `verify`, `spawn`, `kill`, `reap`, `ls`, `cat`, `write`, `rm`, `aslr`, `ipc`, `clear`, `reboot`.
   - محمّل **ELF64** مع فرض `W^X` + `initrd` مدمج يشمل برنامج **Rust `no_std` حقيقي** ([userland/rust_app](userland/rust_app/src/main.rs), 2.3 KiB) يعمل في Ring 3 باستخدام `SYSCALL`/`SYSRET` و`SYS_BRK`!
   - قنوات **IPC** محدودة بين عمليات Ring 3 (`SYS_IPC_CREATE`, `SYS_IPC_SEND`, `SYS_IPC_RECV`).

## أوامر البناء والاختبار

```bash
# البناء الافتراضي التفاعلي (Shell + RamFS)
RUSTFLAGS="-D warnings" cargo bootimage

# اختبارات الأتمتة السريعة عبر isa-debug-exit (exit code 33 = نجاح)
RUSTFLAGS="-D warnings" cargo bootimage --features test-boot
RUSTFLAGS="-D warnings" cargo bootimage --features test-ring3
RUSTFLAGS="-D warnings" cargo bootimage --features test-ro-fault
RUSTFLAGS="-D warnings" cargo bootimage --features test-nx-fault
RUSTFLAGS="-D warnings" cargo bootimage --features test-smap-fault
RUSTFLAGS="-D warnings" cargo bootimage --features test-kguard-fault

# تشغيل على QEMU
qemu-system-x86_64 \
  -drive format=raw,file=target/x86_64-rust_os/debug/bootimage-rust_os.bin \
  -display none -serial stdio -no-reboot \
  -cpu qemu64,+smep,+smap,+umip,+rdrand \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

## مراحل متقدمة لاحقة (Roadmap)
- استبدال PIC 8259 بـ APIC / IOAPIC ومؤقت أعلى دقة.
- SMP (تعدد الأنوية) + `swapgs` per-CPU في `syscall_msr.rs`.
- VirtIO للقرص والشبكة.
- نظام ملفات دائم (FAT32 على `virtio-blk`) + طبقة VFS موحدة وBlocking Pipes/FDs.
- دعم `ET_DYN` (PIE) لـ ASLR لكود المستخدم.
