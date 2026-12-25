# RustOS Secure Kernel (x86_64) — v2.1.0

نواة `no_std` مكتوبة بلغة Rust لمعمارية `x86_64`، تم التحقق من بنائها بدون تحذيرات (`RUSTFLAGS="-D warnings"`) وتشغيلها فعليًا على QEMU مع اختبارات أتمتة سريعة عبر `isa-debug-exit`.

## أبرز المميزات المنفّذة (`v2.1.0`)

1. **Quick Wins & CI**:
   - تثبيت نسخة Rust على `nightly-2026-12-22` في `rust-toolchain.toml` و`.github/workflows/check.yml`.
   - إنهاء اختبارات QEMU فورًا باستخدام جهاز `isa-debug-exit` (`port 0xf4`, exit code `33` للنجاح).
   - بناء خالٍ تمامًا من التحذيرات (`RUSTFLAGS="-D warnings"`) لكل الأوضاع.
   - تحويل `BootInfoFrameAllocator` لمخصص عام `FRAME_ALLOCATOR: Mutex<Option<...>>` مع O(1) free-list لاسترجاع الإطارات الفيزيائية.

2. **Multi-Process Ring 3 حقيقي (`v2.0.8`+)**:
   - مساحة عناوين مستقلة لكل عملية (`CR3`) تنسخ خرائط النواة فقط وتُخفي `PDPT[1]` (`0x4000_0000..0x7FFF_FFFF`) لتعزل كل عملية بالكامل.
   - إطارات `iretq` ومكدسات مستخدم خاصة لكل عملية، مع `user_mode_trampoline` يُصفّر سجلات النواة قبل الدخول إلى Ring 3، وتحديث `TSS.RSP0` و`CURRENT_KERNEL_RSP` عند كل تبديل سياق.
   - تفعيل `SYS_GETPID` و`SYS_YIELD` و`SYS_EXIT` + `reap_terminated()` لاسترجاع الإطارات الفيزيائية وجداول الصفحات.
   - إثبات عزل الأخطاء: عمليتا Ring 3 (`fault_pf.elf` و`fault_gp.elf`) توقعان بـ `#PF` و`#GP` وتظل النواة وباقي العمليات سليمة وتُسترجع مواردهما.
   - Guard Pages حقيقية غير مربوطة بين مكدسات النواة (`KERNEL_STACK_ARENA_BASE`).

3. **إدارة الذاكرة (Memory & Heap)**:
   - تفعيل `alloc` ومخصص Kernel Heap (`LinkedListAllocator` متماسك/coalescing بمساحة 1 MiB) مع اختبار ذاتي لـ `Box`/`Vec`/`String`.
   - تتبع وتحرير الإطارات الفيزيائية (`free_stack`) وإعادة استخدامها عند إنهاء العمليات أو استدعاء `SYS_MUNMAP`.
   - استدعاءات `SYS_BRK` و`SYS_MMAP` و`SYS_MUNMAP` للمستخدم مع فرض `W^X` صارم (رفض أي صفحة قابلة للكتابة والتنفيذ معًا).

4. **الأمان والحماية (Hardening)**:
   - فحص `CPUID` وتفعيل `CR4.SMEP` و`CR4.SMAP` (مع حراس `stac`/`clac` داخل `copy_from_user`/`copy_to_user`) و`CR4.UMIP`.
   - صلاحيات لكل عملية (`SyscallCaps` bitmask allowlist) تمنع أي syscall غير مصرح به (مُختبرة بـ `sandbox.elf`).
   - ترقية سجل التدقيق الأمني (`src/security_log.rs`) من `FNV-1a` إلى **SHA-256** (FIPS 180-4) مع `anchor_hash` عند لفّ الـ ring buffer واختبار متجه NIST `"abc"`.
   - مسار `SYSCALL`/`SYSRET` السريع عبر MSRs (`EFER.SCE`, `IA32_STAR`, `IA32_LSTAR`, `IA32_FMASK`) مع فحص canonical `RCX`، إلى جانب `int 0x80` و`SYS_READ` و`copy_to_user`.
   - ASLR مبسط لمكدسات المستخدم عبر `RDRAND` مع `RDTSC` وSplitMix64.

5. **التفاعل والبرامج (Interactive OS)**:
   - Driver كامل للكيبورد PS/2 (Scancode Set 1 + Shift/CapsLock + ring buffer) + قراءة تسلسلية من COM1.
   - Shell تفاعلي يعمل على VGA وSerial بالأوامر: `help`, `ps`, `mem`, `log`, `verify`, `spawn`, `kill`, `reap`, `aslr`, `ipc`, `clear`, `reboot`.
   - محمّل **ELF64** مع فرض `W^X` على كل segment (`PT_LOAD`) + `initrd` مدمج (`hello`, `fast`, `ipc_tx`, `ipc_rx`, `sandbox`, `fault_pf`, `fault_gp`) ومُولّد بـ `scripts/build_initrd.py`.
   - قنوات **IPC** محدودَة بين عمليات Ring 3 (`SYS_IPC_CREATE`, `SYS_IPC_SEND`, `SYS_IPC_RECV`).

## أوامر البناء والاختبار

```bash
# البناء الافتراضي التفاعلي (Shell)
RUSTFLAGS="-D warnings" cargo bootimage

# اختبارات الأتمتة السريعة عبر isa-debug-exit (exit code 33 = نجاح)
RUSTFLAGS="-D warnings" cargo bootimage --features test-boot
RUSTFLAGS="-D warnings" cargo bootimage --features test-ring3
RUSTFLAGS="-D warnings" cargo bootimage --features test-ro-fault
RUSTFLAGS="-D warnings" cargo bootimage --features test-nx-fault

# تشغيل على QEMU
qemu-system-x86_64 \
  -drive format=raw,file=target/x86_64-rust_os/debug/bootimage-rust_os.bin \
  -display none -serial stdio -no-reboot \
  -cpu qemu64,+smep,+smap,+umip,+rdrand \
  -device isa-debug-exit,iobase=0xf4,iosize=0x04
```

## مراحل متقدمة لاحقة (Roadmap)
- استبدال PIC 8259 بـ APIC / IOAPIC ومؤقت أعلى دقة.
- SMP (تعدد الأنوية).
- VirtIO للقرص والشبكة.
- نظام ملفات (RamFS / FAT32 للقراءة).
