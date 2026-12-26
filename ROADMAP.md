# RustOS — خريطة التطوير (Roadmap)

> الحالة الحالية: **v2.44.0** — نواة x86_64 أحادية النواة (Uniprocessor) بـ Ring 3 multi-process،
> إدارة ذاكرة افتراضية/فيزيائية، جدولة استباقية، IPC، RamFS، ELF64، وسجل تدقيق HMAC-SHA256،
> مع توسيع ديناميكي للـKernel Heap وOOM handler وCrashRecord، ودعم ELF PIE (ET_DYN + ASLR)، تعداد PCI، واكتشاف جداول ACPI، وBARs/Capabilities لأجهزة PCI، ووصول ECAM عبر MCFG، وأول درايفر تخزين AHCI (قراءة أقراص SATA)، وFAT32 قراءة/كتابة فوقه، وطبقة VFS موحّدة، ومجلدات فرعية وحذف في FAT32، وتشغيل HPET وقراءة IOAPIC/LAPIC، وPartition Manager + Ext2 قراءة/كتابة، وإدارة طاقة ACPI (shutdown/reboot)، ودعم LFN وBlock Cache، وThreads أساسية عبر `SYS_CLONE`، وإنشاء أسماء FAT32 الطويلة، وSignals أساسية، وFutex/Waitpid للـThreads، وماوس PS/2 (IRQ12)، وRust SDK للـRing 3، وTLS لكل Thread، ووضع APIC (مؤقت LAPIC بتردد 100Hz + توجيه IOAPIC للكيبورد/COM1/الماوس)، وSignal handlers في user-space عبر `SYS_SIGACTION`/`SYS_SIGRETURN`/`SYS_SIGPROCMASK`، وبداية الشبكات: درايفر e1000 + Ethernet/ARP/IPv4/ICMP echo + UDP + DHCP client + DNS resolver + Socket API أولية (UDP/DNS/NET_INFO) وتطبيق Ring 3 شبكي، ودرايفر NVMe (طوابير Admin + I/O وقراءة/كتابة كتل)، وVFS file descriptors للمستخدم (open/read/write/close/size)، وTCP مصغّر (اتصال/بيانات/إغلاق عبر loopback + syscalls)، وKPTI-lite (CR3 مقيّد لـRing 3 + تبديل CR3 عند الدخول/الخروج)، وصلاحيات ملفات + UID/GID + روابط رمزية، وحسابات مستخدمين + تسجيل دخول، وطبقة Block Device موحّدة (AHCI+NVMe) وPage Cache 128KiB، وبداية SMP (تشغيل APs عبر SIPI + per-CPU GS + LAPIC + IPIs + TLB shootdown)، وإنشاء عمليات من user-space (`SYS_SPAWN`) + daemons + detach threads + مكدسات Threads من النواة، وTCP موثوق (مؤقّت إعادة إرسال RTO + backoff + fast retransmit + نافذة + استقبال من NIC)، وVFS dentry cache + أرقام inode، وPCI MSI (برمجة capability + اختبار تسليم حقيقي عبر e1000e)، وStack Canaries للنواة وUserland.
>
> الرموز: ✅ منفّذ ومغطّى باختبار — 🟡 جزئي/أساس موجود — ⛔ مخطط (لم يبدأ)

---

## 1. أساسيات نظام التشغيل (Kernel)

| الإضافة | الحالة | الوضع الحالي / المطلوب |
|---|---|---|
| SMP Support | 🟡 | APs online عبر INIT/SIPI + ترامبولين + per-CPU GS + LAPIC + **IPI ping وTLB shootdown عبر LAPIC ICR** ومقاطعات IDT 0xF1/0xF2 (v2.38.0–v2.39.0، حتى 4 CPUs)؛ المتبقي: جدولة/run queues على APs، IPI reschedule للجدولة، تدقيق spinlocks، swapgs. |
| Preemptive Scheduler | ✅ | جدولة Round-Robin استباقية عبر مؤقت LAPIC الدوري 100Hz (أو PIT كرجوع) مع `TIME_SLICE_TICKS = 5` وتبديل CR3/TSS.RSP0/SYSCALL stack. |
| Thread Management | ✅ | Threads + futex + join + TLS + **detach (`SYS_DETACH`) ومكدسات Threads ديناميكية من النواة (`SYS_CLONE` مع `stack_top=0`)** (v2.19.0–v2.40.0)؛ (الأولوية/المجموعات لاحقًا). |
| Virtual Memory Manager | ✅ | Page tables لكل عملية (`CR3` خاص + `PDPT[1]` معزول)، VMA registry لـ `mmap/munmap`، W^X، guard pages، SMEP/SMAP/UMIP، NX. |
| Physical Memory Manager | ✅ | Bitmap frames (حتى 512 MiB) مع حماية double-free، إحصاءات دقيقة، وإعادة كل الإطارات عند `reap`. |
| Kernel Heap Expansion | ✅ | Heap ابتدائي 2 MiB ينمو تلقائياً بكتل 256 KiB حتى 16 MiB عند OOM (`grow_kernel_heap` + `extend_region`) مع rollback ودمج كتل، ومُختبر بـ`self_test_heap_growth`. |
| OOM Handler | ✅ | `#[alloc_error_handler]` يسجّل `size/align` في سجل التدقيق + `CrashInfo`، يطبع VGA/Serial، ويخرج QEMU بفشل في CI. |
| Kernel Panic Recovery | ✅ | `CrashInfo { kind, vector, error_code, rip, cr2, cr3, pid }` تُسجَّل عند `#PF/#GP/الاستثناءات/panic/OOM` وتُعرض بأمر `crash`. (إعادة التشغيل التلقائي لاحقاً.) |

## 2. إدارة العمليات والتطبيقات

| البند | الحالة | ملاحظات |
|---|---|---|
| Process Lifecycle كامل | ✅ | `spawn_kernel/spawn_user_elf → Ready/Running → Terminated → reap` مع استرجاع كل الإطارات (بما فيها Kernel Stack). |
| إنشاء وحذف العمليات | ✅ | `SYS_EXIT` + `kill` + `reap_terminated`. |
| Threads وSynchronization | 🟡 | Threads + futex blocking wait/wake + waitpid join (v2.19.0–v2.22.0)؛ المطلوب TLS وspinlocks للنواة (SMP). |
| User/Kernel Mode Isolation | ✅ | GDT/TSS/Ring 3 + `iretq` trampoline + CR3 منفصل + اختبارات `iso_a/iso_b` وعزل الأخطاء. |
| Signals | ✅ | `SYS_KILL` + إجراءات افتراضية (v2.21.0) + **signal handlers في user-space**: `SYS_SIGACTION`/`SYS_SIGPROCMASK`/`SYS_SIGRETURN` مع تسليم عند العودة إلى Ring 3 ومن المؤقت + `sighandler.elf` (v2.27.0). (المتبقي: إشارات متعددة قياسية مثل SIGKILL غير القابل للحجب.) |
| System Calls ABI مستقر | ✅ | 43 syscall عبر `int 0x80` و`SYSCALL/SYSRET` مع capability allowlist وأكواد أخطاء موحدة، موثّقة بالكامل في `docs/SYSCALL-ABI.md` (v2.17.0–v2.44.0). |
| Dynamic Linking | 🟡 | `ET_DYN` (PIE) مدعوم الآن مع قاعدة تحميل عشوائية (v2.5.0)؛ المطلوب `.so` + PLT/GOT + dynamic loader. |
| ELF64 Loader متكامل | ✅ | تحقق كامل من الترويسة، نقطة الدخول داخل مقطع تنفيذي، `p_align`، دمج صلاحيات الصفحات المشتركة مع رفض `W+X`. |
| Process Permissions | 🟡 | `SyscallCaps` bitmask + ملكية قنوات IPC + UID/GID (`SYS_GETUID/SETUID/GETGID/SETGID`) وصلاحيات ملفات RamFS (v2.35.0)؛ المتبقي: ACL/مجموعات متعددة. |
| Background Processes | 🟡 | العمليات تُجدول في الخلفية + **daemons عبر `SYS_SPAWN` مع `SPAWN_DETACHED` (إعادة تدوير تلقائية)** (v2.40.0)؛ المتبقي: جلسات/مجموعات عمليات. |

## 3. نظام الملفات والتخزين

| البند | الحالة | ملاحظات |
|---|---|---|
| VFS (Virtual File System) | ✅ | VFS + file descriptors + metadata/أذونات/روابط رمزية في RamFS + **dentry cache (64 خانة LRU) وأرقام inode مع إبطال عند التعديل** (v2.32.0–v2.42.0)؛ (inodes حقيقية من FAT32/ext2 لاحقًا). |
| FAT32 | ✅ | قراءة/كتابة/حذف + مجلدات فرعية (v2.13.0) + قراءة وإنشاء الأسماء الطويلة LFN مع اسم مختصر فريد (v2.18.0–v2.20.0). |
| Ext2 | ✅ | قراءة وكتابة عبر VFS على `/ext2`: تخصيص/تحرير كتل وinodes، إنشاء/استبدال/حذف ملفات ومجلدات فارغة، كتل مباشرة + غير مباشرة مفردة (v2.16.0)؛ غير مباشرة مزدوجة للكتابة/journaling لاحقاً. |
| RamFS محسّن | ✅ | حدود 64 ملف/128 KiB/16 KiB للملف، تحقق أسماء، قراءة zero-copy عبر `with_file`، حماية read-only. |
| Block Device Driver | 🟡 | طبقة `blockdev` موحّدة (AHCI + NVMe) بأجهزة 512B مع `info`/`read_sector`/`write_sector` (v2.37.0)؛ المتبقي: مقاطعات/MSI وqueued I/O. |
| SATA/AHCI | ✅ | اكتشاف المتحكم، تهيئة المنفذ، IDENTIFY، وقراءة قطاعات DMA (v2.9.0)؛ الكتابة/queued commands لاحقاً. |
| NVMe Driver | ✅ | اكتشاف PCI، BAR0 MMIO، Admin queues + IDENTIFY + Create I/O CQ/SQ، قراءة/كتابة كتل (512B/4KB) مع اختبار marker + write/read-back (v2.31.0)؛ المتبقي: مقاطعات/MSI-X وqueued I/O متعدد. |
| Partition Manager | ✅ | قراءة MBR (4 مدخلات) وGPT (protective MBR + EFI PART + مدخلات 128 بايت) + أمر `parts` (v2.15.0). |
| File Permissions | 🟡 | UID/GID لكل عملية + owner/mode في RamFS + فرض القراءة/الكتابة في `SYS_FS_OPEN` + `SYS_FS_STAT`/`SYS_FS_CHMOD` (v2.35.0)؛ المتبقي: أذونات FAT32/ext2 وchown. |
| Symbolic Links | 🟡 | روابط رمزية في RamFS (`SYS_FS_SYMLINK`/`SYS_FS_READLINK`) مع متابعتها في VFS (v2.35.0)؛ المتبقي: روابط على FAT32/ext2. |
| File Caching | ✅ | Page cache write-through بـ256 سطرًا (128 KiB، LRU) فوق `blockdev` مشترك لـFAT32/ext2/partition (v2.37.0)؛ (كتل أكبر/read-ahead لاحقًا). |
| Journaling FS | ⛔ | لاحقاً (ext3/ext4-like). |

## 4. تعريفات الأجهزة (Hardware Drivers)

| التعريف | الحالة | ملاحظات |
|---|---|---|
| PCIe | 🟡 | تعداد PCI + `lspci` (v2.5.0)، BARs/capabilities/command (v2.7.0)، ECAM من MCFG مع fallback (v2.8.0)، **MSI: برمجة capability + تسليم حقيقي عبر LAPIC (متجه 0x50) على e1000e** (v2.43.0)؛ المتبقي: MSI-X table + مقاطعات داخل الدرايفرات + xHCI. |
| ACPI | 🟡 | اكتشاف RSDP/RSDT/XSDT وتحليل FACP/MADT/HPET/MCFG (v2.6.0)، تشغيل HPET وقراءة IOAPIC/LAPIC (v2.14.0)، وإدارة الطاقة S5 shutdown/reboot عبر FADT (v2.17.0)؛ المطلوب تحويل المقاطعات لـIOAPIC/APIC timer ونوم S3. |
| USB / xHCI | ⛔ | يحتاج PCIe + مؤقت عالي الدقة. |
| USB HID | ⛔ | ماوس/كيبورد فوق xHCI (يوجد حالياً PS/2 mouse عبر i8042/IRQ12 في v2.23.0). |
| AHCI / NVMe | ✅ | AHCI (v2.9.0) + NVMe (v2.31.0) + طبقة block موحّدة (v2.37.0)؛ (مقاطعات/MSI لاحقًا). |
| Intel / AMD Audio | ⛔ | HDA controller + codec. |
| GPU Driver | ⛔ | يبدأ بـ framebuffer بسيط ثم virtio-gpu/Bochs. |
| Ethernet | 🟡 | درايفر e1000 (polling، QEMU user-mode net) (v2.28.0) + **دعم MSI مُتحقَّق على e1000e** (v2.43.0)؛ المتبقي: مقاطعات RX في الدرايفر + virtio-net. |
| Wi-Fi | ⛔ | لاحقاً (يتطلب 802.11 stack). |

## 5. الشبكات والإنترنت

| البند | الحالة | ملاحظات |
|---|---|---|
| Ethernet Stack | 🟡 | درايفر e1000 (polling) + تأطير Ethernet II (v2.28.0)؛ المتبقي: مقاطعات/MSI + virtio-net. |
| ARP / IPv4 / IPv6 | 🟡 | ARP (request/reply + كاش) + IPv4 + checksum (v2.28.0)؛ المتبقي: IPv6 + خيارات/تجزئة IPv4. |
| ICMP / UDP / TCP | ✅ | ICMP echo + UDP + TCP موثوق: SYN/SYN-ACK/ACK، بيانات مع ACK، FIN، checksum، **إعادة إرسال RTO مع backoff أُسّي + fast retransmit بعد 3 ACK مكررة + نافذة الطرف الآخر + استقبال TCP من NIC (`poll_tcp_rx`)** + خدمة loopback lossy للاختبار (v2.28.0–v2.41.0)؛ (خيارات TCP/SACK/window scaling لاحقًا). |
| DNS / DHCP | ✅ | DHCP client كامل (DISCOVER/OFFER/REQUEST/ACK + lease) + DNS A-record resolver (v2.29.0). |
| Socket API | 🟡 | syscalls UDP/TCP (connect/send/recv/close) + DNS/NET_INFO + loopback + تطبيقات Ring 3 `net_app.elf` و`tcp_app.elf` و`tcpretrans_app.elf` (v2.30.0–v2.41.0)؛ المتبقي: fd موحّد + bind/listen/accept. |
| TLS / Firewall | ⛔ | لاحقاً. |
| Network Configuration Manager | 🟡 | إعداد ديناميكي عبر DHCP (IP/mask/gateway/DNS/lease) (v2.29.0)؛ المتبقي: إعداد ثابت/واجهات متعددة. |

## 6. واجهة المستخدم GUI

| البند | الحالة | ملاحظات |
|---|---|---|
| Desktop Environment / Window Manager / Taskbar / Start Menu | ⛔ | userland مستقل عن النواة (framebuffer + IPC). |
| File Manager / Terminal / Settings / Notifications | ⛔ | — |
| Display Manager / Mouse Cursor / Compositor | ⛔ | يتطلب PS/2 mouse أو USB HID + double buffering. |

## 7. الأمان والحماية

| البند | الحالة | ملاحظات |
|---|---|---|
| User Account System | ✅ | جدول حسابات (root/user/guest) + كلمات مرور SHA-256 مملّحة + `SYS_LOGIN` + أوامر `whoami`/`login` (v2.36.0)؛ المتبقي: جلسات متعددة/شاشة دخول رسومية. |
| Permissions وCapabilities | 🟡 | capability allowlist لكل عملية (`CAPS_*`) + UID/GID وصلاحيات ملفات (v2.35.0). |
| ASLR | ✅ | stack slide عبر ChaCha20 DRBG. |
| Stack Canaries | ✅ | `-Z stack-protector=strong` للنواة وuserland + `__stack_chk_guard` عشوائي/`__stack_chk_fail` في النواة وSDK + `canary_ok` + `canary_app.elf` (v2.44.0). |
| Secure Boot | ⛔ | لاحقاً (توقيع الصور). |
| Kernel Address Space Isolation | 🟡 | KPTI-lite (v2.34.0): CR3 مستخدم مقيّد لا يعيّن heap النواة ولا physmap ولا MMIO/DMA، مع تبديل CR3 عند دخول/خروج syscall والمقاطعات؛ المتبقي: نسخة trampoline كاملة (بدون تعيين صورة النواة في CR3 المستخدم) + PCID. |
| Driver Isolation | ⛔ | drivers في Ring 3 (microkernel-style). |
| Process Sandboxing | ✅ | ملف `CAPS_SANDBOX_USER` + اختبار `sandbox.elf` + عزل CR3. |
| Audit Logging | ✅ | HMAC-SHA256 chain + anchor + NIST/RFC4231 self-tests. |
| CSPRNG | ✅ | ChaCha20-DRBG مزروع من RDRAND (retry) + RDTSC مع rekey لكل طلب. |
| Secure IPC | ✅ | استقبال lossless (لا فقد/قصّ عند خطأ العنوان)، ملكية قناة (`owner_pid`). |

## 8. أدوات المطورين

| البند | الحالة | ملاحظات |
|---|---|---|
| Rust SDK | ✅ | crate `userland/rustos-sdk` (`no_std`): أغلفة آمنة لكل الـ15 syscall + ثوابت الأخطاء/الحماية، و`rust_app` مبني عليه (v2.24.0)؛ المطلوب توزيع/توثيق أوسع. |
| C/C++ SDK | ⛔ | — |
| System Libraries | ⛔ | — |
| POSIX Compatibility Layer | ⛔ | — |
| Package Manager / Installer | ⛔ | — |
| Debugger / Kernel Tracing | ⛔ | يبدأ بـ serial logging + GDB stub. |
| Crash Dump Analyzer | ⛔ | مع `CrashRecord` في القسم 1. |
| Documentation Generator | ⛔ | — |

## 9. خريطة التطوير المقترحة (بالترتيب)

### Phase 1 — Kernel Stabilization (الأولوية الحالية)
- ✅ إصلاحات المراجعة الأمنية في v2.3.0: MMAP/VMA، ELF، IPC، Kernel Heap، RamFS، CSPRNG، Kernel Stack leaks، Keyboard/Shell.
- ✅ إضافات v2.4.0: Kernel Heap Expansion (ديناميكي) + OOM/`alloc_error_handler` + `CrashRecord`.
- ✅ إضافات v2.5.0: ELF PIE (`ET_DYN` + ASLR base) + تعداد PCI وأمر `lspci`.
- ✅ إضافات v2.6.0: اكتشاف وتحليل جداول ACPI (RSDP/RSDT/XSDT، MADT، HPET، MCFG) + أمر `acpi`.
- ✅ إضافات v2.7.0: BARs (mem32/mem64/io) + capabilities + command register + `lspci` موسّع.
- ✅ إضافات v2.8.0: PCIe ECAM عبر MCFG (MMIO config) + fallback لآلية #1 + اختبار اتساق.
- ✅ إضافات v2.9.0: درايفر AHCI — IDENTIFY + READ DMA EXT + فحص علامة النواة على القرص + أمر `ahci` + خطوة CI على q35.
- ✅ إضافات v2.10.0: FAT32 للقراءة فوق AHCI (تركيب تلقائي، `fatls`/`fatcat`، اختبار `HELLO.TXT`، صورة قرص مولّدة في CI).
- ✅ إضافات v2.11.0: FAT32 للكتابة — `WRITE DMA EXT`، إنشاء/استبدال ملفات، `fatwrite`، تحقق على القرص الفعلي.
- ✅ إضافات v2.12.0: طبقة VFS موحّدة (`/`, `/ram`, `/fat`) + أوامر `ls/cat/write/rm/mounts` + اختبار `vfs_ok`.
- ✅ إضافات v2.13.0: مجلدات فرعية + mkdir/rmdir (فارغ) + حذف ملفات في FAT32 + مسارات VFS متداخلة.
- ✅ إضافات v2.14.0: HPET (ساعة نانوثانية أحادية الاتجاه) + قراءة IOAPIC/LAPIC + أوامر `hpet`/`ioapic`.
- ✅ إضافات v2.15.0: Partition Manager (MBR/GPT) + Ext2 للقراءة عبر VFS (`/ext2`) + أوامر `parts`/`ext2ls`/`ext2cat`.
- ✅ إضافات v2.16.0: Ext2 للكتابة — تخصيص كتل/inodes، إنشاء/استبدال/حذف، مجلدات، `ext2write`/`ext2mkdir`/`ext2rm`.
- ✅ إضافات v2.17.0: إدارة طاقة ACPI (FADT PM1a_CNT shutdown + reset register reboot + أوامر `power`/`shutdown`) + توثيق `docs/SYSCALL-ABI.md`.
- ✅ إضافات v2.18.0: دعم أسماء FAT32 الطويلة (LFN قراءة) + كاش قطاعات write-through (64 سطر، LRU) + أمر `cache`.
- ✅ إضافات v2.19.0: Threads عبر `SYS_CLONE` (ذاكرة مشتركة + مكدس خاص + جدولة/إعادة تدوير آمنة) + `thread.elf`.
- ✅ إضافات v2.20.0: إنشاء أسماء FAT32 الطويلة (LFN write + short alias فريد + استبدال) + `lfn_write_ok`.
- ✅ إضافات v2.21.0: Signals أساسية — `SYS_KILL` + إجراءات افتراضية + `signal.elf` + `CAP_KILL`.
- ✅ إضافات v2.22.0: Futex (WAIT/Wake مع جدول منتظِرين) + `SYS_WAITPID` (join) + `futex.elf` + إعادة تدوير عمليات النواة + `MAX_PROCESSES=20`.
- ✅ إضافات v2.23.0: درايفر ماوس PS/2 (i8042 + IRQ12 + فك حزم 3 بايت) + أمر `mouse` + `mouse_ok`.
- ✅ إضافات v2.24.0: Rust SDK (`userland/rustos-sdk`) + إعادة بناء `rust_app` عليه (2232 بايت) وتضمينه في `initrd`.
- ✅ إضافات v2.25.0: TLS لكل Thread (`SYS_SET_TLS` + حفظ/استعادة IA32_FS_BASE في تبديل السياق) + `tls.elf` + `set_tls` في الـSDK.
- ✅ إضافات v2.26.0: وضع APIC — مؤقت LAPIC دوري 100Hz مُعاير عبر HPET + توجيه IOAPIC لـIRQ1/IRQ4/IRQ12 + EOI عبر LAPIC + `apic_ok`.
- ✅ إضافات v2.27.0: Signal handlers في user-space — `SYS_SIGACTION`/`SYS_SIGRETURN`/`SYS_SIGPROCMASK` + تسليم عند العودة إلى Ring 3 ومن المؤقت + إطار إشارة 48 بايت + `sighandler.elf`.
- ✅ إضافات v2.28.0: الشبكات — درايفر e1000 (RX/TX rings + DMA) + Ethernet/ARP/IPv4/ICMP echo + أمر `net` + اختبار `net_ok` على QEMU user-mode net.
- ✅ إضافات v2.29.0: UDP + DHCP client (عقد كامل) + DNS A-record resolver + تحديث أمر `net` وسطر `[NET]` + CI `dhcp_ok`/`dns_ok`.
- ✅ إضافات v2.30.0: Socket API أولية — `SYS_UDP_SEND`/`SYS_UDP_RECV`/`SYS_DNS_RESOLVE`/`SYS_NET_INFO` + loopback UDP echo + حفظ كامل السجلات في مسار SYSCALL + `net_app.elf` (SDK Rust).
- ✅ إضافات v2.31.0: درايفر NVMe — Admin/I/O queues + IDENTIFY + قراءة/كتابة كتل + أمر `nvme` + صورة اختبار وCI على q35.
- ✅ إضافات v2.32.0: VFS file descriptors — `SYS_FS_OPEN/READ/WRITE/CLOSE/SIZE` + جدول واصفات لكل عملية + `fs_app.elf` + إصلاح مكدس syscall (heap buffers).
- ✅ إضافات v2.33.0: TCP مصغّر — `SYS_TCP_CONNECT/SEND/RECV/CLOSE` + جدول اتصالات + loopback echo 127.0.0.1:8080 + `tcp_app.elf` + `tcp_ok`.
- ✅ إضافات v2.34.0: KPTI-lite — user PML4 مقيّد + زوج CR3 لكل عملية + تبديل CR3 في مساري syscall والمقاطعات + `kpti_self_test`.
- ✅ إضافات v2.35.0: UID/GID + صلاحيات ملفات RamFS (owner/mode) + روابط رمزية + `SYS_GETUID/SETUID/GETGID/SETGID/FS_STAT/FS_CHMOD/FS_SYMLINK/FS_READLINK` + `perm_app.elf`.
- ✅ إضافات v2.36.0: حسابات المستخدمين + `SYS_LOGIN` (SHA-256 مملّح) + `whoami`/`login` + `login_app.elf`.
- ✅ إضافات v2.37.0: طبقة `blockdev` موحّدة (AHCI+NVMe) + Page Cache 256 سطرًا (128KiB) + فحص أقسام عبر blockdev + أمر `blk` + `blk_ok`.
- ✅ إضافات v2.38.0: أساس SMP — MADT LAPIC IDs + ترامبولين SIPI + INIT/SIPI لكل AP + per-CPU GS + `[SMP] cpus/online` + `smp_ok`.
- ✅ إضافات v2.39.0: IPI ping + TLB shootdown + مقاطعات APs (IDT/GDT kernel + sti) + `ipi_acks`/`shootdown_acks`.
- ✅ إضافات v2.40.0: `SYS_SPAWN` (إنشاء عمليات + daemons) + `SYS_DETACH` + مكدسات Threads من النواة + إصلاح حفظ `r9` في مسار SYSCALL + مكدس نواة 32 KiB + `spawn_app.elf`.\n- ✅ إضافات v2.41.0: TCP موثوق — مؤقّت إعادة إرسال RTO + backoff أُسّي + fast retransmit + نافذة + استقبال من NIC + خدمة lossy loopback 8081 + `tcpretrans_app.elf`.\n- ✅ إضافات v2.42.0: VFS dentry cache (64 خانة LRU + عدّادات + إبطال) + أرقام inode في `VfsStat`/`SYS_FS_STAT`/SDK + `dentry_ok` + أمر `vfs` + `FS_INO_OK`.\n- ✅ إضافات v2.43.0: PCI MSI — `find_capability`/`msi_info`/`enable_msi`/`disable_msi` + `msi.rs` (اختبار تسليم عبر e1000e + LAPIC IRR) + أمر `msi` + `msi_ok` + CI جهاز e1000e.\n- ✅ إضافات v2.44.0: Stack Canaries — `-Z stack-protector=strong` للنواة/userland + `canary.rs` + `__stack_chk_guard/__stack_chk_fail` في SDK + `canary_app.elf` + `canary_ok`.\n- ⏭️ التالي: Dynamic Linking (.so + PLT/GOT)، أو جدولة متعددة النوى (per-CPU run queues + IPI reschedule)، أو MSI-X/مقاطعات الدرايفرات.
- **معيار القبول**: كل اختبارات `test-*` خضراء + اختبارات جديدة لـ threads/ELF PIE/OOM.

### Phase 2 — Hardware Foundation
- PCIe enumeration → APIC/IOAPIC + HPET → ACPI → AHCI/NVMe → xHCI/USB HID → SMP.
- **معيار القبول**: اكتشاف أجهزة QEMU (`-device ahci`, `-device qemu-xhci`) وقراءة/كتابة قطاع من القرص.

### Phase 3 — Storage & Networking
- VFS + FAT32 (قراءة ثم كتابة) → Partition Manager → Page Cache → ext2 → e1000/virtio-net → ARP/IPv4/ICMP/UDP/TCP → DNS/DHCP → Socket API.
- **معيار القبول**: mount قرص FAT32 وقراءة ملف، وping/HTTP عبر QEMU user-mode networking.

### Phase 4 — Userland
- SDK (Rust/C) + POSIX layer مبسط + shell متقدم (history/pipes) + package manager + debugger/tracing.
- **معيار القبول**: بناء برنامج Ring 3 بـ SDK وتشغيله عبر shell.

### Phase 5 — Desktop Environment
- framebuffer + compositor + window manager + taskbar + file manager + terminal + settings + notifications.
- **معيار القبول**: تشغيل نافذتين وتعامل ماوس/كيبورد.

### Phase 6 — Advanced / Hybrid
- SMP scaling، driver isolation، GPU/audio/power management، multi-user، remote desktop، hypervisor/containers/AI runtime لاحقاً.
- **معيار القبول**: تشغيل خدمات خلفية + واجهة رسومية معاً على أكثر من نواة.

---

## 10. Sprint القادم (مقترح تنفيذي)

1. ~~**Kernel Heap Expansion**~~ ✅ (v2.4.0): `allocator::extend_region()` + `memory::grow_kernel_heap()` تلقائياً عند OOM حتى 16 MiB.
2. ~~**CrashRecord**~~ ✅ (v2.4.0): `CrashInfo` عند `#PF/#GP/panic/OOM` و`crash` shell command.
3. **Threads (أساس)**: `ProcessControlBlock` يدعم `is_thread` + refcount لـ `UserAddressSpace` + `SYS_CLONE` مبسط.
4. ~~**ELF PIE (ET_DYN)**~~ ✅ (v2.5.0): تحميل بقاعدة عشوائية من DRBG + برنامج `pie.elf` يعمل فعلياً.
5. ~~**PCIe enumeration**~~ 🟡 (v2.5.0): تعداد PCI عبر mechanism #1 + `lspci` (ECAM لاحقاً).
