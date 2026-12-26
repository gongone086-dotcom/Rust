# RustOS Secure Kernel (x86_64) — v2.44.0

نواة `no_std` مكتوبة بلغة Rust لمعمارية `x86_64`، تم التحقق من بنائها دون تحذيرات (`RUSTFLAGS="-D warnings"`) وتشغيلها فعليًا على QEMU وGitHub Actions مع 6 حزم اختبار سريعة عبر `isa-debug-exit`.

## جديد `v2.44.0` — Stack Canaries للنواة وUserland

1. **`-Z stack-protector=strong`**: النواة (في `.cargo/config.toml` وCI) وكل تطبيقات Rust في userland تُبنى مع حماية مكدس، فيُدرج rustc فحص canary في بداية/نهاية الدوال التي تحتوي مصفوفات محلية.
2. **دعم النواة (`src/canary.rs`)**: `__stack_chk_guard` (قيمة 64-bit عشوائية من CSPRNG عند الإقلاع)، `__stack_chk_fail` (يسجّل Critical SecurityViolation + يطبع `[CANARY] kernel stack smashing detected — halting` + يوقف النواة)، و`self_test()` يتحقق أن الحارس غير صفري وأن الـcanary موجود فعلًا في إطار محمي → `canary_ok=true`.
3. **دعم Userland (SDK)**: `__stack_chk_guard` و`__stack_chk_fail` (يطبع `STACK_CANARY_TRIPPED` ثم يخرج بالكود 134 عبر syscalls خام دون تكرار).
4. **تطبيق `canary_app.elf`**: يطبع `CANARY_ARMED` ثم يفيض على مصفوفة 16 بايت بـ64 كتابة volatile فيكتشف الـepilogue تلف الـcanary → `STACK_CANARY_TRIPPED` وكود خروج 134.
5. **النتيجة**: `test-ring3`: `spawned=24 total_reaped=33` مع `[CANARY] guard=0x… protector=strong ok=true` في الإقلاع.

## جديد `v2.43.0` — PCI MSI (Message Signaled Interrupts) + اختبار تسليم حقيقي

1. **`src/pci.rs`**: `find_capability` يمشي قائمة الـcapabilities، `msi_info` يعيد `(MSI, MSI-X, addr64)`، `enable_msi(bus,dev,func, vector, lapic_id)` يبرمج عنوان الرسالة `0xFEE0_0000 | (lapic_id << 12)` وبيانات المتجه مع دعم العنوان 64-bit وتمكين MSI، و`disable_msi` يطفئه.
2. **`src/msi.rs`**: اختبار على كارت e1000e (`8086:10D3` الذي يدعم MSI وMSI-X): تعيين BAR0، تمكين MSI بالمتجه `0x50`، فتح الأسباب (`IMS`)، إطلاق مقاطعة تغيّر حالة الرابط عبر `ICS`، والتحقق من التسليم — إما عبر معالج IDT أو عبر بت LAPIC IRR (`ioapic::lapic_irr_pending`) لأن اختبارات الإقلاع تعمل والمقاطعات معطلة. ثم قناع الجهاز (`IMC`) وتعطيل MSI.
3. **`src/ioapic.rs`**: `lapic_irr_pending(vector)` لقراءة سجل IRR في Local APIC.
4. **النتيجة**: `[MSI] present=true msi=true msix=true addr64=true vector=0x50 delivered=1 ok=true` مع `msi_ok=true`؛ أمر Shell جديد `msi`؛ وCI يضيف جهاز `e1000e` ويتحقق من الفحوصات الجديدة.

## جديد `v2.42.0` — VFS Dentry Cache + أرقام Inode

1. **Dentry cache** (`src/vfs.rs`): كاش LRU بـ64 خانة يربط المسارات المحلولة ببيانات `VfsStat` (الحجم/المالك/الوضع/النوع/الـinode)؛ `stat` يخدم من الكاش عند الإصابة ويُدرج عند الفقدان، مع عدّادات `hits/misses/invalidations`.
2. **الإبطال**: كل تعديل (`write`/`write_owned`/`remove`/`mkdir`/`set_mode`/`symlink`) يُبطل المسار وأبناءه، فلا تُخدَّم بيانات قديمة أبدًا.
3. **أرقام inode**: `VfsStat.ino` (FNV-1a لـ(الـmount + المسار)، ثابت وغير صفري؛ 1..4 للجذر ونقاط التركيب)، ويُضاف إلى لقطة `SYS_FS_STAT` في البايتات `[24..32]` وSDK `FsStat.ino`.
4. **الاختبار**: `vfs::cache_self_test()` → `dentry_ok=true` (إصابة الكاش + ثبات inode + إبطال عند الكتابة/الحذف + ثبات بعد flush)؛ أمر Shell جديد `vfs`؛ و`fs_app.elf` يتحقق من inode ثابت (`FS_INO_OK`).

## جديد `v2.41.0` — TCP موثوق: إعادة إرسال + مؤقّتات + نافذة + استقبال من NIC

1. **مؤقّت إعادة الإرسال (RTO)**: كل مقطع بيانات غير مؤكَّد يُحفظ ويُعاد إرساله عند انتهاء المهلة (120ms مع backoff أُسّي حتى 2s)، ويُلغى عند وصول ACK يغطي `snd_nxt`.
2. **Fast retransmit**: ثلاثة ACKs مكررة تُطلق إعادة إرسال فورية.
3. **النافذة**: `send` يحترم نافذة الطرف الآخر المعلَنة في ترويسة TCP، ويرفض مقطعًا ثانيًا أثناء وجود مقطع في الطيران.
4. **استقبال من NIC**: `net::poll_tcp_rx()` يستهلك حلقات e1000 ويمرّر مقاطع IPv4/TCP إلى `tcp::input_segment`، وتستدعيه حلقات `connect`/`recv`.
5. **خدمة lossy للاختبار**: `127.0.0.1:8081` تُسقط أول مقطع بيانات مرة واحدة لكل اتصال؛ الاختبار الذاتي وتطبيق Ring 3 `tcpretrans_app.elf` يتحققان من استرجاع البيانات عبر إعادة الإرسال (`TCP_RETRANS_OK`، `[TCP] ... retransmits=1`).

## جديد `v2.40.0` — إنشاء عمليات من user-space + daemons + Threads detach + مكدسات Threads من النواة

1. **`SYS_SPAWN (42)`** (`CAP_SPAWN`): ينشئ عملية ابن من برنامج initrd (مساحة عنوان مستقلة، ترث صلاحيات وUID/GID الأب)؛ العلم `SPAWN_DETACHED` يجعلها daemon خلفي يُعاد تدويره تلقائيًا.
2. **`SYS_DETACH (43)`** (`CAP_DETACH`): يفصل Thread (أو النفس) فلا يمكن ضمه بـ`SYS_WAITPID` ويُعاد تدويره تلقائيًا عند الخروج.
3. **مكدس Thread من النواة**: `SYS_CLONE(entry, 0)` يخصص مكدس مستخدم 16 KiB (4 صفحات + صفحة guard) في منطقة مخصصة (`0x5000_0000`، خطوة 64 KiB) داخل مساحة العنوان المشتركة.
4. **إصلاحان مهمان**: مسار `SYSCALL/SYSRET` كان يستخدم `r9` كمساحة مؤقتة لعنوان مكدس المستخدم فيُتلف `r9` بعد كل syscall — الآن يُستعاد RSP بـ`pop rsp` من أعمق خانة في مكدس النواة؛ ومكدسات النواة رُفعت من 16 KiB إلى 32 KiB لأن `SYS_SPAWN` → `load_elf64_at` كان يطفح فوق صفحة الـguard (double fault).
5. **تطبيق Ring 3 جديد `spawn_app.elf`**: spawn + wait (`SPAWN_WAIT_OK`)، daemon (`SPAWN_DAEMON_OK`)، Thread بمكدس من النواة + join (`KSTACK_JOIN_OK`)، detach + رفض waitpid (`DETACH_OK`) → `test-ring3`: `spawned=22 total_reaped=31`.

## جديد `v2.39.0` — SMP: IPIs + TLB Shootdown + مقاطعات لكل CPU

1. **تمكين المقاطعات على APs**: الترامبولين يحمّل GDTR النواة (0x8f60) ويعيد تحميل CS بـ`retfq` إلى 0x08، ثم يحمّل IDTR (0x8f50)، و`smp_ap_main` يفعّل `sti` قبل حلقة `hlt`.
2. **متجهات IPI**: `0xF1` (reschedule/ping) و`0xF2` (TLB shootdown) في IDT → `smp::handle_ipi` يحدّث عدّاد per-CPU (offset 40/48 في `PerCpuArea`)، يفلش TLB المحلي لـ0xF2، ويرسل LAPIC EOI.
3. **`ping_all()` و`tlb_shootdown()`**: بث IPI بنمط Fixed Delivery لكل CPU عبر LAPIC ICR وانتظار الإقرارات (200ms)، مع `memory::flush_tlb_local()`.
4. **الاختبار**: `[SMP] cpus=2 online=2 ... ipi_acks=1 shootdown_acks=1` و`smp_ok=true` (مع `-smp 4`: `ipi_acks=3 shootdown_acks=3`).

## جديد `v2.38.0` — SMP: تشغيل المعالجات الإضافية (SIPI + per-CPU GS + LAPIC/IPI)

1. **`src/acpi.rs`**: تسجيل LAPIC IDs لكل المعالجات المفعّلة من MADT.
2. **`src/smp.rs`**: ترامبولين من Real Mode → 32-bit → 64-bit يُنسخ إلى 0x8000 (`lgdt`، PAE، CR3 = kernel PML4، EFER.LME|NXE، CR0.PG|PE، قفزات بعيدة عبر GDT 0x08/0x10/0x18، مكدس خاص ورقم CPU من منطقة 0x8f00، ثم `smp_ap_main`).
3. **تسلسل INIT → SIPI → SIPI** عبر LAPIC ICR لكل AP مع مهلة انتظار وإعادة SIPI؛ كل AP يحصل على مكدس نواة خاص (خانات 29..31)، يفعّل LAPIC الخاص به، يضبط `IA32_GS_BASE` إلى `PerCpuArea` (مؤشر ذاتي، رقم CPU، LAPIC ID، عدّاد، علم online) ثم يبقى في `cli; hlt`.
4. **النتيجة**: `[SMP] cpus=2 online=2 bsp_lapic=0 ap_lapics=[1]` و`smp_ok=true` (تم اختبار `-smp 2` و`-smp 4`)، وCI يشغّل خطوة boot بـ`-smp 2`.
5. **ملاحظة**: هذه أساس SMP — المجدول ما زال على BSP؛ المتبقي: run queues لكل CPU + IPIs + TLB shootdown.

## جديد `v2.37.0` — طبقة Block Device موحّدة + Page Cache (256 سطرًا)

1. **`src/blockdev.rs`**: سجل موحّد يعرض كل أقراص AHCI (الفهرس = خانة AHCI) ثم NVMe namespace (إن وُجد) كأجهزة قطاعات 512 بايت: `device_count`/`info`/`read_sector`/`write_sector`/`is_nvme`، ويوجّه الطلبات إلى AHCI أو NVMe.
2. **Page Cache**: سعة الكاش ارتفعت من 64 إلى **256 سطرًا (128 KiB)** مع LRU، والقراءة/الكتابة تمر عبر `blockdev` فيعمل الكاش مع NVMe أيضًا.
3. **Partition scanner**: يقرأ عبر `blockdev`، وسطر `[BLK]` في `test-boot` يعرض كل جهاز (`dev=3 kind=nvme model='QEMU NVMe Ctrl' ...`)، و`blk_ok=true` في `hardening_ok` وسطر الإقلاع.
4. **Shell**: أمر `blk` جديد لعرض الأجهزة.

## جديد `v2.36.0` — حسابات المستخدمين + تسجيل الدخول

1. **جدول حسابات (`src/users.rs`)**: حسابات `root` (uid/gid 0)، `user` (1000)، `guest` (1001) وكلمات المرور مخزنة كـdigests بـSHA-256 مملّح (`SHA-256("rustos-v1:" || name || password)`) وتُقارن بزمن ثابت.
2. **`SYS_LOGIN (41)`** (`CAP_LOGIN`): يتحقق من الاسم/كلمة المرور ويحوّل uid/gid العملية للحساب المطابق ويعيد الـuid، أو `-4` عند الفشل مع تسجيل الحدث في سجل التدقيق.
3. **Shell**: `whoami` و`login <name> <password>`؛ وSDK: `login(name, password)`.
4. **تطبيق Ring 3 جديد `login_app.elf`**: كلمة مرور خاطئة مرفوضة (`LOGIN_DENY_OK`)، `user/user` → 1000 (`LOGIN_USER_OK`)، `root/root` → 0 (`LOGIN_ROOT_OK`)، حساب مجهول مرفوض (`LOGIN_UNKNOWN_OK`).
5. **النتيجة**: `test-ring3`: `spawned=21 total_reaped=25` مع `users_ok=true` وكل مؤشرات `LOGIN_*`.

## جديد `v2.35.0` — صلاحيات الملفات + UID/GID + الروابط الرمزية

1. **بيانات اعتماد العمليات**: كل PCB يحمل `uid`/`gid` (الافتراضي 0 = root)، مع `SYS_GETUID (33)`، `SYS_SETUID (34)` (root يبدّل لأي UID، وغير root لا يغيّر)، `SYS_GETGID (35)`، `SYS_SETGID (36)`.
2. **RamFS metadata**: كل ملف يخزن `uid/gid/mode` وهدف symlink اختياريًا؛ `write_owned` يضبط المالك عند الإنشاء (0644 للملفات الجديدة، 0444 لملفات النظام للقراءة فقط)، مع `stat`/`set_mode`/`symlink`/`readlink`.
3. **VFS**: `stat`/`write_owned`/`set_mode`/`symlink`/`readlink`، و`read`/`write`/`stat` تتبع الروابط الرمزية (حتى 4 مستويات).
4. **واصفات الملفات**: `fd::open` يفرض بتات القراءة/الكتابة (owner/group/other، وroot يتجاوز)، والملفات الجديدة مملوكة للمُنشئ؛ `chmod` للمالك أو root فقط؛ واختبار ذاتي `perm_ok=true`.
5. **4 syscalls جديدة**: `SYS_FS_STAT (37)` (لقطة 32 بايت)، `SYS_FS_CHMOD (38)`، `SYS_FS_SYMLINK (39)`، `SYS_FS_READLINK (40)` + أغلفة SDK + تطبيق Ring 3 `perm_app.elf` (يُسقط صلاحياته إلى 1000 ويتحقق من المنع/السماح/chmod/الروابط الرمزية).
6. **النتيجة**: `test-ring3`: `spawned=20 total_reaped=24` مع `PERM_OWNER_OK`/`PERM_DENY_OK`/`PERM_CHMOD_OK`/`PERM_SYMLINK_OK`/`PERM_READLINK_OK`.

## جديد `v2.34.0` — KPTI-lite (عزل جداول صفحات Ring 3 + تبديل CR3)

1. **CR3 مزدوج لكل عملية**: `create_user_address_space()` يبني الآن **user PML4** مقيّدًا (`user_pml4_phys`) يُستخدم أثناء تشغيل Ring 3: `PML4[0]` لمساحة المستخدم، و`PML4[0x88]` لـPDPT خاص يحتفظ فقط بصورة النواة (PDPT 0x110) ومكدسات النواة (PDPT 0x112) — بينما **heap النواة (0x111) ومنطقة MMIO/DMA (0x113) وخريطة الذاكرة الفيزيائية** كلها **غير مُعيَّنة** في CR3 المستخدم.
2. **تتبع زوج CR3**: `CURRENT_KERNEL_CR3`/`CURRENT_USER_CR3` تُحدَّثان عند كل تبديل سياق، مع `enter_kernel_cr3()`/`leave_kernel_cr3()`.
3. **التبديل عند الدخول والخروج**: مساري `SYSCALL/SYSRET` و`int 0x80` يبدّلان إلى CR3 النواة عند الدخول ويعيدان CR3 المستخدم قبل العودة؛ `user_mode_trampoline` يحمّل CR3 المستخدم قبل أول `iretq`؛ معالجات المؤقت/الكيبورد/COM1/الماوس تُدخل CR3 النواة في البداية وتعيده قبل العودة إلى Ring 3؛ ومسارات الأخطاء تُدخل CR3 النواة أولًا. كما أُصلح فحص RIP القانوني ليحافظ على `r10`.
4. **اختبار ذاتي**: `memory::kpti_self_test()` يتحقق أن صورة النواة والمكدسات مُعيَّنة في PML4 المستخدم بينما heap/MMIO/physmap غير مُعيَّنة، وأن PML4 النواة ما زال يعيّنها → `kpti_ok=true` ضمن `hardening_ok` وسطر الإقلاع.

## جديد `v2.33.0` — TCP مصغّر + تطبيق Ring 3 للـTCP

1. **`src/tcp.rs`**: تأطير مقاطع TCP مع checksum فوق pseudo-header، جدول 4 اتصالات مملوكة لـPID، وخدمة echo على `127.0.0.1:8080`.
2. **فتح نشط**: SYN → SYN-ACK → ACK (`connect`)؛ **بيانات**: `send` يرسل PSH|ACK (حتى 1400 بايت) ويقدّم `snd_nxt`، والبيانات الواردة تُخزَّن في مخزن 1 KiB وتُؤكَّد بـACK؛ **إغلاق**: تبادل FIN|ACK مع تنظيف تلقائي عند إعادة تدوير العملية.
3. **4 syscalls جديدة**: `SYS_TCP_CONNECT (29)`، `SYS_TCP_SEND (30)`، `SYS_TCP_RECV (31)`، `SYS_TCP_CLOSE (32)` — ضمن `CAPS_STANDARD_USER` (bits 29..32)، مع `net::ipv4_send` كمسار إرسال IPv4 عام.
4. **SDK + تطبيق `tcp_app.elf`**: يتصل بـ`127.0.0.1:8080`، يرسل `HELLO_TCP_RING3`، يتحقق من الصدى (`TCP_ECHO_OK`)، ويغلق (`TCP_CLOSE_OK`).
5. **النتيجة**: `test-ring3`: `spawned=19 total_reaped=23` مع `TCPAPP_START`/`TCP_ECHO_OK`/`TCP_CLOSE_OK`، و`tcp_ok=true` في الإقلاع.

## جديد `v2.32.0` — VFS File-Descriptor Syscalls + تطبيق Ring 3 للملفات

1. **جدول واصفات ملفات لكل عملية** (`src/fd.rs`): 16 واصفًا مملوكة لـPID فوق VFS: `open` بعلامتين `O_RDONLY=0` (يجب أن يوجد) و`O_WRONLY=1` (إنشاء/اقتطاع)، `read` متدفق مع offset وEOF، `write` إلحاقي عبر `vfs::write` (حد 4 KiB)، `close`، `size`، وتنظيف تلقائي `close_all(pid)` عند إعادة تدوير العملية، مع اختبار ذاتي `fd_ok=true`.
2. **5 syscalls جديدة**: `SYS_FS_OPEN (24)`، `SYS_FS_READ (25)`، `SYS_FS_WRITE (26)`، `SYS_FS_CLOSE (27)`، `SYS_FS_SIZE (28)` — كلها ضمن `CAPS_STANDARD_USER` (bits 24..28).
3. **إصلاح أمان المكدس**: المخازن الكبيرة في `dispatch()` (4 KiB للملفات و1472 بايت لـUDP) أصبحت على الـheap بدل مكدس النواة (16 KiB)، بعد أن تسببت في Double Fault عند استدعاء Ring 3.
4. **SDK + تطبيق Ring 3 جديد `fs_app.elf`** (`userland/fs_app`): ينشئ `/ram/fsapp.txt` ويكتب `HELLO_FS_RING3`، يتحقق من `SYS_FS_SIZE`، يعيد الفتح ويقرأ (`FS_READ_OK`)، يتحقق من EOF (`FS_EOF_OK`)، ويختبر رفض إغلاق واصف مغلق (`FSAPP_DONE`).
5. **النتيجة**: `test-ring3`: `spawned=18 total_reaped=22` مع `FSAPP_START`/`FS_READ_OK`/`FS_EOF_OK`/`FSAPP_DONE`.

## جديد `v2.31.0` — درايفر NVMe

1. **`src/nvme.rs`**: اكتشاف متحكم NVMe عبر PCI (`01:08:02`)، تعيين BAR0 (16 KiB MMIO)، إيقاف/تهيئة المتحكم، إعداد طابوري Admin (`AQA`/`ASQ`/`ACQ`)، تمكين المتحكم (`CC`: EN + NVM + 4KiB + IOSQES=6 + IOCQES=4) مع انتظار `CSTS.RDY`، واستطلاع الإكمال مع بتات الطور (phase) ومهلات HPET.
2. **أوامر Admin**: IDENTIFY Controller (الموديل/السيريال)، IDENTIFY Namespace 1 (`NSZE` وحجم الكتلة 512/4096)، إنشاء I/O CQ وI/O SQ (QID 1).
3. **الإدخال/الإخراج**: زوج طوابير 8 مدخلات + READ (0x02) وWRITE (0x01) بكتلة واحدة عبر PRP1 DMA، مع `read_block`/`write_block`.
4. **الاختبار**: قراءة علامة `RUSTOS_NVME` من LBA 16 والتحقق من كتابة/قراءة نمط في LBA 32 → `[NVME] model='QEMU NVMe Ctrl' serial='rustos' nsze=4096 lba_size=512 reads=2 writes=1 errors=0 marker_ok=true write_ok=true` مع `nvme_ok=true` (ويُتخطى بأمان على i440fx بدون NVMe).
5. **Shell + CI**: أمر `nvme`، و`scripts/make_nvme_image.py` وصورة 2MiB وجهاز `-device nvme,serial=rustos,drive=nvme0` في خطوة q35.

## جديد `v2.30.0` — Socket API (UDP/DNS/NET_INFO) + Loopback + تطبيق Ring 3 شبكي

1. **Loopback داخل النواة**: `net::udp_send` إلى `127.0.0.1` يضع الحزم في طابور loopback (4 خانات)، والمنفذ `7777` خدمة echo تعيد الحمولة لمنفذ المرسل؛ و`udp_recv` يستهلك الطابور قبل استطلاع NIC.
2. **4 syscalls جديدة**: `SYS_UDP_SEND (20)` بأربعة معاملات (arg4 في `r10`) من منفذ `50000 + (PID & 0xFFF)`، `SYS_UDP_RECV (21)` (استطلاع ~100ms وإرجاع `-7 Again` عند عدم وجود بيانات)، `SYS_DNS_RESOLVE (22)` (A record → 4 بايت IPv4)، `SYS_NET_INFO (23)` (لقطة 32 بايت: ip/gateway/dns/mac/flags/lease/dns_ip) — كلها ضمن `CAPS_STANDARD_USER`.
3. **إصلاح ABI المسار السريع**: `SYSCALL/SYSRET` أصبح يحفظ/يستعيد كل سجلات المستخدم (`rdi/rsi/rdx/r8/r9/r10` إضافةً للموجود)، فلا يتغير إلا `rax` (و`rcx`/`r11`).
4. **SDK + تطبيق Ring 3 جديد `net_app.elf`** (`userland/net_app`): يرسل `NET_UDP_ECHO_TEST` إلى `127.0.0.1:7777` ويستقبل الصدى (`NET_UDP_OK`)، يتحقق من `SYS_NET_INFO` (`NET_INFO_OK`)، ويجرّب DNS (`NET_DNS_OK`).
5. **النتيجة**: `test-ring3`: `spawned=17 total_reaped=21` مع `NETAPP_START`/`NET_UDP_OK`/`NET_INFO_OK`/`NET_DNS_OK`، و`MAX_PROCESSES` ارتفع إلى 32.

## جديد `v2.29.0` — UDP + DHCP Client + DNS Resolver

1. **UDP** (`src/net.rs`): `udp_send`/`udp_recv` مع checksum فوق IPv4 pseudo-header (و0xFFFF عند الصفر)، ودعم مصدر عنوان صريح (0.0.0.0 → 255.255.255.255 لـDHCP).
2. **DHCP Client**: `dhcp_acquire()` ينفذ DISCOVER → OFFER → REQUEST → ACK عبر UDP 68→67 (علم Broadcast، خيار Client-ID 61، قائمة الطلب 1/3/6، اسم المضيف `rustos`)، ويطبّق العقد: `ip=10.0.2.15 mask=255.255.255.0 gw=10.0.2.2 dns=10.0.2.3 lease=86400s`.
3. **DNS Resolver**: `dns_resolve(name)` يبني استعلام A-record ويرسله عبر UDP للسيرفر المضبوط، ويحلل الرد (مؤشرات الضغط، تخطي CNAME، فحص RCODE) ويعيد عنوان IPv4 (مثال: `example.com` → `172.66.147.243`).
4. **الاختبار**: `[NET] self-test dhcp_ok=true arp_ok=true icmp_ok=true dns_ok=true`، وسطر `[NET]` يعرض mask/lease/dhcp_ok/dns_ok/dns_ip/عدّادات UDP.
5. **Shell**: أمر `net` يعرض عقد DHCP وسيرفر DNS والعنوان المحلول وعدّادات UDP. وCI يتحقق من `dhcp_ok=true` و`dns_ok=true` و`[NET] DHCP lease ip=10.0.2.15`.

## جديد `v2.28.0` — الشبكات: e1000 + ARP + IPv4/ICMP (ping)

1. **درايفر `e1000`** (`src/e1000.rs`): اكتشاف NIC عبر PCI (`8086:100E`)، تمكين Memory Space/Bus Master، تعيين BAR0 (128 KiB MMIO)، إعادة تعيين المتحكم، قراءة MAC من RAL/RAH (مع EEPROM fallback)، حلقات RX/TX وصفية (8 × 16 بايت) وذاكرة DMA متسقة، وبرمجة RCTL/TCTL/TIPG، مع `send_frame`/`poll_frame` واستطلاع محدود بمؤقت HPET.
2. **مكدس الشبكة** (`src/net.rs`): تأطير Ethernet II، ARP request/reply مع كاش 8 مدخلات (ويرد على طلبات ARP الموجهة لعنواننا)، بناء ترويسة IPv4 مع checksum، وICMP echo request/reply (`ping`). الإعداد الافتراضي لشبكة QEMU user-mode: `10.0.2.15/24` والبواية `10.0.2.2`.
3. **الاختبار**: `net::self_test()` يحل البواية عبر ARP ثم يرسل ICMP echo ويتحقق من الرد: `arp_ok=true icmp_ok=true`، مع `net_ok=true` في سطر الإقلاع و`[NET] present=true mac=52:54:00:12:34:56 ...`.
4. **Shell**: أمر `net` يعرض MAC/Link/IP/Gateway وعدّادات ARP/ICMP وإحصاءات e1000.
5. **CI**: خطوتا boot وq35 تضيفان `-netdev user,id=n0 -device e1000,netdev=n0` وتتحققان من `net_ok=true` و`[NET] present=true` و`arp_ok=true icmp_ok=true`.

## جديد `v2.27.0` — Signal Handlers في User-Space

1. **`SYS_SIGACTION` (17)**: تثبيت معالج إشارة لكل إشارة (`0 = SIG_DFL`، `1 = SIG_IGN`، أو عنوان دالة في مساحة المستخدم) وإرجاع المعالج السابق، مع `CAP_SIGACTION`.
2. **`SYS_SIGRETURN` (18)**: استعادة `RIP/RSP/RFLAGS/RDI` وقناع الإشارات السابق من الإطار الذي بنته النواة (مع إزالة TF وإجبار IF)، مع `CAP_SIGRETURN`.
3. **`SYS_SIGPROCMASK` (19)**: استبدال قناع حجب الإشارات وإرجاع القناع القديم، مع `CAP_SIGPROCMASK`؛ الثلاثة ضمن `CAPS_STANDARD_USER`.
4. **التسليم**: عند وجود إشارة معلّقة بمعالج مستخدم تُسلَّم عند العودة إلى Ring 3 (من `syscall_dispatch_c` لكل من `int 0x80` و`SYSCALL/SYSRET`، وأيضًا غير متزامنة من مقاطعة المؤقت للسياق المقطوع). النواة تكتب إطارًا 48 بايت أسفل مكدس المستخدم (`rip, rsp, rflags, old_mask, sig, rdi`) وتحجب الإشارة تلقائيًا أثناء المعالج وتضع `RDI = sig`، ثم تستأنف عند المعالج. الإجراء الافتراضي (إنهاء 128+sig) باقٍ عند عدم وجود معالج.
5. **`sighandler.elf`**: يثبّت معالجًا لـSIGUSR1، يحجبه، يرسل لنفسه الإشارة (تبقى معلّقة → `SIG_BLOCKED`)، يفك الحجب فيعمل المعالج (`SIG_HANDLED`) ثم `SYS_SIGRETURN` ثم `SIG_RETURNED`؛ النتيجة `spawned=16 total_reaped=20`.
6. **SDK**: `sigaction/sigprocmask/sigreturn` + `SIG_DFL`/`SIG_IGN`.

## جديد `v2.26.0` — وضع APIC: مؤقت LAPIC + توجيه IOAPIC

1. **مؤقت LAPIC**: `ioapic::enable_apic_mode(timer_hz)` يفعّل Local APIC (تمكين برمجي + متجه spurious 0xFF، TPR=0)، ويخفي كل مصادر LVT، ثم يعاير المؤقت (قسمة على 16) مقابل HPET لمدة ~10ms ويبرمجه دوريًا على المتجه 32 بتردد 100Hz.
2. **توجيه IOAPIC**: تُخفى كل مدخلات إعادة التوجيه أولًا، ثم تُوجَّه IRQ1 (كيبورد، متجه 33) وIRQ4 (COM1، متجه 36) وIRQ12 (ماوس PS/2، متجه 44) إلى Local APIC الخاص بهذا المعالج (Fixed delivery، Physical destination، Active-High، Edge). ويُخفى 8259 PIC بالكامل بعد التبديل.
3. **EOI**: معالجات المقاطعات تُرسل EOI إلى Local APIC (سجل 0xB0) في وضع APIC، وإلى PIC في الوضع القديم؛ مع معالج IDT مخصص لمتجه spurious 0xFF (بدون EOI).
4. **رجوع آمن**: إذا لم يتوفر APIC أو HPET للمعايرة ترجع الدالة `false` وتبقى النواة على PIC/PIT.
5. **المراقبة والاختبار**: `ioapic::status()` + أمر `ioapic` يعرضان `mode/timer_hz/ticks_per_ms/timer_vector/routed`؛ `self_test` يتحقق من تمكين LAPIC، دورية المؤقت، تقدّم عدّاد المؤقت، وقراءة مدخلات IRQ1/4/12 غير مخفية بالمتجه والوجهة الصحيحين؛ وسطر `[APIC] mode=true timer_hz=100 ticks_per_ms=... timer_vector=32 routed=0x1012 eoi=lapic` في `test-boot` مع `apic_ok=true`.

## جديد `v2.25.0` — TLS لكل Thread (`SYS_SET_TLS` + IA32_FS_BASE)

1. **`SYS_SET_TLS` (رقم 16)**: يضبط `IA32_FS_BASE` للـThread الحالي (0 أو عنوان داخل مساحة المستخدم)، مع `CAP_SET_TLS` ضمن `CAPS_STANDARD_USER` وعنوان TLS محفوظ في الـPCB.
2. **تبديل السياق**: `prepare_switch`/`apply_switch_hardware` يحفظان/يعيدان `fs_base` عبر MSR `0xC0000100` عند كل تبديل، فيحصل كل Thread على مؤشر TLS مستقل (`fs:[0]`).
3. **`tls.elf`**: الـleader يضبط TLS على `0x40002000` (قيمة 0x1111) ثم `SYS_CLONE`؛ الـThread يضبط TLS على `0x40002010` (0x2222) ويتحقق من `fs:[0]` ثم يضع علامة؛ الـleader بعد `SYS_WAITPID` يتحقق أن `fs:[0]` ما زال 0x1111 والعلامة=1 ثم يطبع `TLS_OK`.
4. **SDK**: `rustos_sdk::set_tls(base)` + `SYS_SET_TLS`.
5. **النتيجة في `test-ring3`**: `TLS_OK` مع `spawned=15 reaped_now=18 total_reaped=19` (و`THREAD_OK`, `SIGNAL_SELF`, `FUTEX_OK`, `JOIN_OK`).

## جديد `v2.24.0` — Rust SDK للـRing 3 (`rustos-sdk`)

1. **crate جديد `userland/rustos-sdk`** (`#![no_std]` بدون اعتماديات): ثوابت كل الـsyscalls (1..=15) وأكواد الأخطاء (`ERR_*`) و`PROT_*` وحدود الـIPC/الذاكرة.
2. **أغلفة آمنة**: `write`/`print`/`read`/`getpid`/`yield_now`/`exit`/`brk`/`mmap`/`munmap`/`ipc_create`/`ipc_send`/`ipc_recv`/`clone_thread`/`kill`/`waitpid`/`futex_wait`/`futex_wake` + `syscall1/2/3` الخام.
3. **`userland/rust_app` اتحدّث ليستخدم الـSDK** (v0.2.0، 2232 بايت): يستدعي `getpid`, `brk` (كتابة/قراءة 8 بايت في الـheap)، `write` للتحية، `yield_now`, `exit` — وتم إعادة بناء الـELF وتضمينه في `src/initrd.rs`.
4. **تحقق Ring 3**: البرنامج المبني بالـSDK يعمل ويطبع `Hello from REAL Rust Ring3 ELF (PID=4)!` ضمن `test-ring3` (spawned=14 reaped=16 total_reaped=17).
5. **طريقة البناء**: `cd userland/rust_app && cargo build --release` (يستخدم `x86_64-rust_os.json` + `linker.ld` + `build-std`)، ثم `python scripts/build_initrd.py` لتحديث `initrd.rs`.

## جديد `v2.23.0` — درايفر ماوس PS/2 (IRQ12)

1. **`src/mouse.rs`**: تهيئة منفذ i8042 المساعد (0xA8)، تمكين IRQ12 في بايت الإعداد (0x20/0x60) وتشغيل الساعة، ثم `Set Defaults (0xF6)` و`Enable Data Reporting (0xF4)` مع انتظار ACK (0xFA) لكل أمر.
2. **فك حزم 3 بايت** في IRQ12: إعادة مزامنة عند فقد البت 3 في البايت الأول، إشارات X/Y التسع بت، تحديث الموضع (`x`,`y`) والأزرار وعدّادات `packets`/`resyncs`.
3. **IDT/PIC**: إضافة `InterruptIndex::Mouse = PIC_2_OFFSET + 4` (متجه 44) ومعالج `mouse_interrupt_handler`، وفتح IRQ2 (cascade) على الـmaster وIRQ4 (ماوس) على الـslave.
4. **أمر Shell `mouse`** يعرض الحالة، وسطر `[MOUSE]` على Serial في `test-boot`، واختبار `mouse_ok` ضمن `hardening_ok` وCI.
5. **قيمة QEMU**: `[MOUSE] enabled=true x=0 y=0 buttons=0x0 packets=0 resyncs=0` و`mouse_ok=true`.

## جديد `v2.22.0` — Futex (حجب/إيقاظ) + Waitpid (Thread Join)

1. **`SYS_FUTEX` (14)**: `op=0` WAIT يتحقق من قيمة `u32` في ذاكرة المستخدم (عدم تطابق ⇒ `-7 Again`)، وإلا يحوّل الـThread إلى `Blocked` ويسجّله في جدول منتظِرين (16 خانة) ثم `yield`؛ `op=1` WAKE يوقظ حتى `val` منتظِر على نفس العنوان ويعيد العدد. `CAP_FUTEX` ضمن `CAPS_STANDARD_USER`.
2. **`SYS_WAITPID` (15)**: ينتظر (بـ`yield` متكرر) حتى يصبح الهدف `Terminated` ثم يعيد كود خروجه — يُستخدم لـThread Join قبل الـreap. `CAP_WAITPID` ضمن `CAPS_STANDARD_USER`.
3. **إصلاح إعادة التدوير**: `reap_terminated` بقى يستعيد عمليات النواة (بدون `address_space`) رغم مشاركتها لنفس `CR3`، و`MAX_PROCESSES` ارتفع إلى 20 لدعم المزيد من العمليات/الـThreads المتزامنة.
4. **`futex.elf`**: الـleader يعمل `SYS_CLONE` ثم ينتظر على كلمة futex حتى يوقظه الـThread، يطبع `FUTEX_OK`، ثم `SYS_WAITPID` للـjoin ويطبع `JOIN_OK`؛ النتيجة في `test-ring3`: `spawned=14 reaped_now=16 total_reaped=17` مع `THREAD_OK`, `SIGNAL_SELF`, `FUTEX_OK`, `JOIN_OK`.
5. **CI**: خطوة Ring 3 تتحقق من `FUTEX_OK` و`JOIN_OK` و`total_reaped=17`؛ و`scripts/build_initrd.py` بقى يولّد `futex.elf`.

## جديد `v2.21.0` — Signals أساسية (SYS_KILL)

1. **`SYS_KILL` (رقم 13)**: `SYS_KILL(pid, sig)` — إرسال إشارة (1..=31) لعملية؛ PID 0 محمي. الإشارة تُسجَّل في `pending_signals` (bitmask) في الـPCB.
2. **الإجراءات الافتراضية**: الإشارات تُنهي العملية الهدف بكود خروج `128 + sig` (SIGCHLD=17 يُتجاهل)، مع تسجيل الحدث في سجل التدقيق وطباعة `[SIGNAL] PID X terminated by signal N`؛ الإشارة الذاتية تُبدّل السياق فورًا عبر `exit_current`.
3. **`CAP_KILL`** ضمن `CAPS_STANDARD_USER`، و`process::send_signal` موثّقة في `docs/SYSCALL-ABI.md`.
4. **برنامج اختبار `signal.elf`**: يطبع `SIGNAL_SELF` ثم `SYS_KILL(getpid(), 15)`؛ النتيجة في `test-ring3`: `spawned=13 reaped_now=14 total_reaped=14` مع `[SIGNAL] PID 14 terminated by signal 15 (exit=143)`.
5. **CI**: خطوة Ring 3 تتحقق من `SIGNAL_SELF` و`[SIGNAL] PID` و`total_reaped=14`؛ و`scripts/build_initrd.py` بقى يولّد `signal.elf`.

## جديد `v2.20.0` — إنشاء أسماء FAT32 الطويلة (LFN Write)

1. **إنشاء LFN في `src/fat.rs`**: `write_file`/`write_file_path` يقبلان الآن أسماء طويلة (حتى 255 حرفًا) — يولّد اسمًا مختصرًا فريدًا (مثل `KERNEL~1.TXT` مع عدّاد `~N`) ومدخلات LFN بترتيب صحيح (UTF-16LE، علم `0x40`، checksum للاسم المختصر)، ويكتبها في سلسلة خانَات حرة متتالية قبل المدخل المختصر.
2. **الاستبدال**: البحث عن المدخل يتم بالاسم الطويل أو المختصر؛ الاستبدال يحدّث المدخل المختصر (مع إبقاء مدخلات LFN) ويحرّر سلسلة الكلاسترز القديمة.
3. **اختبار تلقائي `lfn_write_ok`**: إنشاء `KernelLongFile.txt` وقراءته والتحقق من محتواه (`Created with a long FAT name\n`) ضمن `fat_ok` وCI.
4. **تحقق من الجهاز المضيف**: صورة `fat.img` بعد QEMU q35 أظهرت:
   - `LFN seq=2 last=True part='e.txt'` + `LFN seq=1 part='KernelLongFil'` + `KERNEL~1.TXT` (cluster 9، الحجم 29، المحتوى مطابق)
   - `root_entries=6` و`lfn_ok=true lfn_write_ok=true write_ok=true dir_ops=true`.

## جديد `v2.19.0` — Threads (SYS_CLONE) مع ذاكرة مشتركة

1. **`SYS_CLONE` (رقم 12)**: يستدعي `process::spawn_thread(entry, stack_top)` لإنشاء Thread في Ring 3 يشترك في نفس `UserAddressSpace` و`CR3` والـcapabilities مع العملية الأم (بدون `address_space` خاص؛ يشير إلى `owner_slot`)، وله Kernel Stack ومكدس مستخدم خاص به (`stack_top` محاذى 16).
2. **الجدولة**: Threads تُجدول مثل العمليات (Round-Robin)، و`SYS_EXIT` ينهي الـThread الحالي فقط؛ `reap_terminated` يؤجّل تحرير العملية المالكة للذاكرة لو فيه Threads لسه قابلة للتشغيل، وبعد انتهائها تُحرَّر الذاكرة مرة واحدة.
3. **الـsyscalls**: `mmap/brk/munmap` من داخل Thread تعمل على مساحة العنوان المشتركة عبر `current_space_mut()`، و`CAP_CLONE` ضمن `CAPS_STANDARD_USER`.
4. **برنامج اختبار `thread.elf`**: الـleader ينفّذ `SYS_CLONE(0x40000100, 0x40003FF0)` ثم ينتظر عدّادًا مشتركًا في BSS (`0x40002000`) يزيده الـThread من 1 إلى 2 ثم يطبع `THREAD_OK`؛ النتيجة في `test-ring3`: `spawned=12 reaped_now=13 total_reaped=13`.
5. **CI**: خطوة Ring 3 تتحقق من `THREAD_OK` و`total_reaped=13`؛ و`scripts/build_initrd.py` بقى يولّد `thread.elf` بجانب باقي البرامج.

## جديد `v2.18.0` — أسماء FAT32 الطويلة (LFN) + Block Cache

1. **دعم LFN في `src/fat.rs`**: تجميع مدخلات LFN (UTF-16LE بأحرف 13 لكل مدخل) والتحقق من checksum مقابل اسم 8.3، واستخدام الاسم الطويل في العرض والبحث (مع الاحتفاظ بالاسم المختصر للعمليات على المدخلات)، والحذف يحدد المدخل عبر الاسم الطويل أو 8.3.
2. **`src/block_cache.rs`**: كاش قطاعات write-through بسعة 64 سطرًا (إخلاء LRU) مشترك بين FAT32 وext2 فوق AHCI، مع إحصائيات (hits/misses/entries) وأمر `cache` واختبار `cache_ok` (قراءة نفس القطاع مرتين ⇒ إصابة في الكاش).
3. **صورة FAT للاختبار**: `scripts/make_fat_image.py` بقت تضيف ملفًا باسم طويل `LongFileName.txt` (مدخلات LFN + اسم مختصر `LONGFI~1.TXT`)؛ و`fat::init` يتحقق من قراءته (`lfn_ok=true`).
4. **قيم QEMU q35**: `[FAT] mounted=true drive=1 label='RUSTOS' clusters=4000 root_entries=5 hello_ok=true lfn_ok=true write_ok=true dir_ops=true`، و`[CACHE] hits=312 misses=28 entries=37` مع `cache_ok=true`.

## جديد `v2.17.0` — إدارة الطاقة ACPI + توثيق Syscall ABI

1. **تحليل FADT في `src/acpi.rs`**: قراءة `PM1a_CNT_BLK` (offset 64) و`PM1b_CNT_BLK` (68) وسجل إعادة التشغيل `RESET_REG` (GAS عند 116..128) و`RESET_VALUE` (128).
2. **`src/power.rs`**: `power::shutdown()` يكتب `SLP_TYP=0 | SLP_EN` (0x2000) إلى `PM1a_CNT_BLK` (إطفاء ACPI S5)، و`power::reboot()` يستخدم سجل إعادة التشغيل من FADT إن وُجد وإلا نبضة 8042 (0x64).
3. **أوامر Shell**: `power` (يعرض PM1a_CNT/PM1b/reset reg)، `shutdown` (إطفاء ACPI S5)، و`reboot` يستخدم `power::reboot`.
4. **اختبار `power_ok`** ضمن `hardening_ok` وCI: على QEMU i440fx `[POWER] pm1a_cnt=0x604 reset_reg=false`؛ على q35 `reset_reg=true addr=0xcf9 value=0x0f`.
5. **توثيق ABI كامل**: `docs/SYSCALL-ABI.md` — اصطلاح الاستدعاء (`int 0x80` و`syscall/sysret`)، أكواد الأخطاء، الـcapabilities، جدول الـ11 syscall بالتفصيل، دلالات التحقق من المؤشرات/W^X/MMAP/IPC/PIE، ومثال Rust.

## جديد `v2.16.0` — Ext2 للكتابة (إنشاء/استبدال/حذف + مجلدات)

1. **إدارة كتل وinodes في `src/ext2.rs`**: قراءة/تحديث bitmaps الكتل والـinodes، تخصيص/تحرير الكتل والـinodes مع تحديث عدّادات السوبربلوك ومجموعة الوصف (free blocks/inodes)، وكتابة الـinodes والكتل عبر AHCI.
2. **عمليات ملفات**: `write_file_path` (إنشاء/استبدال مع دعم حتى 12 كتلة مباشرة + كتلة غير مباشرة مفردة، وتحرير الكتل القديمة عند الاستبدال)، `mkdir_path` (مدخلات `.`/`..`)، و`delete_path` (حذف ملف أو مجلد فارغ فقط، مع دمج مدخل الحذف في الدليل).
3. **VFS**: الكتابة/الحذف/الإنشاء على `/ext2` مفعّلة الآن (مثل `write /ext2/N.TXT hi`, `mkdir /ext2/DOCS`, `rm /ext2/N.TXT`)، مع تحديث اختبار `vfs_ok` ليشمل round-trip على `/ext2`.
4. **أوامر Shell جديدة**: `ext2write <path> <text>`, `ext2mkdir <path>`, `ext2rm <path>`.
5. **اختبار تلقائي عند الإقلاع**: كتابة/قراءة `KWRITE.TXT`، ثم `mkdir KDIR` → كتابة `KDIR/A.TXT` → قراءة → حذف الملف → حذف المجلد؛ النتائج `write_ok=true dir_ops=true` ضمن `ext2_ok`.
6. **تحقق من الجهاز المضيف**: بعد QEMU q35، صورة `ext2.img` احتوت `KWRITE.TXT` (inode 11، الكتلة 13، الحجم 24، المحتوى `Written by RustOS ext2!\n`)، وعدّادات السوبربلوك/الوصف تطابق الـbitmaps (1010 كتلة حرة، 26 inode حر).

## جديد `v2.15.0` — Partition Manager (MBR/GPT) + Ext2 للقراءة

1. **`src/partition.rs`**: قراءة MBR (4 مدخلات أساسية: type/start_lba/sectors)، واكتشاف GPT عند وجود Protective MBR (`0xEE`) عبر توقيع `EFI PART` وجدول المدخلات (first/last LBA + الاسم UTF-16). أمر `parts` يعرض الأقسام على كل أقراص AHCI.
2. **`src/ext2.rs`**: درايفر ext2 للقراءة فقط فوق قسم MBR/GPT — تحقق من السوبربلوك (`0xEF53`)، دعم أحجام كتل 1/2/4 KiB، قراءة inodes وجدول المجموعات، خرائط الكتل (مباشر + غير مباشر مفرد ومزدوج)، وتعداد المجلدات وقراءة الملفات مع مسارات متداخلة.
3. **تركيب تلقائي + VFS**: `ext2::init` يفحص أقسام كل أقراص AHCI ويركّب أول قسم ext2 صالح على `/ext2` (للقراءة فقط: الكتابة/الحذف تُرجع `ReadOnly`)، وتعمل مسارات VFS مثل `ls /ext2`, `cat /ext2/HELLO.TXT`, `cat /ext2/SUB/NOTE.TXT`.
4. **أوامر Shell**: `parts`, `ext2ls [path]`, `ext2cat <path>`, وتحديث `mounts`.
5. **صورة اختبار**: `scripts/make_ext2_image.py` تبني قرصًا 2 MiB فيه MBR (قسم Linux `0x83` عند LBA 2048) وقسم ext2 (1 KiB blocks) يحتوي `HELLO.TXT` و`SUB/NOTE.TXT`.
6. **تحقق على QEMU q35 بثلاثة أقراص**: `[PART] drive=2 idx=0 scheme=mbr start_lba=2048 sectors=2048 type=0x83` ثم `[EXT2] mounted=true drive=2 part_lba=2048 block_size=1024 blocks=1024 inodes=32 root_entries=2 hello_ok=true nested_ok=true` مع `ext2_ok=true`.

## جديد `v2.14.0` — HPET (ساعة عالية الدقة) + IOAPIC/LAPIC

1. **`src/hpet.rs`**: يخطّط بلوك HPET من عنوان ACPI كـMMIO غير مخزّن، يقرأ `GCAP_ID` (فترة العد بالفيمتوثانية، عدد المؤقتات، دعم 64-bit، vendor/rev)، يفعّل العدّاد الرئيسي، ويوفّر `counter()` / `frequency_hz()` / `uptime_ns()` (ساعة أحادية الاتجاه بدقة نانوثانية).
2. **`src/ioapic.rs`**: يخطّط IOAPIC وLAPIC من عناوين MADT ويقرأ: IOAPIC id/version/max redirection، حالة القناع لكل مدخل من الـ24 مدخل، وLAPIC id/version/max LVT (بدون إعادة توجيه المقاطعات بعد — PIC/PIT ما زالا يعملان).
3. **أوامر Shell**: `hpet` (الفترة، التردد بالميجاهرتز، العدّاد، uptime بالنانوثانية/الملي ثانية) و`ioapic` (تفاصيل IOAPIC/LAPIC).
4. **اختبارات `hpet_ok` و`ioapic_ok`** ضمن `hardening_ok` وCI، مع أسطر `[HPET]` و`[IOAPIC]` على Serial في `test-boot`.
5. **قيم فعلية على QEMU**: HPET `period_fs=10000000` (100 MHz)، 3 مؤقتات، 64-bit؛ IOAPIC `version=0x20 max_redir=0x17 redir=24 masked=24` وLAPIC `version=0x14`.

## جديد `v2.13.0` — مجلدات فرعية وحذف في FAT32 + مسارات VFS متداخلة

1. **`fat.rs`**: `resolve_dir/list_path/find_path/write_file_path/mkdir_path/delete_path` — تتبّع مسارات مثل `SUB/NOTE.TXT`، إنشاء مجلد بمدخلَي `.` و`..`، حذف ملف (تحرير سلسلة الكلاسترز + وسم المدخل `0xE5`) وحذف مجلد فارغ فقط (يرفض غير الفارغ).
2. **`vfs.rs`**: المسارات المتداخلة مدعومة الآن على `/fat` (مثل `ls /fat/SUB`, `cat /fat/SUB/NOTE.TXT`, `write /fat/SUB/N.TXT hi`)، مع `vfs::mkdir` و`vfs::remove` يدعم حذف ملفات/مجلدات FAT.
3. **Shell**: `fatls [path]`، `fatcat <path>`، `fatwrite <path> <text>`، وأوامر جديدة `fatmkdir`, `fatrm`, `mkdir` (عبر VFS).
4. **اختبار تلقائي `dir_ops`**: قراءة `SUB/NOTE.TXT`، ثم `mkdir KTEST` → كتابة `KTEST/A.TXT` → قراءة → حذف الملف → حذف المجلد؛ والنتيجة `dir_ops=true` ضمن `fat_ok` وCI.
5. **صورة الاختبار**: `scripts/make_fat_image.py` بقت تضيف مجلد `SUB` فيه `NOTE.TXT`.
6. **تحقق من الجهاز المضيف**: بعد QEMU q35، الصورة النهائية أظهرت الجذر (HELLO.TXT, INFO.TXT, SUB, KWRITE.TXT, VFS.TXT) و`SUB` (`.`, `..`, NOTE.TXT، ومدخل محذوف `0xE5` لـVFS2.TXT)، ونسختا FAT متطابقتان، والكلاسترز 2..8 محجوزة والباقي حر.

## جديد `v2.12.0` — طبقة VFS موحّدة فوق RamFS وFAT32

1. **`src/vfs.rs`**: جذر افتراضي `/` يعرض نقاط التركيب، مع مسارات موحّدة:
   - `/` قائمة الـmounts، `/ram` ملفات RamFS، `/fat` ملفات FAT32.
   - `/ram/<file>` أو اسم مجرّد (توافقاً مع أوامر الـShell القديمة) ⇒ RamFS، و`/fat/<FILE>` ⇒ FAT32.
   - رفض `..`/`.` والمسارات المتداخلة غير المدعومة حالياً.
2. **واجهة موحّدة**: `vfs::list/read/write/remove` مع `VfsError` مصنّف (NotFound, ReadOnly, NoSpace, DirectoryFull, InvalidName, Unsupported, Io...).
3. **أوامر Shell محدّثة**: `ls [path]` (الافتراضي `/ram`، و`ls /` للـmounts، و`ls /fat` لـFAT)، `cat <path>`، `write <path> <text>`، `rm <path>`، وأمر جديد `mounts`.
4. **اختبار ذاتي `vfs_ok`**: التحقق من الجذر، قراءة `/ram/version`، round-trip كتابة/قراءة/حذف على `/ram`، رفض المسارات غير الصالحة، وعند وجود FAT32: قراءة `/fat/HELLO.TXT` وكتابة/قراءة `/fat/VFS.TXT`.
5. **تحقق على الجهاز المضيف**: بعد تشغيل QEMU q35 على صورة FAT، الصورة نفسها احتوت `VFS.TXT` (الكلاستر 6، الحجم 28، المحتوى `VFS wrote this through /fat\n`) — أي أن الكتابة عبر مسار VFS وصلت القرص فعلاً.

## جديد `v2.11.0` — FAT32 للقراءة والكتابة (WRITE DMA EXT)

1. **`ahci::write_sector_at`**: أمر `WRITE DMA EXT (0x35)` مع تعيين بت `W` في رأس الأمر ونسخ بيانات 512 بايت إلى مخزن DMA قبل الإرسال.
2. **`fat::write_file`**: إنشاء/استبدال ملفات 8.3 في جذر FAT32 — تخصيص سلسلة كلاسترز من الجدول (مع ربطها)، كتابة البيانات على القرص، تحديث نسختي FAT والدليل، وتحرير سلسلة الكلاسترز القديمة عند الاستبدال (بدون تسريب كلاسترز).
3. **تحقق تلقائي عند الإقلاع**: `fat::init` يكتب `KWRITE.TXT` بمحتوى `Written by RustOS FAT32!` ثم يقرأه ويتحقق منه؛ `fat_ok=true` يشترط نجاح الكتابة والقراءة (`write_ok=true`).
4. **أمر `fatwrite <file> <text>`** في الـShell.
5. **تحقق من الجهاز المضيف**: بعد تشغيل QEMU q35 على صورة FAT، فحص الصورة نفسها أثبت وجود `KWRITE.TXT` (الكلاستر 5، الحجم 25، المحتوى مطابق) وتطابق نسختي FAT؛ وتشغيل ثانٍ اختبر مسار الاستبدال (انتقل إلى الكلاستر 6 وتحرّر الكلاستر 5 بدون تسريب).
6. **CI**: خطوة q35 تتحقق أيضًا من `write_ok=true`.

## جديد `v2.10.0` — FAT32 للقراءة فوق AHCI

1. **دعم عدة أقراص SATA**: `src/ahci.rs` بقى يجهّز حتى 4 منافذ (DMA مستقل لكل منفذ) ويعرض `port_count()` / `info_at(i)` / `read_sector_at(i, lba, buf)`.
2. **`src/fat.rs`**: درايفر FAT32 للقراءة فقط — تحقق من BPB وتوقيع `FAT32   `، تتبّع سلاسل الكلاستر عبر جدول FAT، عرض الجذر بأسماء 8.3، والبحث (بدون حساسية لحالة الأحرف) وقراءة الملفات كاملة.
3. **تركيب تلقائي**: `fat::init()` يجرّب كل أقراص AHCI ويركّب أول قرص يحتوي FAT32 صالح (قرص الإقلاع نفسه bootimage خام وليس نظام ملفات، فيُتخطى). يتحقق من `HELLO.TXT` ضمن `fat_ok`.
4. **أوامر Shell جديدة**: `fatls` (يعرض الـlabel والكلاسترز وملفات الجذر) و`fatcat <file>` (يطبع محتوى ملف).
5. **سكربت `scripts/make_fat_image.py`**: يبني صورة FAT32 حتمية (2 MiB، 4000 كلاستر) فيها `HELLO.TXT` و`INFO.TXT` للاختبار.
6. **تحقق على QEMU q35** (بقرصين): `[AHCI] slot=1 port=1 … sectors=4096` ثم
   `[FAT] mounted=true drive=1 label='RUSTOS' clusters=4000 root_entries=2 hello_ok=true` — وخطوة CI على q35 بقت تولّد الصورة وتركّبها وتتحقق من `fat_ok=true` و`[FAT] mounted=true` و`hello_ok=true`.

## جديد `v2.9.0` — أول درايفر حقيقي: AHCI (قراءة SATA عبر DMA)

1. **`src/ahci.rs`**: يكتشف متحكم AHCI عبر PCI (`class=01:06 prog_if=01`)، يفعّل memory space + bus master، ويخطّط BAR5 (ABAR) كـMMIO غير مخزّن.
2. **ذاكرة DMA**: `memory::alloc_dma_region` تخصّص صفحتين مصفّرتين (Command List + FIS + Command Table + Data Buffer) وتعيد عناوينها الفيزيائية.
3. **تشغيل المنفذ**: إيقاف/بدء محرك الأوامر (`ST`/`FRE`)، ضبط `CLB/FB`، اختيار أول منفذ عليه جهاز SATA (`SSTS.DET=3`، `SIG=0x101`).
4. **أوامر ATA**: `IDENTIFY DEVICE (0xEC)` لاستخراج الموديل (`QEMU HARDDISK`) والسيريال (`QM00001`) ودعم LBA48 وعدد القطاعات (2033)، و`READ DMA EXT (0x25)` لقراءة أي قطاع 512 بايت.
5. **تحقق فعلي**: مسح أول 512 قطاع والبحث عن علامة `RustOS` — لقاها في القطاع 105 على QEMU q35؛ واختبار `ahci::self_test` يتأكد من قراءتين متطابقتين لقطاع 0 + العلامة. على المنصات بدون AHCI (i440fx) الاختبار يُتخطى بنجاح (`controller_seen=false`).
6. **أمر `ahci`** في الـShell يعرض معلومات القرص ويختبر قراءة القطاع 0، وخطوة CI جديدة على `-machine q35` تتحقق من `ecam=true` و`mcfg=true` و`ahci_ok=true` و`model='QEMU HARDDISK'`.

## جديد `v2.8.0` — PCIe ECAM (MMIO Configuration)

1. **`memory::map_mmio_region`**: تخطيط صفحات MMIO فيزيائية (4 KiB) داخل مساحة عنوان النواة بصلاحيات uncached (`NO_CACHE | WRITE_THROUGH`) و`NO_EXECUTE`.
2. **`pci::configure_ecam`**: عند وجود جدول `MCFG` في ACPI يتم تخطيط أول 4 buses من منطقة ECAM على `ECAM_VA_BASE = 0x4444_C000_0000` وتمكين قراءة/كتابة إعدادات PCI عبر MMIO (`read_config_u32`/`write_config_u32`).
3. **Fallback تلقائي**: أي bus خارج نطاق ECAM المُخطط أو جهاز بلا MCFG (مثل i440fx) يستمر في استخدام آلية #1 (`0xCF8/0xCFC`).
4. **اختبار اتساق**: عند تفعيل ECAM يقارن `pci::self_test` قراءات ECAM مع قراءات legacy لكل دوال bus 0 (256 مقارنة) — يمر على QEMU q35 (`ecam=true`) بينما i440fx يعمل بـ`ecam=false`.
5. **`lspci`** يعرض حالة ECAM: `PCI devices: 6 (ecam=true)`، وسطر `[PCI] devices=6 ecam=…` في `test-boot`.

## جديد `v2.7.0` — PCI BARs وCapabilities

1. **فك تشفير BARs (`pci::read_bar` / `for_each_bar`)**: BARs من نوع I/O وMemory 32/64-bit مع خاصية prefetchable، وتخطي النصف العلوي من BARs الـ64-bit.
2. **قائمة Capabilities (`pci::capabilities`)**: تتبّع سلسلة القدرات من offset `0x34` مع حماية من الحلقات، وأسماء (PM, MSI, MSI-X, PCIe, SATA, Vendor...).
3. **قراءة/كتابة Command Register**: `command`, `status`, `set_command_bits`, `enable_memory_space`, `enable_io_space`, `enable_bus_master`, `write_config_u32` — أساس تشغيل أي درايفر لاحقاً.
4. **أمر `lspci` مُوسّع**: يعرض لكل جهاز الـBARs (`BAR0: mem32 0xfd000000` / `io 0xc040`) وقائمة الـcaps.
5. **تحقق فعلي على QEMU**: `pci::self_test` يتحقق من Host/ISA bridge + وجود VGA بـmemory BAR + round-trip لبتات الـcommand register. على i440fx: VGA `1234:1111` BAR0 `0xfd000000` وe1000 `8086:100e` BAR0 `0xfebc0000`/BAR1 io `0xc000`. على q35: `caps: PM MSI PCIe MSI-X` لكرت الشبكة و`MSI SATA` لـAHCI وMCFG موجود (`mcfg=true`).
6. **Serial dump في `test-boot`**: أسطر `[PCI]` لكل جهاز مع BARs وcaps.

## جديد `v2.6.0` — أساس ACPI

1. **اكتشاف جداول ACPI (`src/acpi.rs`)**: البحث عن `RSDP` في EBDA ومنطقة BIOS ROM (0xE0000–0x100000) مع فحص checksum، ثم قراءة `RSDT`/`XSDT` والتحقق من checksum كل جدول.
2. **تحليل الجداول**: `FACP` (وجود)، `APIC/MADT` (عدد المعالجات LAPIC، عدد I/O APIC وعنوانه، وتجاوز عنوان LAPIC)، `HPET` (عنوان الـHPET block)، و`MCFG` (قاعدة ECAM ونطاق الـbuses عند وجودها).
3. **أمر `acpi` في الـShell**: يعرض عنوان RSDP والإصدار وقائمة الجداول (التوقيع/العنوان/الطول) وملخص MADT/HPET/MCFG.
4. **CI**: `acpi_ok=true` ضمن سطر الإقلاع و`hardening_ok` (`ACPI=true`)، مع طباعة ملخص ACPI على Serial في `test-boot` (`[ACPI] rsdp=… cpus=1 ioapics=1 lapic=0xfee00000 ioapic=0xfec00000`).

## جديد `v2.5.0` — PIE/ASLR وبداية دعم PCI

1. **دعم ELF PIE (`ET_DYN`)**: المحمّل يقبل الآن الملفات الموضعية المستقلة (`ET_DYN`) ويحمّلها على قاعدة عشوائية page-aligned داخل ساحة PIE (`USER_PIE_BASE..USER_PIE_LIMIT`) من ChaCha20 DRBG، مع دعم `load_elf64_at(data, space, Some(base))` لتحديد قاعدة صريحة (للاختبارات)، ورفض القواعد غير المحاذية أو الخارجة عن الساحة. اختبارات `elf::self_test_pie` تغطي عشوائية القاعدة، القاعدة الصريحة، رفض تداخل `W+X`، شرط الدخول، والصورة الأكبر من الساحة.
2. **برنامج Ring 3 حقيقي PIE**: `pie.elf` (ET_DYN، كود بـRIP-relative addressing) يعمل على قاعدة عشوائية (مثال: `entry=0x413ec000`) ويطبع `PIE_OK` ضمن `test-ring3` (المجموع الآن 11 عملية).
3. **PCI enumeration**: `src/pci.rs` يمسح ناقل PCI عبر آلية التهيئة #1 (`0xCF8/0xCFC`) لكل الـbuses/devices/functions مع دعم multifunction، وأمر `lspci` في الـShell يعرض `bus:dev.fn vendor:device class prog_if (اسم الفئة)`، واختبار `pci::self_test` يتحقق من وجود Host/ISA bridge (QEMU) ضمن `hardening_ok`.

## جديد `v2.4.0` — إضافات Phase 1

1. **توسيع Kernel Heap ديناميكياً**: عند فشل التخصيص (OOM) ينمو الـHeap تلقائياً بكتل 256 KiB (حتى 16 MiB) عبر `memory::grow_kernel_heap()` + `allocator::extend_region()` مع rollback لو فشل تخطيط الصفحات، ودمج الكتل المجاورة في قائمة الحرة. اختبار `allocator::self_test_heap_growth` يطلب كتلة أكبر من الـHeap الابتدائي ويتحقق من النمو والعودة الدقيقة للمحاسبة.
2. **OOM Handler**: `#[alloc_error_handler]` يسجّل الحجم/المحاذاة في سجل التدقيق + `CrashInfo`، يطبع على VGA/Serial، ثم يوقف النواة (أو يخرج QEMU بفشل في اختبارات CI) بدل سلوك غير محدد.
3. **CrashRecord**: بنية `security_log::CrashInfo { kind, vector, error_code, rip, cr2, cr3, pid }` تُسجَّل عند `#PF`، `#GP`، باقي استثناءات CPU، `panic`، وOOM؛ وتُعرض بأمر `crash` في الـShell (`kind/vector/error/rip/cr2/cr3/pid`).
4. **CI**: اختبارات `HeapGrow` و`Crash` مدمجة في `hardening_ok=true` ضمن `test-boot`.

## جديد `v2.3.0` — إصلاحات المراجعة الأمنية والصلابة

1. **إدخال Serial لبرامج Ring 3**: `SYS_READ` يستخدم الآن `keyboard::pop_input_byte()` (كيبورد PS/2 + IRQ4 COM1 + poll) بدلًا من الكيبورد فقط.
2. **إدارة MMAP/MUNMAP دقيقة**:
   - سجل مناطق (`MmapRegion`) لكل مساحة عنوان؛ إعادة طلب عنوان مستخدم/محجوز تُرفض بدل إرجاع الصفحة الموجودة كنجاح.
   - فحص تجاوز الأعداد في `addr_hint + len`، ورفض العناوين غير المتوافقة أو الخارجة عن ساحة mmap.
   - `munmap` لا يحرر إلا الصفحات المملوكة لمناطق mmap (لا يمكنه لمس صفحات ELF/stack/heap)، ويدعم التحرير الجزئي وتقسيم المنطقة، مع rollback عند فشل التخصيص في المنتصف.
3. **محمّل ELF64 مشدّد**: تحقق كامل من الترويسة (الإصدار، الأحجام، حدود جدول البرامج)، دخول نقطة البداية داخل مقطع تنفيذي مدعوم بالملف، تحقق `p_align` (قوة اثنين + تطابق `p_vaddr/p_offset`)، دمج صلاحيات المقاطع المتشاركة في صفحة مع رفض أي اتحاد `W+X`، وحد أقصى للصفحات. كما أصبحت مولّدات `initrd` تنتج `p_align` متوافقًا مع المواصفة.
4. **محاسب دقيق للـ Kernel Heap**: رأس تخصيص يخزّن الحجم الفعلي (بما فيه الذيل الممتص) فتعيد `deallocate` كل البايتات وتعود الإحصاءات للمنتصف بدقة، مع رفع حجم الـHeap إلى **2 MiB**.
5. **حدود RamFS وقراءة بدون نسخ**: حد أقصى 64 ملفًا و128 KiB إجماليًا و16 KiB للملف، تحقق من أسماء الملفات، و`with_file` للقراءة المباشرة بدون استنساخ `Vec`.
6. **CSPRNG لتشفير HMAC وASLR**: مولّد **ChaCha20-DRBG** مع إعادة توليد مفتاح بعد كل طلب، يُزرع من `RDRAND` (مع إعادة المحاولة) + `RDTSC` عبر SplitMix64 بدلًا من الاعتماد على `RDTSC` وحده.
7. **IPC بدون فقدان رسائل**: الاستقبال ينسخ الرسالة كاملة إلى ذاكرة المستخدم أولًا ثم يحذفها من الطابور؛ العنوان غير الصالح أو المخزن الأصغر يُبقيان الرسالة في الطابور (بدون قصّ)، مع ملكية وصلاحيات لكل قناة (`owner_pid`).
8. **تحرير Kernel Stack**: `unmap_kernel_stack` يستعيد إطارات المكدس عند فشل إنشاء العملية (ELF/User Stack/فضاء العنوان) وعند `reap` للعمليات المنتهية.
9. **لوحة المفاتيح والـShell**: مفاتيح الأسهم/Home/End/Delete كتسلسلات ANSI، تخطيط لوحة مفاتيح **عربية 101** (UTF-8، تبديل بـ Right Alt أو أمر `layout`)، مخزن 1024 بايت مع عدّ البايتات المفقودة، وتحرير سطر كامل في الـShell مع إعادة رسم على VGA وSerial.
10. **اختبارات ذاتية جديدة (`hardening_ok=true`)**: تداخل مقاطع ELF و`p_align` ونقطة البداية، mmap/munmap والعزل بين مساحتين، عدم فقدان IPC عبر syscall بعنوان غير صالح، عدم تسريب الإطارات عند فشل الإنشاء/الـreap، حدود RamFS، دقة محاسبة الـHeap، وتخطيط الكيبورد — كلها ضمن `test-boot` وCI.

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
