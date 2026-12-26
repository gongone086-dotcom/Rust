# مراجعة أمنية وخطة إصلاح — RustOS (`gongone086-dotcom/Rust`)

**النسخة المُراجَعة:** `714cb2b` (RustOS v2.2.0) — **الخطة المرجعية:** v2.3.0
**النطاق:** 13 مشكلة موزّعة على 10 ملفات مصدرية + سكربت توليد الـinitrd + CI.

> ملاحظة: كل بند يوضّح الملفات والدوال في نسخة v2.2.0 (قبل الإصلاح)، ثم التعديلات المطلوبة.
> الإصلاحات المرجعية مُطبّقة في نسخة العمل المحلية (v2.3.0) وجارٍ التحقق من بنائها واختباراتها.

---

## 0. ملخص تنفيذي وتصنيف الخطورة

| # | المشكلة | التصنيف | الملفات الرئيسية | الدوال / الرموز |
|---|---|---|---|---|
| 1 | عزل Ring 3 في محمّل ELF (تداخل المقاطع، الصلاحيات، `p_align`، الترويسة) | 🔴 حرجة | `src/elf.rs`, `src/memory.rs`, `scripts/build_initrd.py` | `load_elf64`, `map_user_page_in_space` |
| 2 | فقدان/قصّ رسائل IPC وغياب ملكية القنوات | 🔴 حرجة | `src/ipc.rs`, `src/syscall.rs` | `ipc::recv`, `ipc::send`, `ipc::create_channel`, `SYS_IPC_*` |
| 3 | تسريب Kernel Stack عند فشل إنشاء العملية (وعدم تحريره عند reap) | 🔴 حرجة | `src/process.rs`, `src/memory.rs` | `spawn_user_elf`, `reap_terminated`, `map_kernel_stack` |
| 4 | mmap/munmap: تجاوز أعداد، ازدواج عناوين، تحرير صفحات غير مملوكة | 🔴 حرجة | `src/process.rs`, `src/memory.rs` | `current_mmap`, `current_munmap`, `map_user_page_in_space`, `unmap_user_range_in_space` |
| 5 | `SYS_READ` لا يقرأ من Serial | 🟠 متوسطة | `src/syscall.rs` | `dispatch` (`SYS_READ`) |
| 6 | إدارة MMAP: لا سجل مناطق، الصفحة الموجودة تُعتبر نجاحاً | 🟠 متوسطة (مرتبطة بـ4) | `src/process.rs`, `src/memory.rs` | `current_mmap`, `UserAddressSpace` |
| 7 | ELF Loader: Entry Point/التداخل/الترويسة | 🟠 متوسطة (مرتبطة بـ1) | `src/elf.rs` | `load_elf64` |
| 8 | تسريب ذيل التخصيص في Kernel Heap | 🟠 متوسطة | `src/allocator.rs` | `allocate`, `deallocate` |
| 9 | حدود RamFS وصغر الـHeap (1 MiB) | 🟠 متوسطة | `src/ramfs.rs`, `src/allocator.rs` | `RamFs::write`, `HEAP_SIZE` |
| 10 | ضعف العشوائية عند فشل RDRAND (مفتاح HMAC/ASLR) | 🟠 متوسطة | `src/cpu_security.rs`, `src/security_log.rs` | `try_rdrand`, `aslr_random_u64`, `init_hmac_key` |
| 11 | تغطية اختبارات Ring 3 ناقصة | 🟠 متوسطة | `.github/workflows/check.yml`, `src/main.rs` | اختبارات `test-*` |
| 12 | لوحة المفاتيح: أسهم/عربية/امتلاء المخزن | 🟠 متوسطة | `src/keyboard.rs`, `src/shell.rs`, `src/vga_buffer.rs`, `src/serial.rs` | `push`, `handle_scancode`, `decode_scancode_set1` |
| 13 | إدارة الملفات: نسخ البيانات عند القراءة + حدود غير واضحة | 🟠 متوسطة (مرتبطة بـ9) | `src/ramfs.rs`, `src/shell.rs` | `RamFs::read`, `cmd_cat` |

### ترتيب التنفيذ المقترح (حسب المخاطر والاعتماديات)
1. **المجموعة الذاكرة (حرجة):** #4 + #6 (VMA لـ mmap/munmap) ثم #3 (تحرير Kernel Stack) ثم #8 (محاسب Heap) لأن باقي الإصلاحات تعتمد على دقة الإطارات/الـHeap.
2. **المجموعة الأمنية (حرجة):** #1 + #7 (ELF + دمج صلاحيات الصفحات المشتركة) ثم #2 (IPC lossless + ملكية).
3. **المتوسطة:** #5، #10، #9 + #13، #12.
4. **التحقق:** #11 (اختبارات ذاتية + CI) — تُكتب بالتوازي مع كل مجموعة.

---

## 1. 🔴 حرجة — عزل عمليات Ring 3 في محمّل ELF

**الملفات:** `src/elf.rs` (`load_elf64`)، `src/memory.rs` (`map_user_page_in_space`)، `scripts/build_initrd.py` + `src/initrd.rs` (المولّدات).

**المشاكل المكتشفة في v2.2.0:**
- **نقطة الدخول:** `load_elf64` يتحقق فقط أن `e_entry` داخل `[USER_SPACE_START, USER_SPACE_END)` (سطر 81) ولا يتحقق أنها داخل مقطع `PT_LOAD` يحمل `PF_X` ومدعوم بالملف.
- **تعارض الصلاحيات:** عند مشاركة صفحة بين مقطعين (مثل نهاية مقطع RX وبداية مقطع RW في نفس الصفحة) يتم `map_user_page_in_space` اكتشاف `translate_addr` وإرجاع الإطار الموجود كنجاح مع نسخ البيانات (أسطر 536–545) **دون** دمج/فحص الصلاحيات؛ النتيجة إما صلاحيات أضيق من المطلوب (تعطّل) أو تجاوز `W^X` إذا كان أحد المقطعين `W` والآخر `X`.
- **`p_align`:** الحقل يُقرأ ولا يُستخدم إطلاقاً (لا فحص قوة اثنين ولا تطابق `p_vaddr ≡ p_offset (mod p_align)`).
- **الترويسة:** لا فحص لـ `EI_VERSION`/`e_version`/`e_ehsize`، ولا لحدود جدول الـphdr (`e_phoff + e_phnum*e_phentsize <= data.len()`)، ولا حد أعلى لعدد المقاطع أو إجمالي الصفحات.

**خطة الإصلاح:**
1. **`elf.rs` — `parse_header(data)`** جديدة: فحص `ELF_MAGIC`، `ELFCLASS64`/`ELFDATA2LSB`، `e_ident[6] == 1` و`e_version == 1`، `ET_EXEC`/`EM_X86_64`، `e_ehsize == 64`، `e_phentsize == 56`، `1 <= e_phnum <= MAX_PHDRS(64)`، حدود جدول الـphdr بـ`checked_add`، و`e_entry` داخل مساحة المستخدم.
2. **`elf.rs` — `collect_segments(data, ehdr)`** جديدة (تمرير أول): لكل `PT_LOAD`:
   - `p_filesz <= p_memsz`، رفض `W|X` معاً ورفض بلا صلاحيات.
   - `p_align > 1` ⇒ يجب أن تكون قوة اثنين و`p_vaddr % p_align == p_offset % p_align`.
   - `p_vaddr + p_memsz` بدون تجاوز وداخل `[USER_SPACE_START, USER_SPACE_END)`، و`p_offset + p_filesz <= data.len()`.
   - ميزانية صفحات إجمالية (`MAX_ELF_PAGES = 1024`).
   - **شرط الدخول:** وجود مقطع `PF_X` يحقق `vaddr <= e_entry < vaddr + filesz`.
   - **فحص التداخل:** لكل زوج مقاطع تتشارك صفحة (`first_page..=last_page`)، رفض الاتحاد إذا حوى `W` و`X` معاً.
3. **`memory.rs` — `map_elf_page_in_space(space, va, flags, init_data, off)`** جديدة:
   - إن كانت الصفحة غير مربوطة: تخطيط صارم عبر `map_user_page_in_space`.
   - إن كانت مربوطة: دمج الصلاحيات بمنطق **اتحاد**: `WRITABLE = existing || new`، `NO_EXECUTE = !(exec_existing || exec_new)`، رفض `W+X` بعد الدمج، ثم `mapper.update_flags(page, merged)` (مع `Flush`)، ونسخ بايتات المقطع إلى الإطار المشترك.
4. **`memory.rs` — `map_user_page_in_space`** يصبح **صارماً**: إذا كانت الصفحة مربوطة مسبقاً يُرجع `Err("user page already mapped")` (بعد فحص وقبل تخصيص الإطار) — لم يعد يستخدم لدمج صفحات ELF.
5. **`load_elf64`** يعيد كتابته على مرحلتين: `parse_header` → `collect_segments` → لكل صفحة لكل مقطع تُحسب `union_flags` من كل المقاطع التي تغطي الصفحة ثم `map_elf_page_in_space`.
6. **المولّد:** في `scripts/build_initrd.py` تُحسب `p_align` لكل مقطع كأكبر قوة اثنين تقسم `(p_vaddr | p_offset)` بحد أقصى `0x1000` (`natural_p_align`) لتطابق المواصفة، مع تحديث `src/initrd.rs` بنفس القيمة (تغيير حقول `p_align` فقط).
7. **الاختبارات:** `elf::self_test_hardening()` يبني ELF صناعية في `[u8; 512]`: مقطع RWX، دخول خارج المقاطع/في مقطع غير تنفيذي/في BSS، تداخل RX+RW (يُرفض) وتداخل RX+RO (يُقبل)، `p_align` غير قوة اثنين، عدم تطابق التقارب، ترويسة مقطوعة، `filesz > memsz`، عنوان خارج المساحة.

**معيار القبول:** كل حالات الاختبار أعلاه تمر، مع بقاء `spawn` لكل برامج `initrd` الحالية (بعد تحديث `p_align`).

---

## 2. 🔴 حرجة — فقدان/قصّ رسائل IPC وغياب الملكية

**الملفات:** `src/ipc.rs` (`IpcChannel`, `recv`, `send`, `create_channel`)، `src/syscall.rs` (`SYS_IPC_CREATE/SEND/RECV`).

**المشاكل:**
- `ipc::recv` (أسطر 125–146) ينفّذ `ch.head += 1; ch.count -= 1` **داخل** دالة النسخ مباشرة، قبل أن يتأكد `syscall.rs` أن `copy_to_user` نجح؛ فشل النسخ ⇒ الرسالة ضاعت.
- `copy_len = msg.len.min(out.len())` (سطر 139) ⇒ قصّ صامت للرسالة عند صغر مخزن الاستقبال والباقي يُحذف.
- `IpcChannel` لا يحمل `owner_pid`؛ أي عملية تستطيع السحب/الإرسال في أي قناة.

**خطة الإصلاح:**
1. **`ipc.rs`:**
   - إضافة `owner_pid: u32` إلى `IpcChannel` (`0` = قناة نظام مشتركة، القناة 0)، و`can_access(caller)` = `caller == 0 || owner == 0 || owner == caller`.
   - `create_channel(owner_pid)`، `destroy_channel(id, caller)` (المالك أو النواة فقط، القناة 0 غير قابلة للتدمير)، وفحص الصلاحية في `send`.
   - استبدال `recv` بواجهة **غير مدمّرة**: `recv_with<F>(id, caller_pid, max_len, copy_out: F) -> Result<Option<(u32, usize)>, RecvError>` حيث `RecvError { InvalidChannel, NotActive, PermissionDenied, BufferTooSmall, UserCopyFailed }`:
     - `len > max_len` ⇒ `BufferTooSmall` دون أي نسخ أو حذف (لا قصّ).
     - `copy_out(&msg.data[..len]) == false` ⇒ `UserCopyFailed` والرسالة تبقى في الرأس.
     - عند النجاح فقط: `head += 1; count -= 1`.
2. **`syscall.rs`:**
   - `SYS_IPC_CREATE` يمرّر `current_pid`.
   - `SYS_IPC_RECV` ينادي `ipc::recv_with(id, caller, max_len, |msg| memory::copy_to_user(ptr, msg).is_ok())` ويحوّل: `BufferTooSmall → InvalidLength`، `UserCopyFailed → InvalidAddress`، `PermissionDenied → PermissionDenied`، غيرها `IoError`.
   - `SYS_IPC_SEND` يحوّل خطأ الصلاحية إلى `PermissionDenied`.
3. **الاختبارات:** تحديث `ipc::self_test` (فشل المخزن الصغير/فشل النسخ يُبقيان الرسالة في الطابور ثم نجاح السحب مرة واحدة، وعزل قناة مملوكة لـPID 7)، وإضافة `syscall::self_test_ipc_safety` يمرّر `SYS_IPC_SEND/RECV` عبر `dispatch` بعنوان نواة غير صالح (0xb8000) ثم مخزن صغير ثم استقبال صحيح ويتحقق من البايتات.

**معيار القبول:** لا فقد ولا قصّ في كل مسارات الفشل، واختبار الـsyscall ينجح.

---

## 3. 🔴 حرجة — تسريب Kernel Stack عند فشل إنشاء العملية

**الملفات:** `src/process.rs` (`spawn_user_elf`, `reap_terminated`)، `src/memory.rs` (`map_kernel_stack`, جديدة `unmap_kernel_stack`).

**المشكلة:**
- `spawn_user_elf` يحجز `map_kernel_stack(slot)` أولاً (سطر 184)، ثم عند فشل `create_user_address_space` أو `load_elf64` أو `map_user_stack_in_space` يدمّر فضاء العنوان فقط ويعيد الخطأ دون تحرير صفحات المكدس (4 إطارات لكل محاولة فاشلة).
- إضافة: `reap_terminated` (أسطر 297–324) يحرّر `address_space` فقط ولا يفكّ ربط مكدس النواة للخانة، فتُستهلك إطارات المكدس حتى مع الـreap الناجح.

**خطة الإصلاح:**
1. **`memory.rs` — `unmap_kernel_stack(slot) -> Result<usize, &'static str>`**: يفكّ صفحات `KERNEL_STACK_MAPPED_PAGES` للخانة من `PAGE_MANAGER`، `flush`، ويعيد الإطارات إلى `FRAME_ALLOCATOR` (مع حماية double-free القائمة)، ويعيد عدد الإطارات المحرّرة.
2. **`map_kernel_stack`**: rollback للصفحات التي رُبطت في نفس الاستدعاء عند فشل تخصيص/ربط لاحق.
3. **`spawn_user_elf`**: كل مسار فشل بعد `map_kernel_stack` ينفّذ `unmap_kernel_stack(slot)` (مع `destroy_user_address_space` إن أُنشئ الفضاء).
4. **`reap_terminated`**: بعد إسقاط `address_space`، إذا `pcb.kernel_stack_top != 0` ينادي `unmap_kernel_stack(idx)` ويضيف الإطارات المحرّرة إلى `reaped_frames`.
5. **الاختبار:** `process::self_test_spawn_cleanup()`: 8 محاولات `spawn_user_elf` بـELF تالف ⇒ كلها تفشل و`frame_stats().allocated_live` وعدد العمليات يعودان كما كانا؛ ثم spawn لـ`hello` صالح ⇒ زيادة الإطارات ⇒ `terminate` + `reap` ⇒ عودة تامة للقيمة الأساسية.

**معيار القبول:** صفر فرق في `allocated_live` بعد المحاولات الفاشلة وبعد الـreap.

---

## 4. 🔴 حرجة — مشكلة mmap: تجاوز الأعداد، سجل المناطق، تحرير صفحات غير مملوكة

**الملفات:** `src/process.rs` (`current_mmap`, `current_munmap`)، `src/memory.rs` (`UserAddressSpace`, `map_user_page_in_space`, `unmap_user_range_in_space`).

**المشاكل:**
- `addr_hint + map_bytes` (سطر 492) جمع غير محمي ⇒ تجاوز `u64` يمرّر الشرط.
- `map_user_page_in_space` يعيد الإطار الموجود كنجاح عند إعادة طلب عنوان مربوط (أسطر 536–545).
- `munmap` ينادي `unmap_user_range_in_space(space, addr, len)` مباشرة (سطر 523) على أي عنوان داخل مساحة المستخدم ⇒ يمكنه إلغاء صفحات ELF/stack/heap أو صفحات mapping آخر.
- لا سجل مناطق (`VMA`)؛ المؤشر `mmap_cursor` لا يعيد استخدام الفجوات المحرّرة، وفشل تخطيط صفحة في منتصف الطلب يترك الصفحات السابقة معلّقة.

**خطة الإصلاح:**
1. **`memory.rs`:**
   - `pub struct MmapRegion { start: u64, len: u64, prot: u64 }` + حقل `mmap_regions: Vec<MmapRegion>` في `UserAddressSpace`.
   - ثوابت `PROT_READ/WRITE/EXEC`، `PROT_VALID_MASK`، `MAX_MMAP_LEN = 256 KiB`، و`page_flags_for_prot`.
   - نقل المنطق إلى `UserAddressSpace::mmap(addr_hint, len, prot)`:
     - رفض الطول الصفري/الأكبر من الحد، بتات حماية غير معروفة، و`W|X`.
     - حساب `pages`/`map_bytes` بـ`checked_add/checked_mul`.
     - `hint != 0`: يجب page-aligned، داخل `[USER_MMAP_BASE, USER_MMAP_LIMIT)`، `checked_add` للطرف، والمدى كله غير مربوط (`range_is_free` يفحص `mmap_regions` + `mapped_user_pages`) وإلا `Err` (لا aliasing).
     - `hint == 0`: `scan_free_range` من المؤشر ثم wrap من القاعدة لإعادة استخدام الفجوات، مع صفحة حرس بعد كل حجز.
     - تخطيط الصفحات مع **rollback** للصفحات المخططة عند فشل أي صفحة، ثم تسجيل `MmapRegion`.
   - `UserAddressSpace::munmap(addr, len)`:
     - فحص `len != 0`، محاذاة الصفحة، `checked_add`، وداخل ساحة mmap.
     - **التحقق من الملكية قبل أي فك ربط**: كل صفحة في المدى يجب أن تغطيها `mmap_regions` وإلا `Err("munmap range contains pages not owned by mmap")`.
     - فك الربط ثم قصّ/تقسيم المناطق (`Vec` جديد) لدعم التحرير الجزئي.
   - `UserAddressSpace::brk(requested_end)` مع rollback، و`translate_in_space`/`mmap_region_count` للاختبارات.
2. **`process.rs`:** `current_mmap/current_munmap/current_brk` تفوّض لطرق `space` (تبسيط الكود).
3. **الاختبار:** `memory::self_test_user_memory()`: رفض إعادة التخطيط على hint مربوط، رفض `u64::MAX-100`، رفض غير المحاذي/خارج الساحة، رفض `munmap` لصفحة مربوطة يدوياً وليست ضمن mmap ورفض heap/stack، تقسيم جزئي، إعادة استخدام العنوان بعد التحرير، عزل وعمليات متداخلة على مساحتي عنوان (نفس العنوان بإطارين مختلفين)، `brk` نمو/تقليص، ورفض `W|X`، ثم استرجاع كامل للإطارات بعد التدمير.

**معيار القبول:** الاختبار أعلاه ناجح وتستمر اختبارات `fast.elf` (MMAP/MUNMAP/W^X).

---

## 5. 🟠 متوسطة — قراءة الإدخال من Serial في `SYS_READ`

**الملف:** `src/syscall.rs` — فرع `SYS_READ` (سطر 141).
**المشكلة:** يستخدم `keyboard::pop_byte()` فقط رغم وجود `keyboard::pop_input_byte()` الذي يدمج PS/2 + IRQ4 COM1 + poll.
**الإصلاح:** استبدال الاستدعاء بـ`keyboard::pop_input_byte()` (تعليق يوضّح المصادر الموحّدة). لا تغيير في ABI.
**التحقق:** برنامج Ring 3 يستدعي `SYS_READ` مع إدخال عبر `-serial stdio`؛ يُختبر عبر المراجعة + `self_test` (يمكن لاحقاً إضافة برنامج `read_serial.elf`).

---

## 6. 🟠 متوسطة — إدارة MMAP (تداخل مع #4)

**الملفات:** `src/process.rs` (`current_mmap`)، `src/memory.rs`.
**المشكلة:** طلب mapping على عنوان مستخدم بالفعل يرجع الصفحة الموجودة كنجاح؛ لا إدارة تداخل؛ `munmap` يلغي صفحات Mapping آخر.
**الإصلاح:** هو نفسه بند #4 (سجل `MmapRegion` + رفض التداخل + ملكية `munmap` + rollback). يُغلق البندان معاً بنفس الاختبار.

---

## 7. 🟠 متوسطة — ELF Loader (تداخل مع #1)

**الملف:** `src/elf.rs` (`load_elf64`).
**المشكلة:** لا تحقق من دخول Entry Point في مقطع قابل للتنفيذ؛ معالجة غير صحيحة لتعارض صلاحيات المقاطع المتداخلة؛ تحقق ترويسة غير مكتمل.
**الإصلاح:** هو نفسه بند #1 (`parse_header` + `collect_segments` + `map_elf_page_in_space` + `self_test_hardening`).

---

## 8. 🟠 متوسطة — فقدان ذيل التخصيص في Kernel Heap

**الملف:** `src/allocator.rs` (`LinkedListAllocator::allocate`, `deallocate`).
**المشكلة:** عند بقاء ذيل `< size_of::<FreeNode>()` يُضمّ إلى التخصيص (`final_alloc_size = req_size + back_padding`، أسطر 109–116)، لكن `deallocate` يحسب `freed_size` من `layout` فقط (`alloc_align_and_size(layout)`، سطر 143) ⇒ الذيل الممتص لا يعود لقائمة الحرة أبداً، وعدّاد `HEAP_USED` يزداد تراكمياً.
**الإصلاح:**
1. `#[repr(C)] struct AllocHeader { size: usize, magic: usize }` (`ALLOC_MAGIC`) يُوضع مباشرة قبل المؤشر المُعاد؛ `size` = إجمالي البايتات المملوكة (الرأس + الحمولة + الذيل الممتص إن وُجد). حجم الرأس = حجم `FreeNode` (16 بايت) مؤكد بـ`const assert`.
2. `allocate`: الحمولة تبدأ عند `align_up(block_start + header_size, align)` (الحد الأدنى `front_padding >= node_size` مضمون)، وعند `back_padding < node_size` يُسجَّل `owned_size = block_end - header_start`، وإلا `header_size + req_size`.
3. `deallocate`: يقرأ الرأس، يتحقق من `ALLOC_MAGIC` (يحمي من double-free)، يصفّر السحر، يستخدم `freed_size` الفعلي في الإدراج والدمج وخصم `HEAP_USED`، ويتجاهل `layout`.
4. `self_test`: قياس `stats().0` قبل/بعد تخصيصات متعددة الأحجام (1..=192) + `#[repr(align(64))]` والتأكد من عودة `used` إلى خط الأساس بدقة.
**التحقق:** `allocator::self_test()` ضمن `test-boot`.

---

## 9. 🟠 متوسطة — استهلاك ذاكرة RamFS وصغر الـHeap

**الملفات:** `src/ramfs.rs` (`RamFs::write`)، `src/allocator.rs` (`HEAP_SIZE`).
**المشكلة:** لا حد إجمالي لحجم الملفات ولا حد لعددها؛ الـHeap الأساسي 1 MiB فقط.
**الإصلاح:**
1. ثوابت `MAX_FILES = 64`، `MAX_FILE_SIZE = 16 KiB`، `MAX_TOTAL_BYTES = 128 KiB`، `MAX_NAME_LEN = 64`، وحقل `total_bytes` في `RamFs` يُحدَّث عند الكتابة/الاستبدال/الحذف؛ رفض التجاوز برسائل واضحة.
2. `validate_name`: ASCII مطبوع بلا `/` ولا فراغات.
3. `allocator::HEAP_SIZE = 2 * 1024 * 1024` (512 صفحة) لاستيعاب RamFS + IPC + بيانات العمليات.
4. `self_test` يغطي: حد الملف، ملء الحصة الإجمالية (7 ملفات × 16 KiB مع وجود `motd/version`) ورفض الثامن، وحد عدد الملفات (64) ثم التنظيف والتحقق من عودة `usage().0`.
**التحقق:** `ramfs::self_test()` ضمن `test-boot` (يتطلب نجاح `allocator::self_test`).

---

## 10. 🟠 متوسطة — جودة العشوائية لمفتاح HMAC وASLR

**الملفات:** `src/cpu_security.rs` (`try_rdrand`, `aslr_random_u64`)، `src/security_log.rs` (`init_hmac_key`).
**المشكلة:** `try_rdrand` يحاول مرة واحدة فقط؛ عند فشله يُستخدم ثابت `0xA5A5...` مع `RDTSC` عبر SplitMix64؛ `init_hmac_key` يبني 256 بت من 4 نداءات `aslr_random_u64` ⇒ مفتاح HMAC قابل للتنبؤ على أجهزة بلا RDRAND أو عند فشل عابر.
**الإصلاح:**
1. `rdrand_u64()` بإعادة محاولة حتى 16 مرة (فحص CF).
2. تنفيذ **ChaCha20** (دالة الربع + 20 دورة + block 64 بايت) و`ChaChaDrbg { key: [u32;8], nonce, counter, seeded }`:
   - `seed()`: 8 كلمات من RDRAND (أو 0) ممزوجة بـRDTSC + SplitMix64، ثم block تسخين وإعادة توليد مفتاح (`absorb_rekey_block`).
   - `fill_bytes()`: توليد الكتل المطلوبة ثم **rekey** من كتلة جديدة بعد كل طلب (forward secrecy).
3. واجهة عامة: `fill_random(&mut [u8])`، `random_u64()`، و`aslr_random_u64()` تستدعيها؛ `cpu_security::init()` يزرع الـDRBG بعد تحديد توفر RDRAND وقبل أي استخدام.
4. `security_log::init_hmac_key` يستدعي `cpu_security::fill_random(&mut key)`.
5. توثيق: بدون RDRAND يبقى المصدر best-effort (يظهر في `features().rdrand`).
**التحقق:** بناء ناجح + `hmac_ok`/`verify` و`aslr` في shell؛ يمكن إضافة متجه اختبار ChaCha20 (RFC 8439) لاحقاً.

---

## 11. 🟠 متوسطة — اختبارات Ring 3 غير كافية

**الملفات:** `.github/workflows/check.yml`، `src/main.rs`، ووحدات الاختبار في `elf.rs`, `memory.rs`, `ipc.rs`, `syscall.rs`, `process.rs`, `ramfs.rs`, `allocator.rs`, `keyboard.rs`.
**المشكلة:** الـCI يتحقق من برامج موجودة فقط، دون: تداخل مقاطع ELF، تخصيص متزامن/متداخل، فشل تخصيص في المنتصف، أخطاء عناوين في IPC.
**الإصلاح:**
1. إضافة الاختبارات الذاتية (كل بند أعلاه) وتشغيلها في `kernel_main` قبل تشغيل الـshell/الاختبارات.
2. تجميع النتيجة في `hardening_ok` وطبعها VGA/Serial:
   `[OK] Hardening: ELF=… VMA=… IPC_safety=… SpawnCleanup=… Keyboard=…`
   وإضافة `| hardening_ok={}` إلى سطر `[RustOS v2.3.0] Boot OK`.
3. إدراج `hardening_ok` في `all_ok` لـ`test-boot`، وإضافة `grep -Fq "hardening_ok=true"` في خطوة CI.
4. استثناء اختبار `self_test_spawn_cleanup` في وضع `test-ring3` (لأنه يستهلك عملية مُعاد تدويرها ويؤثر على عدّاد `total_reaped=10` الذي يتحقق منه الـCI)، مع الإبقاء على تغطية مماثلة داخل مجموعة ring3 نفسها.

---

## 12. 🟠 متوسطة — لوحة المفاتيح (أسهم، عربية، امتلاء المخزن)

**الملفات:** `src/keyboard.rs` (`BUF_CAP`, `KeyRingBuffer`, `handle_scancode`, `decode_scancode_set1`, `on_scancode`)، `src/serial.rs` (`RX_BUF_CAP`, `on_rx_irq`, `pop_rx_byte`)، `src/shell.rs` (`run`)، `src/vga_buffer.rs` (جديدة `redraw_input`).

**المشاكل:** كل أكواد `0xE0` تُهمَل (لا أسهم)؛ تخطيط US فقط؛ `push` يُسقط المدخلات بصمت عند 256 بايت؛ `on_scancode`/`on_rx_irq` يستخدمان `try_lock` فيُفقد الإدخال عند التنازع؛ `shell::run` يقبل ASCII فقط ولا يدعم تحريك المؤشر.

**الإصلاح:**
1. `BUF_CAP = 1024` وعدّاد `dropped` (لا طمس للمخزون؛ يُسجَّل كل بايت مُسقَط) + `stats() -> (buffered, dropped)`.
2. معالجة `0xE0`: `0x48/0x50/0x4D/0x4B/0x47/0x4F/0x53` ⇒ `ESC[A/B/C/D/H/F/3~`، و`0x38` (Right Alt) لتبديل التخطيط.
3. `enum Layout { Us, Arabic }` + `decode_arabic` (تخطيط عربي 101: حروف عربية UTF-8، أرقام هندية غير المزاحة، رموز Shift) + `decode_scancode_set1(sc, shift, caps, layout) -> Option<char>` مع `push_char` (ترميز UTF-8).
4. `on_scancode`/`on_rx_irq`/`pop_byte`/`pop_rx_byte` تستخدم `lock()` داخل مسارات المقاطعات (المقاطعات معطّلة هناك، والمسار الرئيسي يقفل داخل `without_interrupts` ⇒ لا deadlock ولا فقدان).
5. `serial::RX_BUF_CAP = 1024`.
6. `shell.rs`: آلة حالة لـESC (`ESC` → `[` → حرف/رقم`~`)، مؤشر `cursor` على حدود UTF-8 (`prev/next_char_boundary`)، إدراج/Backspace/Delete/Left/Right/Home/End مع `redraw_input_line` على VGA وSerial (ANSI)، وقبول البايتات `>= 0x20` لتخزين العربية UTF-8، وأمر `layout [us|ar]`.
7. `vga_buffer::redraw_input(prompt, line, cursor)`: إعادة رسم سطر الإدخال (غير ASCII يظهر `?` لأن وضع VGA النصي لا يحتوي محارف عربية، وSerial يستقبل UTF-8 الخام).
8. `keyboard::self_test()`: فك US/Shift، سهم يسار، تبديل Right Alt ثم عربي (ا/ض بترميزها)، رفض/عدّ الامتلاء، وإعادة الحالة إلى US.
**التحقق:** `keyboard_ok` ضمن `hardening_ok`.

---

## 13. 🟠 متوسطة — إدارة الملفات: نسخ البيانات وحدود RamFS

**الملفات:** `src/ramfs.rs` (`RamFs::read`)، `src/shell.rs` (`cmd_cat`, `cmd_ls`).
**المشكلة:** `read` يعيد `f.data.clone()` (نسخة Heap جديدة لكل `cat`)؛ الحدود غير واضحة (مكرر #9).
**الإصلاح:**
1. استبدال `read` بواجهة zero-copy: `with_file<R>(name, f: impl FnOnce(&[u8]) -> R) -> Option<R>` تُنفَّذ تحت قفل RamFS وتعيد النتيجة فقط.
2. `cmd_cat` يطبع مباشرة داخل الإغلاق (بدون `Vec` جديد)، و`cmd_ls` يضيف سطر استخدام: `RamFS usage: files/64, bytes/131072`.
3. إزالة `read` القديمة من الواجهة العامة (تحديث `self_test` ليستخدم `with_file`).
4. الحدود: كما في #9 (`MAX_FILES`, `MAX_TOTAL_BYTES`, `MAX_FILE_SIZE`, `total_bytes`).

---

## 14. مصفوفة التحقق (CI + اختبارات ذاتية)

| الاختبار الذاتي | يغطي | يظهر في |
|---|---|---|
| `elf::self_test_wx_rejection` | رفض RWX | Boot OK (`elf_wx_ok`) |
| `elf::self_test_hardening` | #1/#7 | `hardening_ok` |
| `memory::self_test_user_memory` | #4/#6 | `hardening_ok` |
| `ipc::self_test` | #2 | Boot OK (`ipc_ok`) |
| `syscall::self_test_ipc_safety` | #2/#11 | `hardening_ok` |
| `process::self_test_spawn_cleanup` | #3 | `hardening_ok` |
| `allocator::self_test` | #8 | Boot OK (`heap_ok`) |
| `ramfs::self_test` | #9/#13 | Boot OK (`ramfs_ok`) |
| `keyboard::self_test` | #12 | `hardening_ok` |
| `test-ring3` + grep | #1/#2/#11 | خطوة Ring3 في CI |

**خطوات CI المُحدَّثة:** رفع الإصدار إلى `[RustOS v2.3.0] Boot OK` وإضافة `grep -Fq "hardening_ok=true"`.
