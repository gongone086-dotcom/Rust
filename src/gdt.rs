use lazy_static::lazy_static;
use x86_64::instructions::interrupts;
use x86_64::structures::gdt::{Descriptor, GlobalDescriptorTable, SegmentSelector};
use x86_64::structures::tss::TaskStateSegment;
use x86_64::VirtAddr;

/// فهارس مكدسات الطوارئ المنفصلة داخل الـ IST
pub const DOUBLE_FAULT_IST_INDEX: u16 = 0;
pub const NMI_IST_INDEX: u16 = 1;
pub const MACHINE_CHECK_IST_INDEX: u16 = 2;

/// غلاف يفرض محاذاة 16 بايت صريحة على مكدسات المعالج وTSS
#[repr(C, align(16))]
struct AlignedStack<const N: usize>([u8; N]);

macro_rules! alloc_ist_stack {
    ($name:ident, $size:expr) => {{
        static mut $name: AlignedStack<$size> = AlignedStack([0; $size]);
        let stack_start = VirtAddr::from_ptr(core::ptr::addr_of!($name.0));
        // ضمان المحاذاة على 16 بايت لأعلى المكدس
        VirtAddr::new((stack_start.as_u64() + ($size as u64)) & !0xFu64)
    }};
}

/// TSS في موقع ذاكرة ثابت لتسهيل تحديث `privilege_stack_table[0]` عند تبديل العمليات
static mut TSS: TaskStateSegment = TaskStateSegment::new();

lazy_static! {
    static ref GDT: (GlobalDescriptorTable, Selectors) = {
        let mut gdt = GlobalDescriptorTable::new();
        let kernel_code_selector = gdt.add_entry(Descriptor::kernel_code_segment());
        let kernel_data_selector = gdt.add_entry(Descriptor::kernel_data_segment());
        let user_data_selector = gdt.add_entry(Descriptor::user_data_segment());
        let user_code_selector = gdt.add_entry(Descriptor::user_code_segment());
        let tss_selector =
            unsafe { gdt.add_entry(Descriptor::tss_segment(&*core::ptr::addr_of!(TSS))) };
        (
            gdt,
            Selectors {
                kernel_code_selector,
                kernel_data_selector,
                user_data_selector,
                user_code_selector,
                tss_selector,
            },
        )
    };
}

#[derive(Debug, Clone, Copy)]
pub struct Selectors {
    pub kernel_code_selector: SegmentSelector,
    pub kernel_data_selector: SegmentSelector,
    pub user_data_selector: SegmentSelector,
    pub user_code_selector: SegmentSelector,
    pub tss_selector: SegmentSelector,
}

/// إرجاع مُعرّفات مقاطع الذاكرة لوضع النواة والمستخدم
pub fn selectors() -> Selectors {
    GDT.1
}

/// تحديث مكدس النواة (Ring 0) في TSS ليرتبط بالعملية الحالية عند الانتقال من Ring 3
pub fn set_ring0_stack(rsp0: VirtAddr) {
    let aligned = VirtAddr::new(rsp0.as_u64() & !0xFu64);
    interrupts::without_interrupts(|| unsafe {
        TSS.privilege_stack_table[0] = aligned;
    });
}

/// تحميل جدول GDT ومقاطع Kernel/User ومكدسات الطوارئ المحاذاة على 16 بايت
pub fn init() {
    use x86_64::instructions::segmentation::{Segment, CS, DS, SS};
    use x86_64::instructions::tables::load_tss;

    interrupts::without_interrupts(|| unsafe {
        TSS.privilege_stack_table[0] = alloc_ist_stack!(PRIV_STACK, { 4096 * 5 });
        TSS.interrupt_stack_table[DOUBLE_FAULT_IST_INDEX as usize] =
            alloc_ist_stack!(DF_STACK, { 4096 * 5 });
        TSS.interrupt_stack_table[NMI_IST_INDEX as usize] =
            alloc_ist_stack!(NMI_STACK, { 4096 * 4 });
        TSS.interrupt_stack_table[MACHINE_CHECK_IST_INDEX as usize] =
            alloc_ist_stack!(MC_STACK, { 4096 * 4 });
    });

    GDT.0.load();
    unsafe {
        CS::set_reg(GDT.1.kernel_code_selector);
        DS::set_reg(GDT.1.kernel_data_selector);
        SS::set_reg(GDT.1.kernel_data_selector);
        load_tss(GDT.1.tss_selector);
    }
}
