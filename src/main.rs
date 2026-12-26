#![no_std]
#![no_main]
#![feature(abi_x86_interrupt)]
#![feature(alloc_error_handler)]
#![deny(unsafe_op_in_unsafe_fn)]
#![cfg_attr(
    any(
        feature = "test-ring3",
        feature = "test-ro-fault",
        feature = "test-nx-fault",
        feature = "test-smap-fault",
        feature = "test-kguard-fault"
    ),
    allow(dead_code)
)]

extern crate alloc;

use bootloader::{entry_point, BootInfo};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicBool, Ordering};
use x86_64::VirtAddr;

mod acpi;
mod ahci;
mod allocator;
mod block_cache;
mod blockdev;
mod canary;
mod context;
mod cpu_security;
mod e1000;
mod elf;
mod ext2;
mod fat;
mod fd;
mod gdt;
mod hpet;
mod initrd;
mod interrupts;
mod ioapic;
mod ipc;
mod keyboard;
mod memory;
mod mouse;
mod msi;
mod net;
mod nvme;
mod partition;
mod pci;
mod power;
mod process;
#[cfg(any(
    feature = "test-boot",
    feature = "test-ring3",
    feature = "test-ro-fault",
    feature = "test-nx-fault",
    feature = "test-smap-fault",
    feature = "test-kguard-fault"
))]
mod qemu;
mod ramfs;
mod security_log;
mod serial;
mod shell;
mod signal;
mod smp;
mod tcp;
mod users;
mod syscall;
mod syscall_msr;
mod user_mode;
mod vga_buffer;
mod vfs;

static DEMO_WORKER_RAN: AtomicBool = AtomicBool::new(false);
static DEMO_WORKER_WOKE_FROM_HLT: AtomicBool = AtomicBool::new(false);

/// Kernel demo worker verifying context switching, guard-paged stacks, and timer wakeup.
fn demo_worker_task() -> ! {
    DEMO_WORKER_RAN.store(true, Ordering::Release);
    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::ProcessEvent,
        1,
        "demo_worker executed via context switch",
    );
    x86_64::instructions::interrupts::enable();
    serial::_print_panic(format_args!(
        "[CONTEXT] demo_worker (PID 1) started with IF={}\n",
        x86_64::instructions::interrupts::are_enabled()
    ));

    loop {
        process::yield_now();
        x86_64::instructions::hlt();
        if !DEMO_WORKER_WOKE_FROM_HLT.swap(true, Ordering::AcqRel) {
            serial::_print_panic(format_args!(
                "[CONTEXT] demo_worker woke from HLT via timer interrupt\n"
            ));
        }
    }
}

entry_point!(kernel_main);

fn kernel_main(boot_info: &'static BootInfo) -> ! {
    x86_64::instructions::interrupts::disable();

    vga_buffer::clear_screen();
    vga_buffer::set_color(vga_buffer::Color::LightCyan, vga_buffer::Color::Black);
    println!("========================================");
    println!("     Welcome to RustOS Kernel v2.44.0    ");
    println!("========================================");
    println!();

    gdt::init();
    interrupts::init();
    // Initialize the PS/2 mouse (i8042 auxiliary port + IRQ12) if present.
    let mouse_init_ok = mouse::init();
    memory::enable_memory_protections();
    let sec_features = cpu_security::init();
    // v2.44.0: randomize the stack canary guard (kernel built with -Z stack-protector=strong).
    let _ = canary::init();
    security_log::init_hmac_key();

    security_log::record(
        security_log::Severity::Info,
        security_log::EventKind::Boot,
        5,
        "Kernel v2.44.0 boot started",
    );

    let phys_mem_offset = VirtAddr::new(boot_info.physical_memory_offset);
    unsafe {
        memory::init_central_mapper(phys_mem_offset);
        memory::init_global_frame_allocator(&boot_info.memory_map);
    }
    let (usable_regions, usable_bytes) = memory::memory_stats(&boot_info.memory_map);
    let usable_mb = usable_bytes / (1024 * 1024);

    // Discover ACPI tables (RSDP -> RSDT/XSDT -> FACP/MADT/HPET/MCFG) through the
    // bootloader's physical memory mapping.
    let acpi_found = acpi::init();
    // If ACPI MCFG describes a PCIe ECAM region, map it and switch config access to ECAM.
    if let Some(info) = acpi::info() {
        if info.has_mcfg && info.ecam_base != 0 {
            let _ = pci::configure_ecam(info.ecam_base, info.ecam_start_bus, info.ecam_end_bus);
        }
    }

    let mem_report = memory::setup_memory_policies();
    let mem_all_ok = matches!(mem_report, Ok(ref r) if r.all_verified());

    // Initialize kernel heap allocator & RamFS.
    let (heap_ok, ramfs_ok) = if matches!(mem_report, Ok(ref r) if r.heap_mapped) {
        unsafe { allocator::init() };
        let h_ok = allocator::self_test();
        let r_ok = if h_ok {
            ramfs::init();
            ramfs::self_test()
        } else {
            false
        };
        (h_ok, r_ok)
    } else {
        (false, false)
    };

    // Map and initialize HPET (high-resolution clock) and I/O APIC + Local APIC info.
    let hpet_init_ok = hpet::init();
    let ioapic_init_ok = ioapic::init();
    // v2.44.0: move IRQ delivery from the 8259 PIC to APIC mode — enable the Local APIC,
    // calibrate/start its periodic timer at 100 Hz against the HPET, and route the keyboard,
    // COM1 and PS/2 mouse IRQs through the I/O APIC (falls back to the PIC if unsupported).
    let apic_timer_ok = hpet_init_ok && ioapic_init_ok && ioapic::enable_apic_mode(100);

    // Initialize the AHCI (SATA) controller if present (no-op on platforms without AHCI),
    // then mount a read-only FAT32 volume from the first AHCI drive that contains one.
    // (Runs after the kernel heap is ready because FAT directory listing uses `Vec`.)
    let ahci_init_ok = ahci::init();
    let fat_init_ok = fat::init();
    // Probe MBR/GPT partitions and mount a read-only ext2 volume if one is present.
    let ext2_init_ok = ext2::init();
    // v2.44.0: e1000 NIC driver + Ethernet/ARP/IPv4/ICMP stack (QEMU user-mode networking).
    let net_init_ok = net::init();
    // v2.44.0: NVMe driver (admin queues, IDENTIFY, I/O queue pair, block read/write).
    let nvme_init_ok = nvme::init();
    // v2.44.0: bring up application processors (INIT/SIPI/SIPI + per-CPU GS area).
    let smp_report = smp::init();
    let _ = &smp_report;

    // Initialize fast SYSCALL/SYSRET MSR path and IPC channels.
    let syscall_msr_ok = syscall_msr::init();
    ipc::init();
    let ipc_ok = ipc::self_test();

    // Initialize scheduler (PID 0 bootstrap) and spawn PID 1 demo worker on a guard-paged stack.
    process::init();
    let _worker_pid = process::spawn("demo_worker", Some(demo_worker_task));
    let kguard_ok = memory::is_kernel_stack_guard_unmapped(1);

    let elf_wx_ok = elf::self_test_wx_rejection();
    let sha256_ok = security_log::sha256_self_test();
    let hmac_ok = security_log::hmac_self_test();

    // v2.3.0 hardening self-tests: ELF validation/overlaps, VMA mmap/munmap isolation,
    // lossless IPC on bad user pointers, kernel-stack cleanup on spawn failure/reap,
    // and keyboard layouts/extended keys/buffer accounting.
    let elf_hard_ok = elf::self_test_hardening();
    let vma_ok = memory::self_test_user_memory();
    // v2.44.0 addition: stack canary guard + compiler-inserted canary probe.
    let canary_ok = canary::self_test();
    // v2.44.0 addition: KPTI-lite restricted Ring 3 page tables self-test.
    let kpti_ok = memory::kpti_self_test();
    let ipc_safety_ok = syscall::self_test_ipc_safety();
    // In `test-ring3` mode the ring3 suite asserts exact reap totals itself, so the
    // spawn-cleanup self-test (which reaps one process) is skipped there.
    #[cfg(not(feature = "test-ring3"))]
    let spawn_cleanup_ok = process::self_test_spawn_cleanup();
    #[cfg(feature = "test-ring3")]
    let spawn_cleanup_ok = true;
    let keyboard_ok = keyboard::self_test();
    // v2.4.0 additions: on-demand kernel heap growth and crash-record slot.
    let heap_grow_ok = allocator::self_test_heap_growth();
    let crash_record_ok = security_log::self_test_crash_record();
    // v2.5.0 additions: ET_DYN (PIE) ASLR self-test and PCI enumeration.
    let pci_ok = pci::self_test();
    // v2.6.0 addition: ACPI table discovery (FADT + MADT with LAPIC/IOAPIC).
    let acpi_ok = acpi_found && acpi::self_test();
    // v2.9.0 addition: AHCI driver (IDENTIFY + DMA sector read + kernel marker scan).
    let ahci_ok = ahci_init_ok && ahci::self_test();
    // v2.10.0 addition: FAT32 volume over AHCI (root listing + HELLO.TXT read + writes).
    let fat_ok = fat_init_ok && fat::self_test();
    // v2.12.0 addition: unified VFS paths over RamFS (/ram) and FAT32 (/fat).
    let vfs_ok = vfs::self_test();
    // v2.44.0 addition: VFS dentry cache + synthetic inode self-test.
    let dentry_ok = vfs::cache_self_test();
    // v2.14.0 additions: HPET monotonic clock and IOAPIC/LAPIC readback.
    let hpet_ok = hpet_init_ok && hpet::self_test();
    let ioapic_ok = ioapic_init_ok && ioapic::self_test();
    let apic_ok = apic_timer_ok && ioapic_ok;
    // v2.15.0 additions: partition tables (MBR/GPT) and ext2 volume.
    let ext2_ok = ext2_init_ok && ext2::self_test();
    // v2.17.0 addition: ACPI power management (FADT PM1a_CNT / reset register).
    let power_ok = power::self_test();
    // v2.18.0 addition: shared write-through block cache (FAT32/ext2 reads go through it).
    let cache_ok = block_cache::self_test();
    // v2.44.0 addition: unified block device layer (AHCI drives + NVMe namespace).
    let blk_ok = blockdev::self_test();
    // v2.23.0 addition: PS/2 mouse driver (i8042 aux + IRQ12 packet decoding).
    let mouse_ok = mouse_init_ok && mouse::self_test();
    // v2.44.0 addition: e1000 NIC + ARP resolution + ICMP echo to the QEMU gateway.
    let net_ok = net_init_ok && net::self_test();
    // v2.44.0 addition: PCI MSI enable + real interrupt delivery on the e1000 NIC.
    let msi_ok = msi::self_test();
    // v2.44.0 addition: NVMe marker read + write/read-back verification.
    // v2.44.0 addition: per-process VFS file descriptor table self-test.
    let fd_ok = fd::self_test();
    // v2.44.0 addition: credentials, permission bits and symlink self-test.
    let perm_ok = fd::perm_self_test();
    // v2.44.0 addition: user account table + salted SHA-256 password authentication.
    let users_ok = users::self_test();
    // v2.44.0 addition: detached process self-test (auto-reap, waitpid rejection).
    let spawn_ok = process::self_test_detach();
    // v2.44.0 addition: SMP online/per-CPU self-test.
    let smp_ok = smp::self_test();
    // v2.44.0 addition: TCP self-test (loopback echo service on 127.0.0.1:8080).
    let tcp_ok = tcp::self_test();
    let nvme_ok = if nvme::present() {
        nvme_init_ok && nvme::self_test()
    } else {
        true
    };
    let hardening_ok = elf_hard_ok
        && vma_ok
        && ipc_safety_ok
        && spawn_cleanup_ok
        && keyboard_ok
        && heap_grow_ok
        && crash_record_ok
        && pci_ok
        && acpi_ok
        && ahci_ok
        && fat_ok
        && vfs_ok
        && dentry_ok
        && hpet_ok
        && ioapic_ok
        && ext2_ok
        && power_ok
        && cache_ok
        && mouse_ok
        && apic_ok
        && net_ok
        && nvme_ok
        && fd_ok
        && tcp_ok
        && kpti_ok
        && msi_ok
        && canary_ok
        && perm_ok
        && users_ok
        && blk_ok
        && smp_ok
        && spawn_ok;

    match mem_report {
        Ok(r) if r.all_verified() => {
            vga_buffer::set_color(vga_buffer::Color::LightGreen, vga_buffer::Color::Black);
            println!(
                "[OK] Page policy: RO={} NX={} UC={} US={} Guard={} Heap={} KGuard={}",
                r.ro_verified,
                r.nx_verified,
                r.user_code_verified,
                r.user_stack_verified,
                r.guard_unmapped,
                r.heap_mapped,
                kguard_ok
            );
        }
        Ok(r) => {
            vga_buffer::set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
            println!(
                "[FAIL] Memory policy incomplete: RO={} NX={} UC={} US={} Guard={} Heap={}",
                r.ro_verified,
                r.nx_verified,
                r.user_code_verified,
                r.user_stack_verified,
                r.guard_unmapped,
                r.heap_mapped
            );
        }
        Err(err) => {
            vga_buffer::set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
            println!("[FAIL] Memory policy setup error: {}", err);
        }
    }

    let (sc_kptr, sc_gap, sc_ovf, sc_wx_blocked, sc_unk) = syscall::self_test();
    let non_canonical_blocked = !memory::validate_user_read_range(0x0000_8000_0000_0000, 8);
    let sc_all_ok =
        sc_kptr && sc_gap && sc_ovf && sc_wx_blocked && sc_unk && non_canonical_blocked;

    if mem_all_ok && sc_all_ok && heap_ok {
        x86_64::instructions::interrupts::enable();
    } else {
        vga_buffer::set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
        println!("[WARN] Interrupts kept disabled due to failed boot check");
    }

    // Context switch roundtrip test: PID 0 -> demo_worker (PID 1) -> PID 0.
    let interrupts_before = x86_64::instructions::interrupts::are_enabled();
    process::yield_now();
    let interrupts_after = x86_64::instructions::interrupts::are_enabled();
    let ctx_ok =
        DEMO_WORKER_RAN.load(Ordering::Acquire) && (interrupts_before == interrupts_after);

    let cpl = user_mode::current_privilege_level();
    let (active_procs, ready_procs, current_pid) = process::stats();
    let log_ok = security_log::verify_integrity();
    let (stored_logs, total_logs, overwritten_logs, contention_dropped) = security_log::stats();

    println!(
        "[{}] Context switch={} (IF {} -> {})",
        if ctx_ok { "OK" } else { "FAIL" },
        ctx_ok,
        interrupts_before,
        interrupts_after
    );
    println!(
        "[{}] Heap={} RamFS={} ELF_WX={} IPC={} SHA256={} HMAC={} MSR={}",
        if heap_ok && ramfs_ok && elf_wx_ok && ipc_ok && sha256_ok && hmac_ok {
            "OK"
        } else {
            "FAIL"
        },
        heap_ok,
        ramfs_ok,
        elf_wx_ok,
        ipc_ok,
        sha256_ok,
        hmac_ok,
        syscall_msr_ok
    );
    println!(
        "[{}] Hardening: ELF={} VMA={} IPC_safety={} SpawnCleanup={} Keyboard={} HeapGrow={} Crash={} PCI={} ACPI={} AHCI={} FAT={} VFS={} DENTRY={} HPET={} IOAPIC={} EXT2={} POWER={} CACHE={} MOUSE={} NET={} NVME={} FD={} TCP={} KPTI={} MSI={} CANARY={} PERM={} USERS={} BLK={} SMP={} SPAWN={}",
        if hardening_ok { "OK" } else { "FAIL" },
        elf_hard_ok,
        vma_ok,
        ipc_safety_ok,
        spawn_cleanup_ok,
        keyboard_ok,
        heap_grow_ok,
        crash_record_ok,
        pci_ok,
        acpi_ok,
        ahci_ok,
        fat_ok,
        vfs_ok,
        dentry_ok,
        hpet_ok,
        ioapic_ok,
        ext2_ok,
        power_ok,
        cache_ok,
        mouse_ok,
        net_ok,
        nvme_ok,
        fd_ok,
        tcp_ok,
        kpti_ok,
        msi_ok,
        canary_ok,
        perm_ok,
        users_ok,
        blk_ok,
        smp_ok,
        spawn_ok
    );
    serial_println!(
        "[{}] Hardening: ELF={} VMA={} IPC_safety={} SpawnCleanup={} Keyboard={} HeapGrow={} Crash={} PCI={} ACPI={} AHCI={} FAT={} VFS={} DENTRY={} HPET={} IOAPIC={} EXT2={} POWER={} CACHE={} MOUSE={} NET={} NVME={} FD={} TCP={} KPTI={} MSI={} CANARY={} PERM={} USERS={} BLK={} SMP={} SPAWN={}",
        if hardening_ok { "OK" } else { "FAIL" },
        elf_hard_ok,
        vma_ok,
        ipc_safety_ok,
        spawn_cleanup_ok,
        keyboard_ok,
        heap_grow_ok,
        crash_record_ok,
        pci_ok,
        acpi_ok,
        ahci_ok,
        fat_ok,
        vfs_ok,
        dentry_ok,
        hpet_ok,
        ioapic_ok,
        ext2_ok,
        power_ok,
        cache_ok,
        mouse_ok,
        net_ok,
        nvme_ok,
        fd_ok,
        tcp_ok,
        kpti_ok,
        msi_ok,
        canary_ok,
        perm_ok,
        users_ok,
        blk_ok,
        smp_ok,
        spawn_ok
    );
    println!(
        "[OK] CPU sec: SMEP={} SMAP={} UMIP={} RDRAND={} SYSCALL={}",
        sec_features.smep,
        sec_features.smap,
        sec_features.umip,
        sec_features.rdrand,
        sec_features.syscall_ext
    );
    println!(
        "[OK] Syscalls: kptr={} gap={} ovf={} noncanon={} wx_blocked={} unk={}",
        sc_kptr, sc_gap, sc_ovf, non_canonical_blocked, sc_wx_blocked, sc_unk
    );
    println!(
        "[OK] Audit Log (HMAC-SHA256): stored={} total={} over={} drop={} hash_ok={}",
        stored_logs, total_logs, overwritten_logs, contention_dropped, log_ok
    );

    let vga_phys = memory::translate_addr(VirtAddr::new(0xb8000));
    let (h_used, h_free, h_total) = allocator::stats();
    vga_buffer::set_color(vga_buffer::Color::White, vga_buffer::Color::Black);
    println!(
        "Info: CPL={:?} RAM={}MiB ({} regions) Heap={}/{}B ({} free) Procs={}({}) PID={:?} VGA={:?}",
        cpl, usable_mb, usable_regions, h_used, h_total, h_free, active_procs, ready_procs, current_pid, vga_phys
    );

    serial_println!(
        "[RustOS v2.44.0] Boot OK | mem_ok={} | heap_ok={} | ramfs_ok={} | kguard_ok={} | elf_wx_ok={} | ipc_ok={} | sc_ok={} | noncanon={} | ctx_ok={} | hash_ok={} | sha256_ok={} | hmac_ok={} | msr_ok={} | hardening_ok={} | pci_ok={} | acpi_ok={} | ahci_ok={} | fat_ok={} | vfs_ok={} | dentry_ok={} | hpet_ok={} | ioapic_ok={} | apic_ok={} | ext2_ok={} | power_ok={} | cache_ok={} | mouse_ok={} | net_ok={} | nvme_ok={} | fd_ok={} | tcp_ok={} | kpti_ok={} | msi_ok={} | canary_ok={} | perm_ok={} | users_ok={} | blk_ok={} | smp_ok={} | spawn_ok={} | smep={} | smap={} | umip={} | rdrand={}",
        mem_all_ok,
        heap_ok,
        ramfs_ok,
        kguard_ok,
        elf_wx_ok,
        ipc_ok,
        sc_all_ok,
        non_canonical_blocked,
        ctx_ok,
        log_ok,
        sha256_ok,
        hmac_ok,
        syscall_msr_ok,
        hardening_ok,
        pci_ok,
        acpi_ok,
        ahci_ok,
        fat_ok,
        vfs_ok,
        dentry_ok,
        hpet_ok,
        ioapic_ok,
        apic_ok,
        ext2_ok,
        power_ok,
        cache_ok,
        mouse_ok,
        net_ok,
        nvme_ok,
        fd_ok,
        tcp_ok,
        kpti_ok,
        msi_ok,
        canary_ok,
        perm_ok,
        users_ok,
        blk_ok,
        smp_ok,
        spawn_ok,
        sec_features.smep,
        sec_features.smap,
        sec_features.umip,
        sec_features.rdrand
    );

    #[cfg(feature = "test-ro-fault")]
    unsafe {
        serial_println!("[TEST] Writing to Read-Only page (expect PF_PRESENT=true PF_WRITE=true)...");
        let ptr = memory::READ_ONLY_TEST_PAGE as *mut u64;
        ptr.write_volatile(0xDEAD_BEEF);
        qemu::exit_qemu(qemu::QemuExitCode::Failed);
    }

    #[cfg(feature = "test-nx-fault")]
    unsafe {
        serial_println!("[TEST] Executing NX data page (expect PF_PRESENT=true PF_IFETCH=true)...");
        let data_ptr = memory::NX_DATA_PAGE as *mut u8;
        data_ptr.write_volatile(0xC3); // ret
        let func: extern "C" fn() = core::mem::transmute(memory::NX_DATA_PAGE);
        func();
        qemu::exit_qemu(qemu::QemuExitCode::Failed);
    }

    #[cfg(feature = "test-smap-fault")]
    unsafe {
        serial_println!("[TEST] Reading user page directly without STAC (expect SMAP #PF)...");
        let ptr = memory::USER_STACK_PAGE as *const u64;
        let _val = ptr.read_volatile();
        qemu::exit_qemu(qemu::QemuExitCode::Failed);
    }

    #[cfg(feature = "test-kguard-fault")]
    unsafe {
        let guard = memory::KERNEL_STACK_ARENA_BASE + memory::KERNEL_STACK_SLOT_STRIDE;
        serial_println!("[TEST] Touching unmapped kernel stack guard page at 0x{:x}...", guard);
        let ptr = guard as *mut u64;
        ptr.write_volatile(0xBAD);
        qemu::exit_qemu(qemu::QemuExitCode::Failed);
    }

    #[cfg(feature = "test-ring3")]
    {
        run_ring3_test_suite();
    }

    #[cfg(all(feature = "test-boot", not(feature = "test-ring3")))]
    {
        let pci_count = pci::scan(|dev| {
            serial_println!(
                "[PCI] {:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}:{:02x} cmd=0x{:04x} ({})",
                dev.bus,
                dev.device,
                dev.function,
                dev.vendor_id,
                dev.device_id,
                dev.class,
                dev.subclass,
                pci::command(dev.bus, dev.device, dev.function),
                dev.class_name()
            );
            pci::for_each_bar(dev.bus, dev.device, dev.function, |bar| {
                let kind = if bar.is_io {
                    "io"
                } else if bar.is_64bit {
                    "mem64"
                } else {
                    "mem32"
                };
                serial_println!("[PCI]   BAR{}: {} 0x{:x}", bar.index, kind, bar.address);
            });
            let mut caps = [0u8; 16];
            let cap_count = pci::capabilities(dev.bus, dev.device, dev.function, &mut caps);
            if cap_count > 0 {
                serial_print!("[PCI]   caps:");
                for i in 0..cap_count {
                    serial_print!(" {}", pci::capability_name(caps[i]));
                }
                serial_println!();
            }
        });
        serial_println!("[PCI] devices={} ecam={}", pci_count, pci::using_ecam());
        let ms = mouse::state();
        serial_println!(
            "[MOUSE] enabled={} x={} y={} buttons=0x{:x} packets={} resyncs={}",
            ms.enabled,
            ms.x,
            ms.y,
            ms.buttons,
            ms.packets,
            ms.resyncs
        );
        let (cache_hits, cache_misses, cache_entries) = block_cache::stats();
        serial_println!(
            "[CACHE] hits={} misses={} entries={}",
            cache_hits,
            cache_misses,
            cache_entries
        );
        let ahci_ports = ahci::port_count();
        for idx in 0..ahci_ports {
            if let Some(dev) = ahci::info_at(idx) {
                serial_println!(
                    "[AHCI] slot={} port={} sig=0x{:x} lba48={} sectors={} model='{}' serial='{}' marker_sector={:?}",
                    idx,
                    dev.port,
                    dev.signature,
                    dev.lba48_supported,
                    dev.sectors_lba48,
                    core::str::from_utf8(&dev.model[..dev.model_len]).unwrap_or("?"),
                    core::str::from_utf8(&dev.serial[..dev.serial_len]).unwrap_or("?"),
                    dev.marker_sector
                );
            }
        }
        if ahci_ports == 0 {
            serial_println!(
                "[AHCI] controller_seen={} (no AHCI device initialized)",
                ahci::controller_seen()
            );
        }
        if let Some(info) = nvme::info() {
            serial_println!(
                "[NVME] model='{}' serial='{}' nsze={} lba_size={} reads={} writes={} errors={} marker_ok={} write_ok={}",
                core::str::from_utf8(&info.model[..info.model_len]).unwrap_or("?"),
                core::str::from_utf8(&info.serial[..info.serial_len]).unwrap_or("?"),
                info.nsze,
                info.lba_size,
                info.reads,
                info.writes,
                info.errors,
                info.marker_ok,
                info.write_ok
            );
        } else {
            serial_println!("[NVME] present=false (no NVMe controller found)");
        }
        for dev in 0..blockdev::device_count() {
            if let Some(info) = blockdev::info(dev) {
                serial_println!(
                    "[BLK] dev={} kind={} model='{}' sectors={} sector_size={}",
                    info.index,
                    info.kind,
                    core::str::from_utf8(&info.model[..info.model_len]).unwrap_or("?"),
                    info.sectors,
                    info.sector_size
                );
            }
        }
        for drive in 0..blockdev::device_count() {
            for p in partition::scan_drive(drive) {
                serial_println!(
                    "[PART] drive={} idx={} scheme={} start_lba={} sectors={} type=0x{:02x} label='{}'",
                    p.drive, p.index, p.scheme, p.start_lba, p.sector_count, p.type_id, p.label
                );
            }
        }
        let (ext2_mounted, ext2_entries, ext2_hello, ext2_nested, ext2_write, ext2_dir_ops) =
            ext2::status();
        match ext2::volume() {
            Some(vol) => serial_println!(
                "[EXT2] mounted={} drive={} part_lba={} block_size={} blocks={} inodes={} root_entries={} hello_ok={} nested_ok={} write_ok={} dir_ops={}",
                ext2_mounted,
                vol.drive,
                vol.part_start_lba,
                vol.block_size,
                vol.blocks_count,
                vol.inodes_count,
                ext2_entries,
                ext2_hello,
                ext2_nested,
                ext2_write,
                ext2_dir_ops
            ),
            None => serial_println!("[EXT2] mounted=false (no ext2 volume found)"),
        }
        let (
            fat_mounted,
            fat_entries,
            fat_hello_ok,
            fat_lfn_ok,
            fat_lfn_write_ok,
            fat_write_ok,
            fat_dir_ops,
        ) = fat::status();
        match fat::volume() {
            Some(vol) => serial_println!(
                "[FAT] mounted={} drive={} label='{}' clusters={} root_entries={} hello_ok={} lfn_ok={} lfn_write_ok={} write_ok={} dir_ops={}",
                fat_mounted,
                vol.drive_index,
                core::str::from_utf8(&vol.label).unwrap_or("?").trim(),
                vol.cluster_count,
                fat_entries,
                fat_hello_ok,
                fat_lfn_ok,
                fat_lfn_write_ok,
                fat_write_ok,
                fat_dir_ops
            ),
            None => serial_println!("[FAT] mounted=false (no FAT32 volume found)"),
        }
        if let Some(info) = hpet::info() {
            serial_println!(
                "[HPET] period_fs={} freq_hz={} timers={} capable_64={} legacy={} vendor=0x{:04x} rev={} counter={} uptime_ns={}",
                info.period_fs,
                hpet::frequency_hz(),
                info.timers,
                info.capable_64,
                info.legacy_capable,
                info.vendor,
                info.revision,
                hpet::counter(),
                hpet::uptime_ns()
            );
        }
        if let Some(info) = ioapic::info() {
            serial_println!(
                "[IOAPIC] id={} version=0x{:02x} max_redir=0x{:02x} redir={} masked={} lapic_id={} lapic_version=0x{:02x} lapic_max_lvt={}",
                info.id,
                info.version,
                info.max_redirection,
                info.redir_total,
                info.redir_masked,
                info.lapic_id,
                info.lapic_version,
                info.lapic_max_lvt
            );
        }
        let (apic_mode, apic_hz, apic_tpm, apic_routed, apic_vec) = ioapic::status();
        serial_println!(
            "[APIC] mode={} timer_hz={} ticks_per_ms={} timer_vector={} routed=0x{:x} eoi=lapic",
            apic_mode,
            apic_hz,
            apic_tpm,
            apic_vec,
            apic_routed
        );
        let (ipi_acks, shootdown_acks) = smp::ipi_stats();
        serial_println!(
            "[SMP] cpus={} online={} bsp_lapic={} ap_lapics={:?} ipi_acks={} shootdown_acks={}",
            smp_report.cpu_count,
            smp_report.online,
            smp_report.bsp_lapic,
            &smp_report.ap_lapics[..smp_report.ap_count],
            ipi_acks,
            shootdown_acks
        );
        serial_println!(
            "[CANARY] guard=0x{:016x} protector=strong ok={}",
            canary::guard(),
            canary_ok
        );
        if let Some(ms) = msi::report() {
            serial_println!(
                "[MSI] present={} msi={} msix={} addr64={} vector=0x{:x} delivered={} ok={}",
                ms.present,
                ms.msi,
                ms.msix,
                ms.addr64,
                ms.vector,
                ms.delivered,
                ms.ok
            );
        }
        let (tcp_tx, tcp_rx, tcp_err, tcp_active, tcp_retx) = tcp::stats();
        serial_println!(
            "[TCP] segments_tx={} segments_rx={} errors={} active_conns={} retransmits={}",
            tcp_tx,
            tcp_rx,
            tcp_err,
            tcp_active,
            tcp_retx
        );
        let ns = net::status();
        serial_println!(
            "[NET] present={} mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link_up={} ip={}.{}.{}.{} mask={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} lease={}s dhcp_ok={} arp_ok={} icmp_ok={} dns_ok={} dns_ip={}.{}.{}.{} arp_req={} arp_rep={} icmp_tx={} icmp_rx={} udp_tx={} udp_rx={} frames_tx={} frames_rx={}",
            ns.present,
            ns.mac[0],
            ns.mac[1],
            ns.mac[2],
            ns.mac[3],
            ns.mac[4],
            ns.mac[5],
            ns.link_up,
            (ns.ip >> 24) & 0xFF,
            (ns.ip >> 16) & 0xFF,
            (ns.ip >> 8) & 0xFF,
            ns.ip & 0xFF,
            (ns.netmask >> 24) & 0xFF,
            (ns.netmask >> 16) & 0xFF,
            (ns.netmask >> 8) & 0xFF,
            ns.netmask & 0xFF,
            (ns.gateway >> 24) & 0xFF,
            (ns.gateway >> 16) & 0xFF,
            (ns.gateway >> 8) & 0xFF,
            ns.gateway & 0xFF,
            (ns.dns >> 24) & 0xFF,
            (ns.dns >> 16) & 0xFF,
            (ns.dns >> 8) & 0xFF,
            ns.dns & 0xFF,
            ns.lease_secs,
            ns.dhcp_ok,
            ns.arp_ok,
            ns.icmp_ok,
            ns.dns_ok,
            (ns.dns_ip >> 24) & 0xFF,
            (ns.dns_ip >> 16) & 0xFF,
            (ns.dns_ip >> 8) & 0xFF,
            ns.dns_ip & 0xFF,
            ns.arp_requests,
            ns.arp_replies,
            ns.icmp_sent,
            ns.icmp_replies,
            ns.udp_sent,
            ns.udp_received,
            ns.frames_tx,
            ns.frames_rx
        );
        if let Some(info) = acpi::info() {
            serial_println!(
                "[POWER] pm1a_cnt=0x{:x} pm1b_cnt=0x{:x} reset_reg={} addr=0x{:x} value=0x{:02x}",
                info.pm1a_cnt_blk,
                info.pm1b_cnt_blk,
                info.has_reset_reg,
                info.reset_reg_addr,
                info.reset_value
            );
            serial_println!(
                "[ACPI] rsdp=0x{:x} rev={} tables={} fadt={} madt={} hpet={} mcfg={} cpus={} ioapics={} lapic=0x{:x} ioapic=0x{:x}",
                info.rsdp_address,
                info.revision,
                info.table_count,
                info.has_fadt,
                info.has_madt,
                info.has_hpet,
                info.has_mcfg,
                info.local_apic_count,
                info.io_apic_count,
                info.local_apic_address,
                info.io_apic_address
            );
        }
        for _ in 0..20 {
            if DEMO_WORKER_WOKE_FROM_HLT.load(Ordering::Acquire) {
                break;
            }
            process::yield_now();
            x86_64::instructions::hlt();
        }
        let woke = DEMO_WORKER_WOKE_FROM_HLT.load(Ordering::Acquire);
        let all_ok = mem_all_ok
            && heap_ok
            && ramfs_ok
            && kguard_ok
            && elf_wx_ok
            && ipc_ok
            && sc_all_ok
            && ctx_ok
            && log_ok
            && sha256_ok
            && hmac_ok
            && syscall_msr_ok
            && hardening_ok
            && apic_ok
            && net_ok
            && nvme_ok
            && woke;
        security_log::dump_to_serial_safe();
        qemu::exit_qemu(if all_ok {
            qemu::QemuExitCode::Success
        } else {
            qemu::QemuExitCode::Failed
        });
    }

    #[cfg(not(feature = "test-ring3"))]
    shell::run();
}

#[cfg(feature = "test-ring3")]
fn run_ring3_test_suite() -> ! {
    serial_println!("[RING3_SUITE] Starting multi-process Ring 3 ELF64 isolation tests...");

    // Terminate demo_worker so the test sequence is deterministic.
    let _ = process::terminate(process::ProcessId(1), 0);
    let _ = process::reap_terminated();

    let spawn_list: [(&str, u64); 24] = [
        ("hello", process::CAPS_STANDARD_USER),
        ("fast", process::CAPS_STANDARD_USER),
        ("rust_app", process::CAPS_STANDARD_USER),
        ("iso_a", process::CAPS_STANDARD_USER),
        ("iso_b", process::CAPS_STANDARD_USER),
        ("ipc_tx", process::CAPS_STANDARD_USER),
        ("ipc_rx", process::CAPS_STANDARD_USER),
        ("sandbox", process::CAPS_SANDBOX_USER),
        ("fault_pf", process::CAPS_STANDARD_USER),
        ("fault_gp", process::CAPS_STANDARD_USER),
        ("pie", process::CAPS_STANDARD_USER),
        ("thread", process::CAPS_STANDARD_USER),
        ("signal", process::CAPS_STANDARD_USER),
        ("futex", process::CAPS_STANDARD_USER),
        ("tls", process::CAPS_STANDARD_USER),
        ("sighandler", process::CAPS_STANDARD_USER),
        ("net_app", process::CAPS_STANDARD_USER),
        ("fs_app", process::CAPS_STANDARD_USER),
        ("tcp_app", process::CAPS_STANDARD_USER),
        ("perm_app", process::CAPS_STANDARD_USER),
        ("login_app", process::CAPS_STANDARD_USER),
        ("spawn_app", process::CAPS_STANDARD_USER),
        ("tcpretrans_app", process::CAPS_STANDARD_USER),
        ("canary_app", process::CAPS_STANDARD_USER),
    ];

    let mut spawned = 0usize;
    for (name, caps) in spawn_list {
        let (fname, bytes) = initrd::lookup(name).expect("missing initrd ELF");
        let (pid, entry, rsp) = process::spawn_user_elf(fname, bytes, caps, true)
            .expect("failed to spawn Ring 3 ELF");
        serial_println!(
            "[RING3_SUITE] Spawned {} PID={} entry=0x{:x} user_rsp=0x{:x}",
            fname,
            pid.0,
            entry,
            rsp
        );
        spawned += 1;
    }

    for _ in 0..300 {
        let (active, _ready, _curr) = process::stats();
        if active <= 1 {
            break;
        }
        process::yield_now();
    }

    let (reaped_procs, reaped_frames) = process::reap_terminated();
    let (total_reaped_procs, total_reaped_frames) = process::reap_stats();
    let fstats = memory::frame_stats();
    let log_ok = security_log::verify_integrity();

    serial_println!(
        "[RING3_SUITE] Done: spawned={} reaped_now={} total_reaped={} reclaimed_frames={} live_frames={} free_frames={} audit_ok={}",
        spawned,
        reaped_procs,
        total_reaped_procs,
        reaped_frames.max(total_reaped_frames),
        fstats.allocated_live,
        fstats.reusable_free_list,
        log_ok
    );

    let ok = total_reaped_procs >= spawned && total_reaped_frames > 0 && log_ok;
    qemu::exit_qemu(if ok {
        qemu::QemuExitCode::Success
    } else {
        qemu::QemuExitCode::Failed
    });
    hlt_loop();
}

pub fn hlt_loop() -> ! {
    loop {
        process::reschedule_if_needed();
        x86_64::instructions::hlt();
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    x86_64::instructions::interrupts::disable();
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::Panic,
        0,
        "Kernel panic occurred",
    );
    security_log::record_crash(security_log::CrashInfo {
        kind: "kernel_panic",
        vector: 0,
        error_code: 0,
        rip: info.location().map(|l| l.line() as u64).unwrap_or(0),
        cr2: 0,
        cr3: memory::current_cr3_phys().as_u64(),
        pid: process::current_pid().map(|p| p.0).unwrap_or(0),
    });
    vga_buffer::try_set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
    vga_buffer::_print_panic(format_args!("\n[KERNEL PANIC] {}\n", info));
    serial::_print_panic(format_args!("\n[KERNEL PANIC] {}\n", info));
    #[cfg(any(
        feature = "test-boot",
        feature = "test-ring3",
        feature = "test-ro-fault",
        feature = "test-nx-fault",
        feature = "test-smap-fault",
        feature = "test-kguard-fault"
    ))]
    qemu::exit_qemu(qemu::QemuExitCode::Failed);
    hlt_loop();
}

/// OOM handler: invoked by `alloc` when an allocation fails even after the heap has been
/// expanded to `HEAP_MAX_SIZE`. Logs the failed layout to the audit log + serial/VGA,
/// records a crash entry, then halts (or exits QEMU in test builds).
#[alloc_error_handler]
fn alloc_error_handler(layout: core::alloc::Layout) -> ! {
    x86_64::instructions::interrupts::disable();
    let code = ((layout.size() as u64) << 16) | ((layout.align() as u64) & 0xFFFF);
    security_log::record(
        security_log::Severity::Critical,
        security_log::EventKind::Panic,
        code,
        "Kernel OOM: allocation failed after heap expansion",
    );
    security_log::record_crash(security_log::CrashInfo {
        kind: "oom",
        vector: 0,
        error_code: code,
        rip: 0,
        cr2: 0,
        cr3: memory::current_cr3_phys().as_u64(),
        pid: process::current_pid().map(|p| p.0).unwrap_or(0),
    });
    vga_buffer::try_set_color(vga_buffer::Color::LightRed, vga_buffer::Color::Black);
    vga_buffer::_print_panic(format_args!(
        "\n[KERNEL OOM] allocation failed: size={} align={}\n",
        layout.size(),
        layout.align()
    ));
    serial::_print_panic(format_args!(
        "\n[KERNEL OOM] allocation failed: size={} align={}\n",
        layout.size(),
        layout.align()
    ));
    #[cfg(any(
        feature = "test-boot",
        feature = "test-ring3",
        feature = "test-ro-fault",
        feature = "test-nx-fault",
        feature = "test-smap-fault",
        feature = "test-kguard-fault"
    ))]
    qemu::exit_qemu(qemu::QemuExitCode::Failed);
    hlt_loop();
}
