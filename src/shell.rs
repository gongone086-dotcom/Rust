extern crate alloc;

use crate::{
    acpi, ahci, allocator, block_cache, blockdev, cpu_security, ext2, fat, hpet, initrd, ioapic, ipc,
    keyboard, memory, mouse, msi, net, nvme, partition, pci, print, println, process, ramfs, security_log, users,
    serial_print, serial_println, vga_buffer, vfs,
};

const MAX_LINE: usize = 128;
const PROMPT: &str = "rustos> ";

fn print_both_prompt() {
    vga_buffer::set_color(vga_buffer::Color::LightCyan, vga_buffer::Color::Black);
    print!("{}", PROMPT);
    vga_buffer::set_color(vga_buffer::Color::White, vga_buffer::Color::Black);
    serial_print!("{}", PROMPT);
}

#[inline]
fn is_utf8_continuation(b: u8) -> bool {
    (b & 0xC0) == 0x80
}

fn prev_char_boundary(buf: &[u8], pos: usize) -> usize {
    if pos == 0 {
        return 0;
    }
    let mut p = pos - 1;
    while p > 0 && is_utf8_continuation(buf[p]) {
        p -= 1;
    }
    p
}

fn next_char_boundary(buf: &[u8], pos: usize) -> usize {
    if pos >= buf.len() {
        return buf.len();
    }
    let mut p = pos + 1;
    while p < buf.len() && is_utf8_continuation(buf[p]) {
        p += 1;
    }
    p
}

/// Redraws the current input line on both VGA and serial, keeping the cursor at `cursor`
/// (a UTF-8 aware byte offset into `line`).
fn redraw_input_line(line: &[u8], cursor: usize) {
    vga_buffer::redraw_input(PROMPT, line, cursor);

    serial_print!("\r\x1b[K{}", PROMPT);
    match core::str::from_utf8(line) {
        Ok(s) => serial_print!("{}", s),
        Err(_) => {
            // Partial/invalid UTF-8 mid-character: echo the printable ASCII prefix only.
            for &b in line {
                if (0x20..=0x7E).contains(&b) {
                    serial_print!("{}", b as char);
                }
            }
        }
    }
    let after = core::str::from_utf8(&line[cursor..])
        .map(|s| s.chars().count())
        .unwrap_or_else(|_| {
            line[cursor..]
                .iter()
                .filter(|b| !is_utf8_continuation(**b))
                .count()
        });
    if after > 0 {
        serial_print!("\x1b[{}D", after);
    }
}

fn out_line(s: &str) {
    println!("{}", s);
    serial_println!("{}", s);
}

fn parse_u32(s: &str) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut val = 0u32;
    for b in s.bytes() {
        if !b.is_ascii_digit() {
            return None;
        }
        val = val.checked_mul(10)?.checked_add((b - b'0') as u32)?;
    }
    Some(val)
}

fn cmd_help() {
    out_line("Available commands:");
    out_line("  help              - Show this help");
    out_line("  ps                - List processes (PID, state, priv, ticks, caps, frames)");
    out_line("  mem               - Show bitmap frame allocator & kernel heap usage");
    out_line("  log               - Dump HMAC-SHA256 audit log to serial");
    out_line("  verify            - Verify HMAC-SHA256 audit chain + NIST/RFC4231 vectors");
    out_line("  spawn <name>      - Spawn Ring 3 ELF64 (hello, fast, rust_app, iso_a, iso_b, ipc_tx, ipc_rx, fault_pf, fault_gp, sandbox, pie)");
    out_line("  kill <pid>        - Terminate process by PID");
    out_line("  reap              - Reap terminated processes & reclaim physical frames");
    out_line("  ls [path]         - List files (default /ram; try / or /fat)");
    out_line("  cat <path>        - Print file contents (e.g. cat version, cat /fat/HELLO.TXT)");
    out_line("  write <p> <text>  - Write text file (default RamFS, or /fat/NAME.TXT)");
    out_line("  rm <path>         - Remove writable file (RamFS)");
    out_line("  mounts            - Show VFS mount points (/ram, /fat, /ext2)");
    out_line("  vfs               - Show VFS dentry cache statistics (hits/misses/invalidations)");
    out_line("  hpet              - Show HPET clock info and uptime (ns/ms)");
    out_line("  ioapic            - Show I/O APIC, Local APIC and APIC-mode timer/routing info");
    out_line("  power             - Show ACPI power management (PM1a_CNT / reset register)");
    out_line("  shutdown          - Power off via ACPI S5");
    out_line("  cache             - Show block cache statistics (hits/misses/entries)");
    out_line("  blk               - List unified block devices (AHCI drives + NVMe namespace)");
    out_line("  mouse             - Show PS/2 mouse state (position/buttons/packets)");
    out_line("  net               - Show e1000 NIC + DHCP/ARP/IPv4/ICMP/UDP/DNS status");
    out_line("  nvme              - Show NVMe controller/namespace info and read LBA 16");
    out_line("  whoami            - Show current UID/GID and account name");
    out_line("  login <name> <pw> - Authenticate against the user account table");
    out_line("  parts             - Show MBR/GPT partitions found on AHCI drives");
    out_line("  ext2ls [path]     - List files on the mounted read-only ext2 volume");
    out_line("  ext2cat <path>    - Print a file from ext2 (e.g. ext2cat SUB/NOTE.TXT)");
    out_line("  ext2write <p> <t> - Create/overwrite an ext2 file (e.g. ext2write NOTE.TXT hi)");
    out_line("  ext2mkdir <path>  - Create an ext2 directory");
    out_line("  ext2rm <path>     - Delete an ext2 file or empty directory");
    out_line("  layout [us|ar]    - Show or switch keyboard layout (Right Alt toggles too)");
    out_line("  crash             - Show last recorded crash/exception snapshot");
    out_line("  lspci             - Enumerate PCI/PCIe devices (config mechanism #1)");
    out_line("  acpi              - Show ACPI tables (RSDP, FACP, MADT/APIC, HPET, MCFG)");
    out_line("  ahci              - Show AHCI/SATA device info and test a DMA sector read");
    out_line("  fatls             - List files on the mounted FAT32 volume");
    out_line("  fatcat <file>     - Print a file from the mounted FAT32 volume (8.3 name)");
    out_line("  fatwrite <p> <t>  - Create/overwrite a FAT32 file (e.g. fatwrite SUB/N.TXT hi)");
    out_line("  fatmkdir <path>   - Create a FAT32 directory (e.g. fatmkdir DOCS)");
    out_line("  fatrm <path>      - Delete a FAT32 file or empty directory");
    out_line("  mkdir <path>      - VFS mkdir (FAT32 only, e.g. mkdir /fat/DOCS)");
    out_line("  aslr              - Show CPU security flags & ASLR sample");
    out_line("  ipc               - Show IPC channel stats & run ping test");
    out_line("  clear             - Clear VGA screen");
    out_line("  reboot            - Reboot machine");
}

fn cmd_ps() {
    let mut snaps = [None; process::MAX_PROCESSES];
    let n = process::snapshots(&mut snaps);
    println!("PID  STATE       PRIV   TICKS  FRAMES  EXIT  NAME");
    serial_println!("PID  STATE       PRIV   TICKS  FRAMES  EXIT  NAME");
    for s in snaps.iter().take(n).flatten() {
        let priv_str = match s.privilege {
            process::ProcessPrivilege::KernelRing0 => "Ring0",
            process::ProcessPrivilege::UserRing3 => "Ring3",
        };
        println!(
            "{:<4} {:<11} {:<6} {:<6} {:<7} {:<5} {}",
            s.pid.0,
            match s.state {
                process::ProcessState::Ready => "Ready",
                process::ProcessState::Running => "Running",
                process::ProcessState::Blocked => "Blocked",
                process::ProcessState::Terminated => "Terminated",
            },
            priv_str,
            s.cpu_ticks,
            s.owned_frames,
            s.exit_code,
            s.name
        );
        serial_println!(
            "{:<4} {:<11} {:<6} {:<6} {:<7} {:<5} {} (cr3=0x{:x} caps=0x{:x})",
            s.pid.0,
            match s.state {
                process::ProcessState::Ready => "Ready",
                process::ProcessState::Running => "Running",
                process::ProcessState::Blocked => "Blocked",
                process::ProcessState::Terminated => "Terminated",
            },
            priv_str,
            s.cpu_ticks,
            s.owned_frames,
            s.exit_code,
            s.name,
            s.cr3_phys,
            s.caps
        );
    }
    let (rprocs, rframes) = process::reap_stats();
    println!("Reaped total: {} procs, {} frames", rprocs, rframes);
    serial_println!("Reaped total: {} procs, {} frames", rprocs, rframes);
}

fn cmd_mem() {
    let f = memory::frame_stats();
    let (used, free, total) = allocator::stats();
    println!(
        "Frames: usable={} live={} allocs={} frees={} free_list={}",
        f.total_usable, f.allocated_live, f.total_allocs, f.total_frees, f.reusable_free_list
    );
    serial_println!(
        "Frames: usable={} live={} allocs={} frees={} free_list={}",
        f.total_usable, f.allocated_live, f.total_allocs, f.total_frees, f.reusable_free_list
    );
    println!("Heap: used={}B free={}B total={}B", used, free, total);
    serial_println!("Heap: used={}B free={}B total={}B", used, free, total);
}

fn cmd_verify() {
    let chain_ok = security_log::verify_integrity();
    let nist_ok = security_log::sha256_self_test();
    let hmac_ok = security_log::hmac_self_test();
    let anchor = security_log::anchor_prefix();
    let (stored, total, over, drop) = security_log::stats();
    println!(
        "HMAC-SHA256 chain_ok={} nist_ok={} rfc4231_ok={} stored={} total={} over={} drop={} anchor={:02x}{:02x}{:02x}{:02x}",
        chain_ok, nist_ok, hmac_ok, stored, total, over, drop, anchor[0], anchor[1], anchor[2], anchor[3]
    );
    serial_println!(
        "HMAC-SHA256 chain_ok={} nist_ok={} rfc4231_ok={} stored={} total={} over={} drop={} anchor={:02x}{:02x}{:02x}{:02x}",
        chain_ok, nist_ok, hmac_ok, stored, total, over, drop, anchor[0], anchor[1], anchor[2], anchor[3]
    );
}

fn cmd_ls(arg: &str) {
    let path = if arg.trim().is_empty() { "/ram" } else { arg.trim() };
    match vfs::list(path) {
        Ok(entries) => {
            for e in entries {
                let kind = if e.is_dir {
                    "d-"
                } else if e.read_only {
                    "r-"
                } else {
                    "rw"
                };
                println!("  {} {:>6}B  {:<16} [{}]", kind, e.size, e.name, e.fs);
                serial_println!("  {} {:>6}B  {:<16} [{}]", kind, e.size, e.name, e.fs);
            }
            if path == "/ram" || path == "/ram/" {
                let (count, bytes) = ramfs::usage();
                println!(
                    "RamFS usage: {}/{} files, {}/{} bytes",
                    count,
                    ramfs::MAX_FILES,
                    bytes,
                    ramfs::MAX_TOTAL_BYTES
                );
                serial_println!(
                    "RamFS usage: {}/{} files, {}/{} bytes",
                    count,
                    ramfs::MAX_FILES,
                    bytes,
                    ramfs::MAX_TOTAL_BYTES
                );
                println!("  r-  (initrd ELF64): {:?}", initrd::PROGRAM_NAMES);
                serial_println!("  r-  (initrd ELF64): {:?}", initrd::PROGRAM_NAMES);
            }
        }
        Err(e) => {
            let msg = e.message();
            println!("ls failed: {}", msg);
            serial_println!("ls failed: {}", msg);
        }
    }
}

fn cmd_mounts() {
    let (files, bytes) = ramfs::usage();
    println!("/      vfs    virtual root");
    serial_println!("/      vfs    virtual root");
    println!(
        "/ram   ramfs  {}/{} files, {}/{} bytes",
        files,
        ramfs::MAX_FILES,
        bytes,
        ramfs::MAX_TOTAL_BYTES
    );
    serial_println!(
        "/ram   ramfs  {}/{} files, {}/{} bytes",
        files,
        ramfs::MAX_FILES,
        bytes,
        ramfs::MAX_TOTAL_BYTES
    );
    let (_mounted, entries, _hello, _lfn, _lfnw, write_ok, dir_ops) = fat::status();
    match fat::volume() {
        Some(vol) => {
            let label = core::str::from_utf8(&vol.label).unwrap_or("?").trim();
            println!(
                "/fat   fat32  mounted drive={} label='{}' clusters={} entries={} write_ok={} dir_ops={}",
                vol.drive_index, label, vol.cluster_count, entries, write_ok, dir_ops
            );
            serial_println!(
                "/fat   fat32  mounted drive={} label='{}' clusters={} entries={} write_ok={} dir_ops={}",
                vol.drive_index,
                label,
                vol.cluster_count,
                entries,
                write_ok,
                dir_ops
            );
        }
        None => {
            println!("/fat   fat32  not mounted");
            serial_println!("/fat   fat32  not mounted");
        }
    }
    match ext2::volume() {
        Some(vol) => {
            let label = core::str::from_utf8(&vol.label)
                .unwrap_or("?")
                .trim_end_matches('\0');
            println!(
                "/ext2  ext2   mounted drive={} part_lba={} block_size={} blocks={} inodes={} label='{}' (ro)",
                vol.drive, vol.part_start_lba, vol.block_size, vol.blocks_count, vol.inodes_count, label
            );
            serial_println!(
                "/ext2  ext2   mounted drive={} part_lba={} block_size={} blocks={} inodes={} label='{}' (ro)",
                vol.drive,
                vol.part_start_lba,
                vol.block_size,
                vol.blocks_count,
                vol.inodes_count,
                label
            );
        }
        None => {
            println!("/ext2  ext2   not mounted");
            serial_println!("/ext2  ext2   not mounted");
        }
    }
}

fn cmd_cat(path: &str) {
    let path = path.trim();
    if path.is_empty() {
        out_line("Usage: cat <path> (e.g. cat version, cat /fat/HELLO.TXT)");
        return;
    }
    match vfs::read(path) {
        Ok(data) => match core::str::from_utf8(&data) {
            Ok(text) => {
                print!("{}", text);
                serial_print!("{}", text);
                if !text.ends_with('\n') {
                    println!();
                    serial_println!();
                }
            }
            Err(_) => {
                println!("<binary {} bytes>", data.len());
                serial_println!("<binary {} bytes>", data.len());
            }
        },
        Err(e) => {
            let msg = e.message();
            println!("cat failed: {}", msg);
            serial_println!("cat failed: {}", msg);
        }
    }
}

fn cmd_write(arg: &str) {
    let mut parts = arg.splitn(2, ' ');
    let name = parts.next().unwrap_or("").trim();
    let content = parts.next().unwrap_or("");
    if name.is_empty() || content.is_empty() {
        out_line("Usage: write <path> <text> (e.g. write note hello, write /fat/N.TXT hi)");
        return;
    }
    match vfs::write(name, content.as_bytes()) {
        Ok(n) => {
            println!("Wrote {} bytes to '{}'", n, name);
            serial_println!("Wrote {} bytes to '{}'", n, name);
        }
        Err(e) => {
            let msg = e.message();
            println!("write failed: {}", msg);
            serial_println!("write failed: {}", msg);
        }
    }
}

fn cmd_rm(name: &str) {
    let name = name.trim();
    if name.is_empty() {
        out_line("Usage: rm <path>");
        return;
    }
    match vfs::remove(name) {
        Ok(()) => {
            println!("Removed '{}'", name);
            serial_println!("Removed '{}'", name);
        }
        Err(e) => {
            let msg = e.message();
            println!("rm failed: {}", msg);
            serial_println!("rm failed: {}", msg);
        }
    }
}

fn cmd_spawn(arg: &str) {
    let Some((fname, elf_bytes)) = initrd::lookup(arg) else {
        println!("Unknown program '{}'. Available: {:?}", arg, initrd::PROGRAM_NAMES);
        serial_println!("Unknown program '{}'. Available: {:?}", arg, initrd::PROGRAM_NAMES);
        return;
    };
    let caps = if arg == "sandbox" {
        process::CAPS_SANDBOX_USER
    } else {
        process::CAPS_STANDARD_USER
    };
    match process::spawn_user_elf(fname, elf_bytes, caps, true) {
        Ok((pid, entry, rsp)) => {
            println!("Spawned {} PID={} entry=0x{:x} rsp=0x{:x}", fname, pid.0, entry, rsp);
            serial_println!("Spawned {} PID={} entry=0x{:x} rsp=0x{:x}", fname, pid.0, entry, rsp);
            process::yield_now();
        }
        Err(e) => {
            println!("Spawn failed: {}", e);
            serial_println!("Spawn failed: {}", e);
        }
    }
}

fn cmd_kill(arg: &str) {
    let Some(pid_num) = parse_u32(arg) else {
        out_line("Usage: kill <pid>");
        return;
    };
    match process::terminate(process::ProcessId(pid_num), -15) {
        Ok(()) => {
            println!("Terminated PID {}", pid_num);
            serial_println!("Terminated PID {}", pid_num);
        }
        Err(e) => {
            println!("kill failed: {}", e);
            serial_println!("kill failed: {}", e);
        }
    }
}

fn cmd_reap() {
    let (p, f) = process::reap_terminated();
    println!("Reaped {} terminated process(es), reclaimed {} frame(s)", p, f);
    serial_println!("Reaped {} terminated process(es), reclaimed {} frame(s)", p, f);
}

fn cmd_aslr() {
    let sec = cpu_security::features();
    let sample = cpu_security::aslr_random_u64();
    let slide = cpu_security::aslr_page_slide(16);
    println!(
        "CPU sec: SMEP={} SMAP={} UMIP={} RDRAND={} SYSCALL={}",
        sec.smep, sec.smap, sec.umip, sec.rdrand, sec.syscall_ext
    );
    serial_println!(
        "CPU sec: SMEP={} SMAP={} UMIP={} RDRAND={} SYSCALL={}",
        sec.smep, sec.smap, sec.umip, sec.rdrand, sec.syscall_ext
    );
    println!("ASLR sample=0x{:016x} stack_slide=0x{:x}", sample, slide);
    serial_println!("ASLR sample=0x{:016x} stack_slide=0x{:x}", sample, slide);
}

fn cmd_ipc() {
    let (active, queued) = ipc::stats();
    let test_ok = ipc::self_test();
    println!("IPC: active_channels={} queued_msgs={} self_test={}", active, queued, test_ok);
    serial_println!("IPC: active_channels={} queued_msgs={} self_test={}", active, queued, test_ok);
}

fn cmd_layout(arg: &str) {
    match arg {
        "" => {}
        "us" | "en" => keyboard::set_layout(keyboard::Layout::Us),
        "ar" | "arabic" => keyboard::set_layout(keyboard::Layout::Arabic),
        _ => {
            out_line("Usage: layout [us|ar]");
            return;
        }
    }
    let name = keyboard::layout().name();
    let (buffered, dropped) = keyboard::stats();
    println!(
        "Keyboard layout={} buffered={}B dropped={}B",
        name, buffered, dropped
    );
    serial_println!(
        "Keyboard layout={} buffered={}B dropped={}B",
        name,
        buffered,
        dropped
    );
}

fn cmd_crash() {
    match security_log::crash_info() {
        Some(c) => {
            println!(
                "Crash: kind='{}' vector={} error=0x{:x} rip=0x{:x} cr2=0x{:x} cr3=0x{:x} pid={}",
                c.kind, c.vector, c.error_code, c.rip, c.cr2, c.cr3, c.pid
            );
            serial_println!(
                "Crash: kind='{}' vector={} error=0x{:x} rip=0x{:x} cr2=0x{:x} cr3=0x{:x} pid={}",
                c.kind,
                c.vector,
                c.error_code,
                c.rip,
                c.cr2,
                c.cr3,
                c.pid
            );
        }
        None => out_line("No crash recorded since boot."),
    }
}

fn cmd_lspci() {
    let count = pci::scan(|dev| {
        println!(
            "{:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}:{:02x} prog_if={:02x} cmd=0x{:04x} ({})",
            dev.bus,
            dev.device,
            dev.function,
            dev.vendor_id,
            dev.device_id,
            dev.class,
            dev.subclass,
            dev.prog_if,
            pci::command(dev.bus, dev.device, dev.function),
            dev.class_name()
        );
        serial_println!(
            "{:02x}:{:02x}.{} {:04x}:{:04x} class={:02x}:{:02x} prog_if={:02x} cmd=0x{:04x} ({})",
            dev.bus,
            dev.device,
            dev.function,
            dev.vendor_id,
            dev.device_id,
            dev.class,
            dev.subclass,
            dev.prog_if,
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
            let pf = if bar.prefetchable { " prefetch" } else { "" };
            println!(
                "    BAR{}: {} 0x{:x}{}",
                bar.index, kind, bar.address, pf
            );
            serial_println!(
                "    BAR{}: {} 0x{:x}{}",
                bar.index,
                kind,
                bar.address,
                pf
            );
        });
        let mut caps = [0u8; 16];
        let cap_count = pci::capabilities(dev.bus, dev.device, dev.function, &mut caps);
        if cap_count > 0 {
            print!("    caps:");
            serial_print!("    caps:");
            for i in 0..cap_count {
                print!(" {}", pci::capability_name(caps[i]));
                serial_print!(" {}", pci::capability_name(caps[i]));
            }
            println!();
            serial_println!();
        }
    });
    println!("PCI devices: {} (ecam={})", count, pci::using_ecam());
    serial_println!("PCI devices: {} (ecam={})", count, pci::using_ecam());
}

fn cmd_acpi() {
    match acpi::info() {
        Some(i) => {
            println!(
                "ACPI: RSDP=0x{:x} rev={} tables={}",
                i.rsdp_address, i.revision, i.table_count
            );
            serial_println!(
                "ACPI: RSDP=0x{:x} rev={} tables={}",
                i.rsdp_address,
                i.revision,
                i.table_count
            );
            for idx in 0..i.table_count {
                let t = &i.tables[idx];
                let sig = core::str::from_utf8(&t.signature).unwrap_or("????");
                println!("  {} @ 0x{:08x} len={}", sig, t.address, t.length);
                serial_println!("  {} @ 0x{:08x} len={}", sig, t.address, t.length);
            }
            println!(
                "MADT: cpus={} ioapics={} lapic=0x{:x} ioapic=0x{:x}",
                i.local_apic_count, i.io_apic_count, i.local_apic_address, i.io_apic_address
            );
            serial_println!(
                "MADT: cpus={} ioapics={} lapic=0x{:x} ioapic=0x{:x}",
                i.local_apic_count,
                i.io_apic_count,
                i.local_apic_address,
                i.io_apic_address
            );
            println!(
                "HPET: present={} base=0x{:x} | MCFG: present={} ecam=0x{:x} buses={:02x}..={:02x}",
                i.has_hpet, i.hpet_address, i.has_mcfg, i.ecam_base, i.ecam_start_bus, i.ecam_end_bus
            );
            serial_println!(
                "HPET: present={} base=0x{:x} | MCFG: present={} ecam=0x{:x} buses={:02x}..={:02x}",
                i.has_hpet,
                i.hpet_address,
                i.has_mcfg,
                i.ecam_base,
                i.ecam_start_bus,
                i.ecam_end_bus
            );
        }
        None => out_line("ACPI: no valid RSDP/table found."),
    }
}

fn cmd_ahci() {
    match ahci::info() {
        Some(dev) => {
            let model = core::str::from_utf8(&dev.model[..dev.model_len]).unwrap_or("?");
            let serial = core::str::from_utf8(&dev.serial[..dev.serial_len]).unwrap_or("?");
            println!(
                "AHCI port={} sig=0x{:x} lba48={} sectors={} model='{}' serial='{}'",
                dev.port, dev.signature, dev.lba48_supported, dev.sectors_lba48, model, serial
            );
            serial_println!(
                "AHCI port={} sig=0x{:x} lba48={} sectors={} model='{}' serial='{}'",
                dev.port,
                dev.signature,
                dev.lba48_supported,
                dev.sectors_lba48,
                model,
                serial
            );
            let mut sector = [0u8; 512];
            match ahci::read_sector(0, &mut sector) {
                Some(()) => {
                    println!(
                        "AHCI sector0 read OK: first bytes {:02x} {:02x} {:02x} {:02x}",
                        sector[0], sector[1], sector[2], sector[3]
                    );
                    serial_println!(
                        "AHCI sector0 read OK: first bytes {:02x} {:02x} {:02x} {:02x}",
                        sector[0],
                        sector[1],
                        sector[2],
                        sector[3]
                    );
                }
                None => out_line("AHCI sector0 read FAILED"),
            }
            if let Some(lba) = dev.marker_sector {
                println!("AHCI kernel marker 'RustOS' found at sector {}", lba);
                serial_println!("AHCI kernel marker 'RustOS' found at sector {}", lba);
            }
        }
        None => {
            if ahci::controller_seen() {
                out_line("AHCI: controller present but no drive initialized.");
            } else {
                out_line("AHCI: no controller on this platform.");
            }
        }
    }
}

fn cmd_fatls(arg: &str) {
    let Some(vol) = fat::volume() else {
        out_line("FAT32: no volume mounted.");
        return;
    };
    let path = arg.trim().trim_matches('/');
    let entries = match fat::list_path(&vol, path) {
        Some(e) => e,
        None => {
            out_line("FAT32: path not found.");
            return;
        }
    };
    if path.is_empty() {
        let label = core::str::from_utf8(&vol.label).unwrap_or("?").trim();
        println!(
            "FAT32 volume '{}' (drive={} clusters={} cluster_bytes={})",
            label,
            vol.drive_index,
            vol.cluster_count,
            vol.cluster_bytes()
        );
        serial_println!(
            "FAT32 volume '{}' (drive={} clusters={} cluster_bytes={})",
            label,
            vol.drive_index,
            vol.cluster_count,
            vol.cluster_bytes()
        );
    } else {
        println!("FAT32 /{}:", path);
        serial_println!("FAT32 /{}:", path);
    }
    for entry in entries {
        let kind = if entry.is_dir { "dir " } else { "file" };
        println!("  {} {:>8}  {}", kind, entry.size, entry.name);
        serial_println!("  {} {:>8}  {}", kind, entry.size, entry.name);
    }
}

fn cmd_fatcat(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: fatcat <path> (e.g. fatcat HELLO.TXT, fatcat SUB/NOTE.TXT)");
        return;
    }
    let Some(vol) = fat::volume() else {
        out_line("FAT32: no volume mounted.");
        return;
    };
    let Some(entry) = fat::find_path(&vol, path) else {
        out_line("FAT32: file not found.");
        return;
    };
    if entry.is_dir {
        out_line("FAT32: entry is a directory.");
        return;
    }
    if entry.size as usize > 64 * 1024 {
        out_line("FAT32: file too large to print (max 64 KiB).");
        return;
    }
    let mut buf = alloc::vec![0u8; entry.size as usize];
    match fat::read_entry(&vol, &entry, &mut buf) {
        Some(n) => match core::str::from_utf8(&buf[..n]) {
            Ok(text) => {
                print!("{}", text);
                serial_print!("{}", text);
                if !text.ends_with('\n') {
                    println!();
                    serial_println!();
                }
            }
            Err(_) => {
                println!("<binary {} bytes>", n);
                serial_println!("<binary {} bytes>", n);
            }
        },
        None => out_line("FAT32: read failed."),
    }
}

fn cmd_fatwrite(arg: &str) {
    let mut parts = arg.splitn(2, ' ');
    let name = parts.next().unwrap_or("").trim();
    let content = parts.next().unwrap_or("");
    if name.is_empty() || content.is_empty() {
        out_line("Usage: fatwrite <path> <text> (e.g. fatwrite NOTE.TXT hello)");
        return;
    }
    let Some(vol) = fat::volume() else {
        out_line("FAT32: no volume mounted.");
        return;
    };
    match fat::write_file_path(&vol, name, content.as_bytes()) {
        Ok(n) => {
            println!("FAT32: wrote {} bytes to '{}'", n, name);
            serial_println!("FAT32: wrote {} bytes to '{}'", n, name);
        }
        Err(e) => {
            println!("FAT32 write failed: {}", e);
            serial_println!("FAT32 write failed: {}", e);
        }
    }
}

fn cmd_fatmkdir(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: fatmkdir <path>");
        return;
    }
    let Some(vol) = fat::volume() else {
        out_line("FAT32: no volume mounted.");
        return;
    };
    match fat::mkdir_path(&vol, path) {
        Ok(()) => {
            println!("FAT32: created directory '{}'", path);
            serial_println!("FAT32: created directory '{}'", path);
        }
        Err(e) => {
            println!("FAT32 mkdir failed: {}", e);
            serial_println!("FAT32 mkdir failed: {}", e);
        }
    }
}

fn cmd_fatrm(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: fatrm <path>");
        return;
    }
    let Some(vol) = fat::volume() else {
        out_line("FAT32: no volume mounted.");
        return;
    };
    match fat::delete_path(&vol, path) {
        Ok(()) => {
            println!("FAT32: removed '{}'", path);
            serial_println!("FAT32: removed '{}'", path);
        }
        Err(e) => {
            println!("FAT32 rm failed: {}", e);
            serial_println!("FAT32 rm failed: {}", e);
        }
    }
}

fn cmd_hpet() {
    match hpet::info() {
        Some(i) => {
            let freq = hpet::frequency_hz();
            let uptime_ns = hpet::uptime_ns();
            let counter = hpet::counter();
            println!(
                "HPET: period_fs={} freq_hz={} ({}.{:03} MHz) timers={} capable_64={} legacy={} vendor=0x{:04x} rev={}",
                i.period_fs,
                freq,
                freq / 1_000_000,
                (freq % 1_000_000) / 1_000,
                i.timers,
                i.capable_64,
                i.legacy_capable,
                i.vendor,
                i.revision
            );
            serial_println!(
                "HPET: period_fs={} freq_hz={} ({}.{:03} MHz) timers={} capable_64={} legacy={} vendor=0x{:04x} rev={}",
                i.period_fs,
                freq,
                freq / 1_000_000,
                (freq % 1_000_000) / 1_000,
                i.timers,
                i.capable_64,
                i.legacy_capable,
                i.vendor,
                i.revision
            );
            println!(
                "HPET: counter={} uptime_ns={} uptime_ms={}",
                counter,
                uptime_ns,
                uptime_ns / 1_000_000
            );
            serial_println!(
                "HPET: counter={} uptime_ns={} uptime_ms={}",
                counter,
                uptime_ns,
                uptime_ns / 1_000_000
            );
        }
        None => out_line("HPET: not initialized."),
    }
}

fn cmd_ioapic() {
    match ioapic::info() {
        Some(i) => {
            println!(
                "IOAPIC: id={} version=0x{:02x} max_redir=0x{:02x} entries={} masked={}",
                i.id, i.version, i.max_redirection, i.redir_total, i.redir_masked
            );
            serial_println!(
                "IOAPIC: id={} version=0x{:02x} max_redir=0x{:02x} entries={} masked={}",
                i.id,
                i.version,
                i.max_redirection,
                i.redir_total,
                i.redir_masked
            );
            println!(
                "LAPIC: id={} version=0x{:02x} max_lvt={}",
                i.lapic_id, i.lapic_version, i.lapic_max_lvt
            );
            serial_println!(
                "LAPIC: id={} version=0x{:02x} max_lvt={}",
                i.lapic_id,
                i.lapic_version,
                i.lapic_max_lvt
            );
            let (mode, hz, tpm, routed, vec) = ioapic::status();
            println!(
                "APIC: mode={} timer_hz={} ticks_per_ms={} timer_vector={} routed=0x{:x} (IRQ1 keyboard, IRQ4 COM1, IRQ12 mouse)",
                mode, hz, tpm, vec, routed
            );
            serial_println!(
                "APIC: mode={} timer_hz={} ticks_per_ms={} timer_vector={} routed=0x{:x}",
                mode,
                hz,
                tpm,
                vec,
                routed
            );
        }
        None => out_line("IOAPIC/LAPIC: not initialized."),
    }
}

fn cmd_parts() {
    let mut total = 0usize;
    for drive in 0..ahci::port_count() {
        for p in partition::scan_drive(drive) {
            total += 1;
            println!(
                "drive {} part {}: scheme={} start_lba={} sectors={} type=0x{:02x} label='{}'",
                p.drive, p.index, p.scheme, p.start_lba, p.sector_count, p.type_id, p.label
            );
            serial_println!(
                "drive {} part {}: scheme={} start_lba={} sectors={} type=0x{:02x} label='{}'",
                p.drive,
                p.index,
                p.scheme,
                p.start_lba,
                p.sector_count,
                p.type_id,
                p.label
            );
        }
    }
    if total == 0 {
        out_line("No MBR/GPT partitions found on AHCI drives.");
    }
}

fn cmd_ext2ls(arg: &str) {
    let Some(vol) = ext2::volume() else {
        out_line("ext2: no volume mounted.");
        return;
    };
    let path = arg.trim().trim_matches('/');
    let Some(entries) = ext2::list_path(&vol, path) else {
        out_line("ext2: path not found.");
        return;
    };
    let label = core::str::from_utf8(&vol.label)
        .unwrap_or("?")
        .trim_end_matches('\0');
    if path.is_empty() {
        println!(
            "ext2 volume '{}' (drive={} part_lba={} block_size={} blocks={})",
            label, vol.drive, vol.part_start_lba, vol.block_size, vol.blocks_count
        );
        serial_println!(
            "ext2 volume '{}' (drive={} part_lba={} block_size={} blocks={})",
            label,
            vol.drive,
            vol.part_start_lba,
            vol.block_size,
            vol.blocks_count
        );
    } else {
        println!("ext2 /{}:", path);
        serial_println!("ext2 /{}:", path);
    }
    for entry in entries {
        let mut sized = entry.clone();
        let full_path = if path.is_empty() {
            entry.name.clone()
        } else {
            alloc::format!("{}/{}", path, entry.name)
        };
        if let Some(full) = ext2::find_path(&vol, &full_path) {
            sized.size = full.size;
        }
        let kind = if entry.is_dir { "dir " } else { "file" };
        println!("  {} {:>8}  {}", kind, sized.size, entry.name);
        serial_println!("  {} {:>8}  {}", kind, sized.size, entry.name);
    }
}

fn cmd_ext2cat(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: ext2cat <path> (e.g. ext2cat HELLO.TXT, ext2cat SUB/NOTE.TXT)");
        return;
    }
    let Some(vol) = ext2::volume() else {
        out_line("ext2: no volume mounted.");
        return;
    };
    let Some(entry) = ext2::find_path(&vol, path) else {
        out_line("ext2: file not found.");
        return;
    };
    if entry.is_dir {
        out_line("ext2: entry is a directory.");
        return;
    }
    if entry.size as usize > 64 * 1024 {
        out_line("ext2: file too large to print (max 64 KiB).");
        return;
    }
    let mut buf = alloc::vec![0u8; entry.size as usize];
    match ext2::read_file(&vol, entry.inode, &mut buf) {
        Some(n) => match core::str::from_utf8(&buf[..n]) {
            Ok(text) => {
                print!("{}", text);
                serial_print!("{}", text);
                if !text.ends_with('\n') {
                    println!();
                    serial_println!();
                }
            }
            Err(_) => {
                println!("<binary {} bytes>", n);
                serial_println!("<binary {} bytes>", n);
            }
        },
        None => out_line("ext2: read failed."),
    }
}

fn cmd_ext2write(arg: &str) {
    let mut parts = arg.splitn(2, ' ');
    let name = parts.next().unwrap_or("").trim();
    let content = parts.next().unwrap_or("");
    if name.is_empty() || content.is_empty() {
        out_line("Usage: ext2write <path> <text>");
        return;
    }
    let Some(vol) = ext2::volume() else {
        out_line("ext2: no volume mounted.");
        return;
    };
    match ext2::write_file_path(&vol, name, content.as_bytes()) {
        Ok(n) => {
            println!("ext2: wrote {} bytes to '{}'", n, name);
            serial_println!("ext2: wrote {} bytes to '{}'", n, name);
        }
        Err(e) => {
            println!("ext2 write failed: {}", e);
            serial_println!("ext2 write failed: {}", e);
        }
    }
}

fn cmd_ext2mkdir(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: ext2mkdir <path>");
        return;
    }
    let Some(vol) = ext2::volume() else {
        out_line("ext2: no volume mounted.");
        return;
    };
    match ext2::mkdir_path(&vol, path) {
        Ok(()) => {
            println!("ext2: created directory '{}'", path);
            serial_println!("ext2: created directory '{}'", path);
        }
        Err(e) => {
            println!("ext2 mkdir failed: {}", e);
            serial_println!("ext2 mkdir failed: {}", e);
        }
    }
}

fn cmd_ext2rm(path: &str) {
    let path = path.trim().trim_matches('/');
    if path.is_empty() {
        out_line("Usage: ext2rm <path>");
        return;
    }
    let Some(vol) = ext2::volume() else {
        out_line("ext2: no volume mounted.");
        return;
    };
    match ext2::delete_path(&vol, path) {
        Ok(()) => {
            println!("ext2: removed '{}'", path);
            serial_println!("ext2: removed '{}'", path);
        }
        Err(e) => {
            println!("ext2 rm failed: {}", e);
            serial_println!("ext2 rm failed: {}", e);
        }
    }
}

fn cmd_blk() {
    let count = blockdev::device_count();
    println!("Block devices: {}", count);
    serial_println!("Block devices: {}", count);
    for dev in 0..count {
        if let Some(info) = blockdev::info(dev) {
            let model = core::str::from_utf8(&info.model[..info.model_len]).unwrap_or("?");
            println!(
                "  dev={} kind={} model='{}' sectors={} sector_size={}",
                info.index, info.kind, model, info.sectors, info.sector_size
            );
            serial_println!(
                "  dev={} kind={} model='{}' sectors={} sector_size={}",
                info.index,
                info.kind,
                model,
                info.sectors,
                info.sector_size
            );
        }
    }
}

fn cmd_msi() {
    match msi::report() {
        Some(r) => {
            println!(
                "MSI: present={} msi={} msix={} addr64={} vector=0x{:x} delivered={} ok={} total_irqs={}",
                r.present, r.msi, r.msix, r.addr64, r.vector, r.delivered, r.ok, msi::count()
            );
            serial_println!(
                "MSI: present={} msi={} msix={} addr64={} vector=0x{:x} delivered={} ok={} total_irqs={}",
                r.present,
                r.msi,
                r.msix,
                r.addr64,
                r.vector,
                r.delivered,
                r.ok,
                msi::count()
            );
        }
        None => out_line("MSI: no report (self-test did not run)"),
    }
}

fn cmd_vfs() {
    let (hits, misses, inv, live) = vfs::cache_stats();
    println!(
        "VFS dentry cache: hits={} misses={} invalidations={} live={}/64",
        hits, misses, inv, live
    );
    serial_println!(
        "VFS dentry cache: hits={} misses={} invalidations={} live={}/64",
        hits,
        misses,
        inv,
        live
    );
    for path in ["/", "/ram", "/fat", "/ext2", "/ram/motd"] {
        match vfs::stat(path) {
            Ok(st) => {
                println!(
                    "  {} ino={} size={} mode={:o} dir={}",
                    path, st.ino, st.size, st.mode, st.is_dir
                );
                serial_println!(
                    "  {} ino={} size={} mode={:o} dir={}",
                    path,
                    st.ino,
                    st.size,
                    st.mode,
                    st.is_dir
                );
            }
            Err(_) => out_line("  <stat failed>"),
        }
    }
}

fn cmd_cache() {
    let (hits, misses, entries) = block_cache::stats();
    println!(
        "Block cache: hits={} misses={} entries={}/64",
        hits, misses, entries
    );
    serial_println!(
        "Block cache: hits={} misses={} entries={}/64",
        hits,
        misses,
        entries
    );
}

fn cmd_mouse() {
    let m = mouse::state();
    println!(
        "Mouse: enabled={} x={} y={} buttons=0x{:x} packets={} resyncs={}",
        m.enabled, m.x, m.y, m.buttons, m.packets, m.resyncs
    );
    serial_println!(
        "Mouse: enabled={} x={} y={} buttons=0x{:x} packets={} resyncs={}",
        m.enabled,
        m.x,
        m.y,
        m.buttons,
        m.packets,
        m.resyncs
    );
}

fn cmd_whoami() {
    let uid = process::current_uid();
    let gid = process::current_gid();
    let name = users::name_of(uid);
    println!("uid={} gid={} ({})", uid, gid, name);
    serial_println!("uid={} gid={} ({})", uid, gid, name);
}

fn cmd_login(arg: &str) {
    let mut it = arg.split_whitespace();
    let (Some(name), Some(pass)) = (it.next(), it.next()) else {
        out_line("Usage: login <name> <password>  (accounts: root/root, user/user, guest/guest)");
        return;
    };
    match users::authenticate(name, pass) {
        Some((uid, gid)) => {
            process::set_current_credentials(uid, gid);
            println!("Logged in as {} (uid={} gid={})", name, uid, gid);
            serial_println!("Logged in as {} (uid={} gid={})", name, uid, gid);
        }
        None => {
            println!("Login failed for '{}'", name);
            serial_println!("Login failed for '{}'", name);
        }
    }
}

fn cmd_nvme() {
    match nvme::info() {
        Some(info) => {
            let model = core::str::from_utf8(&info.model[..info.model_len]).unwrap_or("?");
            let serial = core::str::from_utf8(&info.serial[..info.serial_len]).unwrap_or("?");
            println!(
                "NVMe: model='{}' serial='{}' nsze={} lba_size={} reads={} writes={} errors={} marker_ok={} write_ok={}",
                model, serial, info.nsze, info.lba_size, info.reads, info.writes, info.errors, info.marker_ok, info.write_ok
            );
            serial_println!(
                "NVMe: model='{}' serial='{}' nsze={} lba_size={} reads={} writes={} errors={} marker_ok={} write_ok={}",
                model, serial, info.nsze, info.lba_size, info.reads, info.writes, info.errors, info.marker_ok, info.write_ok
            );
            let mut buf = [0u8; 512];
            if nvme::read_block(16, &mut buf) {
                let marker = buf.windows(11).any(|w| w == b"RUSTOS_NVME");
                println!("NVMe: LBA 16 marker present={}", marker);
                serial_println!("NVMe: LBA 16 marker present={}", marker);
            }
        }
        None => out_line("NVMe: no controller found (run QEMU with -device nvme,serial=rustos,drive=nvme0)"),
    }
}

fn cmd_net() {
    let st = net::status();
    let (_tx, _rx, tx_err, rx_err) = crate::e1000::stats();
    if !st.present {
        out_line("NET: no e1000 NIC present (run QEMU with -device e1000,netdev=n0 -netdev user,id=n0)");
        return;
    }
    println!(
        "NET: mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link_up={} ip={}.{}.{}.{} mask={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} lease={}s",
        st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5], st.link_up,
        (st.ip >> 24) & 0xFF, (st.ip >> 16) & 0xFF, (st.ip >> 8) & 0xFF, st.ip & 0xFF,
        (st.netmask >> 24) & 0xFF, (st.netmask >> 16) & 0xFF, (st.netmask >> 8) & 0xFF, st.netmask & 0xFF,
        (st.gateway >> 24) & 0xFF, (st.gateway >> 16) & 0xFF, (st.gateway >> 8) & 0xFF, st.gateway & 0xFF,
        (st.dns >> 24) & 0xFF, (st.dns >> 16) & 0xFF, (st.dns >> 8) & 0xFF, st.dns & 0xFF,
        st.lease_secs
    );
    serial_println!(
        "NET: mac={:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x} link_up={} ip={}.{}.{}.{} mask={}.{}.{}.{} gw={}.{}.{}.{} dns={}.{}.{}.{} lease={}s",
        st.mac[0], st.mac[1], st.mac[2], st.mac[3], st.mac[4], st.mac[5], st.link_up,
        (st.ip >> 24) & 0xFF, (st.ip >> 16) & 0xFF, (st.ip >> 8) & 0xFF, st.ip & 0xFF,
        (st.netmask >> 24) & 0xFF, (st.netmask >> 16) & 0xFF, (st.netmask >> 8) & 0xFF, st.netmask & 0xFF,
        (st.gateway >> 24) & 0xFF, (st.gateway >> 16) & 0xFF, (st.gateway >> 8) & 0xFF, st.gateway & 0xFF,
        (st.dns >> 24) & 0xFF, (st.dns >> 16) & 0xFF, (st.dns >> 8) & 0xFF, st.dns & 0xFF,
        st.lease_secs
    );
    println!(
        "NET: dhcp_ok={} arp_ok={} icmp_ok={} dns_ok={} dns_ip={}.{}.{}.{} arp_req={} arp_rep={} icmp_tx={} icmp_rx={} udp_tx={} udp_rx={} loopback={} frames_tx={} frames_rx={} tx_err={} rx_err={}",
        st.dhcp_ok, st.arp_ok, st.icmp_ok, st.dns_ok,
        (st.dns_ip >> 24) & 0xFF, (st.dns_ip >> 16) & 0xFF, (st.dns_ip >> 8) & 0xFF, st.dns_ip & 0xFF,
        st.arp_requests, st.arp_replies, st.icmp_sent, st.icmp_replies,
        st.udp_sent, st.udp_received, st.loopback_packets, st.frames_tx, st.frames_rx, tx_err, rx_err
    );
    serial_println!(
        "NET: dhcp_ok={} arp_ok={} icmp_ok={} dns_ok={} dns_ip={}.{}.{}.{} arp_req={} arp_rep={} icmp_tx={} icmp_rx={} udp_tx={} udp_rx={} loopback={} frames_tx={} frames_rx={} tx_err={} rx_err={}",
        st.dhcp_ok, st.arp_ok, st.icmp_ok, st.dns_ok,
        (st.dns_ip >> 24) & 0xFF, (st.dns_ip >> 16) & 0xFF, (st.dns_ip >> 8) & 0xFF, st.dns_ip & 0xFF,
        st.arp_requests, st.arp_replies, st.icmp_sent, st.icmp_replies,
        st.udp_sent, st.udp_received, st.loopback_packets, st.frames_tx, st.frames_rx, tx_err, rx_err
    );
    let (tcp_tx, tcp_rx, tcp_err, tcp_conns, tcp_retx) = crate::tcp::stats();
    println!(
        "TCP: segments_tx={} segments_rx={} errors={} active_conns={} retransmits={}",
        tcp_tx, tcp_rx, tcp_err, tcp_conns, tcp_retx
    );
    serial_println!(
        "TCP: segments_tx={} segments_rx={} errors={} active_conns={} retransmits={}",
        tcp_tx, tcp_rx, tcp_err, tcp_conns, tcp_retx
    );
}

fn cmd_mkdir(path: &str) {
    let path = path.trim();
    if path.is_empty() {
        out_line("Usage: mkdir <path> (FAT32 only, e.g. mkdir /fat/DOCS)");
        return;
    }
    match vfs::mkdir(path) {
        Ok(()) => {
            println!("Created directory '{}'", path);
            serial_println!("Created directory '{}'", path);
        }
        Err(e) => {
            let msg = e.message();
            println!("mkdir failed: {}", msg);
            serial_println!("mkdir failed: {}", msg);
        }
    }
}

fn cmd_power() {
    match acpi::info() {
        Some(i) => {
            println!(
                "Power: PM1a_CNT=0x{:x} PM1b_CNT=0x{:x} reset_reg={} space={} addr=0x{:x} value=0x{:02x}",
                i.pm1a_cnt_blk,
                i.pm1b_cnt_blk,
                i.has_reset_reg,
                i.reset_reg_space,
                i.reset_reg_addr,
                i.reset_value
            );
            serial_println!(
                "Power: PM1a_CNT=0x{:x} PM1b_CNT=0x{:x} reset_reg={} space={} addr=0x{:x} value=0x{:02x}",
                i.pm1a_cnt_blk,
                i.pm1b_cnt_blk,
                i.has_reset_reg,
                i.reset_reg_space,
                i.reset_reg_addr,
                i.reset_value
            );
        }
        None => out_line("ACPI: no FADT available."),
    }
}

fn cmd_shutdown() -> ! {
    out_line("Powering off (ACPI S5)...");
    crate::power::shutdown()
}

fn cmd_reboot() -> ! {
    out_line("Rebooting...");
    crate::power::reboot()
}

/// Executes a single shell command line.
pub fn execute_line(line: &str) {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return;
    }
    let mut parts = trimmed.splitn(2, ' ');
    let cmd = parts.next().unwrap_or("");
    let arg = parts.next().unwrap_or("").trim();

    match cmd {
        "help" => cmd_help(),
        "ps" => cmd_ps(),
        "mem" => cmd_mem(),
        "log" => {
            security_log::dump_to_serial_safe();
            out_line("Audit log dumped to serial.");
        }
        "verify" => cmd_verify(),
        "ls" => cmd_ls(arg),
        "cat" => cmd_cat(arg),
        "write" => cmd_write(arg),
        "rm" => cmd_rm(arg),
        "mounts" => cmd_mounts(),
        "vfs" => cmd_vfs(),
        "msi" => cmd_msi(),
        "layout" => cmd_layout(arg),
        "crash" => cmd_crash(),
        "lspci" => cmd_lspci(),
        "acpi" => cmd_acpi(),
        "ahci" => cmd_ahci(),
        "fatls" => cmd_fatls(arg),
        "fatcat" => cmd_fatcat(arg),
        "fatwrite" => cmd_fatwrite(arg),
        "fatmkdir" => cmd_fatmkdir(arg),
        "fatrm" => cmd_fatrm(arg),
        "mkdir" => cmd_mkdir(arg),
        "hpet" => cmd_hpet(),
        "ioapic" => cmd_ioapic(),
        "power" => cmd_power(),
        "shutdown" => cmd_shutdown(),
        "cache" => cmd_cache(),
        "blk" => cmd_blk(),
        "mouse" => cmd_mouse(),
        "net" => cmd_net(),
        "nvme" => cmd_nvme(),
        "whoami" => cmd_whoami(),
        "login" => cmd_login(arg),
        "parts" => cmd_parts(),
        "ext2ls" => cmd_ext2ls(arg),
        "ext2cat" => cmd_ext2cat(arg),
        "ext2write" => cmd_ext2write(arg),
        "ext2mkdir" => cmd_ext2mkdir(arg),
        "ext2rm" => cmd_ext2rm(arg),
        "spawn" => cmd_spawn(arg),
        "kill" => cmd_kill(arg),
        "reap" => cmd_reap(),
        "aslr" => cmd_aslr(),
        "ipc" => cmd_ipc(),
        "clear" => vga_buffer::clear_screen(),
        "reboot" => cmd_reboot(),
        _ => {
            println!("Unknown command: '{}'. Type 'help'.", cmd);
            serial_println!("Unknown command: '{}'. Type 'help'.", cmd);
        }
    }
}

/// Runs the interactive kernel shell reading from both PS/2 keyboard and COM1 serial (IRQ4).
///
/// Supports full line editing: Left/Right/Home/End move the cursor, Delete removes the
/// character under it, Backspace removes the character before it, and UTF-8 input (Arabic
/// layout via Right Alt or `layout ar`) is stored byte-exact in the line buffer.
pub fn run() -> ! {
    out_line("Interactive shell ready. Type 'help' for commands.");
    print_both_prompt();

    let mut line_buf = [0u8; MAX_LINE];
    let mut line_len = 0usize;
    let mut cursor = 0usize;
    // 0 = normal, 1 = saw ESC, 2 = saw ESC [
    let mut esc_state: u8 = 0;
    let mut csi_digit: u8 = 0;

    loop {
        let _ = process::reap_terminated();
        process::reschedule_if_needed();

        while let Some(b) = keyboard::pop_input_byte() {
            if esc_state == 1 {
                if b == b'[' {
                    esc_state = 2;
                    csi_digit = 0;
                } else {
                    esc_state = 0;
                }
                continue;
            }
            if esc_state == 2 {
                match b {
                    b'A' | b'B' => {
                        // Up/Down: no history buffer yet; consume the sequence.
                        esc_state = 0;
                    }
                    b'C' => {
                        esc_state = 0;
                        if cursor < line_len {
                            cursor = next_char_boundary(&line_buf[..line_len], cursor);
                            redraw_input_line(&line_buf[..line_len], cursor);
                        }
                    }
                    b'D' => {
                        esc_state = 0;
                        if cursor > 0 {
                            cursor = prev_char_boundary(&line_buf[..line_len], cursor);
                            redraw_input_line(&line_buf[..line_len], cursor);
                        }
                    }
                    b'H' => {
                        esc_state = 0;
                        cursor = 0;
                        redraw_input_line(&line_buf[..line_len], cursor);
                    }
                    b'F' => {
                        esc_state = 0;
                        cursor = line_len;
                        redraw_input_line(&line_buf[..line_len], cursor);
                    }
                    b'0'..=b'9' => {
                        csi_digit = b;
                    }
                    b'~' => {
                        esc_state = 0;
                        if csi_digit == b'3' && cursor < line_len {
                            // Delete: remove the UTF-8 character at the cursor.
                            let next = next_char_boundary(&line_buf[..line_len], cursor);
                            let n = next - cursor;
                            line_buf.copy_within(next..line_len, cursor);
                            line_len -= n;
                            redraw_input_line(&line_buf[..line_len], cursor);
                        }
                    }
                    _ => {
                        esc_state = 0;
                    }
                }
                continue;
            }

            match b {
                0x1b => {
                    esc_state = 1;
                }
                b'\n' => {
                    println!();
                    serial_println!();
                    if let Ok(line) = core::str::from_utf8(&line_buf[..line_len]) {
                        execute_line(line);
                    }
                    line_len = 0;
                    cursor = 0;
                    print_both_prompt();
                }
                0x08 | 0x7F => {
                    if cursor > 0 {
                        let prev = prev_char_boundary(&line_buf[..line_len], cursor);
                        let n = cursor - prev;
                        line_buf.copy_within(cursor..line_len, prev);
                        line_len -= n;
                        cursor = prev;
                        redraw_input_line(&line_buf[..line_len], cursor);
                    }
                }
                b if b >= 0x20 => {
                    if line_len < MAX_LINE {
                        line_buf.copy_within(cursor..line_len, cursor + 1);
                        line_buf[cursor] = b;
                        line_len += 1;
                        cursor += 1;
                        redraw_input_line(&line_buf[..line_len], cursor);
                    }
                }
                _ => {}
            }
        }

        x86_64::instructions::hlt();
    }
}
