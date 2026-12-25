use crate::{
    allocator, cpu_security, initrd, ipc, keyboard, memory, print, println, process, ramfs,
    security_log, serial_print, serial_println, vga_buffer,
};
use x86_64::instructions::port::Port;

const MAX_LINE: usize = 128;

fn print_both_prompt() {
    vga_buffer::set_color(vga_buffer::Color::LightCyan, vga_buffer::Color::Black);
    print!("rustos> ");
    vga_buffer::set_color(vga_buffer::Color::White, vga_buffer::Color::Black);
    serial_print!("rustos> ");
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
    out_line("  spawn <name>      - Spawn Ring 3 ELF64 (hello, fast, rust_app, iso_a, iso_b, ipc_tx, ipc_rx, fault_pf, fault_gp, sandbox)");
    out_line("  kill <pid>        - Terminate process by PID");
    out_line("  reap              - Reap terminated processes & reclaim physical frames");
    out_line("  ls                - List files in RamFS");
    out_line("  cat <file>        - Print file contents from RamFS");
    out_line("  write <f> <text>  - Write text file into RamFS");
    out_line("  rm <file>         - Remove writable file from RamFS");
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

fn cmd_ls() {
    let files = ramfs::list();
    for (name, size, ro) in files {
        let mode = if ro { "r-" } else { "rw" };
        println!("  {} {:>6}B  {}", mode, size, name);
        serial_println!("  {} {:>6}B  {}", mode, size, name);
    }
    println!("  r-  (initrd ELF64): {:?}", initrd::PROGRAM_NAMES);
    serial_println!("  r-  (initrd ELF64): {:?}", initrd::PROGRAM_NAMES);
}

fn cmd_cat(name: &str) {
    if name.is_empty() {
        out_line("Usage: cat <file>");
        return;
    }
    match ramfs::read(name) {
        Some(data) => match core::str::from_utf8(&data) {
            Ok(s) => {
                print!("{}", s);
                serial_print!("{}", s);
                if !s.ends_with('\n') {
                    println!();
                    serial_println!();
                }
            }
            Err(_) => {
                println!("<binary {} bytes>", data.len());
                serial_println!("<binary {} bytes>", data.len());
            }
        },
        None => out_line("File not found."),
    }
}

fn cmd_write(arg: &str) {
    let mut parts = arg.splitn(2, ' ');
    let name = parts.next().unwrap_or("").trim();
    let content = parts.next().unwrap_or("");
    if name.is_empty() || content.is_empty() {
        out_line("Usage: write <file> <text>");
        return;
    }
    match ramfs::write(name, content.as_bytes()) {
        Ok(n) => {
            println!("Wrote {} bytes to '{}'", n, name);
            serial_println!("Wrote {} bytes to '{}'", n, name);
        }
        Err(e) => {
            println!("write failed: {}", e);
            serial_println!("write failed: {}", e);
        }
    }
}

fn cmd_rm(name: &str) {
    if name.is_empty() {
        out_line("Usage: rm <file>");
        return;
    }
    match ramfs::remove(name) {
        Ok(()) => {
            println!("Removed '{}'", name);
            serial_println!("Removed '{}'", name);
        }
        Err(e) => {
            println!("rm failed: {}", e);
            serial_println!("rm failed: {}", e);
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

fn cmd_reboot() -> ! {
    out_line("Rebooting...");
    x86_64::instructions::interrupts::disable();
    unsafe {
        let mut port: Port<u8> = Port::new(0x64);
        port.write(0xFE);
    }
    crate::hlt_loop()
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
        "ls" => cmd_ls(),
        "cat" => cmd_cat(arg),
        "write" => cmd_write(arg),
        "rm" => cmd_rm(arg),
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
pub fn run() -> ! {
    out_line("Interactive shell ready. Type 'help' for commands.");
    print_both_prompt();

    let mut line_buf = [0u8; MAX_LINE];
    let mut line_len = 0usize;

    loop {
        let _ = process::reap_terminated();
        process::reschedule_if_needed();

        while let Some(b) = keyboard::pop_input_byte() {
            match b {
                b'\n' => {
                    println!();
                    serial_println!();
                    if let Ok(line) = core::str::from_utf8(&line_buf[..line_len]) {
                        execute_line(line);
                    }
                    line_len = 0;
                    print_both_prompt();
                }
                0x08 | 0x7F => {
                    if line_len > 0 {
                        line_len -= 1;
                        vga_buffer::backspace();
                        serial_print!("\x08 \x08");
                    }
                }
                0x20..=0x7E => {
                    if line_len < MAX_LINE {
                        line_buf[line_len] = b;
                        line_len += 1;
                        let ch = b as char;
                        print!("{}", ch);
                        serial_print!("{}", ch);
                    }
                }
                _ => {}
            }
        }

        x86_64::instructions::hlt();
    }
}
