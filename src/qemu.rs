use x86_64::instructions::port::Port;

/// Exit codes written to QEMU's `isa-debug-exit` device on I/O port `0xf4`.
/// QEMU exits with `(value << 1) | 1`:
/// - `Success (0x10)` => process exit code `33` (`0x21`)
/// - `Failed (0x11)`  => process exit code `35` (`0x23`)
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum QemuExitCode {
    Success = 0x10,
    Failed = 0x11,
}

/// Immediately terminates QEMU via the `isa-debug-exit` device if present.
/// Returns normally if the device is not attached (e.g. bare metal).
pub fn exit_qemu(exit_code: QemuExitCode) {
    unsafe {
        let mut port = Port::new(0xf4);
        port.write(exit_code as u32);
    }
}
