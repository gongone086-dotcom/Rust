//! ACPI power management: S5 shutdown via the FADT PM1a_CNT block and reboot via the FADT
//! reset register (with the legacy 8042 reset pulse as fallback).

use crate::acpi;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

/// Requests an ACPI S5 power-off by writing SLP_TYP=0 | SLP_EN to PM1a_CNT_BLK
/// (QEMU i440fx/q35 accept SLP_TYP 0 as S5). Halts if the platform does not power off.
pub fn shutdown() -> ! {
    interrupts::disable();
    if let Some(info) = acpi::info() {
        if info.pm1a_cnt_blk != 0 {
            unsafe {
                let mut port: Port<u16> = Port::new(info.pm1a_cnt_blk as u16);
                port.write(0x2000); // SLP_TYP = 0, SLP_EN = bit 13
            }
        }
    }
    loop {
        x86_64::instructions::hlt();
    }
}

/// Reboots using the ACPI FADT reset register when available, otherwise the 8042 pulse.
pub fn reboot() -> ! {
    interrupts::disable();
    if let Some(info) = acpi::info() {
        if info.has_reset_reg && info.reset_reg_space == 1 && info.reset_reg_addr != 0 {
            unsafe {
                let mut port: Port<u8> = Port::new(info.reset_reg_addr as u16);
                port.write(info.reset_value);
            }
        }
    }
    unsafe {
        let mut port: Port<u8> = Port::new(0x64);
        port.write(0xFE);
    }
    crate::hlt_loop()
}

/// Self-test: FADT parsed with a usable PM1a_CNT block (true on QEMU and ACPI hardware).
pub fn self_test() -> bool {
    match acpi::info() {
        Some(i) => i.has_fadt && i.pm1a_cnt_blk != 0,
        None => false,
    }
}
