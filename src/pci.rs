use crate::memory;
use spin::Mutex;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;
use x86_64::structures::paging::PageTableFlags;
use x86_64::VirtAddr;

const CONFIG_ADDRESS: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;

/// Kernel virtual arena used to map the PCIe ECAM MMIO region described by ACPI MCFG.
pub const ECAM_VA_BASE: u64 = 0x4444_C000_0000;
const ECAM_BUS_BYTES: u64 = 1024 * 1024;
/// Number of ECAM buses mapped eagerly (1 MiB each). Higher buses fall back to mechanism #1.
const ECAM_MAX_BUSES: u64 = 4;

#[derive(Clone, Copy)]
struct EcamState {
    start_bus: u8,
    end_bus: u8,
    mapped_buses: u64,
}

static ECAM: Mutex<Option<EcamState>> = Mutex::new(None);

/// Maps up to `ECAM_MAX_BUSES` buses of the PCIe ECAM region (from ACPI MCFG) into the kernel
/// address space with uncached MMIO pages and enables ECAM config-space access for them.
pub fn configure_ecam(base: u64, start_bus: u8, end_bus: u8) -> bool {
    if base == 0 || end_bus < start_bus || memory::phys_mem_offset().as_u64() == 0 {
        return false;
    }
    let buses = ((end_bus - start_bus) as u64 + 1).min(ECAM_MAX_BUSES);
    let pages = ((buses * ECAM_BUS_BYTES) / memory::PAGE_SIZE) as usize;
    let flags = PageTableFlags::PRESENT
        | PageTableFlags::WRITABLE
        | PageTableFlags::NO_EXECUTE
        | PageTableFlags::NO_CACHE
        | PageTableFlags::WRITE_THROUGH;
    if !memory::map_mmio_region(ECAM_VA_BASE, base, pages, flags) {
        return false;
    }
    interrupts::without_interrupts(|| {
        *ECAM.lock() = Some(EcamState {
            start_bus,
            end_bus,
            mapped_buses: buses,
        });
    });
    true
}

/// True when PCIe ECAM (MMIO config space) is active for at least the first bus.
pub fn using_ecam() -> bool {
    interrupts::without_interrupts(|| ECAM.lock().is_some())
}

fn ecam_offset(state: &EcamState, bus: u8, device: u8, function: u8, offset: u8) -> Option<u64> {
    if bus < state.start_bus || bus > state.end_bus || device >= 32 || function >= 8 {
        return None;
    }
    let bus_idx = (bus - state.start_bus) as u64;
    if bus_idx >= state.mapped_buses {
        return None;
    }
    let rel = (bus_idx << 20)
        | ((device as u64) << 15)
        | ((function as u64) << 12)
        | ((offset as u64) & 0xFFC);
    ECAM_VA_BASE.checked_add(rel)
}

fn ecam_read_u32(state: &EcamState, bus: u8, device: u8, function: u8, offset: u8) -> Option<u32> {
    let virt = ecam_offset(state, bus, device, function, offset)?;
    let va = VirtAddr::try_new(virt).ok()?;
    Some(unsafe { core::ptr::read_volatile(va.as_ptr::<u32>()) })
}

fn ecam_write_u32(state: &EcamState, bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    if let Some(virt) = ecam_offset(state, bus, device, function, offset) {
        if let Ok(va) = VirtAddr::try_new(virt) {
            unsafe {
                core::ptr::write_volatile(va.as_mut_ptr::<u32>(), value);
            }
        }
    }
}

fn legacy_read_config_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    let address = 0x8000_0000u32
        | ((bus as u32) << 16)
        | ((device as u32) << 11)
        | ((function as u32) << 8)
        | ((offset as u32) & 0xFC);
    unsafe {
        let mut addr_port: Port<u32> = Port::new(CONFIG_ADDRESS);
        let mut data_port: Port<u32> = Port::new(CONFIG_DATA);
        addr_port.write(address);
        data_port.read()
    }
}

/// A PCI function discovered through legacy configuration mechanism #1 (`0xCF8`/`0xCFC`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciDevice {
    pub bus: u8,
    pub device: u8,
    pub function: u8,
    pub vendor_id: u16,
    pub device_id: u16,
    pub class: u8,
    pub subclass: u8,
    pub prog_if: u8,
    pub header_type: u8,
}

impl PciDevice {
    /// Human-readable class name for the base-class/sub-class pair.
    pub fn class_name(&self) -> &'static str {
        match (self.class, self.subclass) {
            (0x00, _) => "Unclassified",
            (0x01, 0x00) => "SCSI",
            (0x01, 0x01) => "IDE",
            (0x01, 0x05) => "ATA",
            (0x01, 0x06) => "SATA/AHCI",
            (0x01, 0x08) => "NVMe",
            (0x01, _) => "Mass Storage",
            (0x02, 0x00) => "Ethernet",
            (0x02, 0x80) => "Other Network",
            (0x02, _) => "Network",
            (0x03, 0x00) => "VGA",
            (0x03, _) => "Display",
            (0x04, 0x01) => "Audio",
            (0x04, 0x03) => "HD Audio",
            (0x04, _) => "Multimedia",
            (0x06, 0x00) => "Host Bridge",
            (0x06, 0x01) => "ISA Bridge",
            (0x06, 0x04) => "PCI-to-PCI Bridge",
            (0x06, 0x80) => "Other Bridge",
            (0x06, _) => "Bridge",
            (0x07, _) => "Communication",
            (0x08, _) => "System Peripheral",
            (0x09, _) => "Input Device",
            (0x0C, 0x03) => "USB xHCI",
            (0x0C, 0x00) => "FireWire",
            (0x0C, _) => "Serial Bus",
            (0x0D, _) => "Wireless",
            _ => "Unknown",
        }
    }
}

/// Reads a 32-bit dword from PCI configuration space of `(bus, device, function)`.
/// Uses PCIe ECAM (MMIO) when configured and the bus is within the mapped ECAM range;
/// otherwise falls back to legacy configuration mechanism #1 (`0xCF8`/`0xCFC`).
pub fn read_config_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    interrupts::without_interrupts(|| {
        if let Some(state) = *ECAM.lock() {
            if let Some(value) = ecam_read_u32(&state, bus, device, function, offset) {
                return value;
            }
        }
        legacy_read_config_u32(bus, device, function, offset)
    })
}

/// Writes a 32-bit dword to PCI configuration space of `(bus, device, function)`.
/// Uses ECAM when available for that bus, otherwise legacy mechanism #1.
pub fn write_config_u32(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    interrupts::without_interrupts(|| {
        if let Some(state) = *ECAM.lock() {
            if ecam_offset(&state, bus, device, function, offset).is_some() {
                ecam_write_u32(&state, bus, device, function, offset, value);
                return;
            }
        }
        let address = 0x8000_0000u32
            | ((bus as u32) << 16)
            | ((device as u32) << 11)
            | ((function as u32) << 8)
            | ((offset as u32) & 0xFC);
        unsafe {
            let mut addr_port: Port<u32> = Port::new(CONFIG_ADDRESS);
            let mut data_port: Port<u32> = Port::new(CONFIG_DATA);
            addr_port.write(address);
            data_port.write(value);
        }
    });
}

/// Reads the 16-bit PCI command register (offset 0x04).
pub fn command(bus: u8, device: u8, function: u8) -> u16 {
    (read_config_u32(bus, device, function, 0x04) & 0xFFFF) as u16
}

/// Reads the 16-bit PCI status register (offset 0x06).
pub fn status(bus: u8, device: u8, function: u8) -> u16 {
    (read_config_u32(bus, device, function, 0x04) >> 16) as u16
}

/// Sets command-register bits (e.g. IO space, memory space, bus master) via read-modify-write.
pub fn set_command_bits(bus: u8, device: u8, function: u8, bits: u16) {
    let reg = read_config_u32(bus, device, function, 0x04);
    let new_cmd = ((reg & 0xFFFF) as u16) | bits;
    write_config_u32(bus, device, function, 0x04, (reg & 0xFFFF_0000) | new_cmd as u32);
}

/// Enables memory-space decoding (command bit 1) for a device.
pub fn enable_memory_space(bus: u8, device: u8, function: u8) {
    set_command_bits(bus, device, function, 0x0002);
}

/// Enables I/O-space decoding (command bit 0) for a device.
pub fn enable_io_space(bus: u8, device: u8, function: u8) {
    set_command_bits(bus, device, function, 0x0001);
}

/// Enables bus-master DMA (command bit 2) for a device.
pub fn enable_bus_master(bus: u8, device: u8, function: u8) {
    set_command_bits(bus, device, function, 0x0004);
}

/// Reads the 16-bit vendor ID of a PCI function (`0xFFFF` means no device present).
pub fn vendor_id(bus: u8, device: u8, function: u8) -> u16 {
    (read_config_u32(bus, device, function, 0) & 0xFFFF) as u16
}

/// Scans every bus/device/function using legacy configuration mechanism #1 and invokes
/// `visit` for each present function. Returns the number of functions discovered.
pub fn scan(mut visit: impl FnMut(PciDevice)) -> usize {
    interrupts::without_interrupts(|| {
        let mut found = 0usize;
        for bus in 0..=255u8 {
            for device in 0..32u8 {
                let vendor0 = vendor_id(bus, device, 0);
                if vendor0 == 0xFFFF || vendor0 == 0 {
                    continue;
                }
                // Header Type is bits 16..23 of the dword at offset 0x0C; bit 7 = multifunction.
                let header0 = ((read_config_u32(bus, device, 0, 0x0C) >> 16) & 0xFF) as u8;
                let functions = if (header0 & 0x80) != 0 { 8 } else { 1 };
                for function in 0..functions {
                    let id = read_config_u32(bus, device, function, 0);
                    let vendor = (id & 0xFFFF) as u16;
                    if vendor == 0xFFFF || vendor == 0 {
                        continue;
                    }
                    let device_id = (id >> 16) as u16;
                    let class_reg = read_config_u32(bus, device, function, 0x08);
                    let class = (class_reg >> 24) as u8;
                    let subclass = ((class_reg >> 16) & 0xFF) as u8;
                    let prog_if = ((class_reg >> 8) & 0xFF) as u8;
                    let header_type =
                        ((read_config_u32(bus, device, function, 0x0C) >> 16) & 0xFF) as u8;
                    visit(PciDevice {
                        bus,
                        device,
                        function,
                        vendor_id: vendor,
                        device_id,
                        class,
                        subclass,
                        prog_if,
                        header_type,
                    });
                    found += 1;
                }
            }
        }
        found
    })
}

/// Decoded Base Address Register (BAR) of a PCI function.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PciBar {
    pub index: u8,
    pub address: u64,
    pub is_io: bool,
    pub is_64bit: bool,
    pub prefetchable: bool,
}

/// Decodes BAR `bar_index` (0..6) from configuration space. Returns `None` when the BAR is
/// unimplemented/zero or uses an unsupported type (e.g. 64-bit upper half index).
pub fn read_bar(bus: u8, device: u8, function: u8, bar_index: u8) -> Option<PciBar> {
    if bar_index >= 6 {
        return None;
    }
    let header = ((read_config_u32(bus, device, function, 0x0C) >> 16) & 0xFF) as u8;
    let htype = header & 0x7F;
    if htype != 0 && htype != 1 {
        return None;
    }
    let reg = 0x10 + bar_index * 4;
    let value = read_config_u32(bus, device, function, reg);
    if value == 0 {
        return None;
    }
    if (value & 0x1) != 0 {
        return Some(PciBar {
            index: bar_index,
            address: (value & !0x3) as u64,
            is_io: true,
            is_64bit: false,
            prefetchable: false,
        });
    }
    let bar_type = (value >> 1) & 0x3;
    let prefetchable = (value & 0x8) != 0;
    match bar_type {
        0x0 => Some(PciBar {
            index: bar_index,
            address: (value & !0xF) as u64,
            is_io: false,
            is_64bit: false,
            prefetchable,
        }),
        0x2 if bar_index < 5 => {
            let high = read_config_u32(bus, device, function, reg + 4) as u64;
            Some(PciBar {
                index: bar_index,
                address: (high << 32) | (value & !0xF) as u64,
                is_io: false,
                is_64bit: true,
                prefetchable,
            })
        }
        _ => None,
    }
}

/// Iterates all non-empty BARs of a function, skipping the upper half of 64-bit BARs.
pub fn for_each_bar(bus: u8, device: u8, function: u8, mut visit: impl FnMut(PciBar)) {
    let mut index = 0u8;
    while index < 6 {
        if let Some(bar) = read_bar(bus, device, function, index) {
            visit(bar);
            index += if bar.is_64bit { 2 } else { 1 };
        } else {
            index += 1;
        }
    }
}

/// Reads the linked list of PCI capability IDs starting at offset 0x34 into `out`.
/// Returns the number of capabilities found (0 when status bit 4 "capabilities list" is clear).
pub fn capabilities(bus: u8, device: u8, function: u8, out: &mut [u8; 16]) -> usize {
    if (status(bus, device, function) & 0x10) == 0 {
        return 0;
    }
    let mut ptr = (read_config_u32(bus, device, function, 0x34) & 0xFF) as u8;
    let mut visited = [0u8; 32];
    let mut visited_len = 0usize;
    let mut count = 0usize;
    while ptr >= 0x40 && (ptr as usize) < 0x100 && count < out.len() {
        if visited[..visited_len].contains(&ptr) {
            break;
        }
        visited[visited_len] = ptr;
        visited_len += 1;
        let cap = read_config_u32(bus, device, function, ptr & 0xFC);
        out[count] = (cap & 0xFF) as u8;
        count += 1;
        ptr = ((cap >> 8) & 0xFF) as u8;
    }
    count
}

/// Human-readable name for a PCI capability ID.
pub fn capability_name(id: u8) -> &'static str {
    match id {
        0x01 => "PM",
        0x03 => "VPD",
        0x05 => "MSI",
        0x06 => "CompactPCI-HotSwap",
        0x07 => "PCI-X",
        0x09 => "Vendor",
        0x0B => "Subsystem-Vendor",
        0x0D => "PCI-Bridge",
        0x0E => "PCI-Advanced-Features",
        0x10 => "PCIe",
        0x11 => "MSI-X",
        0x12 => "SATA",
        _ => "Cap",
    }
}

/// Finds the first capability with `cap_id` in the linked list and returns its config offset.
pub fn find_capability(bus: u8, device: u8, function: u8, cap_id: u8) -> Option<u8> {
    if (status(bus, device, function) & 0x10) == 0 {
        return None;
    }
    let mut ptr = (read_config_u32(bus, device, function, 0x34) & 0xFF) as u8;
    let mut visited = [0u8; 32];
    let mut visited_len = 0usize;
    while ptr >= 0x40 && (ptr as usize) < 0x100 {
        if visited[..visited_len].contains(&ptr) {
            break;
        }
        if visited_len >= visited.len() {
            break;
        }
        visited[visited_len] = ptr;
        visited_len += 1;
        let cap = read_config_u32(bus, device, function, ptr & 0xFC);
        let id = (cap & 0xFF) as u8;
        if id == cap_id {
            return Some(ptr);
        }
        ptr = ((cap >> 8) & 0xFF) as u8;
    }
    None
}

fn read_cfg16(bus: u8, device: u8, function: u8, offset: u8) -> u16 {
    let dword = read_config_u32(bus, device, function, offset & 0xFC);
    if (offset & 2) == 0 {
        (dword & 0xFFFF) as u16
    } else {
        (dword >> 16) as u16
    }
}

fn write_cfg16(bus: u8, device: u8, function: u8, offset: u8, value: u16) {
    let dword = read_config_u32(bus, device, function, offset & 0xFC);
    let updated = if (offset & 2) == 0 {
        (dword & 0xFFFF_0000) | value as u32
    } else {
        (dword & 0xFFFF) | ((value as u32) << 16)
    };
    write_config_u32(bus, device, function, offset & 0xFC, updated);
}

/// Returns `(has_msi, has_msix, msi_addr64)` for a PCI function (v2.43.0).
pub fn msi_info(bus: u8, device: u8, function: u8) -> (bool, bool, bool) {
    let msi = find_capability(bus, device, function, 0x05);
    let msix = find_capability(bus, device, function, 0x11).is_some();
    let addr64 = match msi {
        Some(cap) => (read_cfg16(bus, device, function, cap + 2) & (1 << 7)) != 0,
        None => false,
    };
    (msi.is_some(), msix, addr64)
}

/// Enables MSI on `(bus, device, function)` with a single vector delivered to
/// `lapic_id`'s Local APIC (`0xFEE0_0000 | (lapic_id << 12)`, fixed delivery).
pub fn enable_msi(
    bus: u8,
    device: u8,
    function: u8,
    vector: u8,
    lapic_id: u8,
) -> bool {
    let Some(cap) = find_capability(bus, device, function, 0x05) else {
        return false;
    };
    let mut ctl = read_cfg16(bus, device, function, cap + 2);
    let addr64 = (ctl & (1 << 7)) != 0;
    let addr = 0xFEE0_0000u32 | ((lapic_id as u32) << 12);
    write_config_u32(bus, device, function, cap + 4, addr);
    let data_off = if addr64 {
        write_config_u32(bus, device, function, cap + 8, 0);
        cap + 12
    } else {
        cap + 8
    };
    write_cfg16(bus, device, function, data_off, vector as u16);
    // Multiple-message enable = 000 (one vector), then set the MSI enable bit.
    ctl &= !(0b111 << 4);
    ctl |= 1;
    write_cfg16(bus, device, function, cap + 2, ctl);
    true
}

/// Clears the MSI enable bit of `(bus, device, function)`.
pub fn disable_msi(bus: u8, device: u8, function: u8) -> bool {
    let Some(cap) = find_capability(bus, device, function, 0x05) else {
        return false;
    };
    let ctl = read_cfg16(bus, device, function, cap + 2);
    write_cfg16(bus, device, function, cap + 2, ctl & !1);
    true
}

/// Self-test: on QEMU (i440fx/q35) enumeration must find the Intel host bridge, the ISA
/// bridge, and the VGA device with at least one memory BAR decoded from configuration space.
pub fn self_test() -> bool {
    let mut count = 0usize;
    let mut has_intel = false;
    let mut has_host_bridge = false;
    let mut has_isa_bridge = false;
    let mut has_vga_mem_bar = false;
    let mut first_dev: Option<(u8, u8, u8)> = None;
    scan(|dev| {
        count += 1;
        if first_dev.is_none() {
            first_dev = Some((dev.bus, dev.device, dev.function));
        }
        if dev.vendor_id == 0x8086 {
            has_intel = true;
        }
        if dev.class == 0x06 && dev.subclass == 0x00 {
            has_host_bridge = true;
        }
        if dev.class == 0x06 && dev.subclass == 0x01 {
            has_isa_bridge = true;
        }
        if dev.class == 0x03 && dev.subclass == 0x00 {
            for_each_bar(dev.bus, dev.device, dev.function, |bar| {
                if !bar.is_io && bar.address != 0 {
                    has_vga_mem_bar = true;
                }
            });
        }
    });
    // Command-register round trip on the first device: enable IO/memory/bus-master bits,
    // verify they read back, then restore the original command/status dword.
    let cmd_roundtrip_ok = match first_dev {
        Some((bus, device, function)) => {
            let orig_dword = read_config_u32(bus, device, function, 0x04);
            let orig_cmd = (orig_dword & 0xFFFF) as u16;
            enable_io_space(bus, device, function);
            enable_memory_space(bus, device, function);
            enable_bus_master(bus, device, function);
            let new_cmd = command(bus, device, function);
            let bits_ok = (new_cmd & 0x0007) == 0x0007;
            write_config_u32(bus, device, function, 0x04, orig_dword);
            let restored_ok = command(bus, device, function) == orig_cmd;
            bits_ok && restored_ok
        }
        None => false,
    };
    // When ECAM is active, every bus-0 function's config dword must match legacy CF8/CFC reads.
    let ecam_consistent = if using_ecam() {
        let mut consistent = true;
        for device in 0..32u8 {
            for function in 0..8u8 {
                let ecam_val = read_config_u32(0, device, function, 0);
                let legacy_val = legacy_read_config_u32(0, device, function, 0);
                if ecam_val != legacy_val {
                    consistent = false;
                }
            }
        }
        consistent
    } else {
        true
    };

    count >= 2
        && has_intel
        && has_host_bridge
        && has_isa_bridge
        && has_vga_mem_bar
        && cmd_roundtrip_ok
        && ecam_consistent
}
