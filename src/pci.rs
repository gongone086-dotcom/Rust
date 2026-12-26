use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

const CONFIG_ADDRESS: u16 = 0xCF8;
const CONFIG_DATA: u16 = 0xCFC;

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
pub fn read_config_u32(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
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

/// Self-test: on QEMU (i440fx/q35) enumeration must find the Intel host bridge and the ISA
/// bridge, proving configuration-space reads return consistent IDs.
pub fn self_test() -> bool {
    let mut count = 0usize;
    let mut has_intel = false;
    let mut has_host_bridge = false;
    let mut has_isa_bridge = false;
    scan(|dev| {
        count += 1;
        if dev.vendor_id == 0x8086 {
            has_intel = true;
        }
        if dev.class == 0x06 && dev.subclass == 0x00 {
            has_host_bridge = true;
        }
        if dev.class == 0x06 && dev.subclass == 0x01 {
            has_isa_bridge = true;
        }
    });
    count >= 2 && has_intel && has_host_bridge && has_isa_bridge
}
