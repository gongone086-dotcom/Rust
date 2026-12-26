use core::fmt;
use lazy_static::lazy_static;
use spin::Mutex;
use uart_16550::SerialPort;
use x86_64::instructions::interrupts;
use x86_64::instructions::port::Port;

const RX_BUF_CAP: usize = 1024;

struct SerialRxBuffer {
    buf: [u8; RX_BUF_CAP],
    head: usize,
    tail: usize,
    count: usize,
}

impl SerialRxBuffer {
    const fn new() -> Self {
        Self {
            buf: [0; RX_BUF_CAP],
            head: 0,
            tail: 0,
            count: 0,
        }
    }

    fn push(&mut self, byte: u8) {
        if self.count < RX_BUF_CAP {
            self.buf[self.tail] = byte;
            self.tail = (self.tail + 1) % RX_BUF_CAP;
            self.count += 1;
        }
    }

    fn pop(&mut self) -> Option<u8> {
        if self.count == 0 {
            return None;
        }
        let b = self.buf[self.head];
        self.head = (self.head + 1) % RX_BUF_CAP;
        self.count -= 1;
        Some(b)
    }
}

static SERIAL_RX_BUF: Mutex<SerialRxBuffer> = Mutex::new(SerialRxBuffer::new());

lazy_static! {
    pub static ref SERIAL1: Mutex<SerialPort> = {
        let mut serial_port = unsafe { SerialPort::new(0x3F8) };
        serial_port.init();
        Mutex::new(serial_port)
    };
}

/// Enables 16550 COM1 Received-Data-Available interrupts (IRQ4) and drains stale FIFO bytes.
pub fn enable_rx_interrupt() {
    interrupts::without_interrupts(|| {
        // Ensure lazy_static SERIAL1 is initialized before touching IER/MCR.
        let _ = SERIAL1.lock();
        unsafe {
            let mut ier: Port<u8> = Port::new(0x3F8 + 1);
            let mut mcr: Port<u8> = Port::new(0x3F8 + 4);
            // Set DTR (0x01), RTS (0x02), and OUT2 (0x08, required to route IRQ4).
            let cur_mcr = mcr.read();
            mcr.write(cur_mcr | 0x0B);
            // Enable Received Data Available interrupt (ERBFI = bit 0).
            ier.write(0x01);
        }
    });
}

/// Drains all available bytes from COM1 RX FIFO into the ring buffer (called from IRQ4).
pub fn on_rx_irq() {
    unsafe {
        let mut lsr: Port<u8> = Port::new(0x3F8 + 5);
        let mut data: Port<u8> = Port::new(0x3F8);
        while (lsr.read() & 0x01) != 0 {
            let b = data.read();
            let normalized = if b == b'\r' { b'\n' } else { b };
            // IRQ4 runs with interrupts disabled; the reader only locks inside
            // `without_interrupts`, so blocking here cannot deadlock and never drops bytes.
            SERIAL_RX_BUF.lock().push(normalized);
        }
    }
}

/// Pops the next buffered byte received over COM1 (IRQ4).
pub fn pop_rx_byte() -> Option<u8> {
    interrupts::without_interrupts(|| SERIAL_RX_BUF.lock().pop())
}

/// Deadlock-safe formatted print to COM1.
#[doc(hidden)]
pub fn _print(args: fmt::Arguments) {
    use core::fmt::Write;
    interrupts::without_interrupts(|| {
        let _ = SERIAL1.lock().write_fmt(args);
    });
}

/// Non-blocking formatted print safe for panic/fault handlers (`try_lock`).
#[doc(hidden)]
pub fn _print_panic(args: fmt::Arguments) {
    use core::fmt::Write;
    if let Some(mut serial) = SERIAL1.try_lock() {
        let _ = serial.write_fmt(args);
    }
}

#[macro_export]
macro_rules! serial_print {
    ($($arg:tt)*) => {{
        $crate::serial::_print(format_args!($($arg)*))
    }};
}

#[macro_export]
macro_rules! serial_println {
    () => ($crate::serial_print!("\n"));
    ($fmt:expr) => ($crate::serial_print!(concat!($fmt, "\n")));
    ($fmt:expr, $($arg:tt)*) => ($crate::serial_print!(
        concat!($fmt, "\n"), $($arg)*));
}
