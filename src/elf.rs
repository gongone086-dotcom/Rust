use crate::memory::{self, UserAddressSpace, PAGE_SIZE};
use x86_64::structures::paging::PageTableFlags;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;

const PF_X: u32 = 1;
const PF_W: u32 = 2;
const PF_R: u32 = 4;

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Ehdr {
    e_ident: [u8; 16],
    e_type: u16,
    e_machine: u16,
    e_version: u32,
    e_entry: u64,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_ehsize: u16,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
    e_shstrndx: u16,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Elf64Phdr {
    p_type: u32,
    p_flags: u32,
    p_offset: u64,
    p_vaddr: u64,
    p_paddr: u64,
    p_filesz: u64,
    p_memsz: u64,
    p_align: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct LoadedElf {
    pub entry_point: u64,
    #[allow(dead_code)]
    pub segments_loaded: usize,
}

fn read_struct<T: Copy>(data: &[u8], offset: usize) -> Result<T, &'static str> {
    let size = core::mem::size_of::<T>();
    let end = offset.checked_add(size).ok_or("ELF offset overflow")?;
    if end > data.len() {
        return Err("ELF truncated");
    }
    let ptr = data[offset..end].as_ptr() as *const T;
    Ok(unsafe { core::ptr::read_unaligned(ptr) })
}

/// Parses and loads a static x86_64 ELF64 binary into `space` with strict `W^X` enforcement
/// on every `PT_LOAD` segment.
pub fn load_elf64(data: &[u8], space: &mut UserAddressSpace) -> Result<LoadedElf, &'static str> {
    let ehdr: Elf64Ehdr = read_struct(data, 0)?;

    if ehdr.e_ident[0..4] != ELF_MAGIC {
        return Err("invalid ELF magic");
    }
    if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
        return Err("unsupported ELF class/endianness (require ELF64 LE)");
    }
    if ehdr.e_type != ET_EXEC || ehdr.e_machine != EM_X86_64 {
        return Err("unsupported ELF type/machine (require ET_EXEC x86_64)");
    }
    if ehdr.e_phentsize as usize != core::mem::size_of::<Elf64Phdr>() || ehdr.e_phnum == 0 {
        return Err("invalid ELF program header table");
    }
    if ehdr.e_entry < memory::USER_SPACE_START || ehdr.e_entry >= memory::USER_SPACE_END {
        return Err("ELF entry point outside user space");
    }

    let mut segments_loaded = 0usize;
    for i in 0..ehdr.e_phnum {
        let ph_off = (ehdr.e_phoff as usize)
            .checked_add((i as usize) * (ehdr.e_phentsize as usize))
            .ok_or("ELF phdr offset overflow")?;
        let ph: Elf64Phdr = read_struct(data, ph_off)?;
        if ph.p_type != PT_LOAD {
            continue;
        }
        if ph.p_memsz == 0 {
            continue;
        }
        if ph.p_filesz > ph.p_memsz {
            return Err("ELF segment filesz > memsz");
        }
        // Strict W^X: reject any segment requesting both write and execute.
        if (ph.p_flags & PF_W) != 0 && (ph.p_flags & PF_X) != 0 {
            return Err("ELF W^X violation: PT_LOAD is both writable and executable");
        }
        if (ph.p_flags & PF_R) == 0 && (ph.p_flags & PF_X) == 0 && (ph.p_flags & PF_W) == 0 {
            return Err("ELF segment has no permissions");
        }

        let seg_end = ph
            .p_vaddr
            .checked_add(ph.p_memsz)
            .ok_or("ELF segment VA overflow")?;
        if ph.p_vaddr < memory::USER_SPACE_START || seg_end > memory::USER_SPACE_END {
            return Err("ELF segment outside user address space");
        }
        let file_end = (ph.p_offset as usize)
            .checked_add(ph.p_filesz as usize)
            .ok_or("ELF file offset overflow")?;
        if file_end > data.len() {
            return Err("ELF segment file data out of bounds");
        }

        let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
        if (ph.p_flags & PF_W) != 0 {
            flags |= PageTableFlags::WRITABLE;
        }
        if (ph.p_flags & PF_X) == 0 {
            flags |= PageTableFlags::NO_EXECUTE;
        }

        let first_page = ph.p_vaddr & !0xFFF;
        let last_page = (seg_end - 1) & !0xFFF;
        let file_slice = &data[ph.p_offset as usize..file_end];

        let mut page_va = first_page;
        while page_va <= last_page {
            let page_end = page_va + PAGE_SIZE;
            let seg_file_va_end = ph.p_vaddr + ph.p_filesz;

            let init_slice_and_off = if ph.p_filesz > 0
                && page_va < seg_file_va_end
                && page_end > ph.p_vaddr
            {
                let copy_start_va = page_va.max(ph.p_vaddr);
                let copy_end_va = page_end.min(seg_file_va_end);
                let file_start = (copy_start_va - ph.p_vaddr) as usize;
                let file_len = (copy_end_va - copy_start_va) as usize;
                let page_off = (copy_start_va - page_va) as usize;
                Some((&file_slice[file_start..file_start + file_len], page_off))
            } else {
                None
            };

            match init_slice_and_off {
                Some((slice, off)) => {
                    memory::map_user_page_in_space(space, page_va, flags, Some(slice), off)?;
                }
                None => {
                    // BSS zero-filled page
                    memory::map_user_page_in_space(space, page_va, flags, None, 0)?;
                }
            }

            match page_va.checked_add(PAGE_SIZE) {
                Some(next) => page_va = next,
                None => break,
            }
        }
        segments_loaded += 1;
    }

    if segments_loaded == 0 {
        return Err("ELF contains no PT_LOAD segments");
    }

    Ok(LoadedElf {
        entry_point: ehdr.e_entry,
        segments_loaded,
    })
}

/// Validates that an ELF64 loader correctly rejects a `PT_LOAD` segment violating `W^X`.
pub fn self_test_wx_rejection() -> bool {
    // Minimal 120-byte ELF64 with a single RWX PT_LOAD segment (PF_R | PF_W | PF_X = 7).
    let mut bad = [0u8; 64 + 56];
    bad[0..4].copy_from_slice(&ELF_MAGIC);
    bad[4] = ELFCLASS64;
    bad[5] = ELFDATA2LSB;
    bad[6] = 1;
    bad[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    bad[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    bad[20..24].copy_from_slice(&1u32.to_le_bytes());
    bad[24..32].copy_from_slice(&memory::USER_SPACE_START.to_le_bytes());
    bad[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    bad[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    bad[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    bad[56..58].copy_from_slice(&1u16.to_le_bytes()); // e_phnum

    // Program header: PT_LOAD, RWX (7)
    let ph = &mut bad[64..120];
    ph[0..4].copy_from_slice(&PT_LOAD.to_le_bytes());
    ph[4..8].copy_from_slice(&(PF_R | PF_W | PF_X).to_le_bytes());
    ph[8..16].copy_from_slice(&0u64.to_le_bytes());
    ph[16..24].copy_from_slice(&memory::USER_SPACE_START.to_le_bytes());
    ph[32..40].copy_from_slice(&16u64.to_le_bytes()); // filesz
    ph[40..48].copy_from_slice(&16u64.to_le_bytes()); // memsz

    let Ok(mut space) = memory::create_user_address_space() else {
        return false;
    };
    let rejected = load_elf64(&bad, &mut space).is_err();
    unsafe {
        let _ = memory::destroy_user_address_space(space);
    }
    rejected
}
