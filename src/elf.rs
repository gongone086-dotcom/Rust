use crate::memory::{self, UserAddressSpace, PAGE_SIZE};
use x86_64::structures::paging::PageTableFlags;

const ELF_MAGIC: [u8; 4] = [0x7F, b'E', b'L', b'F'];
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELF_VERSION: u8 = 1;
const EHDR_SIZE: usize = 64;
const PHDR_SIZE: usize = 56;
const ET_EXEC: u16 = 2;
const EM_X86_64: u16 = 62;
const PT_LOAD: u32 = 1;
/// Maximum program headers accepted (and maximum `PT_LOAD` segments tracked).
const MAX_PHDRS: usize = 64;
/// Maximum total user pages a single ELF image may map (4 MiB).
const MAX_ELF_PAGES: u64 = 1024;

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

#[derive(Clone, Copy)]
struct LoadSegment {
    vaddr: u64,
    memsz: u64,
    filesz: u64,
    offset: u64,
    flags: u32,
}

impl LoadSegment {
    fn end(&self) -> u64 {
        // Overflow was validated in `collect_segments`.
        self.vaddr + self.memsz
    }

    fn first_page(&self) -> u64 {
        self.vaddr & !(PAGE_SIZE - 1)
    }

    fn last_page(&self) -> u64 {
        (self.end() - 1) & !(PAGE_SIZE - 1)
    }

    fn shares_page_with(&self, other: &LoadSegment) -> bool {
        self.first_page() <= other.last_page() && other.first_page() <= self.last_page()
    }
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

/// Validates the ELF64 header (ident, version, sizes, phdr table bounds, entry bounds).
fn parse_header(data: &[u8]) -> Result<Elf64Ehdr, &'static str> {
    if data.len() < EHDR_SIZE {
        return Err("ELF truncated header");
    }
    let ehdr: Elf64Ehdr = read_struct(data, 0)?;

    if ehdr.e_ident[0..4] != ELF_MAGIC {
        return Err("invalid ELF magic");
    }
    if ehdr.e_ident[4] != ELFCLASS64 || ehdr.e_ident[5] != ELFDATA2LSB {
        return Err("unsupported ELF class/endianness (require ELF64 LE)");
    }
    if ehdr.e_ident[6] != ELF_VERSION || ehdr.e_version != 1 {
        return Err("unsupported ELF version");
    }
    if ehdr.e_type != ET_EXEC || ehdr.e_machine != EM_X86_64 {
        return Err("unsupported ELF type/machine (require ET_EXEC x86_64)");
    }
    if ehdr.e_ehsize as usize != EHDR_SIZE {
        return Err("invalid ELF header size");
    }
    if ehdr.e_phentsize as usize != PHDR_SIZE || ehdr.e_phnum == 0 || ehdr.e_phnum as usize > MAX_PHDRS
    {
        return Err("invalid ELF program header table");
    }
    let ph_off = usize::try_from(ehdr.e_phoff).map_err(|_| "ELF phdr offset overflow")?;
    let ph_bytes = (ehdr.e_phnum as usize)
        .checked_mul(PHDR_SIZE)
        .ok_or("ELF phdr table overflow")?;
    let ph_end = ph_off
        .checked_add(ph_bytes)
        .ok_or("ELF phdr table overflow")?;
    if ph_end > data.len() {
        return Err("ELF program header table out of bounds");
    }
    if ehdr.e_entry < memory::USER_SPACE_START || ehdr.e_entry >= memory::USER_SPACE_END {
        return Err("ELF entry point outside user space");
    }
    Ok(ehdr)
}

/// Pass 1: validates every `PT_LOAD` segment (bounds, W^X, p_align congruence, page budget),
/// verifies the entry point lies inside a file-backed executable segment, and rejects
/// page-sharing segment pairs whose merged permissions would be both writable and executable.
fn collect_segments(
    data: &[u8],
    ehdr: &Elf64Ehdr,
) -> Result<([LoadSegment; MAX_PHDRS], usize), &'static str> {
    let empty = LoadSegment {
        vaddr: 0,
        memsz: 0,
        filesz: 0,
        offset: 0,
        flags: 0,
    };
    let mut segments = [empty; MAX_PHDRS];
    let mut count = 0usize;
    let mut total_pages = 0u64;

    for i in 0..ehdr.e_phnum as usize {
        let ph_off = (ehdr.e_phoff as usize)
            .checked_add(i.checked_mul(PHDR_SIZE).ok_or("ELF phdr offset overflow")?)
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
        // p_align must be 0/1 (no constraint) or a power of two; p_vaddr and p_offset must
        // be congruent modulo p_align.
        if ph.p_align > 1 {
            if !ph.p_align.is_power_of_two() {
                return Err("ELF invalid p_align (must be a power of two)");
            }
            if (ph.p_vaddr % ph.p_align) != (ph.p_offset % ph.p_align) {
                return Err("ELF p_vaddr and p_offset are not congruent modulo p_align");
            }
        }

        let seg_end = ph
            .p_vaddr
            .checked_add(ph.p_memsz)
            .ok_or("ELF segment VA overflow")?;
        if ph.p_vaddr < memory::USER_SPACE_START || seg_end > memory::USER_SPACE_END {
            return Err("ELF segment outside user address space");
        }
        let file_end = ph
            .p_offset
            .checked_add(ph.p_filesz)
            .ok_or("ELF file offset overflow")?;
        if file_end > data.len() as u64 {
            return Err("ELF segment file data out of bounds");
        }
        let seg_pages = ph
            .p_memsz
            .checked_add(PAGE_SIZE - 1)
            .ok_or("ELF segment size overflow")?
            / PAGE_SIZE;
        total_pages = total_pages
            .checked_add(seg_pages)
            .ok_or("ELF total size overflow")?;
        if total_pages > MAX_ELF_PAGES {
            return Err("ELF image exceeds maximum mapped pages");
        }
        if count >= MAX_PHDRS {
            return Err("ELF too many PT_LOAD segments");
        }
        segments[count] = LoadSegment {
            vaddr: ph.p_vaddr,
            memsz: ph.p_memsz,
            filesz: ph.p_filesz,
            offset: ph.p_offset,
            flags: ph.p_flags,
        };
        count += 1;
    }

    if count == 0 {
        return Err("ELF contains no PT_LOAD segments");
    }

    // Entry point must lie inside the file-backed part of an executable PT_LOAD segment.
    let entry = ehdr.e_entry;
    let entry_in_exec = segments[..count].iter().any(|seg| {
        (seg.flags & PF_X) != 0
            && entry >= seg.vaddr
            && entry < seg.vaddr.saturating_add(seg.filesz)
    });
    if !entry_in_exec {
        return Err("ELF entry point not inside an executable PT_LOAD segment");
    }

    // Overlapping segments that share a page merge their permissions; reject W+X merges.
    for i in 0..count {
        for j in (i + 1)..count {
            if segments[i].shares_page_with(&segments[j]) {
                let union = segments[i].flags | segments[j].flags;
                if (union & PF_W) != 0 && (union & PF_X) != 0 {
                    return Err(
                        "ELF W^X violation: overlapping PT_LOAD segments share a page with W+X permissions",
                    );
                }
            }
        }
    }

    Ok((segments, count))
}

/// Parses and loads a static x86_64 ELF64 binary into `space` with strict `W^X` enforcement
/// on every `PT_LOAD` segment, validating headers, entry point, alignment, and shared pages.
pub fn load_elf64(data: &[u8], space: &mut UserAddressSpace) -> Result<LoadedElf, &'static str> {
    let ehdr = parse_header(data)?;
    let (segments, count) = collect_segments(data, &ehdr)?;

    for seg in segments[..count].iter() {
        let file_slice = &data[seg.offset as usize..(seg.offset + seg.filesz) as usize];
        let seg_file_va_end = seg.vaddr + seg.filesz;
        let last_page = seg.last_page();

        let mut page_va = seg.first_page();
        while page_va <= last_page {
            let page_end = page_va + PAGE_SIZE;

            // Effective permissions for this page = union of all segments sharing it.
            let mut union_flags = 0u32;
            for other in segments[..count].iter() {
                if page_va >= other.first_page() && page_va <= other.last_page() {
                    union_flags |= other.flags;
                }
            }
            let mut flags = PageTableFlags::PRESENT | PageTableFlags::USER_ACCESSIBLE;
            if (union_flags & PF_W) != 0 {
                flags |= PageTableFlags::WRITABLE;
            }
            if (union_flags & PF_X) == 0 {
                flags |= PageTableFlags::NO_EXECUTE;
            }

            let init_slice_and_off = if seg.filesz > 0
                && page_va < seg_file_va_end
                && page_end > seg.vaddr
            {
                let copy_start_va = page_va.max(seg.vaddr);
                let copy_end_va = page_end.min(seg_file_va_end);
                let file_start = (copy_start_va - seg.vaddr) as usize;
                let file_len = (copy_end_va - copy_start_va) as usize;
                let page_off = (copy_start_va - page_va) as usize;
                Some((&file_slice[file_start..file_start + file_len], page_off))
            } else {
                None
            };

            match init_slice_and_off {
                Some((slice, off)) => {
                    memory::map_elf_page_in_space(space, page_va, flags, Some(slice), off)?;
                }
                None => {
                    // BSS zero-filled page
                    memory::map_elf_page_in_space(space, page_va, flags, None, 0)?;
                }
            }

            match page_va.checked_add(PAGE_SIZE) {
                Some(next) => page_va = next,
                None => break,
            }
        }
    }

    Ok(LoadedElf {
        entry_point: ehdr.e_entry,
        segments_loaded: count,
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

/// Builds a synthetic ELF64 image in `buf` with `PT_LOAD` segments described as
/// `(flags, vaddr, filesz, memsz, p_align)`; payload offsets are assigned sequentially after
/// the program header table and filled with `0x90`. Returns the total image length.
fn build_test_elf(
    buf: &mut [u8; 512],
    entry: u64,
    segs: &[(u32, u64, u64, u64, u64)],
) -> usize {
    for b in buf.iter_mut() {
        *b = 0;
    }
    let n = segs.len();
    let data_offset = EHDR_SIZE + PHDR_SIZE * n;

    buf[0..4].copy_from_slice(&ELF_MAGIC);
    buf[4] = ELFCLASS64;
    buf[5] = ELFDATA2LSB;
    buf[6] = ELF_VERSION;
    buf[16..18].copy_from_slice(&ET_EXEC.to_le_bytes());
    buf[18..20].copy_from_slice(&EM_X86_64.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[24..32].copy_from_slice(&entry.to_le_bytes());
    buf[32..40].copy_from_slice(&(EHDR_SIZE as u64).to_le_bytes());
    buf[52..54].copy_from_slice(&(EHDR_SIZE as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&(n as u16).to_le_bytes());

    let mut cursor = data_offset;
    for (i, &(flags, vaddr, filesz, memsz, align)) in segs.iter().enumerate() {
        let ph = EHDR_SIZE + i * PHDR_SIZE;
        let off = if filesz > 0 { cursor as u64 } else { 0 };
        buf[ph..ph + 4].copy_from_slice(&PT_LOAD.to_le_bytes());
        buf[ph + 4..ph + 8].copy_from_slice(&flags.to_le_bytes());
        buf[ph + 8..ph + 16].copy_from_slice(&off.to_le_bytes());
        buf[ph + 16..ph + 24].copy_from_slice(&vaddr.to_le_bytes());
        buf[ph + 24..ph + 32].copy_from_slice(&vaddr.to_le_bytes());
        buf[ph + 32..ph + 40].copy_from_slice(&filesz.to_le_bytes());
        buf[ph + 40..ph + 48].copy_from_slice(&memsz.to_le_bytes());
        buf[ph + 48..ph + 56].copy_from_slice(&align.to_le_bytes());
        cursor += filesz as usize;
    }
    let fill_end = cursor.min(buf.len());
    for b in buf[data_offset..fill_end].iter_mut() {
        *b = 0x90;
    }
    cursor
}

/// Loads `data` into a throwaway address space; returns `Ok(true)` if the first user page
/// ended up mapped, `Err` if the loader rejected the image.
fn try_load_temp(data: &[u8]) -> Result<bool, &'static str> {
    let mut space = memory::create_user_address_space()?;
    let result = load_elf64(data, &mut space);
    let first_page_mapped = space
        .translate_in_space(x86_64::VirtAddr::new(memory::USER_SPACE_START))
        .is_some();
    unsafe {
        let _ = memory::destroy_user_address_space(space);
    }
    result.map(|_| first_page_mapped)
}

/// Hardening self-test covering header validation, entry-point containment, `p_align`
/// congruence, and page-sharing segment permission merges.
pub fn self_test_hardening() -> bool {
    const RX: u32 = PF_R | PF_X;
    const RO: u32 = PF_R;
    const RW: u32 = PF_R | PF_W;
    const BASE: u64 = memory::USER_SPACE_START;
    let mut buf = [0u8; 512];

    // 1. Existing single-segment RWX rejection.
    let ok = self_test_wx_rejection();

    // 2. Valid image (entry inside RX segment) must load and map.
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RX, BASE, 0x80, 0x100, 1)]);
    let valid_ok = matches!(try_load_temp(&buf[..len]), Ok(true));

    // 3. Entry outside every segment must be rejected.
    let len = build_test_elf(&mut buf, BASE + 0x2000, &[(RX, BASE, 0x80, 0x100, 1)]);
    let entry_outside_rejected = try_load_temp(&buf[..len]).is_err();

    // 4. Entry in a non-executable segment (or only in the BSS tail) must be rejected.
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RO, BASE, 0x80, 0x100, 1)]);
    let entry_nonexec_rejected = try_load_temp(&buf[..len]).is_err();
    let len = build_test_elf(&mut buf, BASE + 0x90, &[(RX, BASE, 0x80, 0x100, 1)]);
    let entry_bss_rejected = try_load_temp(&buf[..len]).is_err();

    // 5. Overlapping segments sharing a page with W+X union must be rejected.
    let len = build_test_elf(
        &mut buf,
        BASE + 0x40,
        &[(RX, BASE, 0x80, 0x80, 1), (RW, BASE + 0x200, 0x80, 0x80, 1)],
    );
    let overlap_wx_rejected = try_load_temp(&buf[..len]).is_err();

    // 6. Overlapping RX + RO segments sharing a page (union = RX, no W) must be accepted.
    let len = build_test_elf(
        &mut buf,
        BASE + 0x40,
        &[(RX, BASE, 0x80, 0x80, 1), (RO, BASE + 0x200, 0x80, 0x80, 1)],
    );
    let overlap_compatible_ok = matches!(try_load_temp(&buf[..len]), Ok(true));

    // 7. p_align that is not a power of two must be rejected.
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RX, BASE, 0x80, 0x100, 3)]);
    let bad_align_rejected = try_load_temp(&buf[..len]).is_err();

    // 8. p_align > 1 with vaddr/offset not congruent modulo p_align must be rejected.
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RX, BASE, 0x80, 0x100, 0x1000)]);
    let misaligned_rejected = try_load_temp(&buf[..len]).is_err();

    // 9. p_align = 0x1000 with congruent vaddr/offset (both == 120 mod 4096) must be accepted.
    let aligned_va = BASE + (EHDR_SIZE as u64 + PHDR_SIZE as u64); // 120
    let len = build_test_elf(&mut buf, aligned_va, &[(RX, aligned_va, 0x40, 0x40, 0x1000)]);
    let aligned_ok = matches!(try_load_temp(&buf[..len]), Ok(true));

    // 10. Truncated header and filesz > memsz must be rejected.
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RX, BASE, 0x80, 0x80, 1)]);
    let truncated_rejected = try_load_temp(&buf[..len.min(32)]).is_err();
    let len = build_test_elf(&mut buf, BASE + 0x40, &[(RX, BASE, 0x80, 0x40, 1)]);
    let filesz_gt_memsz_rejected = try_load_temp(&buf[..len]).is_err();

    // 11. Segment outside the private user address space must be rejected.
    let len = build_test_elf(
        &mut buf,
        memory::USER_SPACE_END + 0x10,
        &[(RX, memory::USER_SPACE_END + 0x10, 0x20, 0x20, 1)],
    );
    let outside_space_rejected = try_load_temp(&buf[..len]).is_err();

    ok && valid_ok
        && entry_outside_rejected
        && entry_nonexec_rejected
        && entry_bss_rejected
        && overlap_wx_rejected
        && overlap_compatible_ok
        && bad_align_rejected
        && misaligned_rejected
        && aligned_ok
        && truncated_rejected
        && filesz_gt_memsz_rejected
        && outside_space_rejected
}
