//! Decoding of PLT entries.
//!
//! PLT entries have no symbols of their own. Each entry jumps to the
//! address stored in a GOT slot, which a dynamic relocation fills with
//! the address of the symbol the entry resolves to. Decoding an entry's
//! instructions yields the GOT slot it loads its target from.
//!
//! On `x86_64`, the layout of PLT entries is defined by the processor
//! specific ABI, in its "Procedure Linkage Table" section and, for PLTs
//! with IBT support, its CET chapter. On `AArch64`, the ABI does not
//! define one and the layout is a convention shared by GNU ld and LLVM
//! lld.
//!
//! See:
//! - <https://gitlab.com/x86-psABIs/x86-64-ABI>
//! - <https://sourceware.org/git/?p=binutils-gdb.git;a=blob;f=bfd/elfnn-aarch64.c>
//! - <https://github.com/llvm/llvm-project/blob/main/lld/ELF/Arch/AArch64.cpp>

use crate::Addr;

use super::types::EM_AARCH64;
use super::types::EM_X86_64;


/// The suffix that, appended to the name of the symbol a PLT entry
/// resolves to, forms the name of the entry.
pub(crate) const PLT_SUFFIX: &str = "@plt";

/// Decode the PLT entry at `addr`, with `data` starting at the entry,
/// and return the address of the GOT slot it loads its target from.
pub(crate) fn decode_plt_entry(machine: u16, addr: Addr, data: &[u8]) -> Option<Addr> {
    match machine {
        EM_X86_64 => decode_plt_entry_x86_64(addr, data),
        EM_AARCH64 => decode_plt_entry_aarch64(addr, data),
        _ => None,
    }
}

/// Determine the size of the entries of a PLT section loaded at
/// `sec_addr`, with the entries following a header of `hdr_size` bytes.
///
/// `AArch64` PLT entries are 24 bytes in size if they contain BTI or
/// pointer authentication instructions, and 16 bytes otherwise. The
/// size is the one at which the second entry (or the first, if it is
/// the only one) decodes.
pub(crate) fn probe_plt_entry_size(
    machine: u16,
    sec_addr: Addr,
    data: &[u8],
    hdr_size: u64,
) -> Option<u64> {
    let sizes: &[u64] = match machine {
        EM_AARCH64 => &[16, 24],
        _ => &[16],
    };
    let decodes = |off: u64| {
        let data = data.get(usize::try_from(off).ok()?..)?;
        decode_plt_entry(machine, sec_addr.wrapping_add(off), data)
    };

    sizes.iter().copied().find(|size| {
        if data.len() as u64 == hdr_size + size {
            decodes(hdr_size).is_some()
        } else {
            decodes(hdr_size + size).is_some()
        }
    })
}

/// Decode `jmp *slot(%rip)`, optionally preceded by `endbr64` and `bnd`.
fn decode_plt_entry_x86_64(addr: Addr, data: &[u8]) -> Option<Addr> {
    const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
    const BND: u8 = 0xf2;

    let mut off = 0;
    if data.starts_with(&ENDBR64) {
        off += ENDBR64.len();
    }
    if data.get(off) == Some(&BND) {
        off += 1;
    }

    let &[0xff, 0x25, d0, d1, d2, d3] = data.get(off..off + 6)? else {
        return None
    };
    let disp = i32::from_le_bytes([d0, d1, d2, d3]);
    let next = addr.wrapping_add(off as Addr + 6);
    Some(next.wrapping_add_signed(disp.into()))
}

/// Decode `adrp xN, page; ldr xM, [xN, #off]`, optionally preceded by
/// `bti c`.
fn decode_plt_entry_aarch64(addr: Addr, data: &[u8]) -> Option<Addr> {
    const BTI_C: u32 = 0xd503245f;

    let insn = |off: usize| {
        data.get(off..off + 4)
            // SANITY: The slice is guaranteed to be four bytes long.
            .map(|bytes| u32::from_le_bytes(bytes.try_into().unwrap()))
    };

    let mut off = 0;
    if insn(off)? == BTI_C {
        off += 4;
    }

    let adrp = insn(off)?;
    let ldr = insn(off + 4)?;
    if adrp & 0x9f000000 != 0x90000000 {
        return None
    }
    // `ldr` (immediate, unsigned offset), 64 bit variant, using the
    // register set by `adrp` as base.
    if ldr & 0xffc00000 != 0xf9400000 || (ldr >> 5) & 0x1f != adrp & 0x1f {
        return None
    }

    let immlo = u64::from((adrp >> 29) & 0x3);
    let immhi = u64::from((adrp >> 5) & 0x7ffff);
    // Sign extend the 21 bit page offset.
    let pages = (((immhi << 2 | immlo) << 43) as i64) >> 43;
    let pc = addr.wrapping_add(off as Addr);
    let page = (pc & !0xfff).wrapping_add_signed(pages << 12);
    let imm = u64::from((ldr >> 10) & 0xfff) << 3;
    Some(page.wrapping_add(imm))
}


#[cfg(test)]
mod tests {
    use super::*;


    fn insns(insns: &[u32]) -> Vec<u8> {
        insns.iter().flat_map(|insn| insn.to_le_bytes()).collect()
    }

    /// Check that we can decode lazy binding PLT entries on `x86_64`.
    #[test]
    fn x86_64_lazy() {
        #[rustfmt::skip]
        let data = [
            // jmpq *0x2002(%rip)
            0xff, 0x25, 0x02, 0x20, 0x00, 0x00,
            // pushq $0x0
            0x68, 0x00, 0x00, 0x00, 0x00,
            // jmpq <header>
            0xe9, 0xe0, 0xff, 0xff, 0xff,
        ];
        assert_eq!(decode_plt_entry(EM_X86_64, 0x1010, &data), Some(0x3018));
    }

    /// Check that we can decode IBT enabled PLT entries (as in
    /// `.plt.sec`) on `x86_64`.
    #[test]
    fn x86_64_ibt() {
        #[rustfmt::skip]
        let data = [
            // endbr64
            0xf3, 0x0f, 0x1e, 0xfa,
            // bnd jmpq *0x2ff5(%rip)
            0xf2, 0xff, 0x25, 0xf5, 0x2f, 0x00, 0x00,
            // nopl 0x0(%rax,%rax,1)
            0x0f, 0x1f, 0x44, 0x00, 0x00,
        ];
        assert_eq!(decode_plt_entry(EM_X86_64, 0x1000, &data), Some(0x4000));
    }

    /// Make sure that code other than a PLT entry is not decoded on
    /// `x86_64`.
    #[test]
    fn x86_64_no_entry() {
        #[rustfmt::skip]
        let header = [
            // pushq 0x2002(%rip)
            0xff, 0x35, 0x02, 0x20, 0x00, 0x00,
            // jmpq *0x2004(%rip)
            0xff, 0x25, 0x04, 0x20, 0x00, 0x00,
        ];
        assert_eq!(decode_plt_entry(EM_X86_64, 0x1000, &header), None);

        #[rustfmt::skip]
        let lazy_ibt = [
            // endbr64
            0xf3, 0x0f, 0x1e, 0xfa,
            // pushq $0x0
            0x68, 0x00, 0x00, 0x00, 0x00,
            // bnd jmpq <header>
            0xf2, 0xe9, 0xe1, 0xff, 0xff, 0xff,
        ];
        assert_eq!(decode_plt_entry(EM_X86_64, 0x1010, &lazy_ibt), None);

        assert_eq!(
            decode_plt_entry(EM_X86_64, 0x1000, &[0xff, 0x25, 0x00]),
            None
        );
    }

    /// Check that we can decode PLT entries on `AArch64`.
    #[test]
    fn aarch64() {
        #[rustfmt::skip]
        let data = insns(&[
            // adrp x16, 0x12000
            0xd0000010,
            // ldr x17, [x16, #0x8]
            0xf9400611,
            // add x16, x16, #0x8
            0x91002210,
            // br x17
            0xd61f0220,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0x10030, &data), Some(0x12008));
    }

    /// Check that we can decode BTI enabled PLT entries on `AArch64`.
    #[test]
    fn aarch64_bti() {
        #[rustfmt::skip]
        let data = insns(&[
            // bti c
            0xd503245f,
            // adrp x16, 0x10000
            0x90000010,
            // ldr x17, [x16, #0x10]
            0xf9400a11,
            // add x16, x16, #0x10
            0x91004210,
            // br x17
            0xd61f0220,
            // nop
            0xd503201f,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0x10000, &data), Some(0x10010));
    }

    /// Make sure that a negative page offset is sign extended.
    #[test]
    fn aarch64_negative_page() {
        #[rustfmt::skip]
        let data = insns(&[
            // adrp x16, <pc page - 0x1000>
            0xf0fffff0,
            // ldr x17, [x16, #0x8]
            0xf9400611,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0x10000, &data), Some(0xf008));
    }

    /// Make sure that code other than a PLT entry is not decoded on
    /// `AArch64`.
    #[test]
    fn aarch64_no_entry() {
        #[rustfmt::skip]
        let header = insns(&[
            // stp x16, x30, [sp, #-16]!
            0xa9bf7bf0,
            // adrp x16, 0x11000
            0xb0000010,
            // ldr x17, [x16, #0xff8]
            0xf947fe11,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0x10000, &header), None);

        // The `ldr` has to use the register set by `adrp`, as is the
        // case here...
        #[rustfmt::skip]
        let data = insns(&[
            // adrp x2, 0x23e000
            0x90000cc2,
            // ldr x2, [x2, #0xbd0]
            0xf945e842,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0xa6f5c, &data), Some(0x23ebd0));

        // ... but not here.
        #[rustfmt::skip]
        let data = insns(&[
            // adrp x3, 0x23f000
            0xb0000cc3,
            // ldr x2, [x2, #0xbd0]
            0xf945e842,
        ]);
        assert_eq!(decode_plt_entry(EM_AARCH64, 0xa6f60, &data), None);

        assert_eq!(decode_plt_entry(EM_AARCH64, 0x10000, &data[..6]), None);
    }

    /// Check that nothing is decoded for unsupported architectures.
    #[test]
    fn unsupported_machine() {
        let data = [0xff, 0x25, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(decode_plt_entry(3, 0x1000, &data), None);
    }

    /// Check that we can determine the size of `AArch64` PLT entries.
    #[test]
    fn aarch64_entry_size() {
        let nop = 0xd503201f;
        let bti_c = 0xd503245f;
        let br = 0xd61f0220;
        let header = [nop; 8];

        // adrp x16, <page>; ldr x17, [x16, #0x8]; add x16, x16, #0x8
        let entry = [0x90000010, 0xf9400611, 0x91002210];

        let mut data = header.to_vec();
        for _ in 0..2 {
            let () = data.extend(entry);
            let () = data.push(br);
        }
        let data = insns(&data);
        assert_eq!(
            probe_plt_entry_size(EM_AARCH64, 0x10000, &data, 32),
            Some(16)
        );
        assert_eq!(
            probe_plt_entry_size(EM_AARCH64, 0x10000, &data[..48], 32),
            Some(16)
        );

        let mut data = header.to_vec();
        for _ in 0..2 {
            let () = data.push(bti_c);
            let () = data.extend(entry);
            let () = data.extend([br, nop]);
        }
        let data = insns(&data);
        assert_eq!(
            probe_plt_entry_size(EM_AARCH64, 0x10000, &data, 32),
            Some(24)
        );
        assert_eq!(
            probe_plt_entry_size(EM_AARCH64, 0x10000, &data[..56], 32),
            Some(24)
        );

        let data = insns(&[nop; 20]);
        assert_eq!(probe_plt_entry_size(EM_AARCH64, 0x10000, &data, 32), None);
    }
}
