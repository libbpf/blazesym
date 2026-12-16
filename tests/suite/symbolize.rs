use std::borrow::Cow;
use std::cell::Cell;
use std::env;
use std::env::current_exe;
#[cfg(linux)]
use std::ffi::c_void;
use std::ffi::CStr;
use std::ffi::CString;
use std::ffi::OsStr;
use std::fs;
use std::fs::copy;
use std::fs::create_dir_all;
use std::fs::metadata;
use std::fs::read as read_file;
use std::fs::remove_file;
use std::fs::set_permissions;
use std::fs::File;
use std::io;
use std::io::Read as _;
use std::io::Write as _;
#[cfg(linux)]
use std::mem;
#[cfg(linux)]
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::path::PathBuf;
use std::process;
use std::ptr;
use std::rc::Rc;
#[cfg(linux)]
use std::thread;
use std::time::SystemTime;
use std::time::UNIX_EPOCH;

use blazesym::helper::ElfResolver;
use blazesym::inspect;
use blazesym::normalize;
use blazesym::symbolize::cache;
use blazesym::symbolize::evict;
use blazesym::symbolize::source::Breakpad;
use blazesym::symbolize::source::Elf;
use blazesym::symbolize::source::GsymData;
use blazesym::symbolize::source::GsymFile;
use blazesym::symbolize::source::Kernel;
use blazesym::symbolize::source::Process;
use blazesym::symbolize::source::Source;
use blazesym::symbolize::ApkDispatch;
use blazesym::symbolize::ApkMemberInfo;
use blazesym::symbolize::FindSymOpts;
use blazesym::symbolize::Input;
use blazesym::symbolize::ProcessDispatch;
use blazesym::symbolize::ProcessMemberInfo;
use blazesym::symbolize::ProcessMemberType;
use blazesym::symbolize::Reason;
use blazesym::symbolize::Resolve;
use blazesym::symbolize::ResolvedSym;
use blazesym::symbolize::Symbolize;
use blazesym::symbolize::Symbolized;
use blazesym::symbolize::Symbolizer;
use blazesym::symbolize::TranslateFileOffset;
use blazesym::symbolize::Unknown;
use blazesym::Addr;
use blazesym::Error;
use blazesym::ErrorKind;
use blazesym::MaybeDefault;
use blazesym::Mmap;
use blazesym::Pid;
use blazesym::Result;
use blazesym::SymType;
#[cfg(linux)]
use blazesym::__private::find_gettimeofday_in_process;
use blazesym::__private::find_the_answer_fn_in_zip;
use blazesym::helper::read_elf_build_id;

#[cfg(linux)]
use blazesym_dev::with_bpf_symbolization_target_addrs;

use scopeguard::defer;

use tempfile::tempdir;
use tempfile::NamedTempFile;

use test_fork::fork;
use test_log::test;
use test_tag::tag;

use crate::suite::common::as_user;
use crate::suite::common::non_root_uid;
use crate::suite::common::run_unprivileged_process_test;
#[cfg(linux)]
use crate::suite::common::RemoteProcess;


// Permuted congruential generator implementation, based on
// https://en.wikipedia.org/w/index.php?title=Permuted_congruential_generator&oldid=1167029503#Example_code
#[derive(Debug)]
pub(crate) struct Rng {
    state: Cell<u64>,
}

impl Rng {
    const MULTIPLIER: u64 = 6364136223846793005;
    const INCREMENT: u64 = 1442695040888963407;


    fn with_seed(seed: u64) -> Self {
        let state = seed.wrapping_add(Self::INCREMENT);

        Self {
            state: Cell::new(state),
        }
    }

    /// Generate a new pseudo random `u32` value.
    fn rand_u32(&self) -> u32 {
        fn rotr32(x: u32, r: usize) -> u32 {
            (x >> r) | (x << (!r & 31))
        }

        let mut x = self.state.get();
        let count = (x >> 59) as usize;

        let () = self.state.set(
            x.wrapping_mul(Self::MULTIPLIER)
                .wrapping_add(Self::INCREMENT),
        );

        x ^= x >> 18;
        rotr32((x >> 27) as u32, count)
    }
}


/// Check that we fail as expected when attempting to cache data for
/// a non-existent ELF file.
#[cfg(linux)]
#[test]
fn cache_non_existent_elf() {
    let symbolizer = Symbolizer::default();
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("does-not-exist");

    let err = symbolizer
        .cache(&cache::Cache::from(cache::Elf::new(&path)))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// Make sure that we fail as expected when attempting to cache data for
/// a non-existent process.
#[cfg(linux)]
#[test]
fn cache_non_existent_process() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");
    let pid = RemoteProcess::default().exec(&test_block, |pid, _addr| pid);

    assert!(!Path::new("/proc/{pid}/maps").try_exists().unwrap());

    let symbolizer = Symbolizer::default();
    let mut process = cache::Process::new(pid);
    process.cache_vmas = false;
    process.cache_perf_map = false;

    // Nothing to cache so this should succeed.
    let () = symbolizer
        .cache(&cache::Cache::from(process.clone()))
        .unwrap();

    process.cache_vmas = true;
    let err = symbolizer
        .cache(&cache::Cache::from(process.clone()))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    process.cache_vmas = false;
    process.cache_perf_map = true;
    let err = symbolizer
        .cache(&cache::Cache::from(process.clone()))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// Make sure that a failure to cache a process' perf map does not leave
/// behind VMAs cached as part of the same request.
#[cfg(linux)]
#[test]
fn cache_process_malformed_perf_map() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    let symbolizer = Symbolizer::new();

    let (pid, addr) = RemoteProcess::default().exec(&test_block, |pid, addr| {
        // Emulate a perf map caught in the middle of being written, with
        // its only line cut short after the start address.
        let path = format!("/tmp/perf-{pid}.map");
        let () = fs::write(&path, "7fbf1fc21764").unwrap();
        defer!({
            let _result = remove_file(&path);
        });

        let err = symbolizer
            .cache(&cache::Cache::from(cache::Process::new(pid)))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidData);
        (pid, addr)
    });

    let mut process = Process::new(pid);
    process.map_files = false;

    // With caching having failed as a whole, no VMAs were cached either
    // and so symbolization can no longer succeed.
    let src = Source::Process(process);
    let err = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}


/// Make sure that we fail symbolization when providing a non-existent source.
#[tag(other_os)]
#[test]
fn symbolize_error_on_non_existent_source() {
    let dir = tempdir().unwrap();
    let non_existent = dir.path().join("does-not-exist");
    let srcs = vec![
        Source::from(GsymFile::new(&non_existent)),
        Source::Elf(Elf::new(&non_existent)),
    ];
    let symbolizer = Symbolizer::default();

    for src in srcs {
        let err = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x2000200))
            .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::NotFound);
    }
}

/// Check that we can symbolize an address using ELF, DWARF, and GSYM.
#[tag(other_os, bit32)]
#[test]
fn symbolize_elf_dwarf_gsym() {
    fn test(src: Source, has_code_info: bool) {
        let symbolizer = Symbolizer::new();
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x2000200))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "factorial");
        assert_eq!(result.addr, 0x2000200);
        assert_eq!(result.offset, 0);

        if has_code_info {
            let code_info = result.code_info.as_ref().unwrap();
            assert_ne!(code_info.dir, None);
            assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
            assert_eq!(code_info.line, Some(10));
        } else {
            assert_eq!(result.code_info, None);
        }

        let size = result.size.unwrap();
        assert_ne!(size, 0);

        // Now check that we can symbolize addresses at a positive offset from the
        // start of the function.
        let offsets = (1..size).collect::<Vec<_>>();
        let addrs = offsets
            .iter()
            .map(|offset| (0x2000200 + offset) as Addr)
            .collect::<Vec<_>>();
        let results = symbolizer
            .symbolize(&src, Input::VirtOffset(&addrs))
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(results.len(), addrs.len());

        for (i, symbolized) in results.into_iter().enumerate() {
            let result = symbolized.into_sym().unwrap();
            assert_eq!(result.name, "factorial");
            assert_eq!(result.addr, 0x2000200);
            assert_eq!(result.offset, offsets[i]);

            if has_code_info {
                let code_info = result.code_info.as_ref().unwrap();
                assert_ne!(code_info.dir, None);
                assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
                assert!(code_info.line.is_some());
            } else {
                assert_eq!(result.code_info, None);
            }
        }
    }

    for file in [
        "test-stable-addrs-no-dwarf.bin",
        "test-stable-addrs-stripped-with-link-to-elf-only.bin",
        #[cfg(target_pointer_width = "32")]
        "test-stable-addrs-32-no-dwarf.bin",
    ] {
        let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join(file);
        let src = Source::Elf(Elf::new(path));
        test(src, false);
    }

    for file in [
        "test-stable-addrs-stripped-elf-with-dwarf.bin",
        "test-stable-addrs-lto.bin",
        "test-stable-addrs-compressed-debug-zlib.bin",
        #[cfg(feature = "zstd")]
        "test-stable-addrs-compressed-debug-zstd.bin",
    ] {
        let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join(file);
        let src = Source::Elf(Elf::new(path));
        test(src, true);
    }

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.gsym");
    let src = Source::from(GsymFile::new(&path));
    test(src, true);

    let data = read_file(&path).unwrap();
    let src = Source::from(GsymData::new(&data));
    test(src, true);
}


/// Check that we can symbolize addresses in an `ET_REL` (relocatable)
/// object file.
#[tag(other_os)]
#[test]
fn symbolize_elf_relocatable() {
    fn test_fn(sym_name: &str) {
        let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test-stable-addrs.o");
        let src = Source::Elf(Elf::new(&path));
        let symbolizer = Symbolizer::new();

        let inspector = inspect::Inspector::new();
        let isrc = inspect::source::Source::Elf(inspect::source::Elf::new(&path));
        let results = inspector
            .lookup(&isrc, &[sym_name])
            .unwrap()
            .into_iter()
            .flatten()
            .collect::<Vec<_>>();
        assert_eq!(results.len(), 1);
        let sym_info = results.first().unwrap();
        let addr = sym_info.addr;

        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(addr))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, sym_name);
        assert_eq!(result.addr, addr);

        let code_info = result.code_info.as_ref().unwrap();
        assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
        // In an ET_REL file all sections have address 0, so the line
        // program mapping is ambiguous at address 0; we only verify that
        // *some* line information was resolved.
        assert!(code_info.line.is_some());
    }

    test_fn("factorial");
    test_fn("my_indirect_func");
}


/// Check that DWARF-derived source code information is correctly resolved
/// in an `ET_REL` (relocatable) object file.
#[tag(other_os)]
#[test]
fn symbolize_dwarf_relocatable() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.o");
    let src = Source::Elf(Elf::new(&path));

    // Use `my_indirect_func`: it lives at a non-zero offset in the
    // `.text` section, so the ELF symbol lookup is unambiguous even
    // though multiple sections share address 0.
    let inspector = inspect::Inspector::new();
    let isrc = inspect::source::Source::Elf(inspect::source::Elf::new(&path));
    let results = inspector
        .lookup(&isrc, &["my_indirect_func"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    let addr = results[0].addr;

    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "my_indirect_func");
    assert_eq!(result.addr, addr);
    assert_eq!(result.offset, 0);

    // Make sure that we have source code information available, which
    // solely comes from DWARF.
    let code_info = result.code_info.as_ref().unwrap();
    assert_ne!(code_info.dir, None);
    assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
    assert!(code_info.line.is_some());
}


/// Check that a line number program that fails to parse does not
/// prevent symbolization of addresses covered by its unit.
#[test]
fn symbolize_dwarf_unparsable_line_program() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-asm-subsection.bin");

    let inspector = inspect::Inspector::new();
    let isrc = inspect::source::Source::Elf(inspect::source::Elf::new(&path));
    let results = inspector
        .lookup(&isrc, &["asm_fn"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    let addr = results[0].addr;

    let src = Source::Elf(Elf::new(&path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr + 1))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "asm_fn");
    assert_eq!(result.addr, addr);
    assert_eq!(result.offset, 1);
    assert_eq!(result.code_info, None);
}


fn symbolize_no_permission_impl(path: &Path) {
    let src = Source::Elf(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);
}


/// Check that we fail symbolization as expected when we don't have the
/// permission to open the symbolization source.
#[cfg(linux)]
#[fork]
#[test]
fn symbolize_elf_no_permission() {
    use libc::getresuid;
    use std::os::unix::fs::PermissionsExt as _;

    // We run as root. Even if we limit permissions for a root-owned file we can
    // still access it (unlike the behavior for regular users). As such, we have
    // to work as a different user to check handling of permission denied
    // errors. Because such a change is process-wide, though, we can't do that
    // directly but have to fork first.
    let mut ruid = 0;
    let mut euid = 0;
    let mut suid = 0;

    let result = unsafe { getresuid(&mut ruid, &mut euid, &mut suid) };
    if result == -1 {
        panic!("failed to get user IDs: {}", io::Error::last_os_error());
    }

    let src = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-no-dwarf.bin");

    let tmpfile = NamedTempFile::new().unwrap();
    let path = tmpfile.path();
    let _bytes = copy(src, path).unwrap();

    let mut permissions = metadata(path).unwrap().permissions();
    // Clear all permissions.
    let () = permissions.set_mode(0o0);
    let () = set_permissions(path, permissions).unwrap();
    let uid = non_root_uid();

    as_user(ruid, uid, || symbolize_no_permission_impl(path))
}

/// Check that we correctly symbolize untyped symbols.
#[tag(other_os)]
#[test]
fn symbolize_elf_no_type() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");
    let src = inspect::source::Source::Elf(inspect::source::Elf::new(path));
    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&src, &["untyped"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    let untyped = &results[0];
    assert_eq!(untyped.sym_type, SymType::Undefined);

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");
    let src = Source::from(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(untyped.addr))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "untyped");
    assert_eq!(result.addr, untyped.addr);
}

/// Check that we correctly symbolize zero sized symbols.
// TODO: Extend this test to more formats.
#[tag(other_os)]
#[test]
fn symbolize_zero_size_gsym() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");
    let src = inspect::source::Source::Elf(inspect::source::Elf::new(path));
    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&src, &["zero_size"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    let zero_size = &results[0];

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.gsym");
    let src = Source::from(GsymFile::new(path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(zero_size.addr))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "zero_size");
    assert_eq!(result.addr, zero_size.addr);
    assert_eq!(result.size, Some(0));
}

/// Check that we can symbolize an address using Breakpad.
#[tag(other_os)]
#[test]
fn symbolize_breakpad() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.sym");
    let src = Source::Breakpad(Breakpad::new(path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::FileOffset(0x200))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "factorial");
    assert_eq!(
        result.module,
        Some(Cow::Borrowed(OsStr::new("test-stable-addrs.bin")))
    );
    assert_eq!(result.addr, 0x200);
    assert_eq!(result.offset, 0);

    let code_info = result.code_info.as_ref().unwrap();
    assert_ne!(code_info.dir, None);
    assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
    assert_eq!(code_info.line, Some(10));

    let size = result.size.unwrap();
    assert_ne!(size, 0);

    let offsets = (1..size).collect::<Vec<_>>();
    let addrs = offsets
        .iter()
        .map(|offset| (0x200 + offset) as Addr)
        .collect::<Vec<_>>();
    let results = symbolizer
        .symbolize(&src, Input::FileOffset(&addrs))
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), addrs.len());

    for (i, symbolized) in results.into_iter().enumerate() {
        let result = symbolized.into_sym().unwrap();
        assert_eq!(result.name, "factorial");
        assert_eq!(result.addr, 0x200);
        assert_eq!(result.offset, offsets[i]);

        let code_info = result.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
        assert!(code_info.line.is_some());
    }
}

/// Make sure that Breakpad symbol file errors are reported in a
/// somewhat decent fashion.
#[tag(other_os)]
#[test]
fn symbolize_breakpad_error() {
    let content = br#"MODULE Linux x86_64 C00D0279606DFBCD53805DDAD2CA66A30 test-stable-addrs.bin
FILE 0 data/test-stable-addrs-cu2.c
PUBLIC 0 0 main
FUNC 34 11 0 factorial_wrapper
34 XXX-this-does-not-belong-here-XXX 4 0
38 a 5 0
42 3 6 0
"#;

    let mut tmpfile = NamedTempFile::new().unwrap();
    let () = tmpfile.write_all(content).unwrap();

    let src = Source::Breakpad(Breakpad::new(tmpfile.path()));
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::FileOffset(0x100))
        .unwrap_err();
    assert!(format!("{err:?}").contains("34 XXX-this-does-not-belong-here-XXX 4 0"));
}

/// Check that we can symbolize an address mapping to a variable in an
/// ELF file.
#[tag(other_os)]
#[test]
fn symbolize_elf_variable() {
    fn test(debug_syms: bool) {
        let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test-stable-addrs.bin");
        let mut elf = Elf::new(&path);
        elf.debug_syms = debug_syms;
        let src = Source::Elf(elf);
        let symbolizer = Symbolizer::new();
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x4001100))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "a_variable");
        assert_eq!(result.module, Some(Cow::Borrowed(path.as_os_str())));
        assert_eq!(result.addr, 0x4001100);
        assert_eq!(result.offset, 0);
        // Even when using DWARF we don't currently support variable lookup,
        // so no matter what, we won't have source code information
        // available at this point.
        assert_eq!(result.code_info, None);

        let size = result.size.unwrap();
        assert_eq!(size, 8);

        let offsets = (1..size).collect::<Vec<_>>();
        let addrs = offsets
            .iter()
            .map(|offset| (0x4001100 + offset) as Addr)
            .collect::<Vec<_>>();
        let results = symbolizer
            .symbolize(&src, Input::VirtOffset(&addrs))
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(results.len(), addrs.len());

        for (i, symbolized) in results.into_iter().enumerate() {
            let result = symbolized.into_sym().unwrap();
            assert_eq!(result.name, "a_variable");
            assert_eq!(result.addr, 0x4001100);
            assert_eq!(result.offset, offsets[i]);
            assert_eq!(result.code_info, None);
        }
    }

    test(false);
    test(true);
}

/// Check that we "fail" symbolization as expected on a stripped ELF
/// binary.
#[tag(other_os)]
#[test]
fn symbolize_elf_stripped() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped.bin");
    let src = Source::Elf(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap();

    assert_eq!(
        result,
        Symbolized::Unknown(Unknown {
            reason: Reason::MissingSyms,
            module: None,
            addr: None,
            _non_exhaustive: (),
        })
    );
}

/// Check that a sizeless symbol from the dynamic symbol table is only
/// reported when an address matches its value exactly.
#[tag(other_os)]
#[test]
fn symbolize_elf_dynsym_sizeless() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so-stripped.so");

    let isrc = inspect::source::Source::Elf(inspect::source::Elf::new(&path));
    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&isrc, &["sizeless_fn"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);
    let addr = results[0].addr;

    let src = Source::Elf(Elf::new(&path));
    let symbolizer = Symbolizer::new();

    // An address matching the sizeless symbol's value exactly is
    // reported.
    let sym = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "sizeless_fn");
    assert_eq!(sym.addr, addr);
    assert_eq!(sym.size, None);

    // An address past the symbol's value is not attributed to it,
    // because with a size of 0 the symbol's extent is unknown.
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr + 1))
        .unwrap();
    assert_eq!(
        result,
        Symbolized::Unknown(Unknown {
            reason: Reason::MissingSyms,
            module: None,
            addr: None,
            _non_exhaustive: (),
        })
    );
}

/// Make sure that we can symbolize data from a compressed
/// `.gnu_debugdata` section.
#[tag(other_os)]
#[test]
fn symbolize_elf_compressed_gnu_debugdata() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-debugdata.bin");
    let src = Source::Elf(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "factorial");
    assert_eq!(result.addr, 0x2000200);
}

/// Check that we can symbolize data in a non-existent ELF binary after
/// caching it.
#[test]
fn symbolize_elf_cached() {
    let dir = tempdir().unwrap();
    let path__ = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");
    let path = dir.path().join("test-stable-addrs-temporary.bin");
    let _count = copy(&path__, &path).unwrap();

    let symbolizer = Symbolizer::new();

    let test_symbolize = || {
        let src = Source::Elf(Elf::new(&path));
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x2000200))
            .unwrap_or_else(|err| panic!("{err:?}"))
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "factorial");
        assert_eq!(result.addr, 0x2000200);
    };

    let () = symbolizer
        .cache(&cache::Cache::from(cache::Elf::new(&path)))
        .unwrap();

    // Remove the symbolization source and make sure that we can still
    // symbolize.
    let () = remove_file(&path).unwrap();
    let () = test_symbolize();

    // Attempting to cache the entry again should fail, because the file
    // no longer exists.
    let err = symbolizer
        .cache(&cache::Cache::from(cache::Elf::new(&path)))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // And yet, we should still be able to symbolize.
    let () = test_symbolize();
}

/// Make sure that we report (enabled) or don't report (disabled) inlined
/// functions with DWARF and Gsym sources.
#[tag(other_os)]
#[test]
fn symbolize_dwarf_gsym_inlined() {
    fn test(src: Source, inlined_fns: bool) {
        let symbolizer = Symbolizer::builder()
            .enable_inlined_fns(inlined_fns)
            .build();
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x200030a))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "factorial_inline_test");
        let code_info = result.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
        // The Gsym format uses inline information to "refine" the
        // line information associated with an address. As a result,
        // when we ignore inline information we may end up with a
        // slightly misleading location, namely that of the deepest
        // inlined caller.
        assert_eq!(code_info.line, Some(if inlined_fns { 34 } else { 23 }));

        if inlined_fns {
            assert_eq!(result.inlined.len(), 2);

            let name = &result.inlined[0].name;
            assert_eq!(*name, "factorial_inline_wrapper");
            let frame = result.inlined[0].code_info.as_ref().unwrap();
            assert_eq!(frame.file, OsStr::new("test-stable-addrs.c"));
            assert_eq!(frame.line, Some(28));

            let name = &result.inlined[1].name;
            assert_eq!(*name, "factorial_2nd_layer_inline_wrapper");
            let frame = result.inlined[1].code_info.as_ref().unwrap();
            assert_eq!(frame.file, OsStr::new("test-stable-addrs.c"));
            assert_eq!(frame.line, Some(23));
        } else {
            assert!(result.inlined.is_empty(), "{:#?}", result.inlined);
        }
    }

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.gsym");
    let src = Source::from(GsymFile::new(path));
    test(src.clone(), true);
    test(src, false);

    for file in [
        "test-stable-addrs-stripped-elf-with-dwarf.bin",
        "test-stable-addrs-stripped-with-link.bin",
        "test-stable-addrs-split-dwarf.bin",
        "test-stable-addrs-compressed-debug-zlib.bin",
        #[cfg(feature = "zstd")]
        "test-stable-addrs-compressed-debug-zstd.bin",
    ] {
        let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join(file);
        let src = Source::from(Elf::new(path));
        test(src.clone(), true);
        test(src, false);
    }
}

/// Check that we correctly determine the symbol's source code directory
/// even if it is not overwritten for the compilation unit that a symbol
/// resides in.
#[test]
fn symbolize_dwarf_without_comp_dir_overwrite() {
    let data_dir = Path::new(&env!("CARGO_MANIFEST_DIR")).join("data");
    let path = data_dir.join("test-empty.bin");

    let src = inspect::source::Source::Elf(inspect::source::Elf::new(&path));
    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&src, &["main"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);

    let addr = results[0].addr;
    let src = Source::Elf(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let sym = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    let code_info = sym.code_info.as_ref().unwrap();
    assert_eq!(code_info.dir.as_deref(), Some(data_dir.as_path()));
    assert_eq!(code_info.file, OsStr::new("test-empty.c"));
}

/// Make sure that we fail loading linked debug information on CRC
/// mismatch.
#[tag(other_os)]
#[test]
fn symbolize_dwarf_wrong_debug_link_crc() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped-with-link-to-wrong-crc.bin");
    let src = Source::from(Elf::new(path));
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap_err();
    assert!(
        err.to_string()
            .contains("checksum does not match expected one"),
        "{err:?}"
    );
}

/// Check that we do not error out when a debug link does not exist.
#[tag(other_os)]
#[test]
fn symbolize_dwarf_non_existent_debug_link() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped-with-link-non-existent.bin");
    let src = Source::from(Elf::new(path));
    let symbolizer = Symbolizer::builder().enable_auto_reload(false).build();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym();
    // Because the binary is stripped, we don't expect any symbol
    // resolution.
    assert_eq!(result, None);
}

/// Check that we don't error out due to checksum mismatch on
/// self-referential debug link.
#[test]
fn symbolize_dwarf_self_referential_debug_link() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-with-link-to-self.bin");
    let src = Source::from(Elf::new(path));
    let symbolizer = Symbolizer::builder().enable_auto_reload(false).build();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(result.name, "factorial");
    assert_eq!(result.addr, 0x2000200);
}

/// Check that we correctly incorporate debug altlink files when
/// symbolizing.
#[tag(other_os)]
#[test]
#[ignore = "test requires dwz generated test files"]
fn symbolize_dwarf_debug_altlink() {
    fn test(path: &Path, debug_dirs: &[&Path], name: &str) {
        let src = Source::from(Elf::new(path));
        let symbolizer = Symbolizer::builder()
            .set_debug_dirs(Some(debug_dirs))
            .build();
        let sym = symbolizer
            .symbolize_single(&src, Input::VirtOffset(0x2000200))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(sym.name, name);
        assert_eq!(sym.addr, 0x2000200);

        let code_info = sym.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
        assert_eq!(code_info.line, Some(10));
    }

    // The symbol's name lives in the altlink file and, hence, is only
    // reported if we followed the link. Everything else is contained in
    // the debug information itself, so with the link severed we still
    // degrade gracefully.
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped-with-altlink.bin");
    test(&path, &[], "factorial");

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped-with-broken-altlink.bin");
    test(&path, &[], "");

    let dwz = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.dwz");
    // Install the "multifile" in a debug directory keyed by its
    // build ID, i.e., as `.build-id/<first-byte>/<rest>.debug` (a
    // GDB convention).
    let build_id = read_elf_build_id(&dwz).unwrap().unwrap();
    // SANITY: `dwz` always records a SHA-1 build ID, so it cannot be
    //         empty.
    let (first, rest) = build_id.split_first().unwrap();
    let debug_dir = tempdir().unwrap();
    let linkee = debug_dir
        .path()
        .join(".build-id")
        .join(format!("{first:02x}"))
        .join(format!(
            "{}.debug",
            rest.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ));
    let () = create_dir_all(linkee.parent().unwrap()).unwrap();
    let _count = copy(&dwz, &linkee).unwrap();

    // Relocate the file containing the altlink, so that the
    // destination is no longer present next (relative) to it.
    let dir = tempdir().unwrap();
    let linker = dir.path().join("test-stable-addrs-dwarf-only-altlink.dbg");
    let _count = copy(
        Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test-stable-addrs-dwarf-only-altlink.dbg"),
        &linker,
    )
    .unwrap();

    test(&linker, &[debug_dir.path()], "factorial");
}

/// Check that we honor configured debug directories as one would expect.
#[tag(other_os)]
#[test]
fn symbolize_configurable_debug_dirs() {
    let dir = tempdir().unwrap();
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-stripped-with-link.bin");
    let dst = dir.path().join("test-stable-addrs-stripped-with-link.bin");
    let _count = copy(&path, &dst).unwrap();

    let src = Source::from(Elf::new(dst));
    let symbolizer = Symbolizer::builder()
        .set_debug_dirs(Option::<[&Path; 0]>::None)
        .set_debug_dirs(Option::<[&Path; 0]>::Some([]))
        .build();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym();
    // Shouldn't symbolize to anything because the debug link target cannot be
    // found.
    assert_eq!(result, None);

    let debug_dir1 = tempdir().unwrap();
    let debug_dir2 = tempdir().unwrap();
    let src = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-dwarf-only.dbg");
    let dst = debug_dir2.path().join("test-stable-addrs-dwarf-only.dbg");
    let _count = copy(src, dst).unwrap();

    let src = Source::from(Elf::new(&path));
    let symbolizer = Symbolizer::builder()
        .set_debug_dirs(Some([debug_dir1, debug_dir2]))
        .build();
    let sym = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "factorial");
    // The module reported should be the original file and not the
    // linked one.
    assert_eq!(sym.module, Some(Cow::Owned(path.into_os_string())));
}

/// Make sure that we report (enabled) or don't report (disabled) inlined
/// functions with Breakpad sources.
#[tag(other_os)]
#[test]
fn symbolize_breakpad_inlined() {
    fn test(src: Source, inlined_fns: bool) {
        let symbolizer = Symbolizer::builder()
            .enable_inlined_fns(inlined_fns)
            .build();
        let result = symbolizer
            .symbolize_single(&src, Input::FileOffset(0x30a))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "factorial_inline_test");
        let code_info = result.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
        assert_eq!(code_info.line, Some(if inlined_fns { 34 } else { 23 }));

        if inlined_fns {
            assert_eq!(result.inlined.len(), 2);

            let name = &result.inlined[0].name;
            assert_eq!(*name, "factorial_inline_wrapper");
            let frame = result.inlined[0].code_info.as_ref().unwrap();
            assert_eq!(frame.file, OsStr::new("test-stable-addrs.c"));
            assert_eq!(frame.line, Some(28));

            let name = &result.inlined[1].name;
            assert_eq!(*name, "factorial_2nd_layer_inline_wrapper");
            let frame = result.inlined[1].code_info.as_ref().unwrap();
            assert_eq!(frame.file, OsStr::new("test-stable-addrs.c"));
            assert_eq!(frame.line, Some(23));
        } else {
            assert!(result.inlined.is_empty(), "{:#?}", result.inlined);
        }
    }

    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.sym");
    let src = Source::from(Breakpad::new(path));
    test(src.clone(), true);
    test(src, false);
}

/// Check that we can symbolize the `abort_creds` function inside a
/// vmlinux file properly. Inside of
/// vmlinux-5.17.12-100.fc34.x86_64.dwarf, this function's address range
/// and name are in separate attributes:
/// ```text
/// 0x01273e11: DW_TAG_subprogram
///               DW_AT_abstract_origin     (0x0126ff5d "abort_creds")
///               DW_AT_low_pc      (0xffffffff8110ecb0)
///               DW_AT_high_pc     (0xffffffff8110ecce)
///               DW_AT_frame_base  (DW_OP_call_frame_cfa)
///               DW_AT_call_all_calls      (true)
///               DW_AT_sibling     (0x01273f66)
///
/// 0x0110932c: DW_TAG_subprogram
///               DW_AT_external    (true)
///               DW_AT_name        ("abort_creds")
///               DW_AT_decl_file   ("<...>/include/linux/cred.h")
///               DW_AT_decl_line   (163)
///               DW_AT_decl_column (0x0d)
///               DW_AT_prototyped  (true)
///               DW_AT_declaration (true)
///               DW_AT_sibling     (0x0110933e)
/// ```
/// In the past we were unable to handle this case properly.
#[test]
#[ignore = "test requires large vmlinux test file"]
fn symbolize_dwarf_complex() {
    let test_dwarf = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("vmlinux-5.17.12-100.fc34.x86_64.dwarf");
    let src = Source::Elf(Elf::new(test_dwarf));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0xffffffff8110ecb0))
        .unwrap()
        .into_sym()
        .unwrap();

    assert_eq!(result.name, "abort_creds");
    assert_eq!(result.addr, 0xffffffff8110ecb0);
    assert_eq!(result.code_info.as_ref().unwrap().line, Some(534));
}


/// Symbolize an address inside a DWARF file, with and without auto-demangling
/// enabled.
#[tag(other_os)]
#[test]
fn symbolize_dwarf_demangle() {
    fn test(test_dwarf: &Path, addr: Addr) -> Result<(), ()> {
        let src = Source::Elf(Elf::new(test_dwarf));
        let symbolizer = Symbolizer::builder().enable_demangling(false).build();
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(addr))
            .unwrap()
            .into_sym()
            .unwrap();

        assert!(
            result.name.contains("test13test_function"),
            "{}",
            result.name
        );

        if result.inlined.is_empty() {
            return Err(())
        }
        assert!(
            result.inlined[0].name.contains("test12inlined_call"),
            "{}",
            result.inlined[0].name
        );

        // Do it again, this time with demangling enabled.
        let symbolizer = Symbolizer::new();
        let result = symbolizer
            .symbolize_single(&src, Input::VirtOffset(addr))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "test::test_function");
        assert_eq!(result.module, Some(Cow::Borrowed(test_dwarf.as_os_str())));
        assert_eq!(result.inlined.len(), 1, "{:#?}", result.inlined);
        assert_eq!(result.inlined[0].name, "test::inlined_call");
        Ok(())
    }

    let test_dwarf = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-rs.bin");
    let elf = inspect::source::Elf::new(&test_dwarf);
    let src = inspect::source::Source::Elf(elf);

    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&src, &["_RNvCs69hjMPjVIJK_4test13test_function"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1);

    let addr = results[0].addr;
    let size = results[0].size.unwrap() as u64;
    for inst_addr in addr..addr + size {
        if test(&test_dwarf, inst_addr).is_ok() {
            return
        }
    }

    panic!("failed to find inlined function call");
}

/// Check that we can symbolize an address with inline function
/// information inside a DWARF package.
#[test]
fn symbolize_rust_dwp() {
    fn test(test_dwarf: &Path, addr: Addr) -> Result<(), ()> {
        let src = Source::Elf(Elf::new(test_dwarf));
        let symbolizer = Symbolizer::new();
        let sym = symbolizer
            .symbolize_single(&src, Input::VirtOffset(addr))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(sym.name, "test::test_function");

        let code_info = sym.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test.rs"));
        assert!(code_info.line.is_some());

        if sym.inlined.is_empty() {
            return Err(())
        }
        assert_eq!(sym.inlined.len(), 1, "{:#?}", sym.inlined);
        let inlined = &sym.inlined[0];
        assert_eq!(inlined.name, "test::inlined_call");
        let code_info = inlined.code_info.as_ref().unwrap();
        assert_ne!(code_info.dir, None);
        assert_eq!(code_info.file, OsStr::new("test.rs"));
        assert!(code_info.line.is_some());
        Ok(())
    }

    let test_dwarf = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-rs-split-dwarf.bin");
    let elf = inspect::source::Elf::new(&test_dwarf);
    let src = inspect::source::Source::Elf(elf);

    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&src, &["_RNvCs69hjMPjVIJK_4test13test_function"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert!(!results.is_empty());

    let addr = results[0].addr;
    let size = results[0].size.unwrap() as u64;
    for inst_addr in addr..addr + size {
        if test(&test_dwarf, inst_addr).is_ok() {
            return
        }
    }

    panic!("failed to find inlined function call");
}

/// Check that we can symbolize addresses inside our own process.
#[test]
fn symbolize_process() {
    let src = Source::Process(Process::new(Pid::Slf));
    let addrs = [
        symbolize_process as *const () as Addr,
        Symbolizer::symbolize as *const () as Addr,
    ];
    let symbolizer = Symbolizer::new();
    let results = symbolizer
        .symbolize(&src, Input::AbsAddr(&addrs))
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 2);

    let result = results[0].as_sym().unwrap();
    assert!(result.name.contains("symbolize_process"), "{result:x?}");
    assert_eq!(
        result.module.as_deref(),
        Some(current_exe().unwrap().as_os_str())
    );

    let result = results[1].as_sym().unwrap();
    assert!(
        // We accept this simple symbolization in case the user has
        // only enabled minimal debug information enabled. This is
        // necessary because right now it appears that project-wide
        // debug settings can't overwrite global ones.
        // https://github.com/rust-lang/cargo/issues/16080
        result.name == "symbolize"
            // It's not entirely clear why we have seen two different demangled
            // symbols, but they both seem legit.
            || result.name == "blazesym::symbolize::symbolizer::Symbolizer::symbolize"
            || result.name == "<blazesym::symbolize::symbolizer::Symbolizer>::symbolize",
        "{}",
        result.name
    );
    assert_eq!(
        result.module.as_deref(),
        Some(current_exe().unwrap().as_os_str())
    );
}

/// Check that the module and the address normalized to it get reported
/// for an address in a process that could not be symbolized.
#[cfg(linux)]
#[test]
fn symbolize_process_unknown_addr_module() {
    let test_so = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so-stripped.so");
    let so_cstr = CString::new(test_so.as_os_str().as_bytes()).unwrap();
    let handle = unsafe { libc::dlopen(so_cstr.as_ptr(), libc::RTLD_NOW) };
    assert!(!handle.is_null());
    defer!({
        let rc = unsafe { libc::dlclose(handle) };
        assert_eq!(rc, 0, "{}", io::Error::last_os_error());
    });

    let lookup_private = unsafe { libc::dlsym(handle, "lookup_private\0".as_ptr().cast()) };
    assert!(!lookup_private.is_null());
    // SAFETY: `lookup_private` is a function with this signature.
    let lookup_private =
        unsafe { mem::transmute::<*mut c_void, extern "C" fn() -> *mut c_void>(lookup_private) };
    // `private_function` is a static function and has no symbol in the
    // stripped shared object.
    let addr = lookup_private() as Addr;

    let src = Source::Process(Process::new(Pid::Slf));
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap();
    let Symbolized::Unknown(Unknown {
        reason,
        module,
        addr,
        ..
    }) = result
    else {
        panic!("unexpected symbolization result: {result:?}");
    };
    assert_eq!(reason, Reason::MissingSyms);

    let module = module.unwrap();
    assert_eq!(
        Path::new(&module).canonicalize().unwrap(),
        test_so.canonicalize().unwrap()
    );

    // The reported address can be symbolized using the unstripped shared
    // object.
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so.so");
    let src = Source::Elf(Elf::new(path));
    let sym = symbolizer
        .symbolize_single(&src, Input::VirtOffset(addr.unwrap()))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "private_function");
    assert_eq!(sym.offset, 0);
}

/// Check that we can symbolize an address in a process using a binary
/// located in a local mount namespace.
#[cfg(linux)]
#[test]
fn symbolize_process_in_mount_namespace() {
    let test_so = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so.so");
    let mnt_ns_bin = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-mnt-ns.bin");

    let mnt_dir = tempdir().unwrap();
    let mnt_path = mnt_dir.path().to_path_buf();
    let lib_path = mnt_path.join("lib.so");

    let () = RemoteProcess::default()
        .arg(&lib_path)
        .pre_exec(move || {
            // Create a mount namespace.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }

            // Mount a tmpfs at the temp directory.
            let target = CString::new(mnt_path.as_os_str().as_encoded_bytes()).unwrap();
            let rc = unsafe {
                libc::mount(
                    CStr::from_bytes_with_nul(b"tmpfs\0").unwrap().as_ptr(),
                    target.as_ptr(),
                    CStr::from_bytes_with_nul(b"tmpfs\0").unwrap().as_ptr(),
                    0,
                    CStr::from_bytes_with_nul(b"size=16M\0")
                        .unwrap()
                        .as_ptr()
                        .cast(),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }

            // Copy the library.
            let _cnt = fs::copy(&test_so, &lib_path)?;
            Ok(())
        })
        .exec(&mnt_ns_bin, |pid, addr| {
            let src = Source::Process(Process::new(pid));
            let symbolizer = Symbolizer::new();
            let result = symbolizer
                .symbolize_single(&src, Input::AbsAddr(addr))
                .unwrap()
                .into_sym()
                .unwrap();
            assert_eq!(result.name, "await_input");
        });
}

/// Check symbolization involving a debug link reference relative to a
/// process's changed root directory.
#[cfg(linux)]
#[test]
fn symbolize_process_debug_link_in_chroot() {
    use tempfile::tempdir;

    let stripped_so = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so-stripped-with-link.so");
    let debug_file = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("libtest-so-dwarf-only.dbg");
    let mnt_ns_bin = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-chroot-dbg-link.bin");

    let mnt_dir = tempdir().unwrap();
    let mnt_path = mnt_dir.path().to_path_buf();
    let lib_path = mnt_path.join("lib.so");

    let () = RemoteProcess::default()
        .arg(&mnt_path)
        .arg(&lib_path)
        .pre_exec(move || {
            // Create a mount namespace.
            let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }

            // Mount a tmpfs at the temp directory.
            let target = CString::new(mnt_path.as_os_str().as_encoded_bytes()).unwrap();
            let rc = unsafe {
                libc::mount(
                    CStr::from_bytes_with_nul(b"tmpfs\0").unwrap().as_ptr(),
                    target.as_ptr(),
                    CStr::from_bytes_with_nul(b"tmpfs\0").unwrap().as_ptr(),
                    0,
                    CStr::from_bytes_with_nul(b"size=16M\0")
                        .unwrap()
                        .as_ptr()
                        .cast(),
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }

            // Copy the stripped library.
            let _cnt = fs::copy(&stripped_so, mnt_path.join("lib.so"))?;

            // Create the debug directory structure and copy the debug file.
            let () = fs::create_dir_all(mnt_path.join("usr/lib/debug"))?;
            let _cnt = fs::copy(
                &debug_file,
                mnt_path.join("usr/lib/debug/libtest-so-dwarf-only.dbg"),
            )?;
            Ok(())
        })
        .exec(&mnt_ns_bin, |pid, addr| {
            let src = Source::Process(Process::new(pid));
            let symbolizer = Symbolizer::new();
            let result = symbolizer
                .symbolize_single(&src, Input::AbsAddr(addr))
                .unwrap()
                .into_sym();
            // The address is of a static function (`private_function`) which
            // is stripped from `.dynsym`. It can only be symbolized via DWARF
            // debug info. The debug file only exists in the target process's
            // mount namespace.
            // TODO: Once mount namespace support is added for debug
            //       link lookup, this assertion should be adjusted.
            assert_eq!(
                result, None,
                "expected symbolization to fail because debug file is in different mount namespace"
            );
        });
}

/// Check that we can symbolize addresses from a process that has
/// already exited, based on VMA data cached earlier.
#[cfg(linux)]
#[test]
fn symbolize_process_exited_cached_vmas() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    let symbolizer = Symbolizer::new();

    let (pid, addr) = RemoteProcess::default().exec(&test_block, |pid, addr| {
        // Cache VMA information about the process while it is alive.
        let () = symbolizer
            .cache(&cache::Cache::from(cache::Process::new(pid)))
            .unwrap();
        (pid, addr)
    });

    // By now the process is guaranteed to be dead (modulo PID reuse...).
    let mut process = Process::new(pid);
    // We need to opt out of map file usage, because those files will no
    // longer be present with the process having exited.
    process.map_files = false;

    let test_symbolize = || {
        let src = Source::Process(process.clone());
        let result = symbolizer
            .symbolize_single(&src, Input::AbsAddr(addr))
            .unwrap()
            .into_sym()
            .unwrap();
        assert_eq!(result.name, "_start");
    };

    let () = test_symbolize();

    // Attempting to cache the entry again should fail, because the
    // process no longer exists.
    let err = symbolizer
        .cache(&cache::Cache::from(cache::Process::new(pid)))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);

    // And yet, we should still be able to symbolize.
    let () = test_symbolize();
}


/// Find the start address of an unnamed VMA of the process with the
/// given `pid`. Addresses inside such a VMA can only be symbolized with
/// the help of a perf map.
#[cfg(linux)]
fn unnamed_vma_addr(pid: Pid) -> Addr {
    let path = format!("/proc/{pid}/maps");
    let maps = fs::read_to_string(&path).unwrap();
    maps.lines()
        .find_map(|line| {
            let mut components = line.split_ascii_whitespace();
            let range = components.next()?;
            let perms = components.next()?;
            // An entry without a path name has nothing past the inode
            // component. It also has to be readable for the library to
            // consider it relevant.
            if components.count() != 3 || !perms.starts_with('r') {
                return None
            }
            let (start, _end) = range.split_once('-')?;
            Addr::from_str_radix(start, 16).ok()
        })
        .unwrap_or_else(|| panic!("failed to find unnamed VMA in `{path}`"))
}


/// Check that we can symbolize just-in-time compiled code of a process
/// that has already exited, based on perf map data cached earlier.
#[cfg(linux)]
#[test]
fn symbolize_process_exited_cached_perf_map() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    let cached = Symbolizer::new();
    let uncached = Symbolizer::new();

    let (pid, addr) = RemoteProcess::default().exec(&test_block, |pid, _addr| {
        // Addresses inside an unnamed VMA can only be symbolized with
        // the help of a perf map.
        let addr = unnamed_vma_addr(pid);
        let path = format!("/tmp/perf-{pid}.map");
        let () = fs::write(&path, format!("{addr:x} 1 jitted_function\n")).unwrap();
        // Make sure that the perf map is gone by the time we
        // symbolize, so that any success can only be based on data
        // cached below.
        defer!({
            let _result = remove_file(&path);
        });

        // Cache the perf map while the process is still alive.
        let () = cached
            .cache(&cache::Cache::from(cache::Process::new(pid)))
            .unwrap();

        let mut process = cache::Process::new(pid);
        process.cache_perf_map = false;
        let () = uncached.cache(&cache::Cache::from(process)).unwrap();

        (pid, addr)
    });

    let mut process = Process::new(pid);
    process.map_files = false;

    let src = Source::Process(process.clone());
    let result = cached
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(result.name, "jitted_function");
    assert_eq!(result.addr, addr);

    // Without the perf map having been cached, there is nothing left to
    // symbolize against.
    let src = Source::Process(process);
    let result = uncached
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap();
    assert!(matches!(result, Symbolized::Unknown(..)), "{result:?}");
}

/// Check that we can evict cached process data.
#[cfg(linux)]
#[test]
fn symbolize_process_evicted_vmas() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    let mut symbolizer = Symbolizer::new();

    let (pid, addr) = RemoteProcess::default().exec(&test_block, |pid, addr| {
        // Cache VMA information about the process while it is alive.
        let () = symbolizer
            .cache(&cache::Cache::from(cache::Process::new(pid)))
            .unwrap();
        (pid, addr)
    });

    // By now the process is guaranteed to be dead (modulo PID reuse...).
    let mut process = Process::new(pid);
    // We need to opt out of map file usage, because those files will no
    // longer be present with the process having exited.
    process.map_files = false;

    let src = Source::Process(process);

    // Symbolization works based on the cached VMAs, even though the
    // process has exited.
    let result = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(result.name, "_start");

    // Evict the cached process data.
    let () = symbolizer
        .evict(&evict::Evict::from(evict::Process::new(pid)))
        .unwrap();

    // With the cached VMAs evicted and the process gone, symbolization
    // can no longer succeed.
    let err = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// Check that cached ELF data is actually released on eviction.
#[tag(other_os)]
#[test]
fn symbolize_elf_evicted() {
    let path = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs-no-dwarf.bin");
    let dir = tempdir().unwrap();
    let elf = dir.path().join("test-stable-addrs-no-dwarf.bin");
    let _count = copy(&path, &elf).unwrap();

    let mut symbolizer = Symbolizer::new();
    let src = Source::Elf(Elf::new(&elf));
    let sym = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "factorial");

    // Evict the cached data and remove the file. A subsequent
    // symbolization request has nothing to work with, which would not
    // be the case had eviction kept data (and the open file
    // descriptor) around.
    let () = symbolizer
        .evict(&evict::Evict::from(evict::Elf::new(&elf)))
        .unwrap();
    let () = remove_file(&elf).unwrap();

    let err = symbolizer
        .symbolize_single(&src, Input::VirtOffset(0x2000200))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// Check that we can symbolize an address residing in a zip archive.
#[test]
fn symbolize_process_zip() {
    fn test(map_files: bool) {
        let test_zip = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test.zip");

        let mmap = Mmap::builder().exec().open(&test_zip).unwrap();
        let (sym, the_answer_addr) = find_the_answer_fn_in_zip(&mmap);

        // Symbolize the address we just looked up. It should be correctly
        // mapped to the `the_answer` function within our process.
        let mut process = Process::new(Pid::Slf);
        process.map_files = map_files;
        let src = Source::Process(process);
        let symbolizer = Symbolizer::new();
        let result = symbolizer
            .symbolize_single(&src, Input::AbsAddr(the_answer_addr))
            .unwrap()
            .into_sym()
            .unwrap();

        let mut module = test_zip.as_os_str().to_os_string();
        let () = module.push("!/libtest-so.so");

        assert_eq!(result.name, "the_answer");
        assert_eq!(result.module.as_deref(), Some(module.as_os_str()));
        assert_eq!(result.addr, sym.addr);
    }

    for map_files in [false, true] {
        let () = test(map_files);
    }
}

/// Test that we can use a custom dispatch function when symbolizing addresses
/// in processes.
#[test]
fn symbolize_process_with_custom_dispatch() {
    fn process_dispatch(info: ProcessMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        let resolver = match info.member_entry {
            ProcessMemberType::Path(entry) => ElfResolver::open(&entry.maps_file)?,
            _ => unreachable!(),
        };
        Ok(Some(Box::new(resolver)))
    }

    fn process_no_dispatch(_info: ProcessMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        Ok(None)
    }

    fn test(dispatcher: impl ProcessDispatch + 'static) {
        let src = Source::Process(Process::new(Pid::Slf));
        let addrs = [
            symbolize_process as *const () as Addr,
            symbolize_process_with_custom_dispatch as *const () as Addr,
        ];
        let symbolizer = Symbolizer::builder()
            .set_process_dispatcher(dispatcher)
            .build();
        let results = symbolizer
            .symbolize(&src, Input::AbsAddr(&addrs))
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(results.len(), 2);

        let result = results[0].as_sym().unwrap();
        assert!(result.name.contains("symbolize_process"), "{result:x?}");

        let result = results[1].as_sym().unwrap();
        assert!(
            result
                .name
                .contains("symbolize_process_with_custom_dispatch"),
            "{result:x?}"
        );
    }

    test(process_dispatch);
    test(process_no_dispatch);
}

/// Test that we symbolize addresses in a vDSO in our process.
#[cfg(linux)]
#[test]
fn symbolize_own_process_vdso() {
    use libc::clock_gettime;
    use libc::gettimeofday;

    let src = Source::Process(Process::new(Pid::Slf));
    // Both functions are typically provided by the vDSO, though there
    // is no guarantee of that.
    let addrs = [
        gettimeofday as *const () as Addr,
        clock_gettime as *const () as Addr,
    ];
    let symbolizer = Symbolizer::new();

    // Symbolize twice, to exercise both cache population and cache
    // usage paths.
    for _ in [0, 1] {
        let results = symbolizer
            .symbolize(&src, Input::AbsAddr(&addrs))
            .unwrap()
            .into_iter()
            .collect::<Vec<_>>();
        assert_eq!(results.len(), 2);
        // We always assume that at least `gettimeofday` resides within
        // the vDSO.
        let sym1 = results[0].as_sym().unwrap();
        assert!(sym1.name.ends_with("gettimeofday"), "{sym1:?}");
        assert_eq!(sym1.module, Some(Cow::from(OsStr::new("[vdso]"))));

        let sym2 = results[1].as_sym().unwrap();
        assert!(sym2.name.contains("clock_gettime"), "{sym2:?}");
    }
}

/// Test that we symbolize addresses in a vDSO in a "remote" process.
#[cfg(linux)]
#[test]
fn symbolize_remote_process_vdso() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");
    let () = RemoteProcess::default().exec(&test_block, |pid, _addr| {
        let addr = find_gettimeofday_in_process(pid);

        let process = Process::new(pid);
        let src = Source::Process(process);
        let symbolizer = Symbolizer::new();
        let sym = symbolizer
            .symbolize_single(&src, Input::AbsAddr(addr))
            .unwrap()
            .into_sym()
            .unwrap();
        assert!(sym.name.ends_with("gettimeofday"), "{sym:?}");
        assert_eq!(sym.module, Some(Cow::from(OsStr::new("[vdso]"))));
    });
}

/// Make sure that we do not fail symbolization when an empty perf
/// map is present.
#[fork]
#[test]
fn symbolize_with_empty_perf_map() {
    let heap = vec![0; 4096];
    let path = format!("/tmp/perf-{}.map", process::id());
    let _file = File::options()
        .create_new(true)
        .write(true)
        .read(true)
        .open(&path)
        .unwrap();
    defer!({
        let _result = remove_file(&path);
    });

    let src = Source::Process(Process::new(Pid::Slf));
    // We attempt symbolization of an address inside the heap, whose
    // corresponding proc maps entry is likely "unnamed". That
    // should trigger the perf map symbolization path, and the perf
    // map that we created above is empty.
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::AbsAddr(heap.as_slice().as_ptr() as Addr))
        .unwrap();
    assert!(matches!(result, Symbolized::Unknown(..)));
}

/// Symbolize the address range covered by a perf map entry and make sure
/// that the expected symbol is reported for all of it.
#[cfg(linux)]
fn symbolize_perf_map_entry(
    symbolizer: &Symbolizer,
    process: Process,
    addr: Addr,
    size: usize,
    name: &str,
) {
    let src = Source::Process(process);

    let addrs = (addr..addr + size as Addr).collect::<Vec<_>>();
    let results = symbolizer
        .symbolize(&src, Input::AbsAddr(&addrs))
        .unwrap()
        .into_iter()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), size);
    let () = results.into_iter().for_each(|symbolized| {
        let result = symbolized.into_sym().unwrap();
        assert_eq!(result.name, name);
        assert_eq!(result.addr, addr);
        assert_eq!(result.size, Some(size));
    });
}

/// Symbolize an address covered by a process' perf map.
///
/// If `exited` is `true` symbolization happens only after the process
/// terminated, based on VMA data cached earlier.
#[cfg(linux)]
fn symbolize_perf_map_impl(exited: bool) {
    use std::ffi::OsString;
    use std::fs::File;
    use std::io::BufRead as _;
    use std::io::BufReader;

    let script = r#"
import ctypes
import os
import sys

sys.activate_stack_trampoline("perf")

def main():
  with open("/proc/self/fd/1", "wb") as stderr:
    stderr.write(ctypes.c_uint32(os.getpid()))
    stderr.write(ctypes.c_uint64(0x0))
  input()
  return 0

if __name__ == "__main__":
  main()
"#;

    let symbolizer = Symbolizer::new();
    let python = env::var_os("PYTHON").unwrap_or_else(|| OsString::from("python"));
    let (pid, addr, size, name, path) =
        RemoteProcess::default()
            .arg("-c")
            .arg(script)
            .exec(python, |pid, _addr| {
                let path = Path::new("/tmp").join(format!("perf-{pid}.map"));
                let file = BufReader::new(File::open(&path).unwrap());
                let lines = file.lines().collect::<Result<Vec<_>, _>>().unwrap();
                let line = &lines[lines.len() / 2];
                let [addr, size, name] = line.split_ascii_whitespace().collect::<Vec<_>>()[..]
                else {
                    panic!("failed to parse perf map line: `{line}`")
                };
                let addr = Addr::from_str_radix(addr, 16).unwrap();
                let size = usize::from_str_radix(size, 16).unwrap();
                let name = name.to_string();

                if exited {
                    // Cache VMA information about the process while it is
                    // alive, so that we can still symbolize once it is gone.
                    let () = symbolizer
                        .cache(&cache::Cache::from(cache::Process::new(pid)))
                        .unwrap();
                } else {
                    let process = Process::new(pid);
                    let () = symbolize_perf_map_entry(&symbolizer, process, addr, size, &name);
                }
                (pid, addr, size, name, path)
            });
    // The perf map is not cleaned up automatically, so make sure we
    // clean up ourselves.
    defer!({
        let _result = remove_file(&path);
    });

    if exited {
        // By now the process is guaranteed to be dead (modulo PID
        // reuse...), but its perf map is still around.
        let mut process = Process::new(pid);
        // Opt out of map file usage, because those files will no longer
        // be present with the process having exited.
        process.map_files = false;
        let () = symbolize_perf_map_entry(&symbolizer, process, addr, size, &name);
    }
}

/// Check that we can symbolize an address using a perf map.
#[cfg(linux)]
#[fork]
#[test]
#[ignore = "test requires python 3.12 or higher"]
fn symbolize_process_perf_map() {
    let exited = false;
    symbolize_perf_map_impl(exited)
}

/// Check that we can symbolize an address using the perf map of a
/// process that has already exited, based on VMA data cached earlier.
#[cfg(linux)]
#[fork]
#[test]
#[ignore = "test requires python 3.12 or higher"]
fn symbolize_process_exited_perf_map() {
    let exited = true;
    symbolize_perf_map_impl(exited)
}

/// Create a mount namespace and bind mount `tmp_path` over `/tmp` in it.
///
/// This function is meant to be invoked from a `pre_exec` context.
#[cfg(linux)]
fn unshare_with_private_tmp(tmp_path: &Path) -> io::Result<()> {
    let rc = unsafe { libc::unshare(libc::CLONE_NEWNS) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Make sure that the mount we are about to perform does not
    // propagate back into our parent's namespace, where it would shadow
    // the actual `/tmp` directory.
    let root = CStr::from_bytes_with_nul(b"/\0").unwrap();
    let rc = unsafe {
        libc::mount(
            ptr::null(),
            root.as_ptr(),
            ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }

    // Bind mount the temporary directory over `/tmp`.
    let source = CString::new(tmp_path.as_os_str().as_encoded_bytes()).unwrap();
    let target = CStr::from_bytes_with_nul(b"/tmp\0").unwrap();
    let rc = unsafe {
        libc::mount(
            source.as_ptr(),
            target.as_ptr(),
            ptr::null(),
            libc::MS_BIND,
            ptr::null(),
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Check that we consult the perf map inside the target process' mount
/// namespace, as opposed to the one in our own `/tmp` directory.
#[cfg(linux)]
#[test]
fn symbolize_process_perf_map_in_mount_namespace() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    // This directory acts as the process' `/tmp`. By having it bind
    // mounted there we can create a perf map that is only visible in the
    // process' mount namespace, but that we can still populate directly.
    let tmp_dir = tempdir().unwrap();
    let tmp_path = tmp_dir.path().to_path_buf();

    let () = RemoteProcess::default()
        .pre_exec(move || unshare_with_private_tmp(&tmp_path))
        .exec(&test_block, |pid, _addr| {
            let addr = unnamed_vma_addr(pid);
            let () = fs::write(
                tmp_dir.path().join(format!("perf-{pid}.map")),
                format!("{addr:x} 1 jitted_function\n"),
            )
            .unwrap();

            let src = Source::Process(Process::new(pid));
            let symbolizer = Symbolizer::new();
            let result = symbolizer
                .symbolize_single(&src, Input::AbsAddr(addr))
                .unwrap()
                .into_sym()
                .unwrap();
            assert_eq!(result.name, "jitted_function");
            assert_eq!(result.addr, addr);
        });
}

/// Check that we find a perf map named after the PID used in a PID
/// namespace.
#[cfg(linux)]
#[test]
fn symbolize_process_perf_map_in_pid_namespace() {
    // The ID that the target sees itself as: being the first process in
    // a new PID namespace makes it PID 1 in there.
    const NS_TGID: u32 = 1;

    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");

    let tmp_dir = tempdir().unwrap();
    let tmp_path = tmp_dir.path().to_path_buf();

    // Unsharing a PID namespace places the calling thread's future
    // children in it. Use a dedicated thread to scope that change.
    let worker = thread::spawn(move || {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWPID) };
        assert_eq!(
            rc,
            0,
            "failed to unshare PID namespace: {}",
            io::Error::last_os_error()
        );

        let () = RemoteProcess::default()
            .pre_exec(move || unshare_with_private_tmp(&tmp_path))
            .exec_with_pids(&test_block, |pid, reported_pid, _addr| {
                assert_eq!(reported_pid, Pid::from(NS_TGID));
                assert_ne!(pid, reported_pid);

                let addr = unnamed_vma_addr(pid);
                let () = fs::write(
                    tmp_dir.path().join(format!("perf-{NS_TGID}.map")),
                    format!("{addr:x} 1 jitted_function\n"),
                )
                .unwrap();

                let src = Source::Process(Process::new(pid));
                let symbolizer = Symbolizer::new();
                let result = symbolizer
                    .symbolize_single(&src, Input::AbsAddr(addr))
                    .unwrap()
                    .into_sym()
                    .unwrap();
                assert_eq!(result.name, "jitted_function");
                assert_eq!(result.addr, addr);
            });
    });
    let () = worker.join().unwrap();
}

fn symbolize_permissionless_impl(pid: Pid, addr: Addr, _test_bin: &Path) {
    let process = Process::new(pid);
    assert!(process.map_files);

    let src = Source::Process(process);
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::PermissionDenied);

    let mut process = Process::new(pid);
    process.map_files = false;

    let src = Source::Process(process);
    let symbolizer = Symbolizer::new();
    let result = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(result.name, "_start");
}

/// Check that we can symbolize an address in a process using only
/// symbolic paths.
#[cfg(linux)]
#[fork]
#[test]
fn symbolize_process_symbolic_paths() {
    run_unprivileged_process_test(symbolize_permissionless_impl)
}

/// Check that we can symbolize an address residing in a zip archive, using
/// a custom APK dispatcher.
#[test]
fn symbolize_zip_with_custom_dispatch() {
    fn zip_dispatch(info: ApkMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        assert_eq!(info.member_path, Path::new("libtest-so.so"));

        let test_so = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join(info.member_path);

        let resolver = ElfResolver::open(test_so)?;
        Ok(Some(Box::new(resolver)))
    }

    fn zip_no_dispatch(info: ApkMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        assert_eq!(info.member_path, Path::new("libtest-so.so"));
        Ok(None)
    }

    fn test(dispatcher: impl ApkDispatch + 'static) {
        let test_zip = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test.zip");

        let mmap = Mmap::builder().exec().open(test_zip).unwrap();
        let (sym, the_answer_addr) = find_the_answer_fn_in_zip(&mmap);

        let src = Source::Process(Process::new(Pid::Slf));
        let symbolizer = Symbolizer::builder().set_apk_dispatcher(dispatcher).build();
        let result = symbolizer
            .symbolize_single(&src, Input::AbsAddr(the_answer_addr))
            .unwrap()
            .into_sym()
            .unwrap();

        assert_eq!(result.name, "the_answer");
        assert_eq!(result.addr, sym.addr);
    }

    let () = test(zip_dispatch);
    let () = test(zip_no_dispatch);
}

/// Check that we correctly propagate errors induced by a custom APK
/// dispatcher.
#[test]
fn symbolize_zip_with_custom_dispatch_errors() {
    fn zip_error_dispatch(_info: ApkMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        Err(Error::from(io::Error::new(
            io::ErrorKind::Unsupported,
            "induced error",
        )))
    }

    fn zip_delayed_error_dispatch(_info: ApkMemberInfo<'_>) -> Result<Option<Box<dyn Resolve>>> {
        #[derive(Debug)]
        struct Resolver;

        impl Symbolize for Resolver {
            fn find_sym(
                &self,
                _addr: Addr,
                _opts: &FindSymOpts,
            ) -> Result<Result<ResolvedSym<'_>, Reason>> {
                unimplemented!()
            }
        }

        impl TranslateFileOffset for Resolver {
            fn file_offset_to_virt_offset(&self, _file_offset: u64) -> Result<Option<Addr>> {
                Err(Error::from(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "induced error",
                )))
            }
        }

        Ok(Some(Box::new(Resolver)))
    }

    fn test(dispatcher: impl ApkDispatch + 'static) {
        let test_zip = Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test.zip");

        let mmap = Mmap::builder().exec().open(test_zip).unwrap();
        let (_sym, the_answer_addr) = find_the_answer_fn_in_zip(&mmap);

        let src = Source::Process(Process::new(Pid::Slf));
        let symbolizer = Symbolizer::builder().set_apk_dispatcher(dispatcher).build();
        let err = symbolizer
            .symbolize_single(&src, Input::AbsAddr(the_answer_addr))
            .unwrap_err();

        assert_eq!(err.to_string(), "induced error");
    }

    let () = test(zip_error_dispatch);
    let () = test(zip_delayed_error_dispatch);
}

/// Check that we fail symbolization if no kernel symbolization source
/// is provided.
#[test]
fn symbolize_kernel_no_valid_source() {
    let kernel = Kernel {
        kallsyms: MaybeDefault::None,
        vmlinux: MaybeDefault::None,
        kaslr_offset: Some(0),
        ..Default::default()
    };
    let src = Source::Kernel(kernel);
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::AbsAddr(0xc080a470))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::NotFound);
    assert!(
        err.to_string()
            .starts_with("failed to create kernel resolver"),
        "{err:?}"
    );
}

/// Make sure that we fail vmlinux based symbolization if the provided
/// address is less than the KASLR offset.
#[test]
fn symbolize_kernel_vmlinux_invalid_address() {
    let kernel = Kernel {
        kallsyms: MaybeDefault::None,
        vmlinux: MaybeDefault::Some(
            Path::new(&env!("CARGO_MANIFEST_DIR"))
                .join("data")
                .join("test-stable-addrs.bin"),
        ),
        kaslr_offset: Some(0xffffffff),
        ..Default::default()
    };
    let src = Source::Kernel(kernel);
    let symbolizer = Symbolizer::new();
    let err = symbolizer
        .symbolize_single(&src, Input::AbsAddr(0xfffffffe))
        .unwrap_err();
    assert_eq!(err.kind(), ErrorKind::InvalidInput);
    assert_eq!(
        err.to_string(),
        "address 0xfffffffe is less than KASLR offset (0xffffffff)",
        "{err:?}"
    );
}

/// Test symbolization of a kernel address present in a kallsyms style
/// file.
#[test]
fn symbolize_kernel_kallsyms() {
    fn test(vmlinux: MaybeDefault<PathBuf>) {
        let kernel = Kernel {
            kallsyms: MaybeDefault::from(
                Path::new(&env!("CARGO_MANIFEST_DIR"))
                    .join("data")
                    .join("kallsyms"),
            ),
            vmlinux,
            kaslr_offset: Some(0),
            ..Default::default()
        };
        let src = Source::Kernel(kernel);
        let symbolizer = Symbolizer::new();

        for offset in 0u16..20 {
            let symbolized = symbolizer
                .symbolize_single(&src, Input::AbsAddr(0xc080a470 + Addr::from(offset)))
                .unwrap();
            let init_task_sym = symbolized.into_sym().unwrap();
            assert_eq!(init_task_sym.name, "init_task");
            assert_eq!(init_task_sym.code_info, None);
            assert_eq!(init_task_sym.offset, usize::from(offset));
        }
    }

    test(MaybeDefault::None);
    // Provide a valid "vmlinux" file, but given that it does not
    // contain the address we attempt to symbolize we should end up
    // falling back to using kallsyms.
    test(MaybeDefault::Some(
        Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test-stable-addrs.bin"),
    ));
}

/// Test symbolization of a "kernel" address in an vmlinux ELF file.
#[test]
fn symbolize_kernel_vmlinux() {
    #[track_caller]
    fn test(kernel: Kernel, has_code_info: bool) {
        let src = Source::Kernel(kernel);
        let symbolizer = Symbolizer::new();
        let symbolized = symbolizer
            .symbolize_single(&src, Input::AbsAddr(0x2000200))
            .unwrap();
        let sym = symbolized.into_sym().unwrap();
        assert_eq!(sym.name, "factorial");
        assert_eq!(sym.addr, 0x2000200);

        if has_code_info {
            let code_info = sym.code_info.as_ref().unwrap();
            assert_ne!(code_info.dir, None);
            assert_eq!(code_info.file, OsStr::new("test-stable-addrs.c"));
            assert!(code_info.line.is_some());
        } else {
            assert_eq!(sym.code_info, None);
        }
    }

    let mut src = Kernel {
        kallsyms: MaybeDefault::None,
        // We use a fake vmlinux here for testing purposes, which really
        // is just a regular ELF file.
        vmlinux: MaybeDefault::Some(
            Path::new(&env!("CARGO_MANIFEST_DIR"))
                .join("data")
                .join("test-stable-addrs.bin"),
        ),
        kaslr_offset: Some(0),
        debug_syms: true,
        ..Default::default()
    };
    // Source has debug syms and we want to use them.
    test(src.clone(), true);

    // Source has debug syms, but we do not want to use them.
    src.debug_syms = false;
    test(src.clone(), false);

    // Source has no debug syms and we do not want to use them.
    src.vmlinux = MaybeDefault::Some(
        Path::new(&env!("CARGO_MANIFEST_DIR"))
            .join("data")
            .join("test-stable-addrs-no-dwarf.bin"),
    );
    test(src.clone(), false);

    // Source has no debug syms and we do want to use them.
    src.debug_syms = true;
    test(src.clone(), false);
}

/// Make sure that when the vmlinux (ELF) resolver reports a symbol of
/// *unknown* size (an ELF `st_size == 0` symbol, which we match only on
/// a best-effort basis), we give preference to a matching kallsyms
/// symbol instead of blindly trusting the imprecise ELF match.
#[test]
fn symbolize_kernel_unsized_elf() {
    let vmlinux = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");

    // `zero_size` is a function symbol of *unknown* size (ELF `st_size
    // == 0`). Its address is not fixed. So look it up dynamically.
    let isrc = inspect::source::Source::Elf(inspect::source::Elf::new(&vmlinux));
    let inspector = inspect::Inspector::new();
    let results = inspector
        .lookup(&isrc, &["zero_size"])
        .unwrap()
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
    assert_eq!(results.len(), 1, "{results:#x?}");
    let addr = results[0].addr;

    // The stand-along ELF resolver should resolve this address to
    // `zero_size`.
    let symbolizer = Symbolizer::new();
    let src = Source::Kernel(Kernel {
        kallsyms: MaybeDefault::None,
        vmlinux: MaybeDefault::Some(vmlinux.clone()),
        kaslr_offset: Some(0),
        // Use plain ELF symbols so that the `st_size == 0` handling is
        // exercised.
        debug_syms: false,
        ..Default::default()
    });
    let sym = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "zero_size");
    assert_eq!(sym.size, None);

    // kallsyms has a precise symbol covering the same address (think: a
    // BPF program or some other symbol only present there) and we
    // should report that.
    let mut kallsyms = NamedTempFile::new().unwrap();
    let () = kallsyms
        .write_all(format!("{addr:016x} t actual_ksym_func\n").as_bytes())
        .unwrap();

    let src = Source::Kernel(Kernel {
        kallsyms: MaybeDefault::Some(kallsyms.path().to_path_buf()),
        vmlinux: MaybeDefault::Some(vmlinux),
        kaslr_offset: Some(0),
        debug_syms: false,
        ..Default::default()
    });

    let sym = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap()
        .into_sym()
        .unwrap();
    assert_eq!(sym.name, "actual_ksym_func");
    assert_eq!(sym.addr, addr);
}

/// Test symbolization of a kernel address using vmlinux and the system
/// KASLR state.
#[test]
#[ignore = "test requires discoverable vmlinux file present"]
fn symbolize_kernel_system_vmlinux() {
    fn find_kernel_syms() -> Vec<(Addr, String)> {
        let mut file = File::open("/proc/kallsyms").unwrap();
        let mut content = String::new();
        let _cnt = file.read_to_string(&mut content).unwrap();
        let mut pairs = content
            .lines()
            .filter_map(|line| {
                let fields = line.split_ascii_whitespace().collect::<Vec<_>>();
                let (addr, ty, name, module) = match fields[..] {
                    [addr, ty, name] => (addr, ty, name, None),
                    [addr, ty, name, module] => (addr, ty, name, Some(module)),
                    _ => panic!("encountered unexpected kallsyms line: {line}"),
                };
                if !["D", "T", "t", "W"].contains(&ty) {
                    return None
                }
                // TODO: Eventually we need to support modules.
                if module.is_some() {
                    return None
                }
                let addr = Addr::from_str_radix(addr, 16).unwrap();
                Some((addr, name))
            })
            .collect::<Vec<_>>();
        let () = pairs.sort_by_key(|(addr, _name)| *addr);

        let seed = (SystemTime::now().duration_since(UNIX_EPOCH))
            .unwrap()
            .as_secs();
        println!("Using seed: {seed}");

        let rng = Rng::with_seed(seed);
        let pairs = (0..20)
            .filter_map(|_| {
                let idx = rng.rand_u32() as usize % pairs.len();
                let addr = pairs[idx].0;
                // Make sure that this address is unique by checking that the
                // previous and following ones are different. We ignore
                // duplicate addresses (aliases symbols), because
                // symbolization results won't be unambiguous.
                if let Some(idx) = idx.checked_sub(1) {
                    if let Some((addr_, _name)) = pairs.get(idx) {
                        if *addr_ == addr {
                            return None
                        }
                    }
                }
                if let Some(idx) = idx.checked_add(1) {
                    if let Some((addr_, _name)) = pairs.get(idx) {
                        if *addr_ == addr {
                            return None
                        }
                    }
                }
                let name = pairs[idx].1;
                Some((addr, name.to_string()))
            })
            .collect::<Vec<_>>();

        pairs
    }

    let syms = find_kernel_syms();
    let kernel = Kernel {
        kallsyms: MaybeDefault::None,
        ..Default::default()
    };
    let src = Source::Kernel(kernel);
    let symbolizer = Symbolizer::new();
    let symbolized = symbolizer
        .symbolize(
            &src,
            Input::AbsAddr(
                syms.iter()
                    .map(|(addr, _name)| *addr)
                    .collect::<Vec<_>>()
                    .as_slice(),
            ),
        )
        .unwrap();
    assert_eq!(symbolized.len(), syms.len());
    for (i, sym) in symbolized.iter().enumerate() {
        let sym = sym
            .as_sym()
            .unwrap_or_else(|| panic!("failed to symbolize {:x?}", syms[i]));
        // We have seen cases where symbols were suffixed with LLVM
        // specific prefixes in kallsyms but not in the ELF file. But,
        // in all likelihood, that can happen the other way around as
        // well..
        // E.g.,
        //   left: "fanotify_free_mark"
        //   right: "fanotify_free_mark.llvm.12215866716532162847"
        assert!(
            sym.name.starts_with(&syms[i].1) || syms[i].1.starts_with(sym.name.as_ref()),
            "{sym:?} | {:?}",
            syms[i]
        );
    }
}

/// Test symbolization of a kernel address inside a BPF program.
#[cfg(linux)]
#[test]
fn symbolize_kernel_bpf_program() {
    with_bpf_symbolization_target_addrs(|handle_getpid, subprogram| {
        let kernel = Kernel {
            vmlinux: MaybeDefault::None,
            // KASLR offset shouldn't have any effect for BPF program
            // symbolization.
            kaslr_offset: Some(u64::MAX),
            ..Default::default()
        };
        let src = Source::Kernel(kernel);
        let symbolizer = Symbolizer::new();
        let result = symbolizer
            .symbolize(&src, Input::AbsAddr(&[handle_getpid, subprogram]))
            .unwrap();
        let handle_getpid_sym = result[0].as_sym().unwrap();
        assert!(
            handle_getpid_sym.name.ends_with("handle__getpid"),
            "{}",
            handle_getpid_sym.name
        );
        assert_eq!(
            handle_getpid_sym.module,
            Some(Cow::from(OsStr::new("[bpf]")))
        );
        let code_info = handle_getpid_sym.code_info.as_ref().unwrap();
        assert_eq!(code_info.dir, None);
        assert_eq!(
            Path::new(&code_info.file).file_name(),
            Some(OsStr::new("getpid.bpf.c"))
        );
        assert_eq!(code_info.line, Some(33));
        assert_ne!(code_info.column, None);

        let subprogram_sym = result[1].as_sym().unwrap();
        assert!(
            subprogram_sym.name.ends_with("subprogram"),
            "{}",
            subprogram_sym.name
        );
        assert_eq!(subprogram_sym.module, Some(Cow::from(OsStr::new("[bpf]"))));
        let code_info = subprogram_sym.code_info.as_ref().unwrap();
        assert_eq!(code_info.dir, None);
        assert_eq!(
            Path::new(&code_info.file).file_name(),
            Some(OsStr::new("getpid.bpf.c"))
        );
        assert_eq!(code_info.line, Some(15));
        assert_ne!(code_info.column, None);
    })
}

/// Test symbolization of a kernel module address using DWARF debug
/// information from a `.ko` file.
#[test]
#[ignore = "test requires loaded test_hexdump module and more"]
fn symbolize_kernel_module_dwarf() {
    // Find a function belonging to the `test_hexdump` module in
    // `/proc/kallsyms`.
    let kallsyms = read_file("/proc/kallsyms").unwrap();
    let kallsyms = str::from_utf8(&kallsyms).unwrap();
    let (addr, name) = kallsyms
        .lines()
        .find_map(|line| {
            let mut parts = line.split_ascii_whitespace();
            let addr = parts.next()?;
            let _ty = parts.next()?;
            let name = parts.next()?;
            let module = parts.next()?;

            if name != "cleanup_module" || module != "[test_hexdump]" {
                return None;
            }
            let addr = Addr::from_str_radix(addr, 16).ok()?;
            (addr != 0).then(|| (addr, name.to_string()))
        })
        .expect("no `cleanup_module` symbol found for [test_hexdump] in /proc/kallsyms");

    // Symbolize the address using the default Kernel source, which
    // consults `/proc/modules`, depmod, and the .ko file's DWARF data.
    let src = Source::Kernel(Kernel::default());
    let symbolizer = Symbolizer::new();
    let symbolized = symbolizer
        .symbolize_single(&src, Input::AbsAddr(addr))
        .unwrap();
    let sym = symbolized
        .into_sym()
        .unwrap_or_else(|| panic!("failed to symbolize `{name}` at {addr:#x}"));

    // The DWARF resolver should report source code information that is
    // only present in the .ko's debug sections.
    let code_info = sym.code_info.unwrap();
    assert_eq!(code_info.file, OsStr::new("test_hexdump.c"),);
    assert!(
        code_info.line.is_some(),
        "expected a line number in source info",
    );
}

/// Symbolize a normalized address from a binary with an artificially
/// inflated ELF segment.
///
/// This is a regression test for the case that a program header
/// with a memory size greater than file size is located before a
/// program header that would otherwise match the file offset. Refer
/// to commit 1a4e10740652 ("Use file size in file offset -> virtual
/// offset translation").
#[cfg(linux)]
#[test]
fn symbolize_normalized_large_memsize() {
    let test_block = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-block.bin");
    let () = RemoteProcess::default().exec(&test_block, |pid, addr| {
        let normalizer = normalize::Normalizer::new();
        let normalized = normalizer
            .normalize_user_addrs(pid, [addr].as_slice())
            .unwrap();

        assert_eq!(normalized.outputs.len(), 1);
        assert_eq!(normalized.meta.len(), 1);
        let file_offset = normalized.outputs[0].0;

        let elf = Elf::new(&test_block);
        let src = Source::Elf(elf);
        let symbolizer = Symbolizer::new();
        let sym = symbolizer
            .symbolize_single(&src, Input::FileOffset(file_offset))
            .unwrap()
            .into_sym()
            .unwrap();
        assert_eq!(sym.name, "_start");
    });
}

/// Make sure that registering an [`ElfResolver`] with a [`Symbolizer`]
/// fails if one is already present for a given path.
#[test]
fn register_an_existing_elfresolver() {
    let bin_name = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");

    let resolver = Rc::new(ElfResolver::open(&bin_name).unwrap());
    let mut symbolizer = Symbolizer::new();
    let () = symbolizer
        .register_elf_resolver(&bin_name, Rc::clone(&resolver))
        .unwrap();

    let err = symbolizer
        .register_elf_resolver(&bin_name, Rc::clone(&resolver))
        .unwrap_err();

    assert_eq!(err.kind(), ErrorKind::AlreadyExists);
}

/// Make sure that creating an [`ElfResolver`] from a non-existing file
/// fails with an actual error instead of panicking.
#[test]
fn create_elf_resolver_from_non_existing_path() {
    let path = Path::new("/This/Path/Does.Not/Exist");
    let err = ElfResolver::open(path).unwrap_err();

    assert_eq!(err.kind(), ErrorKind::NotFound);
}

/// Make sure that [`ElfResolver::open_with_debug_dirs`] can be created and
/// registered successfully.
#[test]
fn create_elf_resolver_with_debug_dirs() {
    let bin_name = Path::new(&env!("CARGO_MANIFEST_DIR"))
        .join("data")
        .join("test-stable-addrs.bin");

    let debug_dirs = vec![PathBuf::from("/usr/lib/debug")];
    let resolver = ElfResolver::open_with_debug_dirs(&bin_name, &debug_dirs).unwrap();
    let mut symbolizer = Symbolizer::new();
    let () = symbolizer
        .register_elf_resolver(&bin_name, Rc::new(resolver))
        .unwrap();
}

/// Make sure that [`ElfResolver::open_with_debug_dirs`] fails for a
/// non-existing file.
#[test]
fn create_elf_resolver_with_debug_dirs_non_existing_path() {
    let path = Path::new("/This/Path/Does.Not/Exist");
    let debug_dirs = vec![PathBuf::from("/usr/lib/debug")];
    let err = ElfResolver::open_with_debug_dirs(path, &debug_dirs).unwrap_err();

    assert_eq!(err.kind(), ErrorKind::NotFound);
}
