Unreleased
----------
- Report best effort contextual information in `blaze_sym::module` and
  `blaze_sym::addr` on symbolization error
- Removed unsound Rust `From` implementations for C input structs
  containing raw pointers


0.1.12
------
- Bumped maximum supported `blazesym` dependency to `0.2.8`


0.1.11
------
- Bumped `blazesym` dependency to `0.2.7`


0.1.10
------
- Bumped maximum supported `blazesym` dependency to `0.2.6`


0.1.9
-----
- Bumped maximum supported `blazesym` dependency to `0.2.5`


0.1.8
-----
- Added `blaze_symbolizer_opts::process_dispatch` providing process
  dispatch functionality
- Bumped maximum supported `blazesym` dependency to `0.2.4`
- Bumped minimum supported Rust version to `1.88`


0.1.7
-----
- Bumped maximum supported `blazesym` dependency to `0.2.3`


0.1.6
-----
- Added `BLAZE_{NORMALIZE,SYMBOLIZE}_REASON_IGNORED_ERROR` constants


0.1.5
-----
- Bumped `blazesym` dependency to `0.2.0`


0.1.4
-----
- Bumped `blazesym` dependency to `0.2.0-rc.5`


0.1.3
-----
- Fixed potential panic when normalizing vDSO addresses


0.1.2
-----
- Introduced `blaze_user_meta_sym` meta data variant
  - Added support for normalization of vDSO addresses
- Added shorter `blaze_user_meta_kind` constants
  - Deprecated `BLAZE_USER_META_KIND_BLAZE_USER_META_*` constants
- Bumped `blazesym` dependency to `0.2.0-rc.4`


0.1.1
-----
- Lowered minimum supported Rust version to `1.70`


0.1.0
-----
- Introduced `blaze_trace` function for tapping into the library's
  tracing functionality
- Added `apk_to_elf` attribute to `blaze_normalize_opts`
- Added `size` and `module` attributes to `blaze_sym` type
- Added additional reserved bytes to various types
- Adjusted various enum types to be mere typedefs
- Changed `size` attribute of `blaze_sym_info` to be signed
- Changed `blaze_user_meta_kind` to be represented as `uint8_t`
- Renamed `kernel_image` member of `blaze_symbolize_src_kernel` to
  `vmlinux`
- Renamed `obj_file_name` member of `blaze_sym_info` to `module`
- Renamed `map_files` member of `blaze_symbolize_src_process` to
  `no_map_files` and inverted its meaning
- Added support for disabling `kallsyms` and `vmlinux` to
  `blaze_symbolize_src_kernel`
- Added `blaze_symbolize_cache_elf` for caching of ELF data
- Added `blaze_symbolize_cache_process` for caching of process VMA
  metadata
- Bumped `blazesym` dependency to `0.2.0-rc.3`


0.1.0-rc.2
----------
- Fixed various functions accepting `uintptr_t` addresses, when they
  really should be using `uint64_t`
- Introduced `blaze_read_elf_build_id` helper
- Bumped `blazesym` dependency to `0.2.0-rc.2`


0.1.0-rc.1
----------
- Added `procmap_query_ioctl` attribute to `blaze_normalizer_opts`
- Renamed `blaze_result` to `blaze_syms`
  - Renamed `blaze_result_free` to `blaze_syms_free`
- Renamed `cache_maps` attribute of `blaze_normalizer_opts` to
  `cache_vmas`
- Introduced `blaze_supports_procmap_query` helper
- Bumped `blazesym` dependency to `0.2.0-rc.1`


0.1.0-rc.0
----------
- Added `debug_dirs` attribute to `blaze_symbolizer_opts`
- Added `cache_maps` attribute to `blaze_normalizer_opts`
- Introduced `blaze_err` enum and adjusted all fallible functions to
  set a thread local error
  - Introduced `blaze_err_last` to retrieve the last error
  - Introduced `blaze_err_str` function to convert errors to textual
    representation
- Introduced `blaze_normalize_opts` and added
  `blaze_normalize_user_addrs_opts` to use it
  - Removed `blaze_normalize_user_addrs_sorted` function
- Introduced `blaze_normalize_reason` type
  - Added `reason` attribute to `blaze_user_meta_unknown`
  - Added `blaze_normalize_reason_str` to retrieve textual representation
- Introduced `blaze_symbolize_reason` type
  - Added `reason` attribute to `blaze_sym`
  - Added `blaze_symbolize_reason_str` to retrieve textual representation
- Added `blaze_symbolize_elf_file_offsets` function for symbolization of
  file offsets
- Added support for transparently working with input data not in accordance with
  Rust's alignment requirements
- Removed `BLAZE_INPUT` macro
- Bumped `blazesym` dependency to `0.2.0-rc.0`


0.1.0-alpha.1
-------------
- Included `blazesym.h` header file in release package


0.1.0-alpha.0
-------------
- Added constructs for forward & backward compatibility:
  - Added `type_size` member to input types and `BLAZE_INPUT` macro for
    initialization
  - Reserved trailing padding bytes to ensure zero initialization
  - Reserved space for future extension in output types
- Added `blaze_normalizer_new_opts` function and `blaze_normalizer_opts` type
- Added `auto_reload` attribute to `blaze_symbolizer_opts`
- Renamed various symbolization functions to closer reflect Rust terminology
- Renamed `BLAZE_SYM_UNKNOWN` enum variant to `BLAZE_SYM_UNDEF`
- Added `perf_map` and `map_files` members to `blaze_symbolize_src_process` type


blazesym-0.2.0-alpha.8
----------------------
- Latest `blazesym` release containing C API bindings
  - Moving forward these bindings will be versioned and published separately
    from the `blazesym` Rust library
