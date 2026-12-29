[![pipeline](https://github.com/libbpf/blazesym/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/libbpf/blazesym/actions/workflows/test.yml)
[![crates.io](https://img.shields.io/crates/v/blazesym-c.svg)](https://crates.io/crates/blazesym-c)
[![rustc](https://img.shields.io/badge/rustc-1.88+-blue.svg)](https://blog.rust-lang.org/2025/06/26/Rust-1.88.0/)

blazesym-c
==========

- [Changelog](CHANGELOG.md)

**blazesym-c** provides C language bindings for the [**blazesym**][blazesym]
library.

The Rust crate version follows Cargo's [semantic versioning rules][cargo-semver]
for the Rust API. The C interface has a separate version:
`package.metadata.capi.library.version` in
[Cargo.toml](Cargo.toml) defines the authoritative C ABI version and the
shared library's SONAME (or other platform equivalent) derives from that.

## Build & Use
**blazesym-c** requires a standard Rust toolchain and can be built using
the Cargo project manager (e.g., `cargo build`).

The build will produce `libblazesym_c.a` as well as `libblazesym_c.so` in
the respective target folder (e.g., `<project-root>/target/debug/`).

In your C programs include [`blazesym.h`](include/blazesym.h) (provided as part
of the crate) from your source code and then link against the static or
shared library, respectively. When linking statically, you may also need
to link:
```text
-lrt -ldl -lpthread -lm
```

An example of usage of the C API is in available in **libbpf-bootstrap**:
<https://github.com/libbpf/libbpf-bootstrap/blob/master/examples/c/profile.c>

This example periodically samples the running process of every processor
in a system and prints their stack traces.

A detailed [documentation of the C API](https://docs.rs/blazesym-c/latest/)
is available as part of the Rust documentation or can be generated locally from
the current repository snapshot using `cargo doc`.

### Packaging with cargo-c

With [cargo-c] installed, run this command from the repository root to
stage an installation under `stage/`.

```sh
cargo cinstall --package blazesym-c --prefix /usr --destdir "$PWD/stage"
```

The staged install includes `blazesym.h`, the static and shared libraries,
and `blazesym_c.pc` for `pkg-config`.

[blazesym]: https://crates.io/crates/blazesym
[cargo-c]: https://github.com/lu-zero/cargo-c
[cargo-semver]: https://doc.rust-lang.org/cargo/reference/resolver.html#semver-compatibility
