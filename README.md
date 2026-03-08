# xdp-dump-rs

High-performance XDP-based packet capture tool that writes rotating PCAPng files. Captures IPv4 traffic from one or more network interfaces using eBPF/XDP for minimal overhead.

## Features

- **Multi-interface capture**: capture from multiple interfaces simultaneously (`-i eth0,eth1`)
- **Rotating PCAPng output**: per-file size limit (`--pcap-file-max-size`) and total storage cap (`--pcap-total-max-size`) with automatic oldest-file deletion
- **Configurable output directory**: `-o /path/to/pcaps`
- **XDP mode auto-fallback**: tries driver (native) mode first, falls back to SKB (generic) mode automatically
- **Async ring buffer drain**: zero-copy packet path from XDP ring buffer to disk via async I/O

## Prerequisites

1. Stable Rust toolchain: `rustup toolchain install stable`
2. Nightly Rust toolchain with rust-src: `rustup toolchain install nightly --component rust-src`
3. bpf-linker: `cargo install bpf-linker`

## Build & Run

```sh
# Build (also compiles the eBPF program via build script)
cargo build

# Capture on loopback
sudo target/debug/xdp-dump-rs --ifaces lo

# Capture on multiple interfaces with custom output dir
sudo RUST_LOG=info target/debug/xdp-dump-rs --ifaces eth0,eth1 --output /tmp/pcaps

# Custom file rotation limits
sudo target/debug/xdp-dump-rs --ifaces eth0 --pcap-file-max-size 64M --pcap-total-max-size 512M

# Release build
cargo build --release
sudo target/release/xdp-dump-rs --ifaces eth0
```

The binary requires root privileges to load and attach XDP programs.

## Architecture

```
Network interface
  → XDP hook (eBPF: xdp_dump_rs)        # captures IPv4 packets in-kernel
  → PACKET_RINGBUF (BPF ring buffer)     # 64 MiB lock-free queue
  → process_ringbuf() async loop         # userspace drain via tokio AsyncFd
  → PcapDumper::write_packet()           # rotating file writer
  → ./pcaps/<timestamp>_<seq>.pcap       # PCAPng format
```

The workspace has two crates:
- **`xdp-dump-rs`** — userspace binary (loads eBPF, drains ring buffer, writes PCAPng)
- **`xdp-dump-rs-ebpf`** — eBPF program (`no_std`/`no_main`, built with nightly + bpf-linker)

## License

With the exception of eBPF code, xdp-dump-rs is distributed under the terms
of either the [MIT license] or the [Apache License] (version 2.0), at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this crate by you, as defined in the Apache-2.0 license, shall
be dual licensed as above, without any additional terms or conditions.

### eBPF

All eBPF code is distributed under either the terms of the
[GNU General Public License, Version 2] or the [MIT license], at your
option.

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in this project by you, as defined in the GPL-2 license, shall be
dual licensed as above, without any additional terms or conditions.

[Apache license]: LICENSE-APACHE
[MIT license]: LICENSE-MIT
[GNU General Public License, Version 2]: LICENSE-GPL2
