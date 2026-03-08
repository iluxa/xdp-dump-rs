// Copyright (c) 2026 Ilya Gavrilov <gilyav@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{mem, os::fd::AsRawFd};

use anyhow::{Context, Result};
use aya::maps::RingBuf;
use aya::{
    Ebpf,
    programs::{Xdp, XdpFlags},
};
use bytemuck::{Pod, Zeroable};
use clap::Parser;
use log::info;
use log::{debug, warn};
use std::collections::HashMap;
use std::time::Duration;
mod pcap_dumper;
use pcap_dumper::PcapDumper;
mod timehelpers;
use getifaddrs;
use timehelpers::TimeHelper;
use tokio::io::unix::AsyncFd;
use tokio::select;
use tokio::signal;

pub const MAX_MTU: usize = 1600;

fn parse_size(s: &str) -> Result<u64, String> {
    let s = s.trim();
    let (num, mult) = match s.chars().last() {
        Some('K' | 'k') => (&s[..s.len() - 1], 1024u64),
        Some('M' | 'm') => (&s[..s.len() - 1], 1024 * 1024),
        Some('G' | 'g') => (&s[..s.len() - 1], 1024 * 1024 * 1024),
        _ => (s, 1),
    };
    num.trim()
        .parse::<u64>()
        .map(|n| n * mult)
        .map_err(|_| format!("invalid size '{s}': expected number with optional K/M/G suffix"))
}

#[repr(C)]
#[derive(Debug, Copy, Clone, Pod, Zeroable)]
pub struct PacketBuffer {
    pub timestamp: u64,
    pub size: u32,
    pub iface_id: u32,
    pub buf: [u8; 1600],
}

#[derive(Debug, Parser)]
#[command(version, about, long_about = None, arg_required_else_help = true)]
struct Opt {
    #[clap(short, long)]
    ifaces: String,

    #[clap(short, long, default_value = "pcaps")]
    output: String,

    #[clap(long, default_value = "10M", value_parser = parse_size)]
    pcap_file_max_size: u64,

    #[clap(long, default_value = "100M", value_parser = parse_size)]
    pcap_total_max_size: u64,
}

fn main() {
    // Rust ignores SIGPIPE by default; reset to SIG_DFL so broken-pipe
    // kills the process cleanly instead of panicking in println!.
    unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            if let Err(e) = async_main().await {
                eprintln!("error: {e:#}");
                std::process::exit(1);
            }
        });
}

async fn async_main() -> anyhow::Result<()> {
    let opt = Opt::parse();

    let Opt {
        ifaces,
        output,
        pcap_file_max_size,
        pcap_total_max_size,
    } = opt;

    if pcap_file_max_size >= pcap_total_max_size {
        return Err(anyhow::anyhow!(
            "pcap_file_max_size must be less than pcap_total_max_size"
        ));
    }

    env_logger::init();

    // Bump the memlock rlimit. This is needed for older kernels that don't use the
    // new memcg based accounting, see https://lwn.net/Articles/837122/
    let rlim = libc::rlimit {
        rlim_cur: libc::RLIM_INFINITY,
        rlim_max: libc::RLIM_INFINITY,
    };
    let ret = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &rlim) };
    if ret != 0 {
        debug!("remove limit on locked memory failed, ret is: {ret}");
    }

    // This will include your eBPF object file as raw bytes at compile-time and load it at
    // runtime. This approach is recommended for most real-world use cases. If you would
    // like to specify the eBPF program at runtime rather than at compile-time, you can
    // reach for `Bpf::load_file` instead.
    let mut ebpf = aya::Ebpf::load(aya::include_bytes_aligned!(concat!(
        env!("OUT_DIR"),
        "/xdp-dump-rs"
    )))?;
    match aya_log::EbpfLogger::init(&mut ebpf) {
        Err(e) => {
            // This can happen if you remove all log statements from your eBPF program.
            warn!("failed to initialize eBPF logger: {e}");
        }
        Ok(logger) => {
            let mut logger = AsyncFd::with_interest(logger, tokio::io::Interest::READABLE)?;
            tokio::task::spawn(async move {
                loop {
                    let mut guard = logger.readable_mut().await.unwrap();
                    guard.get_inner_mut().flush();
                    guard.clear_ready();
                }
            });
        }
    }
    let mut pcap_dump_interfaces = HashMap::new();
    let program: &mut Xdp = ebpf.program_mut("xdp_dump_rs").unwrap().try_into()?;
    program.load()?;
    for iface in ifaces.split(',') {
        let Ok(if_num) = getifaddrs::if_nametoindex(iface) else {
            panic!("No such interface {}", iface)
        };

        println!("Adding interface {} ({})", if_num, iface);
        if pcap_dump_interfaces
            .insert(if_num, iface.to_string())
            .is_some()
        {
            anyhow::bail!("duplicate interface id {} ({})", if_num, iface);
        }

        let mode = [XdpFlags::DRV_MODE, XdpFlags::SKB_MODE]
            .into_iter()
            .find(|&flags| program.attach(&iface, flags).is_ok())
            .with_context(|| format!("failed to attach XDP to {iface} in any mode"))?;
        info!("attached XDP to {iface} in mode {mode:?}");
    }
    let mut dumper = PcapDumper::new(
        pcap_dump_interfaces,
        output,
        pcap_file_max_size,
        pcap_total_max_size,
    );

    let ctrl_c = signal::ctrl_c();
    println!("Waiting for Ctrl-C...");

    let _ = select! {
        _ = ctrl_c => {println!("Received Ctrl-C")},
        result = process_ringbuf(&mut ebpf, &mut dumper) => {
            if let Err(e) = result {
                eprintln!("process_ringbuf error: {e:#}");
            }
        },
    };
    println!("Exiting...");

    Ok(())
}

fn parse_event(bytes: &[u8]) -> Option<&PacketBuffer> {
    if bytes.len() < mem::size_of::<PacketBuffer>() {
        return None;
    }

    let ptr = bytes.as_ptr();
    if (ptr as usize) % align_of::<PacketBuffer>() != 0 {
        return None;
    }
    Some(unsafe { &*(ptr as *const PacketBuffer) })
}

async fn process_ringbuf(ebpf: &mut Ebpf, dumper: &mut PcapDumper<'_>) -> anyhow::Result<()> {
    println!("Processing ring buffer...");
    let mut ring = RingBuf::try_from(ebpf.map_mut("PACKET_RINGBUF").unwrap())?;
    let async_fd = AsyncFd::new(ring.as_raw_fd()).context("AsyncFd::new failed")?;
    let time_helper = TimeHelper::new(Duration::from_secs(10));

    loop {
        let mut guard = async_fd.readable().await.context("readable.await")?;
        loop {
            match ring.next() {
                Some(rec) => {
                    let bytes = rec.as_ref().to_vec(); // copy required: rec holds &mut ConsumerPos
                    drop(rec); // consume ring buf item; release mutable borrow
                    if let Some(ev) = parse_event(&bytes) {
                        dumper
                            .write_packet(
                                ev.iface_id,
                                &ev.buf,
                                time_helper.get_real_time(ev.timestamp),
                            )
                            .await
                            .context("write_packet failed")?;
                    } else {
                        println!("Invalid event");
                    }
                }
                None => break,
            }
        }
        guard.clear_ready();
        tokio::task::yield_now().await;
    }
}
