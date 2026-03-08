// Copyright (c) 2026 Ilya Gavrilov <gilyav@gmail.com>
// SPDX-License-Identifier: GPL-2.0 OR MIT

#![no_std]
#![no_main]

use core::mem;

use aya_ebpf::{
    bindings::xdp_action,
    cty::c_void,
    helpers::{bpf_ktime_get_ns, bpf_xdp_load_bytes},
    macros::{map, xdp},
    maps::RingBuf,
    programs::XdpContext,
};
use network_types::eth::{EthHdr, EtherType};

pub const MAX_MTU: usize = 1600;

#[derive(Debug, Copy, Clone)]
#[repr(C)]
pub struct PacketBuffer {
    pub timestamp: u64,
    pub size: u32,
    pub iface_id: u32,
    pub buf: [u8; MAX_MTU],
}

#[map(name = "PACKET_RINGBUF")]
static mut PACKET_RINGBUF: RingBuf = RingBuf::with_byte_size(64 * 1024 * 1024, 0);

#[xdp]
pub fn xdp_dump_rs(ctx: XdpContext) -> u32 {
    match try_xdp_dump_rs(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

#[inline(always)]
fn ptr_at<T>(ctx: &XdpContext, offset: usize) -> Result<*const T, ()> {
    let start = ctx.data();
    let end = ctx.data_end();
    let len = mem::size_of::<T>();

    if start + offset + len > end {
        return Err(());
    }

    Ok((start + offset) as *const T)
}

fn try_xdp_dump_rs(ctx: XdpContext) -> Result<u32, ()> {
    let ether: *const EthHdr = ptr_at(&ctx, 0)?;
    match unsafe { (*ether).ether_type() } {
        Ok(EtherType::Ipv4) => {}
        _ => return Ok(xdp_action::XDP_PASS),
    }
    // info!(&ctx, "received an IP packet");
    dump_packet(&ctx);
    Ok(xdp_action::XDP_PASS)
}

fn dump_packet(ctx: &XdpContext) {
    // Clamp packet length first so we can safely reserve and always release the entry.
    let Some(len_u32) = clamp_len(ctx) else {
        return;
    };
    let len = len_u32 as usize;
    #[allow(static_mut_refs)]
    unsafe {
        if let Some(mut buf) = PACKET_RINGBUF.reserve::<PacketBuffer>(0) {
            let tstamp = bpf_ktime_get_ns();
            let b = buf.as_mut_ptr();
            (*b).size = len as u32;
            (*b).iface_id = ctx.ingress_ifindex() as u32;
            (*b).timestamp = tstamp;
            let Some(len) = clamp_len(&ctx) else {
                buf.discard(0);
                return;
            };
            if len > 0 {
                bpf_xdp_load_bytes(
                    ctx.ctx,
                    0,
                    (*buf.as_mut_ptr()).buf.as_mut_ptr() as *mut c_void,
                    len as u32,
                );
            }
            buf.submit(0);
        }
    }
}

#[inline(always)]
fn clamp_len(ctx: &XdpContext) -> Option<u32> {
    let data = ctx.data() as usize;
    let data_end = ctx.data_end() as usize;

    // Prove non-negative length
    if data_end < data {
        return None;
    }

    let mut len = data_end - data;

    // Prove an upper bound (constant)
    if len > MAX_MTU {
        len = MAX_MTU;
    }

    Some(len as u32)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
