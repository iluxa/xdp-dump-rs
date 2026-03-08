// Copyright (c) 2026 Ilya Gavrilov <gilyav@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use std::{
    io,
    mem::MaybeUninit,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
    thread,
    time::Duration,
};

pub struct TimeHelper {
    offset: Arc<AtomicI64>,
    period: Duration,
}

impl TimeHelper {
    pub fn new(period: Duration) -> Self {
        let s = Self {
            offset: Arc::new(AtomicI64::new(0)),
            period,
        };
        let o = compute_mono_to_real_offset_ns();
        if o.is_ok() {
            s.offset.store(o.unwrap(), Ordering::Relaxed);
        }

        let offset = s.offset.clone();
        let period = s.period;
        let _ = thread::spawn(move || {
            loop {
                match compute_mono_to_real_offset_ns() {
                    Ok(off) => {
                        offset.store(off, Ordering::Relaxed);
                    }
                    Err(_e) => {}
                }
                thread::sleep(period);
            }
        });
        s
    }

    pub fn get_real_time(&self, mono: u64) -> u64 {
        self.offset.load(Ordering::Relaxed) as u64 + mono
    }
}

fn compute_mono_to_real_offset_ns() -> io::Result<i64> {
    // Midpoint trick reduces jitter:
    let rt1 = clock_gettime_ns(libc::CLOCK_REALTIME)?;
    let mono = clock_gettime_ns(libc::CLOCK_MONOTONIC)?;
    let rt2 = clock_gettime_ns(libc::CLOCK_REALTIME)?;
    let rt_mid = (rt1 + rt2) / 2;
    Ok(rt_mid - mono)
}

fn clock_gettime_ns(clock_id: libc::clockid_t) -> io::Result<i64> {
    let mut ts = MaybeUninit::<libc::timespec>::uninit();
    let rc = unsafe { libc::clock_gettime(clock_id, ts.as_mut_ptr()) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let ts = unsafe { ts.assume_init() };
    Ok(ts.tv_sec * 1_000_000_000 + ts.tv_nsec)
}
