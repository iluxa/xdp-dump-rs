// Copyright (c) 2026 Ilya Gavrilov <gilyav@gmail.com>
// SPDX-License-Identifier: MIT OR Apache-2.0

use anyhow::{Context, Result};
use pcap_file_tokio::DataLink;
use pcap_file_tokio::pcapng::PcapNgWriter;
use pcap_file_tokio::pcapng::blocks::enhanced_packet::EnhancedPacketBlock;

use lazy_static::lazy_static;
use pcap_file_tokio::pcapng::blocks::interface_description::{
    InterfaceDescriptionBlock, InterfaceDescriptionOption,
};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use std::{borrow::Cow, path::PathBuf};
use tokio::fs::{self, File};
use tokio::io::AsyncSeekExt;

lazy_static! {
    static ref TIMESTAMP: u128 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("SystemTime before UNIX_EPOCH")
        .as_millis();
}

pub struct PcapDumper<'a> {
    idbs: BTreeMap<u32, InterfaceDescriptionBlock<'a>>,
    idbs_map: HashMap<u32, u32>,
    dir_path: PathBuf,
    max_file_size: u64,
    max_total_size: u64,

    current: Option<PcapNgWriter<File>>,
    current_file_size: u64,
    current_total_size: u64,
    seq: u64,
    head_seq: u64,
}

impl PcapDumper<'_> {
    pub fn new(
        interfaces: HashMap<u32, String>,
        dir_path: impl Into<PathBuf>,
        max_file_size: u64,
        max_total_size: u64,
    ) -> Self {
        let mut idbs = BTreeMap::new();
        let mut idbs_map = HashMap::new();
        let mut map_id = 0;
        interfaces.into_iter().for_each(|(id, iface)| {
            let mut idb = InterfaceDescriptionBlock {
                linktype: DataLink::ETHERNET,
                snaplen: 65535,
                options: vec![],
            };
            idb.options.push(InterfaceDescriptionOption::IfTsResol(9));
            idb.options
                .push(InterfaceDescriptionOption::IfName(iface.into()));
            idbs.insert(id, idb);
            idbs_map.insert(id, map_id);
            map_id += 1;
        });
        Self {
            idbs,
            idbs_map,
            dir_path: dir_path.into(),
            max_file_size,
            max_total_size,
            current: None,
            current_file_size: 0,
            current_total_size: 0,
            seq: 0,
            head_seq: 0,
        }
    }

    async fn open_new_file(&mut self) -> Result<()> {
        fs::create_dir_all(&self.dir_path)
            .await
            .with_context(|| format!("Failed to create directory {}", self.dir_path.display()))?;

        if self.max_total_size != 0 {
            self.current_total_size += self.current_file_size;
            while self.current_total_size > self.max_total_size && self.head_seq < self.seq {
                let old_path = self
                    .dir_path
                    .join(format!("{}_{}.pcap", *TIMESTAMP, self.head_seq));
                let old_size = fs::metadata(&old_path)
                    .await
                    .with_context(|| format!("metadata for {}", old_path.display()))?
                    .len();
                fs::remove_file(&old_path)
                    .await
                    .with_context(|| format!("remove {}", old_path.display()))?;
                self.current_total_size = self.current_total_size.saturating_sub(old_size);
                self.head_seq += 1;
            }
        }

        let file_path = self
            .dir_path
            .join(format!("{}_{}.pcap", *TIMESTAMP, self.seq));
        let file = File::create(&file_path)
            .await
            .with_context(|| format!("Failed to create file {}", file_path.display()))?;

        let mut writer = PcapNgWriter::new(file).await.unwrap();

        for id in self.idbs.keys() {
            writer
                .write_pcapng_block(self.idbs[id].clone())
                .await
                .with_context(|| {
                    format!("Failed to write IDB block for file {}", file_path.display())
                })?;
        }

        self.current_file_size = writer
            .get_mut()
            .stream_position()
            .await
            .context("get file position")?;
        self.current = Some(writer);
        self.seq += 1;
        Ok(())
    }

    fn should_rotate(&self, next_packet_len: usize) -> bool {
        if self.max_file_size == 0 {
            return false;
        }
        let estimated = self.current_file_size + next_packet_len as u64;
        estimated >= self.max_file_size
    }

    pub async fn write_packet(&mut self, iface_id: u32, packet: &[u8], ts: u64) -> Result<()> {
        if !self.idbs_map.contains_key(&iface_id) {
            anyhow::bail!("write_packet: unknown interface id {}", iface_id);
        }

        if self.current.is_none() {
            self.open_new_file().await.context("open new file")?;
        }

        if self.should_rotate(packet.len()) {
            // drop current writer to close the file
            self.current.take();
            self.open_new_file()
                .await
                .context("open new file at rotate")?;
        }

        let w = self.current.as_mut().expect("writer present");

        let epb = EnhancedPacketBlock {
            interface_id: self.idbs_map[&iface_id],
            timestamp: Duration::from_nanos(ts),
            original_len: packet.len() as u32,
            data: Cow::Borrowed(packet),
            options: vec![],
        };
        w.write_pcapng_block(epb).await.context("write EPB")?;

        // EPB: 12 bytes block framing + 20 bytes fixed fields + packet data padded to 4 bytes
        let pad = (4 - packet.len() % 4) % 4;
        self.current_file_size += (32 + packet.len() + pad) as u64;
        Ok(())
    }
}
