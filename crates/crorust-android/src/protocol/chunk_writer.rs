use crate::protocol::ChunkTag;
use anyhow::{Context, Result};
use std::io::{Seek, SeekFrom, Write};

pub struct StreamingChunkWriter<W: Write + Seek> {
    sink: W,
    frame_offsets: Vec<u64>,
}

impl<W: Write + Seek> StreamingChunkWriter<W> {
    pub fn new(sink: W) -> Self {
        Self {
            sink,
            frame_offsets: Vec::with_capacity(16),
        }
    }

    pub fn begin_chunk(&mut self, tag: ChunkTag, header_size: u16) -> Result<()> {
        let pos = self.sink.stream_position()?;
        self.sink.write_all(&(tag as u16).to_le_bytes())?;
        self.sink.write_all(&header_size.to_le_bytes())?;
        self.sink.write_all(&0u32.to_le_bytes())?;
        self.frame_offsets.push(pos);
        Ok(())
    }

    pub fn end_chunk(&mut self) -> Result<u32> {
        let start_pos = self
            .frame_offsets
            .pop()
            .context("Frame underflow in StreamingChunkWriter")?;
        let current_pos = self.sink.stream_position()?;
        let unpadded_delta = current_pos
            .checked_sub(start_pos)
            .ok_or_else(|| anyhow::anyhow!("Chunk writer cursor moved before chunk start"))?;
        let unpadded_size = u32::try_from(unpadded_delta)
            .context("Android chunk payload exceeded u32::MAX bytes")?;

        let padding = (4 - (unpadded_size % 4)) % 4;
        if padding > 0 {
            self.sink.write_all(&[0u8; 4][..padding as usize])?;
        }

        let final_pos = self.sink.stream_position()?;
        let total_delta = final_pos.checked_sub(start_pos).ok_or_else(|| {
            anyhow::anyhow!("Chunk writer cursor moved before chunk start after padding")
        })?;
        let total_size = u32::try_from(total_delta)
            .context("Padded Android chunk size exceeded u32::MAX bytes")?;

        self.sink.seek(SeekFrom::Start(start_pos + 4))?;
        self.sink.write_all(&total_size.to_le_bytes())?;
        self.sink.seek(SeekFrom::Start(final_pos))?;

        Ok(total_size)
    }

    pub fn stream_bytes(&mut self, data: &[u8]) -> Result<()> {
        self.sink.write_all(data)?;
        Ok(())
    }

    pub fn finalize(self) -> W {
        self.sink
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_streaming_chunk_writer_patches_frame_sizes() -> Result<()> {
        let mut writer = StreamingChunkWriter::new(Cursor::new(Vec::new()));
        writer.begin_chunk(ChunkTag::Xml, 8)?;
        writer.stream_bytes(b"HELLO_STREAM")?;
        let total_len = writer.end_chunk()?;

        let buf = writer.finalize().into_inner();
        assert_eq!(total_len as usize, buf.len());
        assert_eq!(buf.len() % 4, 0, "Chunk must be 4-byte word aligned");

        let chunk_tag = u16::from_le_bytes([buf[0], buf[1]]);
        let header_len = u16::from_le_bytes([buf[2], buf[3]]);
        let recorded_total = u32::from_le_bytes([buf[4], buf[5], buf[6], buf[7]]);

        assert_eq!(chunk_tag, ChunkTag::Xml as u16);
        assert_eq!(header_len, 8);
        assert_eq!(recorded_total, total_len);
        Ok(())
    }
}
