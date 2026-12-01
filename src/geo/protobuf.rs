use anyhow::{bail, Result};

/// Minimal, zero-dependency Protobuf wire-format reader tailored for streaming V2Ray geosite.dat.
pub struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Read next field tag -> `Some((field_number, wire_type))` or `None` at EOF.
    pub fn read_tag(&mut self) -> Result<Option<(u32, u8)>> {
        if self.is_eof() {
            return Ok(None);
        }
        let key = self.read_varint()?;
        let field_number = (key >> 3) as u32;
        let wire_type = (key & 0x07) as u8;
        if field_number == 0 {
            bail!("invalid protobuf field number 0");
        }
        Ok(Some((field_number, wire_type)))
    }

    pub fn read_varint(&mut self) -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if self.pos >= self.buf.len() {
                bail!("unexpected EOF while reading protobuf varint");
            }
            let b = self.buf[self.pos];
            self.pos += 1;
            result |= ((b & 0x7F) as u64) << shift;
            if (b & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift >= 64 {
                bail!("protobuf varint overflow");
            }
        }
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len = self.read_varint()? as usize;
        if self.pos + len > self.buf.len() {
            bail!("protobuf length-delimited field exceeds buffer bounds");
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    pub fn read_str(&mut self) -> Result<&'a str> {
        let bytes = self.read_bytes()?;
        std::str::from_utf8(bytes).map_err(|e| anyhow::anyhow!("invalid UTF-8 in protobuf: {e}"))
    }

    pub fn skip_field(&mut self, wire_type: u8) -> Result<()> {
        match wire_type {
            0 => {
                self.read_varint()?;
            }
            1 => {
                if self.pos + 8 > self.buf.len() {
                    bail!("unexpected EOF skipping 64-bit protobuf field");
                }
                self.pos += 8;
            }
            2 => {
                let len = self.read_varint()? as usize;
                if self.pos + len > self.buf.len() {
                    bail!("unexpected EOF skipping length-delimited protobuf field");
                }
                self.pos += len;
            }
            5 => {
                if self.pos + 4 > self.buf.len() {
                    bail!("unexpected EOF skipping 32-bit protobuf field");
                }
                self.pos += 4;
            }
            other => bail!("unsupported protobuf wire type {other}"),
        }
        Ok(())
    }
}

/// Minimal protobuf encoder helpers (used by unit and integration tests to synthesize geosite.dat).
#[cfg(test)]
pub mod encode {
    pub fn write_varint(out: &mut Vec<u8>, mut val: u64) {
        loop {
            let mut byte = (val & 0x7F) as u8;
            val >>= 7;
            if val != 0 {
                byte |= 0x80;
            }
            out.push(byte);
            if val == 0 {
                break;
            }
        }
    }

    pub fn write_tag(out: &mut Vec<u8>, field_num: u32, wire_type: u8) {
        write_varint(out, ((field_num as u64) << 3) | (wire_type as u64));
    }

    pub fn write_bytes_field(out: &mut Vec<u8>, field_num: u32, data: &[u8]) {
        write_tag(out, field_num, 2);
        write_varint(out, data.len() as u64);
        out.extend_from_slice(data);
    }

    pub fn write_varint_field(out: &mut Vec<u8>, field_num: u32, val: u64) {
        write_tag(out, field_num, 0);
        write_varint(out, val);
    }
}
