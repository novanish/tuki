//! Firefox CoreDump.proto: a gzip stream of length-prefixed Metadata and Node
//! protobufs. This small writer emits only fields supplied by LibGC. Strings are
//! literal UTF-16LE type names or UTF-8 class names, without reference indices.

use std::io::{self, Write};

use flate2::{Compression, write::GzEncoder};

use super::memory::HeapGraph;

const MAX_COMPRESSED: usize = 32 * 1024 * 1024;
const MAX_UNCOMPRESSED: usize = 256 * 1024 * 1024;

struct BoundedBytes(Vec<u8>);

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_COMPRESSED.saturating_sub(self.0.len()) {
            return Err(io::Error::other("Heap snapshot exceeds 32 MiB compressed"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn varint(mut value: u64, output: &mut Vec<u8>) {
    while value >= 128 {
        output.push((value as u8 & 127) | 128);
        value >>= 7;
    }
    output.push(value as u8);
}

fn number(field: u8, value: u64, output: &mut Vec<u8>) {
    varint(u64::from(field) << 3, output);
    varint(value, output);
}

fn bytes(field: u8, value: &[u8], output: &mut Vec<u8>) {
    varint((u64::from(field) << 3) | 2, output);
    varint(value.len() as u64, output);
    output.extend_from_slice(value);
}

fn text(field: u8, value: &str, output: &mut Vec<u8>) {
    let utf16: Vec<_> = value.encode_utf16().flat_map(u16::to_le_bytes).collect();
    bytes(field, &utf16, output);
}

pub(super) fn serialize(graph: &HeapGraph) -> Result<Vec<u8>, String> {
    let mut writer = GzEncoder::new(BoundedBytes(Vec::new()), Compression::fast());
    let mut written = 0;
    let mut message = |data: &[u8]| -> Result<(), String> {
        let mut length = Vec::new();
        varint(data.len() as u64, &mut length);
        written += data.len() + length.len();
        if written > MAX_UNCOMPRESSED || data.len() > 16 * 1024 * 1024 {
            return Err("Heap snapshot exceeds 256 MiB or a node exceeds 16 MiB".into());
        }
        writer
            .write_all(&length)
            .and_then(|_| writer.write_all(data))
            .map_err(|error| error.to_string())
    };
    let mut metadata = Vec::new();
    number(
        1,
        super::rdp::timestamp().saturating_mul(1000),
        &mut metadata,
    );
    message(&metadata)?;

    // A zero-sized logical root groups the collector's actual roots, as the
    // snapshot format requires exactly one entry node for its heap graph.
    let mut root = Vec::new();
    number(1, 0, &mut root);
    text(2, "LibGC roots", &mut root);
    number(4, 0, &mut root);
    for node in &graph.nodes {
        if let Some(description) = node["root"].as_str() {
            let mut edge = Vec::new();
            number(
                1,
                node["id"].as_u64().ok_or("Invalid heap node ID")?,
                &mut edge,
            );
            text(2, description, &mut edge);
            bytes(5, &edge, &mut root);
        }
    }
    message(&root)?;
    for node in &graph.nodes {
        let cell = node["cellSize"]
            .as_u64()
            .ok_or("Native heap graph lacks per-cell allocation sizes")?;
        let external = node["externalSize"]
            .as_u64()
            .ok_or("Native heap graph lacks external allocation sizes")?;
        let size = cell
            .checked_add(external)
            .ok_or("Heap node size overflow")?;
        let class = node["className"]
            .as_str()
            .ok_or("Invalid heap node class")?;
        let mut data = Vec::new();
        number(
            1,
            node["id"].as_u64().ok_or("Invalid heap node ID")?,
            &mut data,
        );
        text(2, class, &mut data);
        number(4, size, &mut data);
        for target in node["edges"].as_array().ok_or("Invalid heap edges")? {
            let mut edge = Vec::new();
            number(1, target.as_u64().ok_or("Invalid heap edge ID")?, &mut edge);
            bytes(5, &edge, &mut data);
        }
        // CellKind identifies objects and strings. LibGC's other cell kinds do
        // not have corresponding Firefox coarse types and remain Other.
        match node["cellKind"]
            .as_u64()
            .ok_or("Invalid native heap cell kind")?
        {
            1 => {
                bytes(7, class.as_bytes(), &mut data);
                number(9, 1, &mut data);
            }
            2 => number(9, 3, &mut data),
            _ => {}
        }
        message(&data)?;
    }
    writer
        .finish()
        .map(|bytes| bytes.0)
        .map_err(|error| error.to_string())
}
