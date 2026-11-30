//! Read only bounded model headers already obtained by the file inspector.
use anyhow::{Context, Result, ensure};

pub(crate) const PREFIX: usize = 256 * 1024;

pub(crate) fn details(
    ext: &str,
    prefix: &[u8],
    file_len: u64,
) -> Result<Vec<(&'static str, String)>> {
    match ext {
        "gguf" => gguf(prefix),
        "safetensors" => Ok(vec![(
            "Tensor elements in this file",
            safetensors(prefix, file_len)?.to_string(),
        )]),
        _ => Ok(Vec::new()),
    }
}

fn take<'a>(input: &mut &'a [u8], count: usize) -> Option<&'a [u8]> {
    let (value, rest) = input.split_at_checked(count)?;
    *input = rest;
    Some(value)
}
fn u32le(input: &mut &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(take(input, 4)?.try_into().ok()?))
}
fn u64le(input: &mut &[u8]) -> Option<u64> {
    Some(u64::from_le_bytes(take(input, 8)?.try_into().ok()?))
}
fn string<'a>(input: &mut &'a [u8]) -> Option<&'a [u8]> {
    let count = usize::try_from(u64le(input)?).ok()?;
    take(input, count)
}
fn width(kind: u32) -> Option<usize> {
    Some(match kind {
        0 | 1 | 7 => 1,
        2 | 3 => 2,
        4..=6 => 4,
        10..=12 => 8,
        _ => return None,
    })
}
fn skip(input: &mut &[u8], kind: u32) -> Option<()> {
    match kind {
        8 => {
            string(input)?;
        }
        9 => {
            let element = u32le(input)?;
            let count = usize::try_from(u64le(input)?).ok()?;
            if element == 8 {
                if count > input.len() / 8 {
                    return None;
                }
                for _ in 0..count {
                    string(input)?;
                }
            } else {
                take(input, count.checked_mul(width(element)?)?)?;
            }
        }
        _ => {
            take(input, width(kind)?)?;
        }
    }
    Some(())
}
fn clean(input: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(input).ok()?.trim();
    (!text.is_empty() && text.len() <= 160 && !text.chars().any(char::is_control))
        .then(|| text.into())
}

fn gguf(mut input: &[u8]) -> Result<Vec<(&'static str, String)>> {
    ensure!(
        take(&mut input, 4) == Some(b"GGUF") && matches!(u32le(&mut input), Some(2 | 3)),
        "Unsupported GGUF header"
    );
    u64le(&mut input).context("Missing GGUF tensor count")?;
    let count = u64le(&mut input).context("Missing GGUF metadata count")?;
    let (mut name, mut family, mut parameters, mut size, mut quant) =
        (None, None, None, None, None);
    // The requested fields usually precede large tokenizer tables. Only publish
    // complete values decoded before the read boundary.
    for _ in 0..count.min(4096) {
        let Some(field) = string(&mut input) else {
            break;
        };
        let Some(kind) = u32le(&mut input) else {
            break;
        };
        match (field, kind) {
            (b"general.name", 8) => name = string(&mut input).and_then(clean),
            (b"general.architecture", 8) => family = string(&mut input).and_then(clean),
            (b"general.size_label", 8) => size = string(&mut input).and_then(clean),
            (b"general.parameter_count", 10) => parameters = u64le(&mut input).filter(|n| *n != 0),
            (b"general.file_type", 4) => {
                quant = match u32le(&mut input) {
                    Some(0) => Some("F32"),
                    Some(1) => Some("F16"),
                    Some(2) => Some("Q4_0"),
                    Some(3) => Some("Q4_1"),
                    Some(7) => Some("Q8_0"),
                    Some(8) => Some("Q5_0"),
                    Some(9) => Some("Q5_1"),
                    Some(10) => Some("Q2_K"),
                    Some(14) => Some("Q4_K_S"),
                    Some(15) => Some("Q4_K_M"),
                    Some(16) => Some("Q5_K_S"),
                    Some(17) => Some("Q5_K_M"),
                    Some(18) => Some("Q6_K"),
                    _ => None,
                }
            }
            _ if skip(&mut input, kind).is_none() => break,
            _ => (),
        }
    }
    Ok([
        ("Declared model name", name),
        ("Declared architecture", family),
        ("Declared model scale", size),
        (
            "Declared parameter count",
            parameters.map(|p| p.to_string()),
        ),
        ("Declared file quantization", quant.map(str::to_owned)),
    ]
    .into_iter()
    .filter_map(|(label, value)| Some((label, value?)))
    .collect())
}

#[derive(serde::Deserialize)]
struct Tensor {
    shape: Vec<u64>,
    data_offsets: [u64; 2],
    dtype: String,
}

fn safetensors(mut input: &[u8], file_len: u64) -> Result<u64> {
    let len = u64le(&mut input).context("Missing SafeTensors header length")?;
    let payload = file_len
        .checked_sub(8)
        .and_then(|n| n.checked_sub(len))
        .context("Invalid SafeTensors length")?;
    let header = take(&mut input, usize::try_from(len)?)
        .context("SafeTensors header exceeds the inspection limit")?;
    ensure!(header.first() == Some(&b'{'), "Invalid SafeTensors header");
    let map: serde_json::Map<String, serde_json::Value> = serde_json::from_slice(header)?;
    let (mut elements, mut ranges) = (0u64, Vec::with_capacity(map.len()));
    for (name, value) in map {
        if name == "__metadata__" {
            continue;
        }
        let Tensor {
            shape,
            data_offsets: [start, end],
            dtype,
        } = serde_json::from_value(value)?;
        let count = shape
            .into_iter()
            .try_fold(1u64, u64::checked_mul)
            .context("Invalid tensor shape")?;
        let width = match dtype.as_str() {
            "BOOL" | "I8" | "U8" | "F8_E4M3" | "F8_E5M2" => 1,
            "I16" | "U16" | "F16" | "BF16" => 2,
            "I32" | "U32" | "F32" => 4,
            "I64" | "U64" | "F64" => 8,
            _ => anyhow::bail!("Unsupported SafeTensors element type"),
        };
        let bytes = count
            .checked_mul(width)
            .context("Tensor byte count overflow")?;
        ensure!(
            end <= payload && end.checked_sub(start) == Some(bytes),
            "Invalid tensor offsets"
        );
        elements = elements
            .checked_add(count)
            .context("Tensor element count overflow")?;
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    let mut offset = 0;
    for (start, end) in ranges {
        ensure!(start == offset, "Tensor payload contains a gap or overlap");
        offset = end;
    }
    ensure!(
        offset == payload,
        "Tensor payload size disagrees with header"
    );
    Ok(elements)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn safe_tensor_bounds_and_counts() {
        let header = br#"{"a":{"dtype":"F32","shape":[2,3],"data_offsets":[0,24]}}"#;
        let mut prefix = (header.len() as u64).to_le_bytes().to_vec();
        prefix.extend(header);
        assert_eq!(safetensors(&prefix, prefix.len() as u64 + 24).unwrap(), 6);
        assert!(safetensors(&prefix, prefix.len() as u64 + 23).is_err());
        prefix[..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(safetensors(&prefix, u64::MAX).is_err());
    }

    #[test]
    fn gguf_checks_header_before_reading_declared_fields() {
        let mut prefix = b"GGUF".to_vec();
        prefix.extend(3u32.to_le_bytes());
        prefix.extend(1u64.to_le_bytes());
        prefix.extend(1u64.to_le_bytes());
        prefix.extend(20u64.to_le_bytes());
        prefix.extend(b"general.architecture");
        prefix.extend(8u32.to_le_bytes());
        prefix.extend(5u64.to_le_bytes());
        prefix.extend(b"llama");
        assert_eq!(
            gguf(&prefix).unwrap(),
            [("Declared architecture", "llama".into())]
        );
        assert!(gguf(b"GGUF").is_err());
    }
}
