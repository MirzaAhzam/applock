//! Generates a Win32 `.res` icon resource archive from `assets/icon/applock.ico`
//! and instructs Cargo to link it into Windows binary targets.

use std::env;
use std::error::Error;
use std::fs;
use std::path::PathBuf;

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const LANG_EN_US: u16 = 0x0409;
const MEM_FLAGS_ICON: u16 = 0x1010;
const MEM_FLAGS_GROUP: u16 = 0x1030;

/// Empty 32-byte Win32 binary `.res` file header record.
const RES_EMPTY_HEADER: [u8; 32] = [
    0x00, 0x00, 0x00, 0x00, 0x20, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
];

struct IcoSlice<'a> {
    dir_prefix: &'a [u8],
    pixels: &'a [u8],
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let bytes = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let bytes = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn parse_ico(raw: &[u8]) -> Result<Vec<IcoSlice<'_>>, Box<dyn Error>> {
    if raw.len() < 6 {
        return Err("applock.ico truncated header".into());
    }
    let reserved = read_u16_le(raw, 0).ok_or("missing ico reserved")?;
    let kind = read_u16_le(raw, 2).ok_or("missing ico type")?;
    let count = usize::from(read_u16_le(raw, 4).ok_or("missing ico count")?);
    if reserved != 0 || kind != 1 || count == 0 {
        return Err("invalid applock.ico header".into());
    }
    let dir_end = 6usize
        .checked_add(count.checked_mul(16).ok_or("ico overflow")?)
        .ok_or("ico overflow")?;
    if raw.len() < dir_end {
        return Err("applock.ico directory truncated".into());
    }

    let mut slices = Vec::with_capacity(count);
    for idx in 0..count {
        let entry_off = 6 + idx * 16;
        let dir_prefix = raw
            .get(entry_off..entry_off + 12)
            .ok_or("missing ico directory prefix")?;
        let data_len = usize::try_from(read_u32_le(raw, entry_off + 8).ok_or("missing ico size")?)?;
        let data_off =
            usize::try_from(read_u32_le(raw, entry_off + 12).ok_or("missing ico offset")?)?;
        let data_end = data_off.checked_add(data_len).ok_or("ico entry overflow")?;
        let pixels = raw
            .get(data_off..data_end)
            .ok_or("ico entry out of bounds")?;
        slices.push(IcoSlice { dir_prefix, pixels });
    }
    Ok(slices)
}

fn append_res_entry(
    out: &mut Vec<u8>,
    type_id: u16,
    name_id: u16,
    mem_flags: u16,
    payload: &[u8],
) -> Result<(), Box<dyn Error>> {
    let data_size = u32::try_from(payload.len())?;
    out.extend_from_slice(&data_size.to_le_bytes());
    out.extend_from_slice(&32_u32.to_le_bytes());
    out.extend_from_slice(&0xFFFF_u16.to_le_bytes());
    out.extend_from_slice(&type_id.to_le_bytes());
    out.extend_from_slice(&0xFFFF_u16.to_le_bytes());
    out.extend_from_slice(&name_id.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&mem_flags.to_le_bytes());
    out.extend_from_slice(&LANG_EN_US.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(payload);
    while out.len() % 4 != 0 {
        out.push(0);
    }
    Ok(())
}

fn build_res_from_ico(ico_bytes: &[u8]) -> Result<Vec<u8>, Box<dyn Error>> {
    let entries = parse_ico(ico_bytes)?;
    let count = u16::try_from(entries.len())?;

    let mut out = Vec::with_capacity(ico_bytes.len() + 512);
    out.extend_from_slice(&RES_EMPTY_HEADER);

    let mut grp_dir = Vec::with_capacity(6 + usize::from(count) * 14);
    grp_dir.extend_from_slice(&0_u16.to_le_bytes());
    grp_dir.extend_from_slice(&1_u16.to_le_bytes());
    grp_dir.extend_from_slice(&count.to_le_bytes());

    for (idx, slice) in entries.iter().enumerate() {
        let icon_id = u16::try_from(idx + 1)?;
        append_res_entry(&mut out, RT_ICON, icon_id, MEM_FLAGS_ICON, slice.pixels)?;
        grp_dir.extend_from_slice(slice.dir_prefix);
        grp_dir.extend_from_slice(&icon_id.to_le_bytes());
    }

    append_res_entry(&mut out, RT_GROUP_ICON, 1, MEM_FLAGS_GROUP, &grp_dir)?;
    Ok(out)
}

/// Generates `applock.res` from `assets/icon/applock.ico` and links it into Windows binaries.
///
/// # Errors
///
/// Returns an error if `assets/icon/applock.ico` cannot be read, is malformed, or the `.res`
/// output cannot be written.
pub(crate) fn embed_app_icon() -> Result<(), Box<dyn Error>> {
    let target = env::var("TARGET").unwrap_or_default();
    if !target.contains("windows") {
        return Ok(());
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR")?);
    let ico_path = manifest_dir.join("../../assets/icon/applock.ico");
    println!("cargo:rerun-if-changed={}", ico_path.display());

    let ico_bytes = fs::read(&ico_path)?;
    let res_bytes = build_res_from_ico(&ico_bytes)?;

    let out_dir = PathBuf::from(env::var("OUT_DIR")?);
    let res_path = out_dir.join("applock.res");
    let unchanged = fs::read(&res_path).is_ok_and(|existing| existing == res_bytes);
    if !unchanged {
        fs::write(&res_path, &res_bytes)?;
    }

    println!("cargo:rustc-link-arg-bins={}", res_path.display());
    Ok(())
}
