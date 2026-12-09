//! Build, budget verification, and packaging helpers for `AppLock`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

const INSTALLER_MAX_BYTES: u64 = 10_485_760;
const REQUIRED_EXE_ICON_SIZES: [u16; 7] = [16, 24, 32, 48, 64, 128, 256];
const REQUIRED_LOCKUI_ICON_SIZES: [u16; 4] = [16, 24, 32, 48];
const REQUIRED_SETUP_ICON_SIZES: [u16; 3] = [16, 32, 48];
const RT_GROUP_ICON_ID: u32 = 14;

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let b = buf.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let b = buf.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[cfg(test)]
fn parse_ico_dimensions(raw: &[u8]) -> Result<Vec<(u16, u16)>, String> {
    if raw.len() < 6 {
        return Err("ICO header truncated".to_string());
    }
    let reserved = read_u16_le(raw, 0).ok_or("missing ICO reserved")?;
    let kind = read_u16_le(raw, 2).ok_or("missing ICO type")?;
    let count = usize::from(read_u16_le(raw, 4).ok_or("missing ICO count")?);
    if reserved != 0 || kind != 1 || count == 0 {
        return Err("invalid ICO header".to_string());
    }
    let mut dims = Vec::with_capacity(count);
    for idx in 0..count {
        let off = 6 + idx * 16;
        let w = *raw.get(off).ok_or("truncated ICO entry width")?;
        let h = *raw.get(off + 1).ok_or("truncated ICO entry height")?;
        let size = usize::try_from(read_u32_le(raw, off + 8).ok_or("missing ICO size")?)
            .map_err(|_| "ICO entry size overflow".to_string())?;
        let data_off = usize::try_from(read_u32_le(raw, off + 12).ok_or("missing ICO offset")?)
            .map_err(|_| "ICO entry offset overflow".to_string())?;
        let data_end = data_off
            .checked_add(size)
            .ok_or_else(|| "ICO entry range overflow".to_string())?;
        if data_end > raw.len() {
            return Err("ICO entry data out of bounds".to_string());
        }
        dims.push((
            if w == 0 { 256 } else { u16::from(w) },
            if h == 0 { 256 } else { u16::from(h) },
        ));
    }
    Ok(dims)
}

#[derive(Clone, Copy)]
struct PeSection {
    virt_addr: u32,
    virt_size: u32,
    raw_size: u32,
    raw_ptr: u32,
}

fn rva_to_file_offset(sections: &[PeSection], rva: u32) -> Option<usize> {
    for sec in sections {
        let span = sec.virt_size.max(sec.raw_size);
        if let Some(end) = sec.virt_addr.checked_add(span) {
            if rva >= sec.virt_addr && rva < end {
                let delta = rva.saturating_sub(sec.virt_addr);
                if delta < sec.raw_size {
                    return usize::try_from(sec.raw_ptr.checked_add(delta)?).ok();
                }
            }
        }
    }
    None
}

fn find_first_rsrc_child(pe: &[u8], dir_off: usize, target_id: Option<u32>) -> Option<u32> {
    let named_count = usize::from(read_u16_le(pe, dir_off + 12)?);
    let id_count = usize::from(read_u16_le(pe, dir_off + 14)?);
    let total = named_count.checked_add(id_count)?;
    for idx in 0..total {
        let entry_off = dir_off.checked_add(16 + idx * 8)?;
        let name_or_id = read_u32_le(pe, entry_off)?;
        let offset_to_data = read_u32_le(pe, entry_off + 4)?;
        if let Some(want) = target_id {
            if name_or_id == want {
                return Some(offset_to_data);
            }
        } else {
            return Some(offset_to_data);
        }
    }
    None
}

fn extract_pe_icon_group_sizes(pe: &[u8]) -> Result<Vec<(u16, u16)>, String> {
    if pe.get(0..2) != Some(b"MZ") {
        return Err("missing MZ header".to_string());
    }
    let lfanew = usize::try_from(read_u32_le(pe, 0x3C).ok_or("missing e_lfanew")?)
        .map_err(|_| "e_lfanew overflow".to_string())?;
    if pe.get(lfanew..lfanew + 4) != Some(b"PE\0\0") {
        return Err("missing PE signature".to_string());
    }
    let coff_off = lfanew + 4;
    let num_sections = usize::from(read_u16_le(pe, coff_off + 2).ok_or("missing section count")?);
    let opt_size =
        usize::from(read_u16_le(pe, coff_off + 16).ok_or("missing optional header size")?);
    let opt_off = coff_off + 20;
    let magic = read_u16_le(pe, opt_off).ok_or("missing optional magic")?;
    let rsrc_dir_entry_off = match magic {
        0x010B => opt_off + 96 + 2 * 8,
        0x020B => opt_off + 112 + 2 * 8,
        _ => return Err("unknown PE optional header magic".to_string()),
    };
    let rsrc_rva = read_u32_le(pe, rsrc_dir_entry_off).ok_or("missing .rsrc RVA")?;
    if rsrc_rva == 0 {
        return Err("PE contains no resource directory".to_string());
    }

    let sec_table_off = opt_off + opt_size;
    let mut sections = Vec::with_capacity(num_sections);
    for idx in 0..num_sections {
        let off = sec_table_off + idx * 40;
        let virt_size = read_u32_le(pe, off + 8).ok_or("truncated section")?;
        let virt_addr = read_u32_le(pe, off + 12).ok_or("truncated section")?;
        let raw_size = read_u32_le(pe, off + 16).ok_or("truncated section")?;
        let raw_ptr = read_u32_le(pe, off + 20).ok_or("truncated section")?;
        sections.push(PeSection {
            virt_addr,
            virt_size,
            raw_size,
            raw_ptr,
        });
    }

    let root_off = rva_to_file_offset(&sections, rsrc_rva)
        .ok_or_else(|| "cannot map .rsrc RVA".to_string())?;
    let grp_dir_val = find_first_rsrc_child(pe, root_off, Some(RT_GROUP_ICON_ID))
        .ok_or_else(|| "missing RT_GROUP_ICON in PE resources".to_string())?;
    if grp_dir_val & 0x8000_0000 == 0 {
        return Err("RT_GROUP_ICON entry is not a directory".to_string());
    }
    let lvl1_off = rva_to_file_offset(&sections, rsrc_rva + (grp_dir_val & 0x7FFF_FFFF))
        .ok_or_else(|| "invalid RT_GROUP_ICON directory offset".to_string())?;
    let lang_dir_val = find_first_rsrc_child(pe, lvl1_off, None)
        .ok_or_else(|| "empty RT_GROUP_ICON directory".to_string())?;
    let data_entry_rva = if lang_dir_val & 0x8000_0000 != 0 {
        let lvl2_off = rva_to_file_offset(&sections, rsrc_rva + (lang_dir_val & 0x7FFF_FFFF))
            .ok_or_else(|| "invalid language directory offset".to_string())?;
        find_first_rsrc_child(pe, lvl2_off, None)
            .ok_or_else(|| "missing RT_GROUP_ICON language leaf".to_string())?
    } else {
        lang_dir_val
    };
    let leaf_off = rva_to_file_offset(&sections, rsrc_rva + (data_entry_rva & 0x7FFF_FFFF))
        .ok_or_else(|| "invalid RT_GROUP_ICON data entry".to_string())?;
    let data_rva = read_u32_le(pe, leaf_off).ok_or("missing icon group data RVA")?;
    let data_size = usize::try_from(read_u32_le(pe, leaf_off + 4).ok_or("missing data size")?)
        .map_err(|_| "icon group data size overflow".to_string())?;
    let grp_off = rva_to_file_offset(&sections, data_rva)
        .ok_or_else(|| "cannot map icon group data RVA".to_string())?;
    let grp_end = grp_off
        .checked_add(data_size)
        .ok_or_else(|| "icon group data overflow".to_string())?;
    let grp = pe
        .get(grp_off..grp_end)
        .ok_or_else(|| "icon group data out of bounds".to_string())?;
    if grp.len() < 6 {
        return Err("GRPICONDIR header truncated".to_string());
    }
    let count = usize::from(read_u16_le(grp, 4).ok_or("missing GRPICONDIR count")?);
    let mut dims = Vec::with_capacity(count);
    for idx in 0..count {
        let entry_off = 6 + idx * 14;
        let w = *grp.get(entry_off).ok_or("truncated GRPICONDIRENTRY")?;
        let h = *grp.get(entry_off + 1).ok_or("truncated GRPICONDIRENTRY")?;
        dims.push((
            if w == 0 { 256 } else { u16::from(w) },
            if h == 0 { 256 } else { u16::from(h) },
        ));
    }
    Ok(dims)
}

fn verify_pe_icon_sizes(path: &Path, required: &[u16]) -> Result<Vec<(u16, u16)>, String> {
    let pe = fs::read(path).map_err(|e| format!("failed to read {}: {e}", path.display()))?;
    let dims = extract_pe_icon_group_sizes(&pe)?;
    for &req in required {
        if !dims.iter().any(|&(w, h)| w == req && h == req) {
            return Err(format!(
                "{} missing embedded {req}x{req} icon (found: {dims:?})",
                path.display()
            ));
        }
    }
    Ok(dims)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageArgs {
    target: Option<String>,
    version: String,
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        Some("check-budgets") => check_budgets("target/release"),
        Some("package") => {
            let parsed = parse_package_args(args);
            package_release(&parsed)
        }
        Some(other) => {
            eprintln!("unknown xtask command: {other}");
            print_usage();
            ExitCode::FAILURE
        }
        None => {
            print_usage();
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    eprintln!("usage: cargo xtask <check-budgets | package [--target <triple>] [--version <ver>]>");
}

fn parse_package_args<I>(iter: I) -> PackageArgs
where
    I: IntoIterator<Item = String>,
{
    let mut target = None;
    let mut version = env!("CARGO_PKG_VERSION").to_string();
    let mut it = iter.into_iter();
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--target" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        target = Some(val);
                    }
                }
            }
            "--version" => {
                if let Some(val) = it.next() {
                    if !val.trim().is_empty() {
                        version = val;
                    }
                }
            }
            _ => {}
        }
    }
    PackageArgs { target, version }
}

fn arch_from_target(target: Option<&str>) -> &'static str {
    match target {
        Some(t) if t.starts_with("aarch64") => "arm64",
        _ => "x64",
    }
}

fn check_budgets(bin_dir: &str) -> ExitCode {
    let budgets_path = Path::new("tests/perf/budgets.toml");
    if !budgets_path.exists() {
        eprintln!("missing budget file: {}", budgets_path.display());
        return ExitCode::FAILURE;
    }

    let targets = [
        ("applock-service.exe", 2_621_440_u64),
        ("applock-agent.exe", 1_048_576_u64),
        ("applock-lockui.exe", 6_291_456_u64),
        ("applock-manager.exe", 8_388_608_u64),
    ];

    let mut failed = false;
    for (bin, limit) in targets {
        let path = Path::new(bin_dir).join(bin);
        match fs::metadata(&path) {
            Ok(meta) => {
                let size = meta.len();
                let status = if size <= limit { "PASS" } else { "FAIL" };
                println!(
                    "{}: {size} bytes (limit {limit} bytes) [{status}]",
                    path.display()
                );
                if size > limit {
                    failed = true;
                }
                let required_icons: &[u16] = if bin == "applock-lockui.exe" {
                    &REQUIRED_LOCKUI_ICON_SIZES
                } else {
                    &REQUIRED_EXE_ICON_SIZES
                };
                match verify_pe_icon_sizes(&path, required_icons) {
                    Ok(dims) => println!("{}: icon resources {:?} [PASS]", path.display(), dims),
                    Err(err) => {
                        eprintln!("ICON CHECK FAIL: {err}");
                        failed = true;
                    }
                }
            }
            Err(_) => {
                println!("{}: not built yet (stub skip)", path.display());
            }
        }
    }

    println!("RAM and latency budgets: stub (measured in M0)");
    if failed {
        ExitCode::FAILURE
    } else {
        ExitCode::SUCCESS
    }
}

fn find_iscc() -> PathBuf {
    let candidates = [
        r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
        r"C:\Program Files\Inno Setup 6\ISCC.exe",
    ];
    for c in candidates {
        let p = PathBuf::from(c);
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("iscc.exe")
}

fn create_portable_zip(bin_dir: &str, zip_path: &Path) -> bool {
    let ps_zip = format!(
        "$stage = Join-Path $env:TEMP ('applock_zip_' + [guid]::NewGuid().ToString('N')); \
         New-Item -ItemType Directory -Force -Path (Join-Path $stage 'icons') | Out-Null; \
         Copy-Item '{bin_dir}\\applock-service.exe','{bin_dir}\\applock-agent.exe','{bin_dir}\\applock-lockui.exe','{bin_dir}\\applock-manager.exe' $stage; \
         Copy-Item 'assets\\icon\\*.ico' (Join-Path $stage 'icons'); \
         Compress-Archive -Path (Join-Path $stage '*') -DestinationPath '{}' -Force; \
         Remove-Item -Recurse -Force $stage",
        zip_path.display()
    );
    Command::new("pwsh")
        .args(["-NoProfile", "-Command", &ps_zip])
        .status()
        .is_ok_and(|s| s.success())
}

fn package_release(args: &PackageArgs) -> ExitCode {
    let mut build_cmd = Command::new("cargo");
    build_cmd.args(["build", "--release", "--workspace", "--locked"]);
    if let Some(ref t) = args.target {
        build_cmd.args(["--target", t]);
    }
    let Ok(status) = build_cmd.status() else {
        eprintln!("failed to invoke cargo build");
        return ExitCode::FAILURE;
    };
    if !status.success() {
        return ExitCode::FAILURE;
    }

    let bin_dir = match &args.target {
        Some(t) => format!("target/{t}/release"),
        None => "target/release".to_string(),
    };
    if check_budgets(&bin_dir) != ExitCode::SUCCESS {
        return ExitCode::FAILURE;
    }

    let dist_dir = Path::new("dist");
    if fs::create_dir_all(dist_dir).is_err() {
        eprintln!("failed to create dist directory");
        return ExitCode::FAILURE;
    }

    let arch = arch_from_target(args.target.as_deref());
    let zip_name = format!("applock-{}-{arch}-portable.zip", args.version);
    let zip_path = dist_dir.join(&zip_name);
    if !create_portable_zip(&bin_dir, &zip_path) {
        eprintln!("failed to create portable zip");
        return ExitCode::FAILURE;
    }

    let iscc = find_iscc();
    let setup_name = format!("applock-{}-{arch}-setup.exe", args.version);
    let setup_path = dist_dir.join(&setup_name);

    let iss_ok = Command::new(iscc)
        .args([
            "/Qp",
            &format!("/DAppVersion={}", args.version),
            &format!("/DAppArch={arch}"),
            &format!("/DBinDir=..\\{bin_dir}"),
            "/DOutDir=..\\dist",
            "installer/applock.iss",
        ])
        .status()
        .is_ok_and(|s| s.success());
    if !iss_ok {
        eprintln!("Inno Setup build failed");
        return ExitCode::FAILURE;
    }

    if let Ok(meta) = fs::metadata(&setup_path) {
        let size = meta.len();
        let pass = size <= INSTALLER_MAX_BYTES;
        println!(
            "{}: {size} bytes (limit {INSTALLER_MAX_BYTES} bytes) [{}]",
            setup_path.display(),
            if pass { "PASS" } else { "FAIL" }
        );
        if !pass {
            return ExitCode::FAILURE;
        }
        match verify_pe_icon_sizes(&setup_path, &REQUIRED_SETUP_ICON_SIZES) {
            Ok(dims) => println!(
                "{}: installer icon resources {:?} [PASS]",
                setup_path.display(),
                dims
            ),
            Err(err) => {
                eprintln!("INSTALLER ICON CHECK FAIL: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        eprintln!("installer output missing: {}", setup_path.display());
        return ExitCode::FAILURE;
    }

    let sum_path = dist_dir.join(format!("SHA256SUMS-{arch}.txt"));
    let ps_sum = format!(
        "Get-ChildItem dist -File | Where-Object {{ $_.Name -ne '{}' }} | ForEach-Object {{ $h = (Get-FileHash $_.FullName -Algorithm SHA256).Hash.ToLowerInvariant(); \"$h  $($_.Name)\" }} | Set-Content -Encoding ascii '{}'",
        sum_path.file_name().and_then(|n| n.to_str()).unwrap_or(""),
        sum_path.display()
    );
    let sum_ok = Command::new("pwsh")
        .args(["-NoProfile", "-Command", &ps_sum])
        .status()
        .is_ok_and(|s| s.success());
    if !sum_ok {
        eprintln!("failed to write SHA256SUMS");
        return ExitCode::FAILURE;
    }

    ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_package_args_and_arch() {
        let parsed = parse_package_args([
            "--target".to_string(),
            "aarch64-pc-windows-msvc".to_string(),
            "--version".to_string(),
            "0.2.0".to_string(),
        ]);
        assert_eq!(parsed.target.as_deref(), Some("aarch64-pc-windows-msvc"));
        assert_eq!(parsed.version, "0.2.0");
        assert_eq!(arch_from_target(parsed.target.as_deref()), "arm64");
        assert_eq!(arch_from_target(Some("x86_64-pc-windows-msvc")), "x64");
    }

    #[test]
    fn icon_assets_contain_all_required_sizes_with_alpha() -> Result<(), String> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let ico_path = root.join("assets/icon/applock.ico");
        let ico =
            fs::read(&ico_path).map_err(|e| format!("missing {}: {e}", ico_path.display()))?;
        let dims = parse_ico_dimensions(&ico)?;
        for &req in &REQUIRED_EXE_ICON_SIZES {
            if !dims.contains(&(req, req)) {
                return Err(format!("applock.ico missing {req}x{req} frame ({dims:?})"));
            }
        }
        // Bottom-left pixel (row 0, col 0) in the first 16x16 DIB entry must be fully transparent.
        let first_off = usize::try_from(read_u32_le(&ico, 6 + 12).ok_or("missing entry 0 off")?)
            .map_err(|_| "entry 0 off overflow".to_string())?;
        let corner_alpha = ico.get(first_off + 40 + 3).copied();
        assert_eq!(corner_alpha, Some(0));

        for extra_ico in [
            "assets/icon/shield-lock.ico",
            "assets/icon/round-lock.ico",
            "assets/icon/folder-lock.ico",
            "assets/icon/fingerprint-lock.ico",
        ] {
            let extra =
                fs::read(root.join(extra_ico)).map_err(|e| format!("missing {extra_ico}: {e}"))?;
            let extra_dims = parse_ico_dimensions(&extra)?;
            for &req in &REQUIRED_EXE_ICON_SIZES {
                if !extra_dims.contains(&(req, req)) {
                    return Err(format!(
                        "{extra_ico} missing {req}x{req} frame ({extra_dims:?})"
                    ));
                }
            }
            let off0 = usize::try_from(read_u32_le(&extra, 6 + 12).ok_or("missing extra off0")?)
                .map_err(|_| "extra off0 overflow".to_string())?;
            assert_eq!(extra.get(off0 + 40 + 3).copied(), Some(0));
        }

        for (file, expected_w, expected_h) in [
            ("assets/icon/applock-icon-1024.png", 1024_u32, 1024_u32),
            ("assets/icon/applock-icon-small.png", 512_u32, 512_u32),
        ] {
            let png = fs::read(root.join(file)).map_err(|e| format!("missing {file}: {e}"))?;
            assert_eq!(png.get(0..8), Some(b"\x89PNG\r\n\x1a\n".as_slice()));
            assert_eq!(png.get(12..16), Some(b"IHDR".as_slice()));
            let hdr = png.get(16..26).ok_or("truncated PNG header")?;
            let w = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]);
            let h = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]);
            let color_type = hdr[9];
            assert_eq!((w, h), (expected_w, expected_h));
            assert_eq!(color_type, 6);
        }
        Ok(())
    }

    #[test]
    fn pe_icon_verifier_rejects_malformed_input() {
        assert!(extract_pe_icon_group_sizes(&[]).is_err());
        assert!(extract_pe_icon_group_sizes(b"MZshort").is_err());
    }
}
