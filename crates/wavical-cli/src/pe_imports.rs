#![forbid(unsafe_code)]

//! Pure-Rust PE32 / PE32+ import table reader for enforcing static MSVC CRT linking.
//!
//! Reads both the standard Import Directory Table (`IMAGE_DIRECTORY_ENTRY_IMPORT`, index 1)
//! and the Delay-Load Import Directory Table (`IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT`, index 13)
//! without `unsafe` code or external tools, and rejects any executable importing
//! `vcruntime*`, `msvcp*`, or `api-ms-win-crt-*`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use crate::CliError;

/// DLL filename prefixes (case-insensitive) forbidden in shipped Windows executables.
pub const FORBIDDEN_CRT_DLL_PREFIXES: &[&str] = &["vcruntime", "msvcp", "api-ms-win-crt-"];

const MAX_PE_SECTIONS: usize = 256;
const MAX_IMPORT_DESCRIPTORS: usize = 4096;
const MAX_DLL_NAME_BYTES: usize = 512;

struct SectionHeader {
    virtual_size: u32,
    virtual_address: u32,
    size_of_raw_data: u32,
    pointer_to_raw_data: u32,
}

fn read_u16_le(bytes: &[u8], off: usize) -> Option<u16> {
    let slice = bytes.get(off..off.checked_add(2)?)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(bytes: &[u8], off: usize) -> Option<u32> {
    let slice = bytes.get(off..off.checked_add(4)?)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(bytes: &[u8], off: usize) -> Option<u64> {
    let slice = bytes.get(off..off.checked_add(8)?)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn rva_to_file_offset(sections: &[SectionHeader], rva: u32, file_len: usize) -> Option<usize> {
    for sec in sections {
        let span = sec.virtual_size.max(sec.size_of_raw_data);
        let end_va = sec.virtual_address.checked_add(span)?;
        if rva >= sec.virtual_address && rva < end_va {
            let delta = rva.checked_sub(sec.virtual_address)?;
            if delta < sec.size_of_raw_data {
                let off = (sec.pointer_to_raw_data as usize).checked_add(delta as usize)?;
                if off < file_len {
                    return Some(off);
                }
            }
        }
    }
    None
}

fn read_ascii_cstr(bytes: &[u8], start: usize) -> Option<String> {
    let remaining = bytes.get(start..)?;
    let limit = remaining.len().min(MAX_DLL_NAME_BYTES);
    let window = remaining.get(..limit)?;
    let nul_pos = window.iter().position(|&b| b == 0)?;
    let raw = window.get(..nul_pos)?;
    if !raw.is_ascii() {
        return None;
    }
    std::str::from_utf8(raw).ok().map(ToOwned::to_owned)
}

/// Return `true` when `dll_name` matches a forbidden dynamic MSVC/UCRT DLL prefix
/// (`vcruntime*`, `msvcp*`, or `api-ms-win-crt-*`, case-insensitive).
#[must_use]
pub fn is_forbidden_crt_dll(dll_name: &str) -> bool {
    let lower = dll_name.trim().to_ascii_lowercase();
    FORBIDDEN_CRT_DLL_PREFIXES
        .iter()
        .any(|prefix| lower.starts_with(prefix))
}

/// Parse all imported and delay-loaded DLL names from raw PE32/PE32+ bytes.
pub fn parse_pe_imports(bytes: &[u8]) -> Result<Vec<String>, CliError> {
    if bytes.len() < 64 || bytes.get(0..2) != Some(b"MZ") {
        return Err(CliError::SecurityError(
            "invalid PE executable: missing MZ DOS header".to_string(),
        ));
    }

    let pe_offset = read_u32_le(bytes, 0x3C).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: truncated e_lfanew".to_string())
    })? as usize;

    let pe_sig_end = pe_offset
        .checked_add(4)
        .ok_or_else(|| CliError::SecurityError("invalid PE header offset overflow".to_string()))?;
    if bytes.get(pe_offset..pe_sig_end) != Some(b"PE\0\0") {
        return Err(CliError::SecurityError(
            "invalid PE executable: missing PE\\0\\0 signature".to_string(),
        ));
    }

    let num_sections = read_u16_le(bytes, pe_offset.saturating_add(6)).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: truncated COFF header".to_string())
    })? as usize;
    if num_sections > MAX_PE_SECTIONS {
        return Err(CliError::SecurityError(format!(
            "invalid PE executable: excessive section count ({num_sections})"
        )));
    }

    let opt_size = read_u16_le(bytes, pe_offset.saturating_add(20)).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: truncated SizeOfOptionalHeader".to_string())
    })? as usize;

    let opt_offset = pe_offset.checked_add(24).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: optional header overflow".to_string())
    })?;
    let opt_end = opt_offset.checked_add(opt_size).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: optional header size overflow".to_string())
    })?;
    if opt_end > bytes.len() || opt_size < 2 {
        return Err(CliError::SecurityError(
            "invalid PE executable: truncated optional header".to_string(),
        ));
    }

    let magic = read_u16_le(bytes, opt_offset).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: missing optional header magic".to_string())
    })?;

    let (image_base, num_rva_off, data_dirs_off) = match magic {
        0x010B => {
            if opt_size < 96 {
                return Err(CliError::SecurityError(
                    "invalid PE32 executable: optional header too small".to_string(),
                ));
            }
            let ib = read_u32_le(bytes, opt_offset.saturating_add(28)).ok_or_else(|| {
                CliError::SecurityError("invalid PE32 executable: missing ImageBase".to_string())
            })?;
            (
                u64::from(ib),
                opt_offset.saturating_add(92),
                opt_offset.saturating_add(96),
            )
        }
        0x020B => {
            if opt_size < 112 {
                return Err(CliError::SecurityError(
                    "invalid PE32+ executable: optional header too small".to_string(),
                ));
            }
            let ib = read_u64_le(bytes, opt_offset.saturating_add(24)).ok_or_else(|| {
                CliError::SecurityError("invalid PE32+ executable: missing ImageBase".to_string())
            })?;
            (
                ib,
                opt_offset.saturating_add(108),
                opt_offset.saturating_add(112),
            )
        }
        other => {
            return Err(CliError::SecurityError(format!(
                "invalid PE executable: unsupported optional header magic 0x{other:04x}"
            )));
        }
    };

    let num_data_dirs = read_u32_le(bytes, num_rva_off)
        .ok_or_else(|| {
            CliError::SecurityError(
                "invalid PE executable: missing NumberOfRvaAndSizes".to_string(),
            )
        })?
        .min(16) as usize;

    let sections_offset = opt_end;
    let sections_total = num_sections.checked_mul(40).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: section table size overflow".to_string())
    })?;
    let sections_end = sections_offset.checked_add(sections_total).ok_or_else(|| {
        CliError::SecurityError("invalid PE executable: section table end overflow".to_string())
    })?;
    if sections_end > bytes.len() {
        return Err(CliError::SecurityError(
            "invalid PE executable: truncated section table".to_string(),
        ));
    }

    let mut sections = Vec::with_capacity(num_sections);
    for i in 0..num_sections {
        let off = sections_offset + i * 40;
        let virtual_size = read_u32_le(bytes, off + 8).ok_or_else(|| {
            CliError::SecurityError("invalid PE executable: truncated section header".to_string())
        })?;
        let virtual_address = read_u32_le(bytes, off + 12).ok_or_else(|| {
            CliError::SecurityError("invalid PE executable: truncated section header".to_string())
        })?;
        let size_of_raw_data = read_u32_le(bytes, off + 16).ok_or_else(|| {
            CliError::SecurityError("invalid PE executable: truncated section header".to_string())
        })?;
        let pointer_to_raw_data = read_u32_le(bytes, off + 20).ok_or_else(|| {
            CliError::SecurityError("invalid PE executable: truncated section header".to_string())
        })?;
        sections.push(SectionHeader {
            virtual_size,
            virtual_address,
            size_of_raw_data,
            pointer_to_raw_data,
        });
    }

    let mut imports = Vec::new();
    let mut seen_lower = HashSet::new();
    let mut record = |dll: String| {
        if !dll.is_empty() {
            let key = dll.to_ascii_lowercase();
            if seen_lower.insert(key) {
                imports.push(dll);
            }
        }
    };

    // 1. Standard Import Directory Table (IMAGE_DIRECTORY_ENTRY_IMPORT = index 1)
    if num_data_dirs > 1
        && let Some(imp_dd_end) = data_dirs_off.checked_add(16)
        && imp_dd_end <= opt_end
    {
        let import_rva = read_u32_le(bytes, data_dirs_off + 8).unwrap_or(0);
        if import_rva != 0 {
            let mut off =
                rva_to_file_offset(&sections, import_rva, bytes.len()).ok_or_else(|| {
                    CliError::SecurityError(format!(
                        "invalid PE executable: unmapped import table RVA 0x{import_rva:x}"
                    ))
                })?;
            for _ in 0..MAX_IMPORT_DESCRIPTORS {
                let Some(desc_end) = off.checked_add(20) else {
                    break;
                };
                if desc_end > bytes.len() {
                    break;
                }
                let orig_first_thunk = read_u32_le(bytes, off).unwrap_or(0);
                let time_date_stamp = read_u32_le(bytes, off + 4).unwrap_or(0);
                let forwarder_chain = read_u32_le(bytes, off + 8).unwrap_or(0);
                let name_rva = read_u32_le(bytes, off + 12).unwrap_or(0);
                let first_thunk = read_u32_le(bytes, off + 16).unwrap_or(0);
                if orig_first_thunk == 0
                    && time_date_stamp == 0
                    && forwarder_chain == 0
                    && name_rva == 0
                    && first_thunk == 0
                {
                    break;
                }
                if name_rva != 0 {
                    let name_off = rva_to_file_offset(&sections, name_rva, bytes.len())
                        .ok_or_else(|| {
                            CliError::SecurityError(format!(
                                "invalid PE executable: unmapped import DLL name RVA 0x{name_rva:x}"
                            ))
                        })?;
                    let dll_name = read_ascii_cstr(bytes, name_off).ok_or_else(|| {
                        CliError::SecurityError(
                            "invalid PE executable: unreadable import DLL name".to_string(),
                        )
                    })?;
                    record(dll_name);
                }
                off = desc_end;
            }
        }
    }

    // 2. Delay-Load Import Directory Table (IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT = index 13)
    if num_data_dirs > 13
        && let Some(delay_dd_end) = data_dirs_off.checked_add(14 * 8)
        && delay_dd_end <= opt_end
    {
        let delay_rva = read_u32_le(bytes, data_dirs_off + 13 * 8).unwrap_or(0);
        if delay_rva != 0 {
            let mut off =
                rva_to_file_offset(&sections, delay_rva, bytes.len()).ok_or_else(|| {
                    CliError::SecurityError(format!(
                        "invalid PE executable: unmapped delay-import table RVA 0x{delay_rva:x}"
                    ))
                })?;
            for _ in 0..MAX_IMPORT_DESCRIPTORS {
                let Some(desc_end) = off.checked_add(32) else {
                    break;
                };
                if desc_end > bytes.len() {
                    break;
                }
                let attrs = read_u32_le(bytes, off).unwrap_or(0);
                let sz_name = read_u32_le(bytes, off + 4).unwrap_or(0);
                let hmod = read_u32_le(bytes, off + 8).unwrap_or(0);
                let iat = read_u32_le(bytes, off + 12).unwrap_or(0);
                if attrs == 0 && sz_name == 0 && hmod == 0 && iat == 0 {
                    break;
                }
                if sz_name != 0 {
                    let name_rva = if (attrs & 1) != 0 {
                        sz_name
                    } else {
                        let diff = u64::from(sz_name).checked_sub(image_base).ok_or_else(|| {
                            CliError::SecurityError(
                                "invalid PE executable: invalid delay-import VA".to_string(),
                            )
                        })?;
                        u32::try_from(diff).map_err(|_| {
                            CliError::SecurityError(
                                "invalid PE executable: delay-import VA out of range".to_string(),
                            )
                        })?
                    };
                    let name_off = rva_to_file_offset(&sections, name_rva, bytes.len())
                        .ok_or_else(|| {
                            CliError::SecurityError(format!(
                                "invalid PE executable: unmapped delay-import DLL name RVA 0x{name_rva:x}"
                            ))
                        })?;
                    let dll_name = read_ascii_cstr(bytes, name_off).ok_or_else(|| {
                        CliError::SecurityError(
                            "invalid PE executable: unreadable delay-import DLL name".to_string(),
                        )
                    })?;
                    record(dll_name);
                }
                off = desc_end;
            }
        }
    }

    Ok(imports)
}

/// Read all PE imports from `path` (returning an error if the file is not a valid PE).
pub fn read_pe_imports(path: &Path) -> Result<Vec<String>, CliError> {
    let bytes = fs::read(path)?;
    parse_pe_imports(&bytes)
}

/// Inspect `path`'s PE import table and fail if it imports any forbidden dynamic CRT DLL
/// (`vcruntime*`, `msvcp*`, or `api-ms-win-crt-*`).
///
/// On Windows, every checked binary must be a valid PE executable.
/// On non-Windows hosts, PE binaries (starting with `MZ`) are still parsed and checked
/// strictly, while native ELF/Mach-O test stubs are skipped.
pub fn ensure_no_dynamic_crt_imports(path: &Path) -> Result<Vec<String>, CliError> {
    let bytes = fs::read(path)?;
    let starts_with_mz = bytes.get(0..2) == Some(b"MZ");
    if !starts_with_mz {
        if cfg!(windows) {
            return Err(CliError::SecurityError(format!(
                "refusing to package '{}': not a valid Windows PE executable",
                path.display()
            )));
        }
        return Ok(Vec::new());
    }

    let imports = parse_pe_imports(&bytes).map_err(|e| {
        CliError::SecurityError(format!(
            "refusing to package '{}': failed to inspect PE import table ({e})",
            path.display()
        ))
    })?;

    let forbidden: Vec<&str> = imports
        .iter()
        .map(String::as_str)
        .filter(|dll| is_forbidden_crt_dll(dll))
        .collect();

    if !forbidden.is_empty() {
        return Err(CliError::SecurityError(format!(
            "refusing to package '{}': imports forbidden dynamic C runtime DLL(s) [{}]; build with .cargo/config.toml (+crt-static) and unset RUSTFLAGS",
            path.display(),
            forbidden.join(", ")
        )));
    }

    Ok(imports)
}

/// Recursively inspect every `.exe` file inside `dir` and fail if any imports
/// `vcruntime*`, `msvcp*`, or `api-ms-win-crt-*`.
pub fn ensure_dir_has_no_dynamic_crt_exes(dir: &Path) -> Result<usize, CliError> {
    let mut checked = 0usize;
    let mut entries: Vec<_> = fs::read_dir(dir)?.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            checked = checked.saturating_add(ensure_dir_has_no_dynamic_crt_exes(&path)?);
        } else if meta.is_file()
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        {
            let _ = ensure_no_dynamic_crt_imports(&path)?;
            checked = checked.saturating_add(1);
        }
    }
    Ok(checked)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid PE32+ image in memory with standard imports and optional delay imports.
    pub(crate) fn build_minimal_pe64(standard_dlls: &[&str], delay_dlls: &[&str]) -> Vec<u8> {
        let pe_off: usize = 0x80;
        let opt_size: usize = 240; // PE32+ standard optional header with 16 data directories
        let sec_table_off = pe_off + 24 + opt_size;
        let raw_data_off: usize = 0x400;
        let sec_va: u32 = 0x1000;

        let mut rdata = Vec::new();

        // Standard import descriptors at start of .rdata (if any)
        let std_rva = if standard_dlls.is_empty() {
            0u32
        } else {
            sec_va + rdata.len() as u32
        };
        let std_table_start = rdata.len();
        if !standard_dlls.is_empty() {
            rdata.resize(rdata.len() + (standard_dlls.len() + 1) * 20, 0);
        }

        // Delay import descriptors (if any)
        let delay_rva = if delay_dlls.is_empty() {
            0u32
        } else {
            sec_va + rdata.len() as u32
        };
        let delay_table_start = rdata.len();
        if !delay_dlls.is_empty() {
            rdata.resize(rdata.len() + (delay_dlls.len() + 1) * 32, 0);
        }

        // Write standard DLL names and patch descriptors
        for (i, dll) in standard_dlls.iter().enumerate() {
            let name_rva = sec_va + rdata.len() as u32;
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);
            let d = std_table_start + i * 20;
            rdata[d + 12..d + 16].copy_from_slice(&name_rva.to_le_bytes());
            rdata[d + 16..d + 20].copy_from_slice(&1u32.to_le_bytes());
        }

        // Write delay-load DLL names and patch descriptors (grAttrs = 1 => RVA)
        for (i, dll) in delay_dlls.iter().enumerate() {
            let name_rva = sec_va + rdata.len() as u32;
            rdata.extend_from_slice(dll.as_bytes());
            rdata.push(0);
            let d = delay_table_start + i * 32;
            rdata[d..d + 4].copy_from_slice(&1u32.to_le_bytes());
            rdata[d + 4..d + 8].copy_from_slice(&name_rva.to_le_bytes());
        }

        let mut buf = vec![0u8; raw_data_off + rdata.len()];
        buf[0..2].copy_from_slice(b"MZ");
        buf[0x3C..0x40].copy_from_slice(&(pe_off as u32).to_le_bytes());
        buf[pe_off..pe_off + 4].copy_from_slice(b"PE\0\0");
        // Machine = AMD64
        buf[pe_off + 4..pe_off + 6].copy_from_slice(&0x8664u16.to_le_bytes());
        // NumberOfSections = 1
        buf[pe_off + 6..pe_off + 8].copy_from_slice(&1u16.to_le_bytes());
        // SizeOfOptionalHeader
        buf[pe_off + 20..pe_off + 22].copy_from_slice(&(opt_size as u16).to_le_bytes());

        let opt_off = pe_off + 24;
        // Magic = PE32+ (0x020B)
        buf[opt_off..opt_off + 2].copy_from_slice(&0x020Bu16.to_le_bytes());
        // NumberOfRvaAndSizes = 16
        buf[opt_off + 108..opt_off + 112].copy_from_slice(&16u32.to_le_bytes());
        let dd_off = opt_off + 112;
        if std_rva != 0 {
            buf[dd_off + 8..dd_off + 12].copy_from_slice(&std_rva.to_le_bytes());
            buf[dd_off + 12..dd_off + 16]
                .copy_from_slice(&(((standard_dlls.len() + 1) * 20) as u32).to_le_bytes());
        }
        if delay_rva != 0 {
            buf[dd_off + 13 * 8..dd_off + 13 * 8 + 4].copy_from_slice(&delay_rva.to_le_bytes());
            buf[dd_off + 13 * 8 + 4..dd_off + 13 * 8 + 8]
                .copy_from_slice(&(((delay_dlls.len() + 1) * 32) as u32).to_le_bytes());
        }

        // Single .rdata section
        buf[sec_table_off..sec_table_off + 6].copy_from_slice(b".rdata");
        buf[sec_table_off + 8..sec_table_off + 12]
            .copy_from_slice(&(rdata.len() as u32).to_le_bytes());
        buf[sec_table_off + 12..sec_table_off + 16].copy_from_slice(&sec_va.to_le_bytes());
        buf[sec_table_off + 16..sec_table_off + 20]
            .copy_from_slice(&(rdata.len() as u32).to_le_bytes());
        buf[sec_table_off + 20..sec_table_off + 24]
            .copy_from_slice(&(raw_data_off as u32).to_le_bytes());

        buf[raw_data_off..raw_data_off + rdata.len()].copy_from_slice(&rdata);
        buf
    }

    #[test]
    fn test_parse_clean_pe_and_reject_forbidden_crt_and_delay_imports() {
        let clean = build_minimal_pe64(&["KERNEL32.dll", "USER32.dll", "ntdll.dll"], &[]);
        let imps = parse_pe_imports(&clean).unwrap();
        assert_eq!(imps, vec!["KERNEL32.dll", "USER32.dll", "ntdll.dll"]);
        assert!(!imps.iter().any(|d| is_forbidden_crt_dll(d)));

        for bad_dll in [
            "VCRUNTIME140.dll",
            "vcruntime140_1.dll",
            "MSVCP140.dll",
            "msvcp140_atomic_wait.dll",
            "api-ms-win-crt-runtime-l1-1-0.dll",
            "API-MS-WIN-CRT-HEAP-L1-1-0.dll",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let exe = dir.path().join("bad.exe");
            fs::write(&exe, build_minimal_pe64(&["KERNEL32.dll", bad_dll], &[])).unwrap();
            let err = ensure_no_dynamic_crt_imports(&exe).unwrap_err();
            assert!(
                err.to_string().contains(bad_dll),
                "expected error mentioning '{bad_dll}', got: {err}"
            );
        }

        // Delay-loaded VCRUNTIME140.dll must also be rejected
        let dir = tempfile::tempdir().unwrap();
        let delay_exe = dir.path().join("delay-bad.exe");
        fs::write(
            &delay_exe,
            build_minimal_pe64(&["KERNEL32.dll"], &["VCRUNTIME140.dll"]),
        )
        .unwrap();
        let err = ensure_no_dynamic_crt_imports(&delay_exe).unwrap_err();
        assert!(err.to_string().contains("VCRUNTIME140.dll"));
    }

    #[test]
    fn test_malformed_pe_fails_without_panicking() {
        assert!(parse_pe_imports(b"").is_err());
        assert!(parse_pe_imports(b"MZ").is_err());
        let mut bad_sig = vec![0u8; 128];
        bad_sig[0..2].copy_from_slice(b"MZ");
        bad_sig[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        assert!(parse_pe_imports(&bad_sig).is_err());
    }
}
