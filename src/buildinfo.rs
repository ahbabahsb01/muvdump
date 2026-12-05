//! Build fingerprint: ties a dump to the exact game build via file hashes and
//! the PE timestamp, and writes `build.json` next to the SDK output.

use std::path::Path;

use crate::hash;
use crate::metadata::Metadata;
use crate::registrations::Registrations;

pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone)]
pub struct BuildInfo {
    pub build_id: String,
    pub metadata_sha256: String,
    pub metadata_bytes: u64,
    pub metadata_version: i32,
    pub binary_sha256: String,
    pub binary_bytes: u64,
    pub pe_timestamp: u32,
    pub images: usize,
    pub type_definitions: usize,
    pub methods: usize,
    pub code_registration: u64,
    pub metadata_registration: u64,
    pub meta_path: String,
    pub asm_path: String,
}

pub fn pe_timestamp(bytes: &[u8]) -> u32 {
    let read = || -> Option<u32> {
        let pe = u32::from_le_bytes(bytes.get(0x3c..0x40)?.try_into().ok()?) as usize;
        let at = pe.checked_add(8)?;
        Some(u32::from_le_bytes(
            bytes.get(at..at.checked_add(4)?)?.try_into().ok()?,
        ))
    };
    read().unwrap_or(0)
}

pub fn compute(
    meta: &Metadata,
    meta_path: &Path,
    asm_path: &Path,
    regs: Option<&Registrations>,
) -> Result<BuildInfo, String> {
    // Fingerprint the immutable bytes used for parsing, not files reopened after an update.
    let fallback;
    let binary = if let Some(regs) = regs {
        &regs.pe.bytes
    } else {
        fallback =
            std::fs::read(asm_path).map_err(|e| format!("read {}: {e}", asm_path.display()))?;
        &fallback
    };
    let metadata_sha256 = hash::sha256_hex(&meta.bytes);
    let binary_sha256 = hash::sha256_hex(binary);
    let metadata_bytes = meta.bytes.len() as u64;
    let binary_bytes = binary.len() as u64;
    let pe_timestamp = pe_timestamp(binary);
    let build_id = format!("{}-{}", &metadata_sha256[..16], &binary_sha256[..16]);
    Ok(BuildInfo {
        build_id,
        metadata_sha256,
        metadata_bytes,
        metadata_version: meta.version,
        binary_sha256,
        binary_bytes,
        pe_timestamp,
        images: meta.image_defs.len(),
        type_definitions: meta.type_defs.len(),
        methods: meta.method_defs.len(),
        code_registration: regs.map(|r| r.code_registration_va).unwrap_or(0),
        metadata_registration: regs.map(|r| r.metadata_registration_va).unwrap_or(0),
        meta_path: meta_path.display().to_string(),
        asm_path: asm_path.display().to_string(),
    })
}

pub fn timestamp_utc(pe_timestamp: u32) -> String {
    if pe_timestamp == 0 {
        return "unknown".into();
    }
    // Days-to-civil (Howard Hinnant) for a readable UTC timestamp.
    let secs = pe_timestamp as i64;
    let days = secs.div_euclid(86_400);
    let rem = secs.rem_euclid(86_400);
    let (h, mi, s) = (rem / 3600, (rem % 3600) / 60, rem % 60);
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
}

impl BuildInfo {
    pub fn to_json(&self) -> String {
        let mut s = String::new();
        s.push_str("{\n");
        s.push_str(&format!("  \"tool\": \"muvdump\",\n"));
        s.push_str(&format!("  \"toolVersion\": \"{}\",\n", TOOL_VERSION));
        s.push_str(&format!("  \"buildId\": \"{}\",\n", self.build_id));
        s.push_str(&format!(
            "  \"peTimestamp\": {}, \"peTimestampUtc\": \"{}\",\n",
            self.pe_timestamp,
            timestamp_utc(self.pe_timestamp)
        ));
        s.push_str(&format!(
            "  \"metadataSha256\": \"{}\",\n",
            self.metadata_sha256
        ));
        s.push_str(&format!(
            "  \"metadataVersion\": {},\n",
            self.metadata_version
        ));
        s.push_str(&format!("  \"metadataBytes\": {},\n", self.metadata_bytes));
        s.push_str(&format!(
            "  \"binarySha256\": \"{}\",\n",
            self.binary_sha256
        ));
        s.push_str(&format!("  \"binaryBytes\": {},\n", self.binary_bytes));
        s.push_str(&format!("  \"images\": {},\n", self.images));
        s.push_str(&format!(
            "  \"typeDefinitions\": {},\n",
            self.type_definitions
        ));
        s.push_str(&format!("  \"methods\": {},\n", self.methods));
        s.push_str(&format!(
            "  \"codeRegistration\": {},\n",
            self.code_registration
        ));
        s.push_str(&format!(
            "  \"metadataRegistration\": {},\n",
            self.metadata_registration
        ));
        s.push_str(&format!(
            "  \"metadataPath\": {},\n",
            crate::json::quote(&self.meta_path)
        ));
        s.push_str(&format!(
            "  \"binaryPath\": {}\n",
            crate::json::quote(&self.asm_path)
        ));
        s.push_str("}\n");
        s
    }
}

/// Short one-line summary used in logs and the watch loop.
pub fn summary_line(b: &BuildInfo) -> String {
    format!(
        "build {} | {} | types {} | methods {} | meta {}",
        b.build_id,
        timestamp_utc(b.pe_timestamp),
        b.type_definitions,
        b.methods,
        &b.metadata_sha256[..8.min(b.metadata_sha256.len())]
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamps_handle_truncated_headers() {
        assert_eq!(pe_timestamp(&[]), 0);
        let mut bytes = vec![0; 128];
        bytes[0x3c..0x40].copy_from_slice(&64u32.to_le_bytes());
        bytes[72..76].copy_from_slice(&1234u32.to_le_bytes());
        assert_eq!(pe_timestamp(&bytes), 1234);
        bytes[0x3c..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(pe_timestamp(&bytes), 0);
    }

    #[test]
    fn identity_uses_both_content_hashes_and_the_parsed_metadata_snapshot() {
        let mut bytes = vec![0; 256];
        bytes[..4].copy_from_slice(&0xfab11bafu32.to_le_bytes());
        bytes[4..8].copy_from_slice(&31i32.to_le_bytes());
        let meta = Metadata::from_bytes(bytes).unwrap();
        let path = std::env::temp_dir().join(format!(
            "muvdump-fingerprint-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::write(&path, b"binary one").unwrap();
        let a = compute(&meta, Path::new("metadata-not-reopened.dat"), &path, None).unwrap();
        std::fs::write(&path, b"binary two").unwrap();
        let mut b = compute(&meta, Path::new("metadata-not-reopened.dat"), &path, None).unwrap();
        std::fs::remove_file(path).unwrap();
        assert_eq!(a.metadata_sha256, hash::sha256_hex(&meta.bytes));
        assert_eq!(a.pe_timestamp, b.pe_timestamp);
        assert_ne!(a.build_id, b.build_id);
        b.meta_path = "E:\\Game\\a\n\"b\"".into();
        assert_eq!(
            crate::json::parse(&b.to_json())
                .unwrap()
                .get("metadataPath")
                .unwrap()
                .as_str(),
            Some(b.meta_path.as_str())
        );
    }
}
