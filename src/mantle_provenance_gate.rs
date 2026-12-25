//! Fail-closed `MANTLEPROV01` ELF provenance stamping, BPF-LSM `enforce` execution gate,
//! and `NOBLE-MANTLE-CN1` + `TOKS` Radix castore tamper-rejection mechanics.
//!
//! Directly ratchets the Wave 30-31 security invariants proven on `britton-mac-pro`:
//! - Exact 4-byte exclusive ELF magic inspection (`header[0..4] == [0x7f, b'E', b'L', b'F']`),
//!   with explicit negative control catching the inclusive 5-byte `0..=4` slice bug that
//!   silently skipped provenance stamping.
//! - Fail-closed BPF-LSM `enforce` admission refusing unstamped or non-`/mantle/store/` binaries.
//! - Fail-closed `NOBLE-MANTLE-CN1` castore envelope verification rejecting symlinks, rogue extra
//!   files, and 1-byte tampering in `NQ4L` / `E3KV` / `TOKS` Radix KV blobs.

pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
pub const MANTLE_PROVENANCE_MAGIC: &[u8; 12] = b"MANTLEPROV01";
pub const KV_CASTORE_MAGIC: &[u8; 16] = b"NOBLE-MANTLE-CN1";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BpfLsmMode {
    Audit,
    Enforce,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecDecision {
    Admit,
    DenyOutsideMantleStore,
    DenyNotElf,
    DenyMissingProvenanceTrailer,
    DenyLsmNotEnforcing,
}

/// Exact 4-byte exclusive ELF magic check (`0..<4` in Nushell / `&bytes[0..4]` in Rust).
pub fn is_elf_magic_exact(bytes: &[u8]) -> bool {
    bytes.len() >= 4 && bytes[0..4] == ELF_MAGIC
}

/// Fail-closed check whether an ELF image carries a `MANTLEPROV01` provenance trailer.
pub fn has_mantle_provenance_trailer(bytes: &[u8]) -> bool {
    is_elf_magic_exact(bytes)
        && bytes
            .windows(MANTLE_PROVENANCE_MAGIC.len())
            .any(|w| w == MANTLE_PROVENANCE_MAGIC)
}

/// Fail-closed BPF-LSM execution gate for Mantle-relocated binaries.
pub fn evaluate_bpf_lsm_exec(
    exe_path: &str,
    image_bytes: &[u8],
    lsm_mode: BpfLsmMode,
) -> ExecDecision {
    if lsm_mode != BpfLsmMode::Enforce {
        return ExecDecision::DenyLsmNotEnforcing;
    }
    if !exe_path.starts_with("/mantle/store/") || exe_path.contains("..") {
        return ExecDecision::DenyOutsideMantleStore;
    }
    if !is_elf_magic_exact(image_bytes) {
        return ExecDecision::DenyNotElf;
    }
    if !has_mantle_provenance_trailer(image_bytes) {
        return ExecDecision::DenyMissingProvenanceTrailer;
    }
    ExecDecision::Admit
}

/// Deterministic FNV-1a 64-bit integrity tag for pure zero-dep castore tamper mechanics tests.
pub fn content_tag64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastoreDirEntry {
    pub name: String,
    pub is_symlink: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CastoreEnvelopeObservation {
    pub dir_is_symlink: bool,
    pub entries: Vec<CastoreDirEntry>,
    pub node_magic: [u8; 16],
    pub declared_len: usize,
    pub declared_tag: u64,
    pub payload: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CastoreRejectReason {
    SymlinkForbidden,
    RogueOrMissingDirectoryEntry,
    InvalidNodeMagic,
    LengthMismatch,
    TamperedPayloadDigest,
    MissingToksTrailer,
}

/// Fail-closed verification of a `NOBLE-MANTLE-CN1` castore envelope carrying a Wave 31 `TOKS` trailer.
pub fn verify_toks_castore_envelope(
    obs: &CastoreEnvelopeObservation,
) -> Result<(), CastoreRejectReason> {
    if obs.dir_is_symlink || obs.entries.iter().any(|e| e.is_symlink) {
        return Err(CastoreRejectReason::SymlinkForbidden);
    }
    let mut saw_node = false;
    let mut saw_content = false;
    for e in &obs.entries {
        match e.name.as_str() {
            "node.postcard" => saw_node = true,
            "content" => saw_content = true,
            _ => return Err(CastoreRejectReason::RogueOrMissingDirectoryEntry),
        }
    }
    if obs.entries.len() != 2 || !saw_node || !saw_content {
        return Err(CastoreRejectReason::RogueOrMissingDirectoryEntry);
    }
    if &obs.node_magic != KV_CASTORE_MAGIC {
        return Err(CastoreRejectReason::InvalidNodeMagic);
    }
    if obs.payload.len() != obs.declared_len {
        return Err(CastoreRejectReason::LengthMismatch);
    }
    if content_tag64(&obs.payload) != obs.declared_tag {
        return Err(CastoreRejectReason::TamperedPayloadDigest);
    }
    if !obs.payload.windows(4).any(|w| w == b"TOKS") {
        return Err(CastoreRejectReason::MissingToksTrailer);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn elf_magic_slice_ratchet_and_bpf_lsm_enforce_gate() {
        // Real 64-bit ELF header starts with 7f 45 4c 46 02 (5th byte = ELFCLASS64).
        // Wave 30 bug: inclusive 0..4 returned 5 bytes and failed `!= 0x[7f 45 4c 46]`.
        let mut elf_64 = vec![0x7f, b'E', b'L', b'F', 0x02, 0x01, 0x01, 0x00];
        assert!(is_elf_magic_exact(&elf_64));
        assert_ne!(&elf_64[0..=4], &ELF_MAGIC[..]);
        assert!(!has_mantle_provenance_trailer(&elf_64));

        let mantle_exe = "/mantle/store/7xc01nqgdmdlpvw9x1fmnjv83viys9p9-onix-noble-qwen3-serve/bin/onix-noble-qwen3-serve";
        assert_eq!(
            evaluate_bpf_lsm_exec(mantle_exe, &elf_64, BpfLsmMode::Enforce),
            ExecDecision::DenyMissingProvenanceTrailer
        );

        elf_64.extend_from_slice(MANTLE_PROVENANCE_MAGIC);
        assert!(has_mantle_provenance_trailer(&elf_64));
        assert_eq!(
            evaluate_bpf_lsm_exec(mantle_exe, &elf_64, BpfLsmMode::Enforce),
            ExecDecision::Admit
        );
        assert_eq!(
            evaluate_bpf_lsm_exec(mantle_exe, &elf_64, BpfLsmMode::Audit),
            ExecDecision::DenyLsmNotEnforcing
        );
        assert_eq!(
            evaluate_bpf_lsm_exec("/nix/store/foo/bin/bar", &elf_64, BpfLsmMode::Enforce),
            ExecDecision::DenyOutsideMantleStore
        );
    }

    #[test]
    fn toks_castore_envelope_rejects_1byte_tamper_rogue_file_and_symlink_fail_closed() {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"NQ4L");
        payload.extend_from_slice(&[1, 2, 3, 4]);
        payload.extend_from_slice(b"TOKS");
        payload.extend_from_slice(&1u32.to_le_bytes());
        payload.extend_from_slice(&42u32.to_le_bytes());

        let valid = CastoreEnvelopeObservation {
            dir_is_symlink: false,
            entries: vec![
                CastoreDirEntry {
                    name: "node.postcard".to_owned(),
                    is_symlink: false,
                },
                CastoreDirEntry {
                    name: "content".to_owned(),
                    is_symlink: false,
                },
            ],
            node_magic: *KV_CASTORE_MAGIC,
            declared_len: payload.len(),
            declared_tag: content_tag64(&payload),
            payload,
        };
        assert_eq!(verify_toks_castore_envelope(&valid), Ok(()));

        // 1-byte tamper inside TOKS token payload MUST fail closed!
        let mut tampered = valid.clone();
        let last = tampered.payload.len() - 1;
        tampered.payload[last] ^= 0x01;
        assert_eq!(
            verify_toks_castore_envelope(&tampered),
            Err(CastoreRejectReason::TamperedPayloadDigest)
        );

        // Rogue extra file inside castore dir MUST fail closed!
        let mut rogue = valid.clone();
        rogue.entries.push(CastoreDirEntry {
            name: "rogue.extra".to_owned(),
            is_symlink: false,
        });
        assert_eq!(
            verify_toks_castore_envelope(&rogue),
            Err(CastoreRejectReason::RogueOrMissingDirectoryEntry)
        );

        // Symlinked content file MUST fail closed!
        let mut sym = valid;
        sym.entries[1].is_symlink = true;
        assert_eq!(
            verify_toks_castore_envelope(&sym),
            Err(CastoreRejectReason::SymlinkForbidden)
        );
    }
}
