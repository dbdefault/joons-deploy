use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Component, Path, PathBuf};

use flate2::read::GzDecoder;
use serde_json::Value;
use sha2::{Digest, Sha256};
use tar::Archive;

use crate::error::{DeployError, DeployResult};
use crate::manifest::{ModuleManifest, parse_and_validate_manifest_bytes};

pub const MAX_EXTRACTED_BYTES: u64 = 256 * 1024 * 1024; // 256 MiB
pub const MAX_ARCHIVE_ENTRIES: usize = 64;

#[derive(Debug, Clone)]
pub struct VerifiedPackage {
    pub receipt: Value,
    pub manifest: ModuleManifest,
}

pub fn sha256_file(path: &Path) -> DeployResult<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub fn verify_minisign(archive_path: &Path, sig_path: &Path, pubkey: &str) -> DeployResult<()> {
    if !sig_path.is_file() {
        return Err(DeployError::SignatureInvalid(
            "detached minisign signature file missing".into(),
        ));
    }
    let run_minisign = |bin: &std::ffi::OsStr| {
        crate::background_sync(bin)
            .args(["-V", "-m"])
            .arg(archive_path)
            .args(["-x"])
            .arg(sig_path)
            .args(["-P", pubkey])
            .output()
    };
    let output = match run_minisign(std::ffi::OsStr::new("minisign")) {
        Ok(out) => out,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let sibling = std::env::current_exe().ok().and_then(|p| {
                p.parent()
                    .map(|d| d.join(format!("minisign{}", std::env::consts::EXE_SUFFIX)))
            });
            match sibling.filter(|p| p.is_file()) {
                Some(bin) => run_minisign(bin.as_os_str()).map_err(|_| {
                    DeployError::SignatureInvalid(
                        "minisign binary not available; refusing to downgrade to unsigned mode"
                            .into(),
                    )
                })?,
                None => {
                    return Err(DeployError::SignatureInvalid(
                        "minisign binary not available; refusing to downgrade to unsigned mode"
                            .into(),
                    ));
                }
            }
        }
        Err(_) => {
            return Err(DeployError::SignatureInvalid(
                "minisign binary not available; refusing to downgrade to unsigned mode".into(),
            ));
        }
    };
    if !output.status.success() {
        return Err(DeployError::SignatureInvalid(
            "minisign signature verification failed; refusing to downgrade".into(),
        ));
    }
    Ok(())
}

fn validate_entry_path(raw: &Path) -> DeployResult<PathBuf> {
    if raw.is_absolute() {
        return Err(DeployError::ArchiveInvalid(
            "archive contains absolute path".into(),
        ));
    }
    let mut clean = PathBuf::new();
    for comp in raw.components() {
        match comp {
            Component::Normal(c) => clean.push(c),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(DeployError::ArchiveInvalid(
                    "archive contains path traversal".into(),
                ));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(DeployError::ArchiveInvalid(
            "archive contains empty entry name".into(),
        ));
    }
    // JOONS packages are flat at the archive root; reject nested directories.
    if clean.components().count() != 1 {
        return Err(DeployError::ArchiveInvalid(
            "archive contains unexpected nested path".into(),
        ));
    }
    Ok(clean)
}

fn is_allowed_entry_name(name: &str, executable: &str, companions: &[String]) -> bool {
    if matches!(
        name,
        "receipt.json" | "module.json" | "SHA256SUMS" | "LICENSE" | "README.md"
    ) {
        return true;
    }
    let exe_unix = executable;
    let exe_win = format!("{executable}.exe");
    if name == exe_unix || name == exe_win {
        return true;
    }
    for c in companions {
        if name == c || name == format!("{c}.exe") {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
pub fn extract_and_verify_archive(
    archive_path: &Path,
    dest_dir: &Path,
    expected_archive_sha256: &str,
    expected_receipt_sha256: &str,
    expected_repository: &str,
    expected_commit: &str,
    expected_platform: &str,
    signature_required: bool,
    sig_path: Option<&Path>,
    minisign_pubkey: Option<&str>,
) -> DeployResult<VerifiedPackage> {
    // 1. Verify archive SHA-256 BEFORE unpacking anything.
    let actual_archive_sha = sha256_file(archive_path)?;
    if actual_archive_sha != expected_archive_sha256 {
        return Err(DeployError::PinMismatch(format!(
            "archive SHA-256 mismatch: expected {expected_archive_sha256}, got {actual_archive_sha}"
        )));
    }

    // 2. Verify detached signature if required (never downgrade on failure).
    if signature_required {
        let pubkey = minisign_pubkey.ok_or_else(|| {
            DeployError::SignatureInvalid(
                "signature_required but no trusted pubkey configured".into(),
            )
        })?;
        let sig = sig_path.ok_or_else(|| {
            DeployError::SignatureInvalid(
                "signature_required but no signature file supplied".into(),
            )
        })?;
        verify_minisign(archive_path, sig, pubkey)?;
    }

    // 3. Safe extraction rejecting traversal, links, duplicates, and size bombs.
    fs::create_dir_all(dest_dir)?;
    let lower = archive_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    let extracted_names = if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        extract_tar_gz(archive_path, dest_dir)?
    } else if lower.ends_with(".zip") {
        extract_zip(archive_path, dest_dir)?
    } else {
        return Err(DeployError::ArchiveInvalid(
            "unsupported archive format (expected .tar.gz or .zip)".into(),
        ));
    };

    // 4. Validate required files, receipt pin, commit, repository, OS/arch, and SHA256SUMS.
    let receipt_path = dest_dir.join("receipt.json");
    let module_path = dest_dir.join("module.json");
    let sums_path = dest_dir.join("SHA256SUMS");
    let license_path = dest_dir.join("LICENSE");

    for req in [&receipt_path, &module_path, &sums_path, &license_path] {
        if !req.is_file() {
            return Err(DeployError::ArchiveInvalid(format!(
                "missing required package file '{}'",
                req.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("unknown")
            )));
        }
    }

    let actual_receipt_sha = sha256_file(&receipt_path)?;
    if actual_receipt_sha != expected_receipt_sha256 {
        return Err(DeployError::PinMismatch(format!(
            "receipt SHA-256 mismatch: expected {expected_receipt_sha256}, got {actual_receipt_sha}"
        )));
    }

    let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path)?)
        .map_err(|_| DeployError::ArchiveInvalid("invalid receipt.json".into()))?;
    let module_bytes = fs::read(&module_path)?;
    let manifest = parse_and_validate_manifest_bytes(&module_bytes)?;

    let (exp_os, exp_arch) = expected_platform.split_once('-').ok_or_else(|| {
        DeployError::PlatformMismatch(format!("invalid expected platform '{expected_platform}'"))
    })?;

    if receipt["os"].as_str() != Some(exp_os) || receipt["arch"].as_str() != Some(exp_arch) {
        return Err(DeployError::PlatformMismatch(format!(
            "package platform {}-{} does not match target {expected_platform}",
            receipt["os"].as_str().unwrap_or("unknown"),
            receipt["arch"].as_str().unwrap_or("unknown")
        )));
    }
    if receipt["repository"].as_str() != Some(expected_repository)
        || manifest.repository != expected_repository
    {
        return Err(DeployError::PinMismatch(
            "package repository does not match trusted plan".into(),
        ));
    }
    if receipt["commit"].as_str() != Some(expected_commit) {
        return Err(DeployError::PinMismatch(
            "package commit does not match trusted plan".into(),
        ));
    }
    if receipt["passed"].as_bool() != Some(true) {
        return Err(DeployError::ArchiveInvalid(
            "receipt.json indicates build did not pass CI".into(),
        ));
    }

    let executable = receipt["executable"]
        .as_str()
        .ok_or_else(|| DeployError::ArchiveInvalid("receipt missing executable".into()))?;
    if manifest.executable != executable {
        return Err(DeployError::ArchiveInvalid(format!(
            "module.json executable '{}' does not match receipt '{}'",
            manifest.executable, executable
        )));
    }
    let companions: Vec<String> = receipt
        .get("companions")
        .and_then(|v| serde_json::from_value(v.clone()).ok())
        .unwrap_or_default();

    // Reject unexpected entries in the archive.
    for name in &extracted_names {
        if !is_allowed_entry_name(name, executable, &companions) {
            return Err(DeployError::ArchiveInvalid(format!(
                "archive contains unexpected entry '{name}'"
            )));
        }
    }

    // Verify executable & companion file digests against receipt["files"] and restore POSIX exec bit.
    let files_obj = receipt["files"]
        .as_object()
        .ok_or_else(|| DeployError::ArchiveInvalid("receipt missing files map".into()))?;
    if !files_obj.contains_key("module.json") {
        return Err(DeployError::ArchiveInvalid(
            "receipt.json files map must include module.json".into(),
        ));
    }
    let mut verified_hashes =
        std::collections::HashMap::<String, String>::with_capacity(files_obj.len());
    for (fname, expected_hash_val) in files_obj {
        let expected_hash = expected_hash_val
            .as_str()
            .ok_or_else(|| DeployError::ArchiveInvalid("invalid hash in receipt".into()))?;
        let fpath = dest_dir.join(fname);
        if !fpath.is_file() {
            return Err(DeployError::ArchiveInvalid(format!(
                "missing file '{fname}' listed in receipt"
            )));
        }
        let actual_hash = sha256_file(&fpath)?;
        verified_hashes.insert(fname.clone(), actual_hash.clone());
        if actual_hash != expected_hash {
            return Err(DeployError::ArchiveInvalid(format!(
                "digest mismatch for '{fname}'"
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let is_bin = fname == executable || companions.iter().any(|c| c == fname);
            let mode = if is_bin { 0o700 } else { 0o600 };
            fs::set_permissions(&fpath, fs::Permissions::from_mode(mode))?;
        }
    }

    // Verify SHA256SUMS entries match extracted files.
    let sums_text = fs::read_to_string(&sums_path)?;
    for line in sums_text.lines().filter(|l| !l.trim().is_empty()) {
        let mut parts = line.split_whitespace();
        let sum = parts
            .next()
            .ok_or_else(|| DeployError::ArchiveInvalid("malformed SHA256SUMS line".into()))?;
        let fname = parts
            .next()
            .ok_or_else(|| DeployError::ArchiveInvalid("malformed SHA256SUMS filename".into()))?;
        let fpath = dest_dir.join(fname);
        let actual_hash = match verified_hashes.get(fname) {
            Some(cached) if fpath.is_file() => cached.clone(),
            _ if fpath.is_file() => sha256_file(&fpath)?,
            _ => {
                return Err(DeployError::ArchiveInvalid(format!(
                    "SHA256SUMS verification failed for '{fname}'"
                )));
            }
        };
        if actual_hash != sum {
            return Err(DeployError::ArchiveInvalid(format!(
                "SHA256SUMS verification failed for '{fname}'"
            )));
        }
    }

    Ok(VerifiedPackage { receipt, manifest })
}

fn extract_tar_gz(archive_path: &Path, dest_dir: &Path) -> DeployResult<Vec<String>> {
    let file = File::open(archive_path)?;
    let gz = GzDecoder::new(file);
    let mut tar = Archive::new(gz);
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut total_bytes = 0u64;

    let entries = tar
        .entries()
        .map_err(|_| DeployError::ArchiveInvalid("failed to read tar.gz entries".into()))?;

    for entry_res in entries {
        let mut entry =
            entry_res.map_err(|_| DeployError::ArchiveInvalid("corrupt tar.gz entry".into()))?;
        let entry_type = entry.header().entry_type();
        if entry_type.is_symlink() || entry_type.is_hard_link() {
            return Err(DeployError::ArchiveInvalid(
                "archive contains forbidden symlink or hardlink".into(),
            ));
        }
        if entry_type.is_dir() {
            continue;
        }
        if !entry_type.is_file() {
            return Err(DeployError::ArchiveInvalid(
                "archive contains unsupported non-file entry".into(),
            ));
        }
        let raw_path = entry
            .path()
            .map_err(|_| DeployError::ArchiveInvalid("invalid entry path".into()))?;
        let rel = validate_entry_path(&raw_path)?;
        let name = rel.to_string_lossy().into_owned();
        if !seen.insert(name.clone()) {
            return Err(DeployError::ArchiveInvalid(format!(
                "archive contains duplicate entry '{name}'"
            )));
        }
        if seen.len() > MAX_ARCHIVE_ENTRIES {
            return Err(DeployError::ArchiveInvalid(
                "archive exceeds maximum entry count".into(),
            ));
        }
        let out_path = dest_dir.join(&rel);
        let mut out_file = File::create(&out_path)?;
        let copied = copy_bounded(&mut entry, &mut out_file, MAX_EXTRACTED_BYTES - total_bytes)?;
        total_bytes = total_bytes.saturating_add(copied);
        names.push(name);
    }

    Ok(names)
}

fn extract_zip(archive_path: &Path, dest_dir: &Path) -> DeployResult<Vec<String>> {
    let file = File::open(archive_path)?;
    let mut archive = zip::ZipArchive::new(file)
        .map_err(|_| DeployError::ArchiveInvalid("failed to read zip archive".into()))?;
    let mut seen = HashSet::new();
    let mut names = Vec::new();
    let mut total_bytes = 0u64;

    if archive.len() > MAX_ARCHIVE_ENTRIES {
        return Err(DeployError::ArchiveInvalid(
            "archive exceeds maximum entry count".into(),
        ));
    }

    for i in 0..archive.len() {
        let mut entry = archive
            .by_index(i)
            .map_err(|_| DeployError::ArchiveInvalid("corrupt zip entry".into()))?;
        if entry.is_dir() {
            continue;
        }
        if let Some(mode) = entry.unix_mode()
            && (mode & 0o170000) == 0o120000
        {
            return Err(DeployError::ArchiveInvalid(
                "zip archive contains forbidden symlink".into(),
            ));
        }
        let raw_name = entry.name().to_owned();
        let rel = validate_entry_path(Path::new(&raw_name))?;
        let name = rel.to_string_lossy().into_owned();
        if !seen.insert(name.clone()) {
            return Err(DeployError::ArchiveInvalid(format!(
                "zip archive contains duplicate entry '{name}'"
            )));
        }
        let out_path = dest_dir.join(&rel);
        let mut out_file = File::create(&out_path)?;
        let copied = copy_bounded(&mut entry, &mut out_file, MAX_EXTRACTED_BYTES - total_bytes)?;
        total_bytes = total_bytes.saturating_add(copied);
        names.push(name);
    }

    Ok(names)
}

fn copy_bounded<R: Read, W: io::Write>(
    reader: &mut R,
    writer: &mut W,
    max_bytes: u64,
) -> DeployResult<u64> {
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > max_bytes {
            return Err(DeployError::ArchiveInvalid(
                "archive exceeds maximum extracted size".into(),
            ));
        }
        writer.write_all(&buf[..n])?;
    }
    Ok(total)
}
