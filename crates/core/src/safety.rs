use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyError {
    #[error("missing environment variable '%{0}%' in path template")]
    MissingEnvVar(String),
    #[error("unclosed or empty '%' placeholder in path template '{0}'")]
    MalformedTemplate(String),
    #[error("refusing unsafe root, relative, or traversal path '{0}'")]
    UnsafeRootPath(String),
    #[error("refusing forbidden system path '{0}'")]
    ForbiddenSystemPath(String),
    #[error("refusing path '{candidate}' because it overlaps protected path '{protected}'")]
    ProtectedPathConflict {
        candidate: String,
        protected: String,
    },
}

pub fn expand_env_template<F>(template: &str, lookup: F) -> Result<String, SafetyError>
where
    F: Fn(&str) -> Option<String>,
{
    let mut out = String::with_capacity(template.len() + 16);
    let mut chars = template.char_indices().peekable();

    while let Some((idx, ch)) = chars.next() {
        if ch == '%' {
            let start = idx + 1;
            let mut end_idx = None;
            for (next_idx, next_ch) in chars.by_ref() {
                if next_ch == '%' {
                    end_idx = Some(next_idx);
                    break;
                }
            }
            let end =
                end_idx.ok_or_else(|| SafetyError::MalformedTemplate(template.to_string()))?;
            let var_name = &template[start..end];
            if var_name.trim().is_empty() {
                return Err(SafetyError::MalformedTemplate(template.to_string()));
            }
            let val = lookup(var_name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
                .ok_or_else(|| SafetyError::MissingEnvVar(var_name.to_string()))?;
            out.push_str(val.trim_end_matches(['\\', '/']));
        } else {
            out.push(ch);
        }
    }

    Ok(out)
}

fn parse_strict_drive_segments(path: &Path) -> Result<Vec<String>, SafetyError> {
    let raw = path.to_string_lossy();
    let cand_str = raw.to_string();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);

    // Reject UNC paths (\\server\share) and relative paths
    if trimmed.starts_with(r"\\") || trimmed.starts_with("//") {
        return Err(SafetyError::UnsafeRootPath(cand_str));
    }

    let mut segs = Vec::new();
    for part in trimmed.replace('/', r"\").split('\\') {
        if part.is_empty() {
            continue;
        }
        // Strictly forbid `.` and `..` traversal segments anywhere in target or protected paths
        if part == "." || part == ".." {
            return Err(SafetyError::UnsafeRootPath(cand_str));
        }
        segs.push(part.to_ascii_lowercase());
    }

    // First segment must be an ASCII drive letter followed by ':' (e.g. "c:") and have >= 1 child segment
    if segs.len() < 2 {
        return Err(SafetyError::UnsafeRootPath(cand_str));
    }
    let drive_bytes = segs[0].as_bytes();
    if drive_bytes.len() != 2 || !drive_bytes[0].is_ascii_alphabetic() || drive_bytes[1] != b':' {
        return Err(SafetyError::UnsafeRootPath(cand_str));
    }

    Ok(segs)
}

const FORBIDDEN_WINDOWS_SUBTREES: &[&[&str]] = &[
    &["windows", "installer"],
    &["windows", "winsxs"],
    &["windows", "system32"],
    &["windows", "syswow64"],
    &["windows", "boot"],
    &["program files"],
    &["program files (x86)"],
    &["system volume information"],
    &["recovery"],
];

pub fn validate_target_path(candidate: &Path, protected: &[PathBuf]) -> Result<(), SafetyError> {
    let cand_str = candidate.to_string_lossy().to_string();
    let segs = parse_strict_drive_segments(candidate)?;
    let after_drive = &segs[1..];

    // Never allow wiping C:\Windows root itself
    if after_drive == ["windows"] {
        return Err(SafetyError::ForbiddenSystemPath(cand_str));
    }

    // Never allow forbidden system subtrees
    for forbidden in FORBIDDEN_WINDOWS_SUBTREES {
        if after_drive.len() >= forbidden.len()
            && after_drive.iter().zip(*forbidden).all(|(a, b)| a == b)
        {
            return Err(SafetyError::ForbiddenSystemPath(cand_str));
        }
    }

    // User profile & AppData root / WinGet portable packages guards
    if after_drive[0] == "users" {
        if after_drive.len() <= 2 {
            return Err(SafetyError::UnsafeRootPath(cand_str));
        }
        if after_drive.len() == 3 && after_drive[2] == "appdata" {
            return Err(SafetyError::UnsafeRootPath(cand_str));
        }
        if after_drive.len() == 4
            && after_drive[2] == "appdata"
            && matches!(after_drive[3].as_str(), "local" | "roaming" | "locallow")
        {
            return Err(SafetyError::UnsafeRootPath(cand_str));
        }

        // Globally protect %LOCALAPPDATA%\Microsoft\WinGet\Packages and Links (plus their ancestors)
        if after_drive.len() >= 5
            && after_drive[2] == "appdata"
            && after_drive[3] == "local"
            && after_drive[4] == "microsoft"
        {
            if after_drive.len() == 5 {
                return Err(SafetyError::ForbiddenSystemPath(cand_str));
            }
            if after_drive[5] == "winget" {
                if after_drive.len() == 6 {
                    return Err(SafetyError::ForbiddenSystemPath(cand_str));
                }
                if matches!(after_drive[6].as_str(), "packages" | "links") {
                    return Err(SafetyError::ForbiddenSystemPath(cand_str));
                }
            }
        }
    }

    // Bidirectional check against rule-protected paths:
    // 1. Candidate is equal to or inside a protected directory -> reject
    // 2. Candidate is an ancestor of a protected directory -> reject
    for prot in protected {
        let prot_segs = parse_strict_drive_segments(prot)?;
        if segs.starts_with(&prot_segs) || prot_segs.starts_with(&segs) {
            return Err(SafetyError::ProtectedPathConflict {
                candidate: cand_str,
                protected: prot.to_string_lossy().to_string(),
            });
        }
    }

    Ok(())
}
