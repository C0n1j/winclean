use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SafetyError {
    #[error("missing environment variable '%{0}%' in path template")]
    MissingEnvVar(String),
    #[error("unclosed or empty '%' placeholder in path template '{0}'")]
    MalformedTemplate(String),
    #[error("refusing unsafe root or shallow path '{0}'")]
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
            let end = end_idx.ok_or_else(|| SafetyError::MalformedTemplate(template.to_string()))?;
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

fn normalize_segments(path: &Path) -> Vec<String> {
    let raw = path.to_string_lossy();
    let trimmed = raw.strip_prefix(r"\\?\").unwrap_or(&raw);
    trimmed
        .replace('/', r"\")
        .split('\\')
        .filter(|seg| !seg.is_empty())
        .map(|seg| seg.to_ascii_lowercase())
        .collect()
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
    let segs = normalize_segments(candidate);

    // Must at least have a drive (e.g. "c:") plus a non-root child path
    if segs.len() < 2 || !segs[0].ends_with(':') {
        return Err(SafetyError::UnsafeRootPath(cand_str));
    }

    let after_drive = &segs[1..];

    // Never allow wiping C:\Windows root itself
    if after_drive == ["windows"] {
        return Err(SafetyError::ForbiddenSystemPath(cand_str));
    }

    // Never allow forbidden system subtrees (or ancestors/children of critical Windows dirs)
    for forbidden in FORBIDDEN_WINDOWS_SUBTREES {
        if after_drive.len() >= forbidden.len()
            && after_drive.iter().zip(*forbidden).all(|(a, b)| a == b)
        {
            return Err(SafetyError::ForbiddenSystemPath(cand_str));
        }
    }

    // Never allow wiping C:\Users, C:\Users\<user>, AppData, or Local/Roaming/LocalLow roots directly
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
    }

    // Bidirectional check against rule-protected paths:
    // 1. Candidate is equal to or inside a protected directory -> reject
    // 2. Candidate is an ancestor of a protected directory -> reject
    for prot in protected {
        let prot_segs = normalize_segments(prot);
        if !prot_segs.is_empty()
            && (segs.starts_with(&prot_segs) || prot_segs.starts_with(&segs))
        {
            return Err(SafetyError::ProtectedPathConflict {
                candidate: cand_str,
                protected: prot.to_string_lossy().to_string(),
            });
        }
    }

    Ok(())
}
