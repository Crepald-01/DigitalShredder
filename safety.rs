//! System-protection gate. Refuses to shred anything inside a critical OS
//! directory so we can never brick the host machine.

use std::path::{Component, Path, PathBuf};

#[derive(Debug, thiserror::Error)]
pub enum SafetyError {
    #[error("path is inside a protected system location: {0}")]
    Protected(String),
    #[error("path could not be resolved")]
    Unresolvable,
}

/// Directories we refuse to touch on every platform.
fn protected_roots() -> Vec<PathBuf> {
    #[cfg(windows)]
    {
        let mut v = vec![
            PathBuf::from(r"C:\Windows"),
            PathBuf::from(r"C:\Program Files"),
            PathBuf::from(r"C:\Program Files (x86)"),
            PathBuf::from(r"C:\ProgramData"),
        ];
        if let Ok(sysroot) = std::env::var("SystemRoot") {
            v.push(PathBuf::from(sysroot));
        }
        if let Ok(windir) = std::env::var("windir") {
            v.push(PathBuf::from(windir));
        }
        v
    }
    #[cfg(unix)]
    {
        vec![
            PathBuf::from("/etc"),
            PathBuf::from("/bin"),
            PathBuf::from("/sbin"),
            PathBuf::from("/boot"),
            PathBuf::from("/lib"),
            PathBuf::from("/lib64"),
            PathBuf::from("/usr"),
            PathBuf::from("/System"),
            PathBuf::from("/Library"),
            PathBuf::from("/var"),
            PathBuf::from("/proc"),
            PathBuf::from("/sys"),
            PathBuf::from("/dev"),
        ]
    }
}

/// Rejects protected paths. Also rejects shredding a drive root or the
/// user's entire home directory.
pub fn guard(path: &Path) -> Result<(), SafetyError> {
    let canonical = match dunce_canonicalize(path) {
        Some(p) => p,
        None => return Err(SafetyError::Unresolvable),
    };

    // Reject drive/filesystem roots.
    if canonical.parent().is_none() || is_root_like(&canonical) {
        return Err(SafetyError::Protected(canonical.display().to_string()));
    }

    // Reject exact home-directory match.
    if let Some(home) = dirs::home_dir() {
        if canonical == home {
            return Err(SafetyError::Protected(canonical.display().to_string()));
        }
    }

    for root in protected_roots() {
        if is_within(&canonical, &root) {
            return Err(SafetyError::Protected(root.display().to_string()));
        }
    }
    Ok(())
}

/// Platform-tolerant canonicalize. Falls back to absolute normalization if
/// the path cannot be resolved (e.g. symlink chain).
fn dunce_canonicalize(path: &Path) -> Option<PathBuf> {
    if let Ok(p) = std::fs::canonicalize(path) {
        // Strip Windows UNC prefix so comparisons align with protected roots.
        return Some(strip_unc(p));
    }
    if path.is_absolute() {
        Some(path.to_path_buf())
    } else {
        std::env::current_dir().ok().map(|cwd| cwd.join(path))
    }
}

#[cfg(windows)]
fn strip_unc(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

#[cfg(not(windows))]
fn strip_unc(p: PathBuf) -> PathBuf {
    p
}

fn is_root_like(p: &Path) -> bool {
    let mut comps = p.components();
    match (comps.next(), comps.next()) {
        // Windows "C:\"
        (Some(Component::Prefix(_)), Some(Component::RootDir)) => comps.next().is_none(),
        // Unix "/"
        (Some(Component::RootDir), None) => true,
        _ => false,
    }
}

fn is_within(child: &Path, parent: &Path) -> bool {
    let c = child.components().collect::<Vec<_>>();
    let p = parent.components().collect::<Vec<_>>();
    if p.len() > c.len() {
        return false;
    }
    // Case-insensitive comparison on Windows, exact elsewhere.
    #[cfg(windows)]
    {
        p.iter().zip(c.iter()).all(|(a, b)| {
            a.as_os_str().to_string_lossy().eq_ignore_ascii_case(
                &b.as_os_str().to_string_lossy(),
            )
        })
    }
    #[cfg(not(windows))]
    {
        p.iter().zip(c.iter()).all(|(a, b)| a == b)
    }
}
