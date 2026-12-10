//! Saving the results page and opening it.
//!
//! After a scan, the full report is written as an HTML file that any web
//! browser can open, and then opened automatically. Reports go into a
//! `netscan` folder inside your Documents folder, one file per scan, named
//! after the date and time, so older scans stay around to compare.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Where reports are saved: `Documents\netscan` when a Documents folder
/// exists, otherwise a `reports` folder next to netscan's memory file.
pub fn default_reports_dir() -> Option<PathBuf> {
    let home = std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .filter(|p| p.is_absolute());

    let mut candidates = Vec::new();
    if let Some(home) = &home {
        candidates.push(home.join("Documents"));
    }
    // Windows often moves Documents into OneDrive.
    if cfg!(windows)
        && let Some(onedrive) = std::env::var_os("OneDrive").map(PathBuf::from)
    {
        candidates.push(onedrive.join("Documents"));
    }
    if let Some(documents) = candidates.into_iter().find(|p| p.is_dir()) {
        return Some(documents.join("netscan"));
    }
    crate::history::default_path().and_then(|p| p.parent().map(|dir| dir.join("reports")))
}

/// A file name for a report made at `time`, like
/// `netscan-2026-12-10-1528.html`.
pub fn report_file_name(time: chrono::DateTime<chrono::Local>) -> String {
    format!("netscan-{}.html", time.format("%Y-%m-%d-%H%M"))
}

/// Saves `html` as `name` in `dir`, creating the folder if needed. If a file
/// with that name already exists (two scans in one minute), a number is
/// added rather than overwriting it. Returns the path written.
pub fn save_report(dir: &Path, name: &str, html: &str) -> io::Result<PathBuf> {
    fs::create_dir_all(dir)?;
    let stem = name.trim_end_matches(".html");
    let mut path = dir.join(name);
    let mut n = 2;
    while path.exists() {
        path = dir.join(format!("{stem}-{n}.html"));
        n += 1;
    }
    fs::write(&path, html)?;
    Ok(path)
}

/// Opens a file with the program the system uses for it, which for an HTML
/// file is the default web browser. Doesn't wait for the browser to close.
pub fn open_in_browser(path: &Path) -> io::Result<()> {
    let mut command = if cfg!(windows) {
        // Explorer hands the file to the default browser.
        let mut c = Command::new("explorer");
        c.arg(path);
        c
    } else if cfg!(target_os = "macos") {
        let mut c = Command::new("open");
        c.arg(path);
        c
    } else {
        let mut c = Command::new("xdg-open");
        c.arg(path);
        c
    };
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn report_names_sort_by_date() {
        let time = chrono::Local
            .with_ymd_and_hms(2026, 12, 10, 15, 28, 0)
            .single()
            .unwrap();
        assert_eq!(report_file_name(time), "netscan-2026-12-10-1528.html");
    }

    #[test]
    fn reports_are_never_overwritten() {
        let dir = std::env::temp_dir().join(format!("netscan-test-output-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let first = save_report(&dir, "netscan-x.html", "one").unwrap();
        let second = save_report(&dir, "netscan-x.html", "two").unwrap();
        assert_ne!(first, second);
        assert!(second.ends_with("netscan-x-2.html"));
        assert_eq!(fs::read_to_string(&first).unwrap(), "one");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_reports_folder_is_a_full_path() {
        if let Some(dir) = default_reports_dir() {
            assert!(dir.is_absolute(), "{}", dir.display());
        }
    }
}
