//! Best-effort SSD TRIM / sanitize hint.
//!
//! On a modern SSD, overwriting a logical file does not guarantee that the
//! original NAND cells are erased — the FTL may have remapped them. The
//! reliable way to tell the firmware to purge is via a TRIM range command.
//!
//! On Windows this is exposed through FSCTL_FILE_LEVEL_TRIM.
//! On Linux this is exposed through `fallocate(FALLOC_FL_PUNCH_HOLE)` which
//! translates to a discard/TRIM for the affected range on SSD-backed FS.

use std::path::Path;

#[derive(Debug, thiserror::Error)]
pub enum TrimError {
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    #[error("trim unsupported on this platform")]
    Unsupported,
}

#[cfg(windows)]
pub fn trim_file(path: &Path) -> Result<(), TrimError> {
    use std::fs::OpenOptions;
    use std::mem::size_of;
    use std::os::windows::io::AsRawHandle;
    use windows::Win32::Foundation::HANDLE;
    use windows::Win32::System::IO::DeviceIoControl;

    // FSCTL code for file-level TRIM:
    //   CTL_CODE(FILE_DEVICE_FILE_SYSTEM=9, 130, METHOD_BUFFERED=0, FILE_WRITE_DATA=2)
    const FSCTL_FILE_LEVEL_TRIM: u32 = 0x00098208;

    // Manually mirror FILE_LEVEL_TRIM_RANGE / FILE_LEVEL_TRIM from winioctl.h —
    // the `windows` 0.58 crate does not expose them.
    #[repr(C)]
    struct FileLevelTrimRange {
        offset: u64,
        length: u64,
    }
    #[repr(C)]
    struct FileLevelTrim {
        key: u32,
        num_ranges: u32,
        ranges: [FileLevelTrimRange; 1],
    }

    let file = OpenOptions::new().read(true).write(true).open(path)?;
    let meta = file.metadata()?;
    let len = meta.len();

    let mut input = FileLevelTrim {
        key: 0,
        num_ranges: 1,
        ranges: [FileLevelTrimRange {
            offset: 0,
            length: len,
        }],
    };
    let mut bytes_returned: u32 = 0;

    unsafe {
        let handle = HANDLE(file.as_raw_handle());
        DeviceIoControl(
            handle,
            FSCTL_FILE_LEVEL_TRIM,
            Some(&mut input as *mut _ as *mut _),
            size_of::<FileLevelTrim>() as u32,
            None,
            0,
            Some(&mut bytes_returned),
            None,
        )
        .map_err(|e| TrimError::Io(std::io::Error::new(std::io::ErrorKind::Other, e.to_string())))?;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn trim_file(path: &Path) -> Result<(), TrimError> {
    use std::fs::OpenOptions;
    use std::os::unix::io::AsRawFd;

    // FALLOC_FL_PUNCH_HOLE (2) | FALLOC_FL_KEEP_SIZE (1). The filesystem
    // forwards this to the block layer as discard on SSD-backed mounts.
    const FALLOC_FL_KEEP_SIZE: i32 = 0x01;
    const FALLOC_FL_PUNCH_HOLE: i32 = 0x02;

    let file = OpenOptions::new().write(true).open(path)?;
    let meta = file.metadata()?;
    let len = meta.len() as libc::off_t;

    let rc = unsafe {
        libc::fallocate(
            file.as_raw_fd(),
            FALLOC_FL_PUNCH_HOLE | FALLOC_FL_KEEP_SIZE,
            0,
            len,
        )
    };
    if rc != 0 {
        return Err(TrimError::Io(std::io::Error::last_os_error()));
    }
    Ok(())
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn trim_file(_path: &Path) -> Result<(), TrimError> {
    // macOS / BSD: no portable file-level TRIM ioctl. The kernel issues
    // discards on unlink when the mount supports it.
    Err(TrimError::Unsupported)
}
