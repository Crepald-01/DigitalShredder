# DigitalShredder
Shredder

A small Windows desktop utility for overwriting files before deletion. Drop a file in, pick a couple of options, confirm, done.

Built with Tauri (Rust backend, React frontend). The release binary is around 8 MB.

 How it works

For each file in the queue, Shredder does seven overwrite passes following the DoD 5220.22-M sequence:

1. `0x00`
2. `0xFF`
3. random
4. random
5. random
6. random
7. random (verification pattern)

Each pass writes in 1 MiB chunks seeded from a fresh ChaCha20 RNG, then calls `sync_data` so the OS actually commits the pattern to disk before the next pass begins. Without the sync the page cache would collapse consecutive passes into a single physical write.

After the overwrite, the file is optionally renamed three times to random hex and its timestamps are set to the Unix epoch, so the directory entry carries no information about the original name or when it lived. Then the file is unlinked.

SSDs

On an SSD the seven overwrites are mostly theater. The flash translation layer inside the drive is free to remap logical blocks to fresh physical cells on every write, which means the original data can sit on unreferenced NAND until wear leveling eventually erases it.

If you check "Issue TRIM on SSDs", Shredder also sends a TRIM request for the file's byte range before unlinking. On Windows that's `FSCTL_FILE_LEVEL_TRIM` via `DeviceIoControl`. On Linux it's `fallocate` with `FALLOC_FL_PUNCH_HOLE`. The firmware is then free (but not required) to purge those cells.

 System protection

Shredder refuses to touch paths inside a protected root. On Windows that covers `C:\Windows`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\ProgramData`, and whatever `%SystemRoot%` points at. On Unix it covers `/etc`, `/bin`, `/sbin`, `/boot`, `/lib`, `/lib64`, `/usr`, `/System`, `/Library`, `/var`, `/proc`, `/sys`, and `/dev`. Drive roots and the user's home directory itself are also blocked.

Paths are canonicalized before the check so symlinks and relative traversals cannot sneak past.

 Session log

Every run writes an encrypted log to `%LOCALAPPDATA%\DigitalShredder\sessions\`. Each line is a JSON record (timestamp, action, path, detail) encrypted with AES 256 GCM under a per session key. The key lives in memory for the lifetime of the process and is never written to disk, so when the app exits the log becomes unreadable.

License

MIT.
