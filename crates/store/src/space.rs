//! Admission control for generation files on the same volume as the catalog.
//!
//! One budget serializes free-space checks and actual allocation across the
//! Store. The kernel accounts for allocated blocks before the next writer is
//! admitted. The reserve is available for catalog and WAL writes. It is an
//! admission threshold, so external writers, quota changes, and catalog/WAL
//! growth can still exhaust the volume.

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::Mutex;

const MIB: u64 = 1024 * 1024;
const MAX_WRITE: usize = MIB as usize;
const METADATA_ALLOWANCE: u64 = 64 * 1024;

#[derive(Debug)]
pub(crate) struct SpaceBudget {
    allocation: Mutex<()>,
}

impl SpaceBudget {
    pub(crate) fn new() -> Self {
        Self {
            allocation: Mutex::new(()),
        }
    }

    /// Wraps a fresh, empty temporary file at offset zero. `dir` must be
    /// the directory containing the file, on the catalog volume.
    /// The caller discards the temporary file on any write error.
    pub(crate) fn writer<'a>(&'a self, dir: &'a Path, file: &'a mut File) -> impl Write + 'a {
        SpaceWriter {
            budget: self,
            dir,
            file,
            position: 0,
        }
    }

    /// Admits temporary-file creation or publication before it can grow the
    /// directory. The operation must not call back into this budget.
    pub(crate) fn with_metadata<T>(
        &self,
        dir: &Path,
        operation: impl FnOnce() -> io::Result<T>,
    ) -> io::Result<T> {
        self.with_space(
            || volume(dir),
            |space| {
                space.admit(0)?;
                operation()
            },
        )
    }

    /// Bounds growth of the only writer on a private staging budget.
    pub(crate) fn file_growth_limit(&self, dir: &Path) -> io::Result<u64> {
        self.with_space(
            || volume(dir),
            |space| {
                space.admit(0)?;
                Ok((space.available - space.required(0)) / space.block * space.block)
            },
        )
    }

    fn with_space<T>(
        &self,
        stats: impl FnOnce() -> io::Result<Volume>,
        operation: impl FnOnce(Volume) -> io::Result<T>,
    ) -> io::Result<T> {
        let _guard = self
            .allocation
            .lock()
            .map_err(|_| io::Error::other("space budget mutex is poisoned"))?;
        operation(stats()?)
    }
}

struct SpaceWriter<'a> {
    budget: &'a SpaceBudget,
    dir: &'a Path,
    file: &'a mut File,
    position: u64,
}

impl Write for SpaceWriter<'_> {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if data.is_empty() {
            return Ok(0);
        }

        let data = &data[..data.len().min(MAX_WRITE)];
        let end = self
            .position
            .checked_add(data.len() as u64)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        self.budget.with_space(
            || volume(self.dir),
            |space| {
                let growth = space.growth(self.position, end);
                space.admit(growth)?;
                if growth != 0 {
                    allocate(self.file, self.position, end)?;
                    // The filesystem can charge more than the rounded data size.
                    volume(self.dir)?.admit(0)?;
                }

                let written = self.file.write(data)?;
                self.position += written as u64;
                // fs4 also extends EOF. Restore the actual length after a short write.
                #[cfg(not(target_os = "linux"))]
                if written < data.len() {
                    self.file.set_len(self.position)?;
                }
                Ok(written)
            },
        )
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}

#[derive(Copy, Clone)]
struct Volume {
    available: u64,
    capacity: u64,
    block: u64,
}

impl Volume {
    fn reserve(self) -> u64 {
        (self.capacity / 20).clamp(MIB, 64 * MIB)
    }

    fn growth(self, start: u64, end: u64) -> u64 {
        (end.div_ceil(self.block) - start.div_ceil(self.block)).saturating_mul(self.block)
    }

    fn admit(self, growth: u64) -> io::Result<()> {
        if self.available < self.required(growth) {
            return Err(storage_full());
        }
        Ok(())
    }

    fn required(self, growth: u64) -> u64 {
        // Extent metadata and directory updates can allocate additional blocks.
        let metadata = METADATA_ALLOWANCE.max(self.block.saturating_mul(4));
        self.reserve()
            .saturating_add(metadata)
            .saturating_add(growth)
    }
}

fn storage_full() -> io::Error {
    io::Error::new(
        io::ErrorKind::StorageFull,
        "space reserved for the store catalog",
    )
}

#[cfg(target_os = "linux")]
fn volume(dir: &Path) -> io::Result<Volume> {
    let stats = rustix::fs::statvfs(dir)?;
    // Filesystems with a fixed inode count also need room for catalog sidecars.
    if stats.f_files != 0 && stats.f_favail <= 8 {
        return Err(storage_full());
    }
    let block = stats.f_frsize.max(1);
    Ok(Volume {
        available: stats.f_bavail.saturating_mul(block),
        capacity: stats.f_blocks.saturating_mul(block),
        block,
    })
}

#[cfg(not(target_os = "linux"))]
fn volume(dir: &Path) -> io::Result<Volume> {
    let stats = fs4::statvfs(dir)?;
    Ok(Volume {
        available: stats.available_space(),
        capacity: stats.total_space(),
        block: stats.allocation_granularity().max(1),
    })
}

#[cfg(target_os = "linux")]
fn allocate(file: &File, start: u64, end: u64) -> io::Result<()> {
    // Charge ext4 immediately, before buffered writes can defer allocation.
    Ok(rustix::fs::fallocate(
        file,
        rustix::fs::FallocateFlags::KEEP_SIZE,
        start,
        end - start,
    )?)
}

#[cfg(not(target_os = "linux"))]
fn allocate(file: &File, _start: u64, end: u64) -> io::Result<()> {
    fs4::FileExt::allocate(file, end)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Barrier;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    #[test]
    fn reserve_scales_with_capacity_and_charges_allocated_blocks() {
        let mut space = Volume {
            available: MIB + METADATA_ALLOWANCE + 4096,
            capacity: 4 * MIB,
            block: 4096,
        };
        assert_eq!(space.reserve(), MIB);
        assert_eq!(space.growth(1, 4096), 0);
        assert_eq!(space.growth(4096, 4097), 4096);
        space.admit(space.growth(4096, 4097)).unwrap();
        space.available -= 1;
        assert_eq!(
            space.admit(4096).unwrap_err().kind(),
            io::ErrorKind::StorageFull
        );
        space.capacity = 100 * MIB;
        assert_eq!(space.reserve(), 5 * MIB);
        space.capacity = 4096 * MIB;
        assert_eq!(space.reserve(), 64 * MIB);
    }

    #[test]
    fn parallel_allocations_share_one_free_space_check() {
        let budget = SpaceBudget::new();
        let start = Barrier::new(2);
        let free = AtomicU64::new(MIB + METADATA_ALLOWANCE + 4096);
        let allocate = || {
            start.wait();
            budget.with_space(
                || {
                    assert!(matches!(
                        budget.allocation.try_lock(),
                        Err(std::sync::TryLockError::WouldBlock)
                    ));
                    Ok(Volume {
                        available: free.load(Ordering::Relaxed),
                        capacity: 4 * MIB,
                        block: 4096,
                    })
                },
                |space| {
                    space.admit(4096)?;
                    free.fetch_sub(4096, Ordering::Relaxed);
                    Ok(())
                },
            )
        };
        let (a, b) = thread::scope(|scope| {
            let first = scope.spawn(allocate);
            let second = allocate();
            (first.join().unwrap(), second)
        });
        let rejected = match (a, b) {
            (Ok(()), Err(error)) | (Err(error), Ok(())) => error,
            results => panic!("expected one successful allocation: {results:?}"),
        };
        assert_eq!(rejected.kind(), io::ErrorKind::StorageFull);
        assert_eq!(free.load(Ordering::Relaxed), MIB + METADATA_ALLOWANCE);
    }

    #[test]
    fn writes_bounded_chunks_and_preserves_exact_length() {
        let dir = tempfile::tempdir().unwrap();
        let budget = SpaceBudget::new();
        let mut file = budget
            .with_metadata(dir.path(), || tempfile::NamedTempFile::new_in(dir.path()))
            .unwrap();
        let data = vec![37; MAX_WRITE + 13];
        {
            let mut writer = budget.writer(dir.path(), file.as_file_mut());
            assert_eq!(writer.write(&[]).unwrap(), 0);
            assert_eq!(writer.write(&data).unwrap(), MAX_WRITE);
            writer.write_all(&data[MAX_WRITE..]).unwrap();
            writer.flush().unwrap();
        }
        assert_eq!(std::fs::read(file.path()).unwrap(), data);
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires STRATA_TEST_TMPFS pointing to a dedicated 2–64 MiB Linux tmpfs"]
    fn tmpfs_reserve_allows_delete_to_append_to_wal() {
        let mount = std::env::var_os("STRATA_TEST_TMPFS").expect("set STRATA_TEST_TMPFS");
        let mount = Path::new(&mount);
        assert_eq!(rustix::fs::statfs(mount).unwrap().f_type, 0x0102_1994);
        assert!((2 * MIB..=64 * MIB).contains(&volume(mount).unwrap().capacity));

        let dir = tempfile::tempdir_in(mount).unwrap();
        let catalog = rusqlite::Connection::open(dir.path().join("catalog.sqlite3")).unwrap();
        catalog
            .execute_batch(
                "PRAGMA journal_mode = WAL; PRAGMA wal_autocheckpoint = 0;
                 CREATE TABLE objects (id INTEGER PRIMARY KEY); INSERT INTO objects VALUES (1);",
            )
            .unwrap();
        let wal = dir.path().join("catalog.sqlite3-wal");
        let wal_len = std::fs::metadata(&wal).unwrap().len();

        let budget = SpaceBudget::new();
        let mut file = budget
            .with_metadata(dir.path(), || tempfile::NamedTempFile::new_in(dir.path()))
            .unwrap();
        let mut written = 0;
        {
            let mut writer = budget.writer(dir.path(), file.as_file_mut());
            let block = vec![1; 128 * 1024];
            loop {
                match writer.write_all(&block) {
                    Ok(()) => written += block.len() as u64,
                    Err(error) => {
                        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
                        break;
                    }
                }
            }
        }
        assert!(written > 0);
        assert_eq!(file.as_file().metadata().unwrap().len(), written);
        let space = volume(dir.path()).unwrap();
        assert!(space.available >= space.reserve());
        assert_eq!(catalog.execute("DELETE FROM objects", []).unwrap(), 1);
        assert!(std::fs::metadata(wal).unwrap().len() > wal_len);
    }
}
