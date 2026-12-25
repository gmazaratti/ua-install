//! Where the secrets are kept on Windows: files in a folder that only administrators can
//! open. UseAlibi runs as one there. Windows' own password store hands what it has to any
//! program of the same person without asking, so it is only read from once, to move what an
//! earlier version left in it.

use std::path::PathBuf;

use isideload::util::storage::SideloadingStorage;

use crate::isideload_report::Report;

pub struct Files {
    folder: PathBuf,
    before: Box<dyn SideloadingStorage>,
}

impl Files {
    /// The folder is made, and checked, by whoever starts this program.
    pub fn new(folder: PathBuf, before: Box<dyn SideloadingStorage>) -> Self {
        Files { folder, before }
    }

    /// The names are the library's, and may hold what a file name may not.
    fn at(&self, key: &str) -> PathBuf {
        self.folder.join(key.bytes().map(|b| format!("{b:02x}")).collect::<String>())
    }

    fn read(&self, key: &str) -> Result<Option<Vec<u8>>, Report> {
        match std::fs::read(self.at(key)) {
            Ok(v) => {
                // In case it was stopped between the two halves of moving it.
                let _ = self.before.delete(key);
                Ok(Some(v))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e.into()),
        }
    }

    /// Whole or not at all: half a signing key is worse than none.
    fn write(&self, key: &str, value: &[u8]) -> Result<(), Report> {
        let new = self.at(key).with_extension("new");
        std::fs::write(&new, value)?;
        std::fs::rename(new, self.at(key))?;
        // Gone from the old place only once it is in the new one.
        let _ = self.before.delete(key);
        Ok(())
    }
}

impl SideloadingStorage for Files {
    fn store(&self, key: &str, value: &str) -> Result<(), Report> {
        self.write(key, value.as_bytes())
    }

    fn retrieve(&self, key: &str) -> Result<Option<String>, Report> {
        if let Some(v) = self.read(key)? {
            return Ok(Some(String::from_utf8(v)?));
        }
        let old = self.before.retrieve(key).ok().flatten();
        if let Some(v) = &old {
            self.write(key, v.as_bytes())?;
        }
        Ok(old)
    }

    fn delete(&self, key: &str) -> Result<bool, Report> {
        let old = self.before.delete(key).unwrap_or(false);
        match std::fs::remove_file(self.at(key)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(old),
            Err(e) => Err(e.into()),
        }
    }

    fn store_data(&self, key: &str, value: &[u8]) -> Result<(), Report> {
        self.write(key, value)
    }

    fn retrieve_data(&self, key: &str) -> Result<Option<Vec<u8>>, Report> {
        if let Some(v) = self.read(key)? {
            return Ok(Some(v));
        }
        let old = self.before.retrieve_data(key).ok().flatten();
        if let Some(v) = &old {
            self.write(key, v)?;
        }
        Ok(old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use isideload::util::storage::InMemoryStorage;
    use std::sync::Arc;

    /// The password store, still held by the test.
    struct Shared(Arc<InMemoryStorage>);
    impl SideloadingStorage for Shared {
        fn store(&self, k: &str, v: &str) -> Result<(), Report> {
            self.0.store(k, v)
        }
        fn retrieve(&self, k: &str) -> Result<Option<String>, Report> {
            self.0.retrieve(k)
        }
        fn delete(&self, k: &str) -> Result<bool, Report> {
            self.0.delete(k)
        }
    }

    #[test]
    fn it_keeps_moves_and_forgets() {
        let d = std::env::temp_dir().join(format!("ua-files-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir(&d).unwrap();
        let old = Arc::new(InMemoryStorage::new());
        old.store_data("a:b/c", b"\x00key").unwrap();
        old.store("state", "text").unwrap();
        let new = || Files::new(d.clone(), Box::new(Shared(old.clone())));
        // What an earlier version left is found, and is then only in the new place.
        assert_eq!(new().retrieve_data("a:b/c").unwrap().unwrap(), b"\x00key");
        assert_eq!(new().retrieve("state").unwrap().unwrap(), "text");
        assert!(old.retrieve("a:b/c").unwrap().is_none() && old.retrieve("state").unwrap().is_none());
        assert_eq!(new().retrieve_data("a:b/c").unwrap().unwrap(), b"\x00key");
        // Stopped halfway through a move: the old one goes the next time.
        old.store("state", "text").unwrap();
        new().retrieve("state").unwrap();
        assert!(old.retrieve("state").unwrap().is_none());
        // Written over, not beside.
        old.store("state", "stale").unwrap();
        new().store("state", "newer").unwrap();
        assert!(old.retrieve("state").unwrap().is_none());
        assert_eq!(new().retrieve("state").unwrap().unwrap(), "newer");
        // Forgotten in both.
        old.store("state", "again").unwrap();
        assert!(new().delete("state").unwrap() && new().retrieve("state").unwrap().is_none());
        assert!(!new().delete("state").unwrap());
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        std::fs::remove_dir_all(d).unwrap();
    }
}
