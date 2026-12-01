use crate::{history, platform::Fingerprint};
use std::{
    collections::{HashMap, VecDeque},
    fs,
    io::{BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
    time::UNIX_EPOCH,
};

const HEADER: &[u8; 8] = b"OGDUP004";
const LIMIT: usize = 65_536;
const RECORD_SIZE: usize = 97;
const CHECKSUM_SIZE: usize = 32;
type Key = [u8; 32];

#[derive(Clone, Copy)]
pub(super) struct Digests {
    pub sample: blake3::Hash,
    pub full: Option<blake3::Hash>,
}

pub(super) struct Cache {
    path: Option<PathBuf>,
    entries: HashMap<Key, Digests>,
    order: VecDeque<Key>,
    dirty: bool,
}

impl Cache {
    pub(super) fn load(persist: bool) -> Self {
        let path = persist
            .then(|| history::data_dir().ok())
            .flatten()
            .map(|dir| dir.join("duplicate-fingerprints.v3"));
        let mut cache = Self {
            path,
            entries: HashMap::new(),
            order: VecDeque::new(),
            dirty: false,
        };
        if let Some((entries, order)) = cache.path.as_deref().and_then(Self::read) {
            cache.entries = entries;
            cache.order = order;
        }
        cache
    }

    fn read(path: &Path) -> Option<(HashMap<Key, Digests>, VecDeque<Key>)> {
        let file = history::open_state_file(path, false).ok()?;
        let payload = file
            .metadata()
            .ok()?
            .len()
            .checked_sub((HEADER.len() + CHECKSUM_SIZE) as u64)?;
        if payload % RECORD_SIZE as u64 != 0 || payload > (LIMIT * RECORD_SIZE) as u64 {
            return None;
        }
        let count = (payload / RECORD_SIZE as u64) as usize;
        let mut reader = BufReader::new(file);
        let mut header = [0; HEADER.len()];
        reader.read_exact(&mut header).ok()?;
        if &header != HEADER {
            return None;
        }
        let mut entries = HashMap::with_capacity(count);
        let mut order = VecDeque::with_capacity(count);
        let mut record = [0; RECORD_SIZE];
        let mut checksum = blake3::Hasher::new();
        checksum.update(HEADER);
        for _ in 0..count {
            reader.read_exact(&mut record).ok()?;
            checksum.update(&record);
            let key = record[..32].try_into().ok()?;
            let sample = blake3::Hash::from_bytes(record[32..64].try_into().ok()?);
            let full = match record[64] {
                0 => None,
                1 => Some(blake3::Hash::from_bytes(record[65..].try_into().ok()?)),
                _ => return None,
            };
            if entries.insert(key, Digests { sample, full }).is_some() {
                return None;
            }
            order.push_back(key);
        }
        let mut expected = [0; CHECKSUM_SIZE];
        reader.read_exact(&mut expected).ok()?;
        if checksum.finalize().as_bytes() != &expected {
            return None;
        }
        Some((entries, order))
    }

    pub(super) fn get(&self, key: Key) -> Option<Digests> {
        self.entries.get(&key).copied()
    }

    pub(super) fn put(&mut self, key: Key, value: Digests) {
        if let Some(current) = self.entries.get_mut(&key) {
            if current.full.is_none() && value.full.is_some() {
                *current = value;
                self.dirty = true;
            }
            return;
        }
        if self.entries.len() == LIMIT
            && let Some(oldest) = self.order.pop_front()
        {
            self.entries.remove(&oldest);
        }
        self.entries.insert(key, value);
        self.order.push_back(key);
        self.dirty = true;
    }

    pub(super) fn save(self) -> std::io::Result<()> {
        let Some(path) = self.path.filter(|_| self.dirty) else {
            return Ok(());
        };
        let dir = path.parent().expect("application data path");
        fs::create_dir_all(dir)?;
        let mut temp = tempfile::NamedTempFile::new_in(dir)?;
        {
            let mut output = BufWriter::new(temp.as_file_mut());
            output.write_all(HEADER)?;
            let mut checksum = blake3::Hasher::new();
            checksum.update(HEADER);
            let mut record = [0; RECORD_SIZE];
            for key in self.order {
                let digests = self.entries[&key];
                record[..32].copy_from_slice(&key);
                record[32..64].copy_from_slice(digests.sample.as_bytes());
                record[64] = u8::from(digests.full.is_some());
                record[65..].copy_from_slice(
                    digests
                        .full
                        .as_ref()
                        .map_or::<&[u8; 32], _>(&[0; 32], blake3::Hash::as_bytes),
                );
                checksum.update(&record);
                output.write_all(&record)?;
            }
            output.write_all(checksum.finalize().as_bytes())?;
            output.flush()?;
        }
        temp.as_file().sync_all()?;
        temp.persist(path)?;
        Ok(())
    }
}

#[derive(Default)]
pub(super) struct Volumes(Mutex<HashMap<u64, Option<[u8; 16]>>>);

impl Volumes {
    pub(super) fn key(&self, path: &Path, fp: &Fingerprint) -> Option<Key> {
        let (seconds, nanos) = fp.changed?;
        let modified = fp.modified?.duration_since(UNIX_EPOCH).ok()?;
        let volume = self
            .0
            .lock()
            .ok()?
            .entry(fp.identity.volume)
            .or_insert_with(|| volume_salt(path, fp.identity.volume))
            .as_ref()
            .copied()?;
        let mut key = blake3::Hasher::new();
        key.update(&volume);
        key.update(&fp.identity.inode.to_le_bytes());
        key.update(&fp.len.to_le_bytes());
        key.update(&fp.links.to_le_bytes());
        key.update(&modified.as_secs().to_le_bytes());
        key.update(&modified.subsec_nanos().to_le_bytes());
        key.update(&seconds.to_le_bytes());
        key.update(&nanos.to_le_bytes());
        Some(*key.finalize().as_bytes())
    }
}

fn volume_salt(path: &Path, device: u64) -> Option<[u8; 16]> {
    #[cfg(target_os = "macos")]
    {
        let volume = crate::growth::volume(path.parent()?)?;
        (volume.device == device).then_some(volume.uuid)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = path;
        use std::sync::OnceLock;
        static BOOT_ID: OnceLock<Option<String>> = OnceLock::new();
        let boot = BOOT_ID
            .get_or_init(|| fs::read_to_string("/proc/sys/kernel/random/boot_id").ok())
            .as_ref()?;
        let mut digest = blake3::Hasher::new();
        digest.update(boot.as_bytes());
        digest.update(&device.to_le_bytes());
        digest.finalize().as_bytes()[..16].try_into().ok()
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        let _ = (path, device);
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_corrupted_fingerprint_records() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("fingerprints");
        let mut cache = Cache {
            path: Some(path.clone()),
            entries: HashMap::new(),
            order: VecDeque::new(),
            dirty: false,
        };
        let digest = blake3::hash(b"disposable fixture");
        cache.put(
            [1; 32],
            Digests {
                sample: digest,
                full: Some(digest),
            },
        );
        cache.save().unwrap();
        assert_eq!(Cache::read(&path).unwrap().0[&[1; 32]].full, Some(digest));
        let mut bytes = fs::read(&path).unwrap();
        bytes[HEADER.len() + 65] ^= 1;
        fs::write(&path, bytes).unwrap();
        assert!(Cache::read(&path).is_none());
    }
}
