//! Content-addressed artifact store (plan R3: address by sha256 → dedup,
//! reproducibility, cross-run diffs).

use meru_abi::{Artifact, ArtifactKind};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// A per-root store. Content is laid out as `<root>/objects/<aa>/<sha256>` so a
/// given byte-string is stored exactly once regardless of how many cases use it.
pub struct ArtifactStore {
    root: PathBuf,
}

impl ArtifactStore {
    pub fn new<P: AsRef<Path>>(root: P) -> Self {
        ArtifactStore { root: root.as_ref().to_path_buf() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn objects_dir(&self) -> PathBuf {
        self.root.join("objects")
    }

    /// Store raw bytes; returns the artifact descriptor (with sha256 + path).
    pub fn put_bytes(
        &self,
        bytes: &[u8],
        kind: ArtifactKind,
        engine: &str,
        module: Option<String>,
        va: u64,
    ) -> io::Result<Artifact> {
        let sha = hex_sha256(bytes);
        let dir = self.objects_dir().join(&sha[..2]);
        fs::create_dir_all(&dir)?;
        let path = dir.join(&sha);
        if !path.exists() {
            fs::write(&path, bytes)?;
        }
        Ok(Artifact {
            kind,
            path: path.to_string_lossy().into_owned(),
            va,
            size: bytes.len() as u64,
            sha256: sha,
            engine: engine.to_string(),
            module,
        })
    }

    /// Ingest a file from disk into the store (copy-by-content).
    pub fn put_file<P: AsRef<Path>>(
        &self,
        src: P,
        kind: ArtifactKind,
        engine: &str,
        module: Option<String>,
    ) -> io::Result<Artifact> {
        let mut f = fs::File::open(&src)?;
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?;
        self.put_bytes(&buf, kind, engine, module, 0)
    }
}

/// Lowercase hex SHA-256 of a byte slice.
pub fn hex_sha256(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    let digest = h.finalize();
    let mut s = String::with_capacity(64);
    for b in digest {
        s.push_str(&format!("{:02x}", b));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_by_content() {
        let tmp = std::env::temp_dir().join(format!("meru-store-{}", std::process::id()));
        let store = ArtifactStore::new(&tmp);
        let a = store
            .put_bytes(b"hello", ArtifactKind::File, "test", None, 0)
            .unwrap();
        let b = store
            .put_bytes(b"hello", ArtifactKind::File, "test", None, 0)
            .unwrap();
        assert_eq!(a.sha256, b.sha256);
        assert_eq!(a.path, b.path);
        assert_eq!(a.size, 5);
        let _ = fs::remove_dir_all(&tmp);
    }

    #[test]
    fn known_vector() {
        assert_eq!(
            hex_sha256(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }
}
