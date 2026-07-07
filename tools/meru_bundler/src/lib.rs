//! Custom single-executable bundler for MeruDevTools.
//!
//! The user requirement is blunt: "compilation combines all files into 1 exe …
//! write a custom linker if you have to". Rather than depend on a third-party
//! packer, this crate defines a tiny, self-describing archive format and appends
//! it to a launcher stub. The resulting file is a normal executable whose tail
//! carries every runtime payload (the native `meru_host` cdylib, the ring -1 VMM
//! image, the embedded Python + `dragon` sources, the `data/` assets, …). On
//! first run the launcher locates that tail, extracts it to a content-addressed
//! cache directory, wires up the environment, and executes the configured entry
//! point.
//!
//! ## On-disk layout of a packed executable
//!
//! ```text
//! [ launcher stub bytes .................................. ]
//! [ archive:                                                ]
//! [   MAGIC "MERUPK\x01"                                    ]
//! [   u32  entry_len | entry (relative path to launch)      ]
//! [   u32  file_count                                       ]
//! [   repeated file_count times:                            ]
//! [     u32 path_len | path (utf-8, '/'-separated)          ]
//! [     u8  is_exec  | u64 data_len | data                  ]
//! [ TRAILER:                                                ]
//! [   u64  archive_len (LE)                                 ]
//! [   MAGIC "MERUPK\x01"                                    ]
//! ```
//!
//! Everything is little-endian and dependency-free (std only), so the format is
//! trivially auditable and identical across host and target.

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};

/// Magic marker that both opens the archive and terminates the trailer.
pub const MAGIC: &[u8; 8] = b"MERUPK\x01\x00";

/// A single file carried inside a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BundledFile {
    /// Relative, `/`-separated path the file is extracted to.
    pub path: String,
    /// Whether the file should be marked executable on extraction (unix perms).
    pub executable: bool,
    /// Raw file contents.
    pub data: Vec<u8>,
}

/// A fully-parsed bundle: the entry point plus every carried file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bundle {
    /// Relative path (within the extracted tree) to execute on launch.
    pub entry: String,
    /// All carried files.
    pub files: Vec<BundledFile>,
}

impl Bundle {
    /// Serialize the archive body (without the leading launcher stub).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        write_str(&mut out, &self.entry);
        write_u32(&mut out, self.files.len() as u32);
        for f in &self.files {
            write_str(&mut out, &f.path);
            out.push(u8::from(f.executable));
            write_u64(&mut out, f.data.len() as u64);
            out.extend_from_slice(&f.data);
        }
        out
    }

    /// Parse an archive body previously produced by [`Bundle::encode`].
    pub fn decode(buf: &[u8]) -> io::Result<Bundle> {
        let mut cur = Cursor { buf, pos: 0 };
        let magic = cur.take(MAGIC.len())?;
        if magic != MAGIC {
            return Err(bad("bad archive magic"));
        }
        let entry = cur.read_str()?;
        let count = cur.read_u32()? as usize;
        let mut files = Vec::with_capacity(count);
        for _ in 0..count {
            let path = cur.read_str()?;
            let executable = cur.read_u8()? != 0;
            let len = cur.read_u64()? as usize;
            let data = cur.take(len)?.to_vec();
            files.push(BundledFile { path, executable, data });
        }
        Ok(Bundle { entry, files })
    }
}

/// Produce a packed executable: `stub` bytes followed by the encoded archive and
/// a trailer that records the archive length so the launcher can find it.
pub fn pack(stub: &[u8], bundle: &Bundle) -> Vec<u8> {
    let body = bundle.encode();
    let mut out = Vec::with_capacity(stub.len() + body.len() + 16);
    out.extend_from_slice(stub);
    out.extend_from_slice(&body);
    write_u64(&mut out, body.len() as u64);
    out.extend_from_slice(MAGIC);
    out
}

/// Locate and decode the archive appended to a packed executable image.
///
/// Returns `Ok(None)` when the image carries no bundle (e.g. a bare launcher
/// stub run during development), and `Err` only on a corrupt trailer/body.
pub fn locate(image: &[u8]) -> io::Result<Option<Bundle>> {
    let trailer = 8 + MAGIC.len();
    if image.len() < trailer {
        return Ok(None);
    }
    let (len_bytes, magic) = image[image.len() - trailer..].split_at(8);
    if magic != MAGIC {
        return Ok(None);
    }
    let body_len = u64::from_le_bytes(len_bytes.try_into().unwrap()) as usize;
    let body_end = image.len() - trailer;
    if body_len > body_end {
        return Err(bad("archive length exceeds image"));
    }
    let body = &image[body_end - body_len..body_end];
    Ok(Some(Bundle::decode(body)?))
}

/// A stable, dependency-free content hash (FNV-1a 64-bit) over an archive body,
/// used to key the self-extraction cache directory so repeated launches reuse an
/// already-extracted tree.
pub fn content_hash(bundle: &Bundle) -> u64 {
    let mut h: u64 = 0xcbf29ce484222325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x100000001b3);
        }
    };
    mix(bundle.entry.as_bytes());
    for f in &bundle.files {
        mix(f.path.as_bytes());
        mix(&f.data);
    }
    h
}

/// Extract every file in `bundle` under `dest`, creating parent directories.
/// Returns the absolute path of the entry point within `dest`.
pub fn extract_to(bundle: &Bundle, dest: &Path) -> io::Result<PathBuf> {
    for f in &bundle.files {
        let rel = sanitize_rel(&f.path)?;
        let target = dest.join(&rel);
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let mut file = std::fs::File::create(&target)?;
        file.write_all(&f.data)?;
        #[cfg(unix)]
        if f.executable {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = file.metadata()?.permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&target, perms)?;
        }
    }
    let entry_rel = sanitize_rel(&bundle.entry)?;
    Ok(dest.join(entry_rel))
}

/// Reject absolute paths and `..` traversal in archive entries.
fn sanitize_rel(path: &str) -> io::Result<PathBuf> {
    let p = Path::new(path);
    if p.is_absolute() {
        return Err(bad("archive path must be relative"));
    }
    let mut clean = PathBuf::new();
    for comp in p.components() {
        use std::path::Component::*;
        match comp {
            Normal(c) => clean.push(c),
            CurDir => {}
            ParentDir | Prefix(_) | RootDir => {
                return Err(bad("archive path escapes destination"));
            }
        }
    }
    if clean.as_os_str().is_empty() {
        return Err(bad("empty archive path"));
    }
    Ok(clean)
}

/// Walk `dir` recursively collecting [`BundledFile`]s with `/`-separated paths.
pub fn collect_dir(dir: &Path) -> io::Result<Vec<BundledFile>> {
    let mut out = Vec::new();
    collect_into(dir, dir, &mut out)?;
    out.sort_by(|a, b| a.path.cmp(&b.path)); // deterministic ordering
    Ok(out)
}

fn collect_into(root: &Path, dir: &Path, out: &mut Vec<BundledFile>) -> io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let ft = entry.file_type()?;
        if ft.is_dir() {
            collect_into(root, &path, out)?;
        } else if ft.is_file() {
            let rel = path
                .strip_prefix(root)
                .map_err(|_| bad("path not under root"))?
                .to_string_lossy()
                .replace('\\', "/");
            let mut data = Vec::new();
            std::fs::File::open(&path)?.read_to_end(&mut data)?;
            let executable = is_executable(&path);
            out.push(BundledFile { path: rel, executable, data });
        }
    }
    Ok(())
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|m| m.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()).map(str::to_ascii_lowercase).as_deref(),
        Some("exe") | Some("dll") | Some("com") | Some("bat") | Some("cmd")
    )
}

// ── small binary-IO helpers (no external deps) ─────────────────────────────

fn write_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn write_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_le_bytes());
}
fn write_str(out: &mut Vec<u8>, s: &str) {
    write_u32(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn bad(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

struct Cursor<'a> {
    buf: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or_else(|| bad("length overflow"))?;
        if end > self.buf.len() {
            return Err(bad("unexpected end of archive"));
        }
        let slice = &self.buf[self.pos..end];
        self.pos = end;
        Ok(slice)
    }
    fn read_u8(&mut self) -> io::Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn read_u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn read_u64(&mut self) -> io::Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn read_str(&mut self) -> io::Result<String> {
        let n = self.read_u32()? as usize;
        let bytes = self.take(n)?;
        String::from_utf8(bytes.to_vec()).map_err(|_| bad("non-utf8 path"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Bundle {
        Bundle {
            entry: "gui/MeruDevTools.exe".into(),
            files: vec![
                BundledFile { path: "gui/MeruDevTools.exe".into(), executable: true, data: b"MZstub".to_vec() },
                BundledFile { path: "native/meru_host.dll".into(), executable: false, data: vec![0, 1, 2, 3] },
                BundledFile { path: "data/patterns/vmp.json".into(), executable: false, data: b"{}".to_vec() },
            ],
        }
    }

    #[test]
    fn encode_decode_roundtrip() {
        let b = sample();
        let decoded = Bundle::decode(&b.encode()).unwrap();
        assert_eq!(b, decoded);
    }

    #[test]
    fn pack_then_locate_finds_bundle_after_stub() {
        let stub = b"\x7fELF this is a launcher stub with arbitrary bytes".to_vec();
        let b = sample();
        let image = pack(&stub, &b);
        assert!(image.starts_with(&stub));
        let found = locate(&image).unwrap().expect("bundle present");
        assert_eq!(found, b);
    }

    #[test]
    fn locate_returns_none_for_bare_stub() {
        let stub = b"bare launcher, never packed".to_vec();
        assert!(locate(&stub).unwrap().is_none());
    }

    #[test]
    fn content_hash_is_stable_and_sensitive() {
        let b = sample();
        assert_eq!(content_hash(&b), content_hash(&b.clone()));
        let mut b2 = b.clone();
        b2.files[0].data.push(0xff);
        assert_ne!(content_hash(&b), content_hash(&b2));
    }

    #[test]
    fn extract_writes_files_and_returns_entry() {
        let dir = std::env::temp_dir().join(format!("meru-bundle-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let b = sample();
        let entry = extract_to(&b, &dir).unwrap();
        assert!(entry.ends_with("gui/MeruDevTools.exe"));
        assert_eq!(std::fs::read(dir.join("native/meru_host.dll")).unwrap(), vec![0, 1, 2, 3]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn rejects_path_traversal() {
        let evil = Bundle {
            entry: "x".into(),
            files: vec![BundledFile { path: "../escape".into(), executable: false, data: vec![] }],
        };
        let dir = std::env::temp_dir().join(format!("meru-evil-{}", std::process::id()));
        assert!(extract_to(&evil, &dir).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }
}
