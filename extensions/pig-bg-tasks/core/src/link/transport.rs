//! The link's OS transport: one filesystem AF_UNIX socket per endpoint on
//! every platform — std's `UnixListener`/`UnixStream` on Unix, the
//! `uds_windows` crate's lookalike types over winsock `AF_UNIX` on Windows
//! (maintainer directive: AF_UNIX, not named pipes; the same
//! `net.Listen("unix")` shape the Go link uses). Both platforms share this
//! one file — only the type imports below are `cfg`-swapped.
//!
//! std's own `TcpListener::accept` parses the returned `sockaddr_storage`
//! and rejects the AF_UNIX address family with `EINVAL` (probed on this
//! host), which is why an AF_UNIX-aware acceptor is needed on Windows at
//! all: that is precisely what `uds_windows` provides.

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(windows)]
use uds_windows::{UnixListener, UnixStream};

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// One listening endpoint (a filesystem socket).
pub struct Listener {
    inner: UnixListener,
    path: PathBuf,
}

impl Listener {
    /// Bind + listen at `path`, removing a stale socket file of a crashed
    /// session first. The parent directory is created if missing and, on
    /// Unix, the socket is user-only (0600), like the Go link.
    pub fn bind(path: &Path) -> io::Result<Listener> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Stale socket of a dead session — record a real failure (the
        // "dead process left a file behind" state), ignore only ENOENT.
        if let Err(e) = std::fs::remove_file(path) {
            if e.kind() != io::ErrorKind::NotFound {
                crate::bg::dbg::trace(serde_json::json!({
                    "phase": "link_stale_socket_remove_failed",
                    "path": path.to_string_lossy(), "err": e.to_string()
                }));
            }
        }
        let inner = UnixListener::bind(path)?;
        #[cfg(unix)]
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
        Ok(Listener {
            inner,
            path: path.to_path_buf(),
        })
    }

    /// Accept one child connection (blocking).
    pub fn accept(&self) -> io::Result<Stream> {
        let (s, _) = self.inner.accept()?;
        Ok(Stream {
            inner: s,
            pending: Vec::new(),
        })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        // A socket file that outlives its listener is exactly the
        // "file present, connect refused" state children dial into —
        // never swallow a removal failure.
        if let Err(e) = std::fs::remove_file(&self.path) {
            if e.kind() != io::ErrorKind::NotFound {
                crate::bg::dbg::trace(serde_json::json!({
                    "phase": "link_socket_remove_failed",
                    "path": self.path.to_string_lossy(), "err": e.to_string()
                }));
            }
        }
    }
}

/// One connected peer.
pub struct Stream {
    inner: UnixStream,
    /// Bytes a read already pulled past the previous frame's newline: two
    /// frames that coalesce in the socket buffer are read as two frames
    /// — never one frame plus a silently discarded one (a lost `busy`
    /// flip would suppress a real transition for that subscriber).
    pending: Vec<u8>,
}

impl Stream {
    /// Dial an endpoint. A missing/stale endpoint fails fast (the caller
    /// retries across endpoints and attempts).
    pub fn connect(path: &Path) -> io::Result<Stream> {
        UnixStream::connect(path).map(|inner| Stream {
            inner,
            pending: Vec::new(),
        })
    }

    pub fn set_read_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.inner.set_read_timeout(d)
    }

    pub fn set_write_timeout(&self, d: Option<Duration>) -> io::Result<()> {
        self.inner.set_write_timeout(d)
    }

    /// Clone the underlying socket for a blocking peer-liveness reader.
    /// The pending frame buffer belongs to the original protocol reader.
    pub fn try_clone(&self) -> io::Result<Stream> {
        self.inner.try_clone().map(|inner| Stream {
            inner,
            pending: Vec::new(),
        })
    }

    /// Wake a blocking reader and close both directions of the socket.
    pub fn shutdown(&self) -> io::Result<()> {
        self.inner.shutdown(std::net::Shutdown::Both)
    }

    /// Read one `\n`-terminated frame (bounded, `\r` tolerated), retaining
    /// every byte past the newline for the next call — a burst of frames
    /// arriving in ONE kernel read parses as the frames it contains.
    pub fn read_line(&mut self) -> io::Result<String> {
        let mut buf = std::mem::take(&mut self.pending);
        let mut chunk = [0u8; 4096];
        loop {
            if let Some(pos) = buf.iter().position(|&b| b == b'\n') {
                let rest = buf.split_off(pos + 1);
                buf.truncate(pos);
                self.pending = rest;
                break;
            }
            if buf.len() > super::MAX_LINE_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "link frame too large",
                ));
            }
            let n = self.inner.read(&mut chunk)?;
            if n == 0 {
                if buf.is_empty() {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "peer closed the link",
                    ));
                }
                break; // partial line at EOF — the caller sees what arrived
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        while buf.last() == Some(&b'\r') {
            buf.pop();
        }
        String::from_utf8(buf)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "link frame is not UTF-8"))
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
