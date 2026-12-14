//! Bounded, compatibility-aware transport for modern locally spawned MCP servers.

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use memchr::memchr;
use rmcp::service::RoleClient;
use rmcp::service::RxJsonRpcMessage;
use rmcp::service::TxJsonRpcMessage;
use rmcp::transport::Transport;
use tokio::io::AsyncBufReadExt;
use tokio::io::AsyncRead;
use tokio::io::AsyncReadExt;
use tokio::io::AsyncWrite;
use tokio::io::AsyncWriteExt;
use tokio::io::BufReader;
use tokio::sync::Mutex;
use tracing::debug;
use tracing::warn;

use crate::local_stdio_io::Stdin;
use crate::local_stdio_io::Stdout;

/// Match the existing executor stdio transport and the production MCP limit.
pub(crate) const MAX_MCP_STDIO_LINE_BYTES: usize = 8 * 1024 * 1024;

pub(super) struct BoundedStdioTransport {
    stdin: Arc<Mutex<Option<Stdin>>>,
    stdout: BufReader<Stdout>,
    pending_line: Vec<u8>,
    program_name: String,
}

impl BoundedStdioTransport {
    pub(super) fn new(stdin: Stdin, stdout: Stdout, program_name: String) -> Self {
        Self {
            stdin: Arc::new(Mutex::new(Some(stdin))),
            stdout: BufReader::new(stdout),
            pending_line: Vec::new(),
            program_name,
        }
    }

    /// Pass both a partial line and buffered read-ahead to the SDK's legacy codec.
    pub(super) fn into_legacy_pipes(
        self,
    ) -> io::Result<(Box<dyn AsyncRead + Send + Unpin>, Stdin)> {
        let stdin = self
            .stdin
            .try_lock()
            .map_err(io::Error::other)?
            .take()
            .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "MCP stdin closed"))?;
        let stdout = io::Cursor::new(self.pending_line).chain(self.stdout);
        Ok((Box::new(stdout), stdin))
    }

    async fn receive_message(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        loop {
            let bytes = match self.stdout.fill_buf().await {
                Ok(bytes) => bytes,
                Err(error) => {
                    warn!(
                        "Failed to read MCP server stdout ({}): {error}",
                        self.program_name
                    );
                    return None;
                }
            };

            if bytes.is_empty() {
                if self.pending_line.is_empty() {
                    return None;
                }
                return self.decode_pending_message();
            }

            let newline = memchr(b'\n', bytes);
            let content_len = newline.unwrap_or(bytes.len());
            if content_len > MAX_MCP_STDIO_LINE_BYTES.saturating_sub(self.pending_line.len()) {
                warn!(
                    "MCP stdio line exceeds {MAX_MCP_STDIO_LINE_BYTES} bytes ({}); closing transport",
                    self.program_name
                );
                self.pending_line.clear();
                return None;
            }

            self.pending_line.extend_from_slice(&bytes[..content_len]);
            let consumed = content_len + usize::from(newline.is_some());
            self.stdout.consume(consumed);

            if newline.is_some()
                && let Some(message) = self.decode_pending_message()
            {
                return Some(message);
            }
        }
    }

    fn decode_pending_message(&mut self) -> Option<RxJsonRpcMessage<RoleClient>> {
        let line = std::mem::take(&mut self.pending_line);
        let line = line.strip_suffix(b"\r").unwrap_or(&line);
        match serde_json::from_slice(line) {
            Ok(message) => Some(message),
            Err(error) => {
                debug!(
                    "Failed to parse local MCP server message ({}): {error}",
                    self.program_name
                );
                None
            }
        }
    }
}

impl Transport<RoleClient> for BoundedStdioTransport {
    type Error = io::Error;

    fn send(
        &mut self,
        item: TxJsonRpcMessage<RoleClient>,
    ) -> impl Future<Output = Result<(), Self::Error>> + Send + 'static {
        send_frame(Arc::clone(&self.stdin), serde_json::to_vec(&item))
    }

    fn receive(&mut self) -> impl Future<Output = Option<RxJsonRpcMessage<RoleClient>>> + Send {
        self.receive_message()
    }

    async fn close(&mut self) -> Result<(), Self::Error> {
        // A frame whose send future was dropped may still be writing on its own task and holds
        // the lock until the whole line is out. Wait for it within the same bound rmcp gives its
        // own transports; past that, stdin closes once that write ends.
        match tokio::time::timeout(CLOSE_FLUSH_TIMEOUT, self.stdin.lock()).await {
            Ok(mut stdin) => {
                stdin.take();
            }
            Err(_) => warn!(
                "MCP stdin still writing a frame after {CLOSE_FLUSH_TIMEOUT:?} ({}); closing without it",
                self.program_name
            ),
        }
        Ok(())
    }
}

/// Matches rmcp's own bound for finishing a dropped send's frame before close.
const CLOSE_FLUSH_TIMEOUT: Duration = Duration::from_millis(500);

/// Writes one newline-delimited JSON-RPC frame.
///
/// rmcp may drop a send future before it completes while the session continues (it abandons
/// the progress write of a request the peer cancelled). A frame cut off part-way would make the
/// peer misread every later line, so the write runs on its own task: once started, the whole
/// frame is written even if the returned future is dropped. The task holds the stdin lock for
/// the full frame, so later frames queue behind it.
async fn send_frame<W>(
    stdin: Arc<Mutex<Option<W>>>,
    message: serde_json::Result<Vec<u8>>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut message = message.map_err(io::Error::other)?;
    message.push(b'\n');
    tokio::spawn(write_frame(stdin, message))
        .await
        .map_err(io::Error::other)?
}

#[expect(
    clippy::await_holding_invalid_type,
    reason = "complete JSON-RPC frames must hold the stdin lock across writes"
)]
async fn write_frame<W>(stdin: Arc<Mutex<Option<W>>>, message: Vec<u8>) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    let mut guard = stdin.lock().await;
    let stdin = guard
        .as_mut()
        .ok_or_else(|| io::Error::new(io::ErrorKind::BrokenPipe, "MCP stdin closed"))?;
    stdin.write_all(&message).await?;
    stdin.flush().await
}

#[cfg(test)]
#[path = "bounded_stdio_transport_tests.rs"]
mod tests;
