//! A dropped send future must not leave a partial frame on the wire.

use super::send_frame;
use pretty_assertions::assert_eq;
use serde_json::json;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncBufReadExt;
use tokio::io::BufReader;
use tokio::sync::Mutex;
use tokio::time::timeout;

#[tokio::test]
async fn dropped_send_still_writes_the_whole_frame() -> anyhow::Result<()> {
    // An 8-byte pipe buffer makes the first write block part-way through its frame.
    let (writer, reader) = tokio::io::duplex(/*max_buf_size*/ 8);
    let stdin = Arc::new(Mutex::new(Some(writer)));
    let progress = json!({
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": 1, "progress": 1},
    });
    let ping = json!({"jsonrpc": "2.0", "id": 2, "method": "ping"});

    // Start the first send, then drop it mid-write, as rmcp does for the progress of a
    // request the peer cancelled.
    let mut first = Box::pin(send_frame(
        Arc::clone(&stdin),
        serde_json::to_vec(&progress),
    ));
    assert!(
        timeout(Duration::from_millis(50), first.as_mut())
            .await
            .is_err(),
        "the first frame should still be blocked on the full pipe"
    );
    drop(first);
    let second = tokio::spawn(send_frame(Arc::clone(&stdin), serde_json::to_vec(&ping)));

    let mut lines = BufReader::new(reader).lines();
    let mut next = async || -> anyhow::Result<serde_json::Value> {
        let line = timeout(Duration::from_secs(5), lines.next_line())
            .await??
            .ok_or_else(|| anyhow::anyhow!("stream ended"))?;
        Ok(serde_json::from_str(&line)?)
    };
    assert_eq!(next().await?, progress);
    assert_eq!(next().await?, ping);
    second.await??;
    Ok(())
}
