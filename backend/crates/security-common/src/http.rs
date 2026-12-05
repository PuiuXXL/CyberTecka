//! HTTP/1.1 minimal pentru resursa demo `/protected` si clientul ei (peste
//! mTLS). Numai `GET`, antete bounded, `Connection: close`.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{Error, Result};

const MAX_HEAD: usize = 8 * 1024;

/// Citeste antetul unei cereri si intoarce `(metoda, cale)` fara query string.
pub async fn read_request<S: AsyncRead + Unpin>(stream: &mut S) -> Result<(String, String)> {
    let mut head = Vec::with_capacity(512);
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD || stream.read(&mut byte).await? == 0 {
            return Err(Error::Invalid("incomplete or oversized HTTP request".into()));
        }
        head.push(byte[0]);
    }
    let text = std::str::from_utf8(&head).map_err(|_| Error::Invalid("non-UTF-8 HTTP head".into()))?;
    let mut parts = text.lines().next().unwrap_or_default().split(' ');
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next()) else {
        return Err(Error::Invalid("HTTP request line".into()));
    };
    if !version.starts_with("HTTP/1.") {
        return Err(Error::Invalid("HTTP version".into()));
    }
    let path = target.split('?').next().unwrap_or_default().to_string();
    Ok((method.to_string(), path))
}

/// Scrie un raspuns JSON si inchide.
pub async fn write_response<S: AsyncWrite + Unpin>(
    stream: &mut S,
    status: u16,
    reason: &str,
    body: &str,
) -> Result<()> {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await?;
    Ok(())
}

/// Client: `GET path`, intoarce `(status, corp)`.
pub async fn get<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, host: &str, path: &str) -> Result<(u16, String)> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    stream.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    stream.take(64 * 1024).read_to_end(&mut buf).await?;
    let text = String::from_utf8_lossy(&buf);
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Invalid("HTTP status line".into()))?;
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    Ok((status, body))
}
