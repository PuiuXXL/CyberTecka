//! Fluxul TLS ordonat: citirea si scrierea frame-urilor AHPQ (README §8.1).
//!
//! - un read nu inseamna un mesaj: citim exact prefixul si apoi corpul;
//! - lungimea se valideaza inainte de alocare;
//! - de la primul octet al unui frame exista maximum 10 s pentru frame-ul
//!   intreg; fragmentele suplimentare nu repornesc termenul; o conexiune
//!   inactiva nu are timeout de frame;
//! - EOF in mijlocul unui frame inchide sesiunea;
//! - un singur writer, frame-uri intregi, coada bounded la 1 MiB inclusiv
//!   frame-ul in curs de transmitere.

use std::sync::Arc;

use ahpq::frame::Frame;
use ahpq::params::{FRAME_PREFIX_LEN, FRAME_TIMEOUT, WRITE_QUEUE_LIMIT};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::error::{Result, TransportError};

/// Citeste urmatorul frame. `Ok(None)` inseamna EOF curat intre frame-uri.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R) -> Result<Option<Frame>> {
    let mut first = [0u8; 1];
    if r.read(&mut first).await? == 0 {
        return Ok(None);
    }
    let deadline = tokio::time::Instant::now() + FRAME_TIMEOUT;
    tokio::time::timeout_at(deadline, async {
        let mut rest = [0u8; FRAME_PREFIX_LEN - 1];
        r.read_exact(&mut rest).await?;
        let len = Frame::parse_prefix([first[0], rest[0], rest[1], rest[2]])?;
        let mut body = vec![0u8; len];
        r.read_exact(&mut body).await?;
        Ok(Some(Frame::from_body(body)?))
    })
    .await
    .map_err(|_| TransportError::Timeout("partial frame"))?
}

/// Coada de scriere bounded, cu un singur proprietar al jumatatii de scriere.
pub struct WriteQueue {
    tx: mpsc::UnboundedSender<(Vec<u8>, OwnedSemaphorePermit)>,
    budget: Arc<Semaphore>,
}

impl WriteQueue {
    /// Porneste writer-ul. Erorile lui sunt raportate prin `errors`.
    pub fn spawn<W>(mut w: W, errors: mpsc::Sender<Result<Option<Frame>>>) -> (Self, JoinHandle<()>)
    where
        W: AsyncWrite + Unpin + Send + 'static,
    {
        let (tx, mut rx) = mpsc::unbounded_channel::<(Vec<u8>, OwnedSemaphorePermit)>();
        let task = tokio::spawn(async move {
            while let Some((bytes, permit)) = rx.recv().await {
                if let Err(e) = async {
                    w.write_all(&bytes).await?;
                    w.flush().await
                }
                .await
                {
                    let _ = errors.send(Err(TransportError::Io(e))).await;
                    return;
                }
                // Frame-ul a parasit coada abia dupa ce a fost scris complet.
                drop(permit);
            }
            // Toate frame-urile au fost scrise: close_notify TLS.
            let _ = w.shutdown().await;
        });
        (
            Self {
                tx,
                budget: Arc::new(Semaphore::new(WRITE_QUEUE_LIMIT)),
            },
            task,
        )
    }

    /// Octeti disponibili in coada.
    #[must_use]
    pub fn available(&self) -> usize {
        self.budget.available_permits()
    }

    /// Pune un frame intreg in coada sau esueaza fara blocare.
    pub fn try_push(&self, bytes: Vec<u8>) -> Result<()> {
        let n = u32::try_from(bytes.len()).map_err(|_| TransportError::Config("frame too large".into()))?;
        let permit = Arc::clone(&self.budget)
            .try_acquire_many_owned(n)
            .map_err(|_| TransportError::Protocol(ahpq::Error::Limit("write queue full")))?;
        self.tx.send((bytes, permit)).map_err(|_| TransportError::Closed)
    }
}
