//! Mesaje de aplicatie peste o sesiune AHPQ existenta (`ahpq-transport`).
//!
//! Un record AHPQ are cel mult 16384 octeti de payload, iar un mesaj MVP
//! poate avea 64 KiB. Fiecare fragment este `flag:u8 || date`, cu `flag = 1`
//! cand urmeaza alte fragmente si `0` pentru ultimul. AHPQ livreaza ordonat,
//! exact o data, deci reasamblarea nu are nevoie de alte campuri. Lungimea
//! acumulata se verifica inainte de fiecare extindere.

use ahpq::params::MAX_APP_PAYLOAD;
use ahpq::protocol::{CloseReason, SessionEvent};
use ahpq_transport::NodeHandle;

use crate::error::{Error, Result};
use crate::limits::MAX_MESSAGE;
use crate::msg::Envelope;

const MORE: u8 = 1;
const LAST: u8 = 0;

/// Fragmenteaza un mesaj serializat.
pub fn fragments(message: &[u8]) -> Result<Vec<Vec<u8>>> {
    if message.len() > MAX_MESSAGE {
        return Err(Error::Limit("message larger than 64 KiB".into()));
    }
    let per = MAX_APP_PAYLOAD - 1;
    let mut out = Vec::with_capacity(message.len() / per + 1);
    let mut chunks = message.chunks(per).peekable();
    if chunks.peek().is_none() {
        return Ok(vec![vec![LAST]]);
    }
    while let Some(c) = chunks.next() {
        let mut f = Vec::with_capacity(c.len() + 1);
        f.push(if chunks.peek().is_some() { MORE } else { LAST });
        f.extend_from_slice(c);
        out.push(f);
    }
    Ok(out)
}

/// Reasamblare bounded.
#[derive(Debug, Default)]
pub struct Reassembler {
    buf: Vec<u8>,
}

impl Reassembler {
    /// Adauga un fragment; intoarce mesajul complet la ultimul fragment.
    pub fn push(&mut self, fragment: &[u8]) -> Result<Option<Vec<u8>>> {
        let (&flag, data) = fragment
            .split_first()
            .ok_or_else(|| Error::Invalid("empty fragment".into()))?;
        if flag > MORE {
            return Err(Error::Invalid("fragment flag".into()));
        }
        if self.buf.len() + data.len() > MAX_MESSAGE {
            self.buf.clear();
            return Err(Error::Limit("reassembled message larger than 64 KiB".into()));
        }
        self.buf.extend_from_slice(data);
        if flag == LAST {
            Ok(Some(std::mem::take(&mut self.buf)))
        } else {
            Ok(None)
        }
    }
}

/// Ce a primit o parte de la sesiunea AHPQ.
#[derive(Debug)]
pub enum Incoming {
    /// Un mesaj de aplicatie complet si valid.
    Message(Box<Envelope>),
    /// O epoca AHPQ a fost confirmata (initializare sau Full Hybrid Rekey).
    Epoch(u64),
    /// Sesiunea s-a inchis.
    Closed(CloseReason),
}

/// Trimite un envelope prin AHPQ (cu backpressure pe coada bounded a nodului).
pub async fn send(node: &NodeHandle, env: &Envelope) -> Result<()> {
    for f in fragments(&env.encode()?)? {
        node.send(f).await?;
    }
    Ok(())
}

/// Asteapta urmatorul eveniment relevant al sesiunii.
pub async fn recv(node: &mut NodeHandle, reasm: &mut Reassembler) -> Result<Incoming> {
    loop {
        match node.next_event().await {
            None => return Ok(Incoming::Closed(CloseReason::Error(ahpq::Error::Closed))),
            Some(SessionEvent::Closed(r)) => return Ok(Incoming::Closed(r)),
            Some(SessionEvent::EpochActivated { epoch }) => return Ok(Incoming::Epoch(epoch)),
            Some(SessionEvent::Application(fragment)) => {
                if let Some(bytes) = reasm.push(&fragment)? {
                    return Ok(Incoming::Message(Box::new(Envelope::decode(&bytes)?)));
                }
            }
            Some(_) => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragment_and_reassemble_up_to_limit() {
        for len in [0usize, 1, MAX_APP_PAYLOAD - 1, MAX_APP_PAYLOAD, 40_000, MAX_MESSAGE] {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            let frags = fragments(&msg).unwrap();
            assert!(frags.iter().all(|f| f.len() <= MAX_APP_PAYLOAD));
            let mut r = Reassembler::default();
            let mut out = None;
            for (i, f) in frags.iter().enumerate() {
                let got = r.push(f).unwrap();
                assert_eq!(got.is_some(), i + 1 == frags.len());
                out = got.or(out);
            }
            assert_eq!(out.unwrap(), msg);
        }
        assert!(fragments(&vec![0; MAX_MESSAGE + 1]).is_err());
    }

    #[test]
    fn oversized_or_malformed_streams_are_rejected() {
        let mut r = Reassembler::default();
        let big = vec![MORE; MAX_APP_PAYLOAD];
        let mut err = None;
        for _ in 0..10 {
            if let Err(e) = r.push(&big) {
                err = Some(e);
                break;
            }
        }
        assert!(matches!(err, Some(Error::Limit(_))));
        assert!(Reassembler::default().push(&[]).is_err());
        assert!(Reassembler::default().push(&[7, 1, 2]).is_err());
    }
}
