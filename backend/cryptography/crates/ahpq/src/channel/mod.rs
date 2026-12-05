//! Canalul de date al unei epoci: record-uri AES-256-GCM, stare TX/RX
//! directionala cu bugete si ratchet-ul simetric (etapele 10-11).

pub mod ratchet;
pub mod record;
pub mod traffic;

pub use record::RecordHeader;
pub use traffic::{Limits, RecordContext, RxState, TrafficKeys, TxState};
