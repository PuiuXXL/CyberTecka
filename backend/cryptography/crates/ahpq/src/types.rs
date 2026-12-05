//! Tipuri publice comune: roluri, directii, operatii, pasi si padding.

use crate::error::{Error, Result};

/// Rolul unui nod. Alice este clientul TLS si singurul initiator de epoci.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Role {
    /// Client TLS, initiator.
    Alice,
    /// Server TLS.
    Bob,
}

impl Role {
    /// Celalalt rol.
    #[must_use]
    pub fn peer(self) -> Role {
        match self {
            Role::Alice => Role::Bob,
            Role::Bob => Role::Alice,
        }
    }

    /// Directia de transmitere a acestui rol.
    #[must_use]
    pub fn tx_direction(self) -> Direction {
        match self {
            Role::Alice => Direction::AliceToBob,
            Role::Bob => Direction::BobToAlice,
        }
    }

    /// Directia de receptie a acestui rol.
    #[must_use]
    pub fn rx_direction(self) -> Direction {
        self.peer().tx_direction()
    }
}

/// Directia unui record: `d = 0` A->B, `d = 1` B->A.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Direction {
    /// `0`: Alice -> Bob.
    AliceToBob,
    /// `1`: Bob -> Alice.
    BobToAlice,
}

impl Direction {
    /// Octetul `d`.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Direction::AliceToBob => 0,
            Direction::BobToAlice => 1,
        }
    }

    /// Parseaza octetul de directie; o valoare necunoscuta este eroare structurala.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Direction::AliceToBob),
            1 => Ok(Direction::BobToAlice),
            _ => Err(Error::Parse("unknown direction")),
        }
    }
}

/// Tipul unui record AES-GCM.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordType {
    /// `0`: date de aplicatie.
    Application,
    /// `1`: ratchet simetric directional.
    KeyUpdate,
    /// `2`: inchidere, payload gol.
    Close,
}

impl RecordType {
    /// Octetul `type`.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            RecordType::Application => 0,
            RecordType::KeyUpdate => 1,
            RecordType::Close => 2,
        }
    }

    /// Parseaza octetul `type`.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(RecordType::Application),
            1 => Ok(RecordType::KeyUpdate),
            2 => Ok(RecordType::Close),
            _ => Err(Error::Parse("unknown record type")),
        }
    }
}

/// Operatia unui envelope de control.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    /// `0`: initializare (`base = target = 0`).
    Init,
    /// `1`: rekey (`base = current`, `target = current + 1`).
    Rekey,
}

impl Op {
    /// Octetul `op`.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Op::Init => 0,
            Op::Rekey => 1,
        }
    }

    /// Parseaza octetul `op`.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            0 => Ok(Op::Init),
            1 => Ok(Op::Rekey),
            _ => Err(Error::Parse("unknown control op")),
        }
    }
}

/// Pasul unei tranzactii in sase mesaje; defineste si expeditorul.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// `1`: INIT / REKEY_INIT, A->B.
    Init,
    /// `2`: RESPONSE, B->A.
    Response,
    /// `3`: KEY_CONFIRM_A, A->B.
    KeyConfirmA,
    /// `4`: KEY_CONFIRM_B, B->A.
    KeyConfirmB,
    /// `5`: REKEY_COMMIT, A->B.
    Commit,
    /// `6`: COMMIT_ACK, B->A.
    CommitAck,
}

impl Step {
    /// Octetul `step`.
    #[must_use]
    pub fn byte(self) -> u8 {
        match self {
            Step::Init => 1,
            Step::Response => 2,
            Step::KeyConfirmA => 3,
            Step::KeyConfirmB => 4,
            Step::Commit => 5,
            Step::CommitAck => 6,
        }
    }

    /// Parseaza octetul `step`.
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Step::Init),
            2 => Ok(Step::Response),
            3 => Ok(Step::KeyConfirmA),
            4 => Ok(Step::KeyConfirmB),
            5 => Ok(Step::Commit),
            6 => Ok(Step::CommitAck),
            _ => Err(Error::Parse("unknown control step")),
        }
    }

    /// Rolul care trimite acest pas.
    #[must_use]
    pub fn sender(self) -> Role {
        match self {
            Step::Init | Step::KeyConfirmA | Step::Commit => Role::Alice,
            Step::Response | Step::KeyConfirmB | Step::CommitAck => Role::Bob,
        }
    }
}

/// Politica de padding a sesiunii (negociata in INIT: 0 sau 512).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Padding {
    /// Fara padding.
    None,
    /// Plaintext rotunjit la multiplu de 512 octeti.
    Block512,
}

impl Padding {
    /// Valoarea `padding:u16` din INIT.
    #[must_use]
    pub fn wire(self) -> u16 {
        match self {
            Padding::None => 0,
            Padding::Block512 => 512,
        }
    }

    /// Parseaza `padding:u16`; orice alta valoare decat 0/512 este eroare.
    pub fn from_wire(v: u16) -> Result<Self> {
        match v {
            0 => Ok(Padding::None),
            512 => Ok(Padding::Block512),
            _ => Err(Error::Parse("padding must be 0 or 512")),
        }
    }
}
