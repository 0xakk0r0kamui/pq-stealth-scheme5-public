use crate::indexed;
use pqsa_channel::{
    pairwise::SCAN_LOOKAHEAD,
    sap::{Match, Memo, ScannerChannels},
    scheme3::Opening,
};
use pqsa_core::Bytes32;
use pqsa_ec::CompressedPoint;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Fresh,
    Reference,
    Indexed,
}

impl std::str::FromStr for Kind {
    type Err = String;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "fresh" => Ok(Self::Fresh),
            "reference" => Ok(Self::Reference),
            "indexed" => Ok(Self::Indexed),
            _ => Err(format!(
                "unknown scanner {value}; expected fresh, reference or indexed"
            )),
        }
    }
}
impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Fresh => "fresh",
            Self::Reference => "reference",
            Self::Indexed => "indexed",
        }
    }
}

#[derive(Clone)]
pub(crate) enum Wire {
    Opening(Opening),
    Memo(Memo),
}

pub(crate) enum Scanner {
    Fresh,
    Reference(ScannerChannels),
    Indexed(indexed::Scanner),
}
impl Scanner {
    pub fn new(kind: Kind) -> Self {
        match kind {
            Kind::Fresh => Self::Fresh,
            Kind::Reference => Self::Reference(Default::default()),
            Kind::Indexed => Self::Indexed(Default::default()),
        }
    }
    pub fn uses_channels(&self) -> bool {
        !matches!(self, Self::Fresh)
    }
    pub fn open(&mut self, key: &Bytes32, spending: CompressedPoint) -> bool {
        match self {
            Self::Fresh => false,
            Self::Reference(s) => s.open(key, spending),
            Self::Indexed(s) => s.open(key, spending),
        }
    }
    pub fn match_memo(&mut self, memo: &Memo) -> Option<Match> {
        match self {
            Self::Fresh => None,
            Self::Reference(s) => s.match_memo(memo),
            Self::Indexed(s) => s.match_memo(memo),
        }
    }
    pub fn candidates(&self) -> usize {
        match self {
            Self::Fresh => 0,
            // Fixtures finalize each relationship in counter order.
            Self::Reference(s) => s.len() * SCAN_LOOKAHEAD,
            Self::Indexed(s) => s.candidates(),
        }
    }
    pub fn record_bytes(&self) -> usize {
        match self {
            Self::Fresh => 0,
            Self::Reference(s) => s.iter().map(|c| c.to_bytes().len()).sum(),
            Self::Indexed(s) => s.record_bytes(),
        }
    }
}
