//! The blob option for ERC-8441 payments: an opening's ciphertext in an EIP-4844 blob.
//!
//! Specified by `spec/ERC-BBBB-erc8441-blobs.md`, Sections 3 to 7. A bare section number in
//! this module is that document's. The scanner here serves a recipient that also takes
//! ERC-KKKK's channel option: a match opens its channel, as [`crate::scheme3`] does.
//!
//! It moves a schemeId 3 payment's ML-KEM ciphertext out of the announcement and into a blob,
//! and changes nothing else: the payment's secret, its address, its view tag and the channel it
//! opens are those of the calldata form ([`crate::scheme3`]). A blob-form announcement names
//! the blob and where in it the ciphertext starts.
//!
//! ```text
//! calldata form : announce(3, address(ss_3), epk || ct,                      view_tag(ss_3))  1601 B
//! blob form     : announce(3, address(ss_3), epk || versioned_hash || index, view_tag(ss_3))    67 B
//!                 ct in a blob of the same block, 31 bytes per field element from `index`
//! ```
//!
//! The view tag needs `ct`, so a scanner reads the blob of every blob-form announcement it
//! scans ([`admit`], §6). An announcement whose blob it cannot obtain, because the blob was
//! pruned or not served, it holds in [`UnresolvedOpenings`] and reports nothing for, until the
//! ciphertext reaches it another way: delivered by anyone ([`admit_delivered`]), in a blob
//! verified against the versioned hash ([`admit_verified_blob`]), or announced again in the
//! calldata form ([`admit_calldata`]). Each of these, and [`admit`] with the blob read, returns
//! the block the payment was first announced in, the earliest among the copies held, which the
//! channel's memos are scanned from (§7).
//!
//! A scanner with the blob option scans every calldata-form announcement with
//! [`admit_calldata`] rather than [`scheme3::admit`], so that a payment it holds in the blob
//! form keeps its first block when the calldata form arrives later.
//!
//! A sender uses the blob form only for a recipient whose schemeId 5 entry opts into it (§2):
//! [`scheme3::Options::read`] with [`scheme3::Options::blob`] set.
//!
//! The KZG commitment a versioned hash is made from needs EIP-4844's trusted setup and is a
//! KZG library's to compute. So is checking a blob against its versioned hash: a blob a
//! consensus client served for the announcement's block is already checked.
//!
//! # Example
//!
//! ```
//! use pqsa_channel::{blob, sap, scheme3};
//!
//! # fn main() -> Result<(), pqsa_core::Error> {
//! // Public example seed.
//! let seed = (0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<_>>();
//! let (meta, _, tracking) = scheme3::keygen(&seed)?;
//! let scanner = scheme3::bind(&tracking, &meta)?;
//!
//! // Sender: an ordinary ERC-8441 payment, its ct placed in a blob and the blob named.
//! let (opening, _channel) = scheme3::open_random(&meta)?;
//! let mut data = vec![0u8; blob::BYTES_PER_BLOB];
//! blob::place(&mut data, 0, opening.ct())?;
//! let commitment = [0u8; 48]; // the blob's KZG commitment, from a KZG library
//! let named = blob::Announcement::of(&opening, blob::versioned_hash(&commitment), 0)?;
//! let (stealth_address, ephemeral_pub_key, metadata) = named.to_bytes();
//! assert_eq!(ephemeral_pub_key.len(), blob::EPHEMERAL_PUB_KEY_BYTES);
//!
//! // Scanner, once the blob is pruned: the announcement is held and reports nothing ...
//! let seen = blob::Announcement::from_event(3, &stealth_address, &ephemeral_pub_key, &metadata)
//!     .expect("a blob form");
//! let mut book = sap::ScannerChannels::default();
//! let mut held = blob::UnresolvedOpenings::default();
//! let unavailable = blob::BlobLookup::Unavailable;
//! assert!(blob::admit(&mut book, &mut held, &scanner, 100, &seen, unavailable).is_none());
//!
//! // ... until the sender, or anyone, delivers epk || ct again, and it authenticates.
//! let (_, epk_ct, _) = opening.to_bytes();
//! let (block, payment) =
//!     blob::admit_delivered(&mut book, &mut held, &scanner, &epk_ct).expect("ours");
//! assert_eq!((block, payment.counter), (100, 0));
//! # Ok(())
//! # }
//! ```

use pqsa_core::{Error, VIEW_TAG_BYTES};
use pqsa_ec::CompressedPoint;
use pqsa_kem::{Kem, MlKem1024};
use sha2::{Digest, Sha256};

use crate::sap::{Match, ScannerChannels};
use crate::scheme3::{self, Opening, Scanner};

/// Field elements in an EIP-4844 blob.
pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;

/// Bytes per field element: big-endian, below the BLS12-381 scalar field's modulus.
pub const BYTES_PER_FIELD_ELEMENT: usize = 32;

/// A blob's length, 131 072 bytes.
pub const BYTES_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB * BYTES_PER_FIELD_ELEMENT;

/// Bytes of a ciphertext each field element carries: bytes 1 to 31. Byte 0 is zero, so every
/// field element is below the modulus. §3.
pub const PAYLOAD_BYTES_PER_FIELD_ELEMENT: usize = BYTES_PER_FIELD_ELEMENT - 1;

/// Field elements one ciphertext spans: ⌈1 568 / 31⌉ = 51, the last with 13 bytes unused. §3.
pub const FIELD_ELEMENTS_PER_CT: usize =
    MlKem1024::CT_BYTES.div_ceil(PAYLOAD_BYTES_PER_FIELD_ELEMENT);

/// The highest field element a ciphertext can start at, 4 045. §3.
pub const MAX_INDEX: u16 = (FIELD_ELEMENTS_PER_BLOB - FIELD_ELEMENTS_PER_CT) as u16;

/// Ciphertexts one blob holds, side by side: 80.
pub const CTS_PER_BLOB: usize = FIELD_ELEMENTS_PER_BLOB / FIELD_ELEMENTS_PER_CT;

/// EIP-4844's `VERSIONED_HASH_VERSION_KZG`, the only version this form accepts. §4.
pub const VERSIONED_HASH_VERSION_KZG: u8 = 0x01;

/// A blob-form `ephemeralPubKey`: `epk(33) ‖ versioned_hash(32) ‖ u16be(index)`. §4.
pub const EPHEMERAL_PUB_KEY_BYTES: usize = 33 + 32 + 2;

/// An EIP-4844 versioned hash: the version byte, then 31 bytes of the commitment's SHA-256.
pub type VersionedHash = [u8; 32];

/// EIP-4844's `kzg_to_versioned_hash`: `0x01 ‖ SHA256(commitment)[1..32]`.
#[must_use]
pub fn versioned_hash(kzg_commitment: &[u8; 48]) -> VersionedHash {
    let mut out: VersionedHash = Sha256::digest(kzg_commitment).into();
    out[0] = VERSIONED_HASH_VERSION_KZG;
    out
}

// ------------------------------------------------------------------------------------------
// The layout, §3
// ------------------------------------------------------------------------------------------

/// Write `ct` into `blob` from field element `index`: 31 bytes into bytes 1 to 31 of each
/// field element, byte 0 zero, and the 13 bytes after `ct` in the last one zero. §3.
///
/// The sender's side. Field elements outside the 51 it writes are left as they are, so one blob
/// can carry several ciphertexts, or other data.
///
/// # Errors
///
/// [`Error::Malformed`] if `blob` is not [`BYTES_PER_BLOB`] bytes, `ct` not
/// [`MlKem1024::CT_BYTES`], or `index` above [`MAX_INDEX`].
pub fn place(blob: &mut [u8], index: u16, ct: &[u8]) -> Result<(), Error> {
    if blob.len() != BYTES_PER_BLOB || ct.len() != MlKem1024::CT_BYTES || index > MAX_INDEX {
        return Err(Error::Malformed);
    }
    let start = usize::from(index) * BYTES_PER_FIELD_ELEMENT;
    let span = &mut blob[start..start + FIELD_ELEMENTS_PER_CT * BYTES_PER_FIELD_ELEMENT];
    span.fill(0);
    for (field_element, chunk) in span
        .chunks_exact_mut(BYTES_PER_FIELD_ELEMENT)
        .zip(ct.chunks(PAYLOAD_BYTES_PER_FIELD_ELEMENT))
    {
        field_element[1..1 + chunk.len()].copy_from_slice(chunk);
    }
    Ok(())
}

/// Read the ciphertext that starts at field element `index`: bytes 1 to 31 of field elements
/// `index` to `index + 50`, concatenated, then the first 1 568 bytes. Byte 0 of each field
/// element and the bytes after the ciphertext are ignored. §3.
///
/// [`None`] if `blob` is not [`BYTES_PER_BLOB`] bytes or `index` is above [`MAX_INDEX`].
#[must_use]
pub fn ct_at(blob: &[u8], index: u16) -> Option<Vec<u8>> {
    if blob.len() != BYTES_PER_BLOB || index > MAX_INDEX {
        return None;
    }
    let start = usize::from(index) * BYTES_PER_FIELD_ELEMENT;
    let mut ct: Vec<u8> = blob[start..start + FIELD_ELEMENTS_PER_CT * BYTES_PER_FIELD_ELEMENT]
        .chunks_exact(BYTES_PER_FIELD_ELEMENT)
        .flat_map(|field_element| &field_element[1..])
        .copied()
        .collect();
    ct.truncate(MlKem1024::CT_BYTES);
    Some(ct)
}

// ------------------------------------------------------------------------------------------
// The blob form, §4 and §5
// ------------------------------------------------------------------------------------------

/// A schemeId 3 announcement in the blob form: the calldata form's fields, with `ct` replaced
/// by the blob it is in and where. §4.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Announcement {
    /// The sender's ephemeral point, as in the calldata form.
    pub epk: CompressedPoint,
    /// The versioned hash of the blob that carries `ct`. Its first byte is
    /// [`VERSIONED_HASH_VERSION_KZG`].
    pub versioned_hash: VersionedHash,
    /// The field element `ct` starts at, at most [`MAX_INDEX`].
    pub index: u16,
    /// `metadata[0]`: the view tag of ERC-8441's payment secret, as in the calldata form.
    pub view_tag: [u8; VIEW_TAG_BYTES],
    /// ERC-5564 `stealthAddress`: the address of ERC-8441's payment secret, as in the
    /// calldata form.
    pub stealth_address: [u8; 20],
}

impl Announcement {
    /// The blob form of `opening`, whose `ct` the sender places at `index` ([`place`]) in the
    /// blob whose versioned hash is `versioned_hash`. §5.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `index` is above [`MAX_INDEX`] or the versioned hash's version
    /// is not [`VERSIONED_HASH_VERSION_KZG`].
    pub fn of(opening: &Opening, versioned_hash: VersionedHash, index: u16) -> Result<Self, Error> {
        if index > MAX_INDEX || versioned_hash[0] != VERSIONED_HASH_VERSION_KZG {
            return Err(Error::Malformed);
        }
        Ok(Self {
            epk: opening.epk,
            versioned_hash,
            index,
            view_tag: opening.view_tag,
            stealth_address: opening.stealth_address,
        })
    }

    /// `(stealthAddress, ephemeralPubKey, metadata)` for `announce(3, …)`: the 67-byte
    /// `epk ‖ versioned_hash ‖ u16be(index)`, then the view tag. ERC-5564's token metadata, if
    /// any, is the caller's to append. §4.
    #[must_use]
    pub fn to_bytes(&self) -> ([u8; 20], Vec<u8>, Vec<u8>) {
        (
            self.stealth_address,
            [
                self.epk.as_bytes().as_slice(),
                &self.versioned_hash,
                &self.index.to_be_bytes(),
            ]
            .concat(),
            self.view_tag.to_vec(),
        )
    }

    /// Parse a schemeId 3 announcement's fields as the blob form. [`None`] for every shape that
    /// is not one (§8): `metadata` empty, an `ephemeralPubKey` of other than 67 bytes, an `epk`
    /// that is not a valid compressed point, a versioned hash of another version, or an index
    /// above [`MAX_INDEX`]. Bytes after `metadata[0]` are ignored.
    #[must_use]
    pub fn from_bytes(
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        let view_tag: [u8; VIEW_TAG_BYTES] = metadata.get(..VIEW_TAG_BYTES)?.try_into().ok()?;
        if ephemeral_pub_key.len() != EPHEMERAL_PUB_KEY_BYTES {
            return None;
        }
        let epk = pqsa_ec::decode_point(&ephemeral_pub_key[..33]).ok()?;
        let versioned_hash: VersionedHash = ephemeral_pub_key[33..65].try_into().ok()?;
        let index = u16::from_be_bytes(ephemeral_pub_key[65..67].try_into().ok()?);
        if versioned_hash[0] != VERSIONED_HASH_VERSION_KZG || index > MAX_INDEX {
            return None;
        }
        Some(Self {
            epk,
            versioned_hash,
            index,
            view_tag,
            stealth_address: *stealth_address,
        })
    }

    /// [`Self::from_bytes`], after checking that the event's `schemeId` is 3. The blob form is
    /// schemeId 3's only: under any other `schemeId` a 67-byte `ephemeralPubKey` is not one.
    #[must_use]
    pub fn from_event(
        scheme_id: u64,
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if scheme_id != scheme3::SCHEME_ID {
            return None;
        }
        Self::from_bytes(stealth_address, ephemeral_pub_key, metadata)
    }

    /// The calldata form of this payment, with `ct` in place. Authenticating it is ERC-8441's
    /// match (ERC-KKKK §6); this only fills in the field. [`None`] if `ct` is not 1 568 bytes.
    #[must_use]
    pub fn with_ct(&self, ct: &[u8]) -> Option<Opening> {
        Opening::new(self.epk, ct.to_vec(), self.view_tag, self.stealth_address).ok()
    }

    /// The calldata form of this payment, with `ct` read from `blob` at [`Self::index`]. The
    /// caller supplies the blob whose versioned hash this announcement names. §6.
    #[must_use]
    pub fn opening_in(&self, blob: &[u8]) -> Option<Opening> {
        self.with_ct(&ct_at(blob, self.index)?)
    }
}

// ------------------------------------------------------------------------------------------
// The scanner, §6 and §7
// ------------------------------------------------------------------------------------------

/// What a scanner obtained for a blob-form announcement's versioned hash. §6.
#[derive(Debug, Clone, Copy)]
pub enum BlobLookup<'a> {
    /// The blob: served by a consensus client for the announcement's block, or obtained
    /// elsewhere and checked against the versioned hash.
    Read(&'a [u8]),
    /// The scanner has the announcement's block's blobs, and none has this versioned hash.
    /// The announcement breaks §5's rule, and is a skip.
    NotInBlock,
    /// The scanner cannot obtain the blob: pruned, or not served.
    Unavailable,
}

/// Scan a blob-form announcement published in `block` (§6). With its blob read, the payment is
/// matched as the calldata form's is ([`scheme3::admit`]), and resolves every held copy of it
/// (§7, item 1); with no blob of its versioned hash in its block, it is a skip; with its blob
/// unobtainable, it is held in `unresolved` and nothing is reported (§7).
///
/// Returns the payment once, as the channel's counter 0, with the block to scan the channel's
/// memos from: the earliest of `block` and the blocks of the copies it resolved.
pub fn admit(
    book: &mut ScannerChannels,
    unresolved: &mut UnresolvedOpenings,
    scanner: &Scanner,
    block: u64,
    announcement: &Announcement,
    lookup: BlobLookup<'_>,
) -> Option<(u64, Match)> {
    match lookup {
        BlobLookup::Read(blob) => {
            let opening = announcement.opening_in(blob)?;
            let m = scheme3::authenticate(scanner, &opening)?;
            let first = unresolved.resolve_copies(block, &opening);
            book.open(m.channel_key.as_deref()?, scanner.spending())
                .then_some((first, m))
        }
        BlobLookup::NotInBlock => None,
        BlobLookup::Unavailable => {
            unresolved.hold(block, announcement.clone());
            None
        }
    }
}

/// `epk ‖ ct` delivered for a held announcement, by anyone and by any mechanism (§7). Every
/// held announcement it authenticates against is resolved, and the channel opened in `book`.
///
/// Returns the payment once, with the first block it was announced in: the scanner rescans
/// the channel's memos from there (ERC-WWWW §6). [`None`] if the data authenticates against
/// nothing held, which changes nothing, or if `book` already holds the channel, which resolves
/// the announcement and reports nothing again.
pub fn admit_delivered(
    book: &mut ScannerChannels,
    unresolved: &mut UnresolvedOpenings,
    scanner: &Scanner,
    epk_ct: &[u8],
) -> Option<(u64, Match)> {
    let (held, m) = unresolved.deliver(epk_ct, |op| scheme3::authenticate(scanner, op))?;
    book.open(m.channel_key.as_deref()?, scanner.spending())
        .then_some((held.block, m))
}

/// Scan a calldata-form announcement published in `block`, for a scanner that takes the blob
/// option (§7, item 2). Its `epk ‖ ct` is tried against the held announcements first: a
/// payment held since an earlier block is resolved, and returned with that block. Otherwise the
/// announcement is matched as [`scheme3::admit`] does, and returned with `block`.
///
/// Returns the payment once, as the channel's counter 0, with the block to scan the channel's
/// memos from. [`None`] if it does not match, or if `book` already holds the channel.
pub fn admit_calldata(
    book: &mut ScannerChannels,
    unresolved: &mut UnresolvedOpenings,
    scanner: &Scanner,
    block: u64,
    opening: &Opening,
) -> Option<(u64, Match)> {
    let (_, epk_ct, _) = opening.to_bytes();
    if let Some((held, m)) = unresolved.deliver(&epk_ct, |op| scheme3::authenticate(scanner, op)) {
        return book
            .open(m.channel_key.as_deref()?, scanner.spending())
            .then_some((held.block.min(block), m));
    }
    scheme3::admit(book, scanner, opening).map(|m| (block, m))
}

/// A blob the caller has checked against `versioned_hash`, for example one fetched from an
/// archive (§7). It decides every held announcement that names it: each is resolved, matched
/// or not, and the matched ones open their channels in `book`.
///
/// Returns each payment once, with its block, as [`admit_delivered`] does.
pub fn admit_verified_blob(
    book: &mut ScannerChannels,
    unresolved: &mut UnresolvedOpenings,
    scanner: &Scanner,
    versioned_hash: &VersionedHash,
    blob: &[u8],
) -> Vec<(u64, Match)> {
    unresolved
        .decide(versioned_hash, blob, |op| {
            scheme3::authenticate(scanner, op)
        })
        .into_iter()
        .filter_map(|(held, m)| {
            book.open(m.channel_key.as_deref()?, scanner.spending())
                .then_some((held.block, m))
        })
        .collect()
}

/// A blob-form announcement the scanner could not read the blob of, and where it was
/// published. §7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unresolved {
    /// The block the announcement was published in. A late match rescans from here.
    pub block: u64,
    /// The announcement.
    pub announcement: Announcement,
}

/// The blob-form announcements a scanner holds unresolved. §7.
///
/// Each was scanned while its blob could not be obtained, so the scanner cannot tell whether
/// it is a payment to the recipient: nothing is reported for it, and no channel opened, until
/// data delivered for it authenticates. Holding one costs nothing secret: it is public data.
#[derive(Debug, Clone, Default)]
pub struct UnresolvedOpenings {
    held: Vec<Unresolved>,
}

impl UnresolvedOpenings {
    /// Hold `announcement`, published in `block`. `false` if the same announcement is already
    /// held: it is held once, from the earlier of the two blocks.
    pub fn hold(&mut self, block: u64, announcement: Announcement) -> bool {
        if let Some(h) = self
            .held
            .iter_mut()
            .find(|h| h.announcement == announcement)
        {
            h.block = h.block.min(block);
            return false;
        }
        self.held.push(Unresolved {
            block,
            announcement,
        });
        true
    }

    /// Try delivered `epk ‖ ct` against each held announcement with the same `epk`, in the
    /// order held. The first for which `authenticate` returns a match is removed and returned
    /// with it, together with every other held copy of the same payment, and its block is the
    /// earliest among them. Data that authenticates against none changes nothing: it may have
    /// been wrong, or meant for another announcement. §7.
    ///
    /// `authenticate` is ERC-8441's match without the book (ERC-KKKK §6),
    /// [`scheme3::authenticate`] for a scanner. Opening the channel is the caller's, as
    /// [`admit_delivered`] does.
    pub fn deliver(
        &mut self,
        epk_ct: &[u8],
        mut authenticate: impl FnMut(&Opening) -> Option<Match>,
    ) -> Option<(Unresolved, Match)> {
        if epk_ct.len() != scheme3::EPHEMERAL_PUB_KEY_BYTES {
            return None;
        }
        let (epk, ct) = epk_ct.split_at(33);
        let epk = pqsa_ec::decode_point(epk).ok()?;
        let (at, opening, m) = self.held.iter().enumerate().find_map(|(at, h)| {
            if h.announcement.epk != epk {
                return None;
            }
            let opening = h.announcement.with_ct(ct)?;
            let m = authenticate(&opening)?;
            Some((at, opening, m))
        })?;
        let mut found = self.held.remove(at);
        found.block = self.resolve_copies(found.block, &opening);
        Some((found, m))
    }

    /// Decide every held announcement that names `versioned_hash`, from `blob`, which the
    /// caller has checked against that hash. Each is removed, matched or not, and so is every
    /// other held copy of a matched payment; the matches are returned in block order, each with
    /// the earliest block among its copies. §7.
    pub fn decide(
        &mut self,
        versioned_hash: &VersionedHash,
        blob: &[u8],
        mut authenticate: impl FnMut(&Opening) -> Option<Match>,
    ) -> Vec<(Unresolved, Match)> {
        if blob.len() != BYTES_PER_BLOB {
            return Vec::new();
        }
        let (mut named, kept): (Vec<_>, Vec<_>) = core::mem::take(&mut self.held)
            .into_iter()
            .partition(|h| &h.announcement.versioned_hash == versioned_hash);
        self.held = kept;
        named.sort_by_key(|h| h.block);
        named
            .into_iter()
            .filter_map(|mut h| {
                let opening = h.announcement.opening_in(blob)?;
                let m = authenticate(&opening)?;
                h.block = self.resolve_copies(h.block, &opening);
                Some((h, m))
            })
            .collect()
    }

    /// Remove every held copy of the payment `opening` authenticated, and return the earliest
    /// of `block` and their blocks. A copy has the same `epk`, address and view tag, and names
    /// any blob: the address binds `epk` and `ct`, so it is the same payment (§7).
    fn resolve_copies(&mut self, block: u64, opening: &Opening) -> u64 {
        let mut first = block;
        self.held.retain(|h| {
            let a = &h.announcement;
            let copy = a.epk == opening.epk
                && a.stealth_address == opening.stealth_address
                && a.view_tag == opening.view_tag;
            if copy {
                first = first.min(h.block);
            }
            !copy
        });
        first
    }

    /// The held announcements, in the order held.
    pub fn iter(&self) -> impl Iterator<Item = &Unresolved> {
        self.held.iter()
    }

    /// How many announcements are held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.held.len()
    }

    /// Whether none is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.held.is_empty()
    }
}
