//! ERC-8441 options: a channel from every schemeId 3 payment, and the recipient's opt-in.
//!
//! Specified by `spec/ERC-KKKK-erc8441-channels.md`, Sections 2 to 6. A bare section number in
//! this module is that document's; [`crate::blob`] has the blob form, ERC-BBBB.
//!
//! An ERC-8441 sender encapsulates to the recipient's ML-KEM-1024 key and combines the KEM and
//! ECDH secrets into its payment secret under `"pq-stealth/hybrid-payment/v1"`. The channel
//! option derives a channel key from the same six inputs under `"pq-stealth/pairwise/v1"`
//! (§4), and hands it to schemeId 5 ([`crate::sap`]) through [`SenderChannel::new`] and
//! [`ScannerChannels::open`]. The schemeId 3 announcement is unchanged, and nothing on chain
//! marks it as an opening. A recipient opts in with its schemeId 5 entry ([`Options`], §2).
//!
//! The module implements the parts of ERC-8441 an opening needs (its keys, its combiner, its
//! payment and its match) from ERC-KKKK, which restates them. It is not an ERC-8441
//! implementation; the schemeId 3 tree has one.
//!
//! ```text
//! sender  : (ct, ss_pq) <- Encaps(ek); ss_ec <- ECDH(esk, viewing_pk_ec).x
//!           ss_3        <- hybrid_combine("pq-stealth/hybrid-payment/v1", ...)  ERC-8441's
//!           k_pairwise  <- hybrid_combine("pq-stealth/pairwise/v1", ...)        the channel option
//!           announce(3, address(ss_3), epk || ct, view_tag(ss_3)); memos from counter 1
//! scanner : ss_3 as ERC-8441; view tag, then address; on a match, open the channel of k_pairwise
//! ```

use pqsa_core::{Bytes32, Error, VIEW_TAG_BYTES, reject_if_spending_key_is_delegated};
use pqsa_ec::CompressedPoint;
use pqsa_kem::{Kem, MlKem1024};
use sha3::{Digest, Sha3_256};
use zeroize::Zeroizing;

use crate::pairwise::channel_id;
use crate::sap::{Master, Match, ScannerChannels, SenderChannel, stealth_address_of, view_tag_of};

/// ERC-8441's `schemeId`.
pub const SCHEME_ID: u64 = 3;

/// Keygen seed length: `spending_seed(32) ‖ viewing_ec_seed(32) ‖ kem_seed(64)`. §3.
pub const KEYGEN_SEED_BYTES: usize = 128;

/// Seed length for the deterministic [`open`]: `esk(32) ‖ m(32)`. Not from either ERC, which
/// require CSPRNG randomness (§5); [`open_random`] is the sender for real payments.
pub const OPENING_SEED_BYTES: usize = 64;

/// Meta-address length: `spending_pk(33) ‖ viewing_pk_ec(33) ‖ ek(1568)`. §3.
pub const META_ADDRESS_BYTES: usize = 66 + MlKem1024::EK_BYTES;

/// An opening's `ephemeralPubKey`: `epk` (33) then `ct` (1 568). ERC-8441's wire format.
pub const EPHEMERAL_PUB_KEY_BYTES: usize = 33 + MlKem1024::CT_BYTES;

/// ERC-8441's payment-secret domain separator. §4.
pub const DS_PAYMENT: &[u8] = b"pq-stealth/hybrid-payment/v1";

/// The channel option's channel-key domain separator. §4. Differs from [`DS_PAYMENT`], so the
/// schemeId 3 payment secret and the channel key are never derivable from one another.
pub const DS_CHANNEL: &[u8] = b"pq-stealth/pairwise/v1";

/// Draws before [`open_random`] gives up. A draw is unusable when `esk` or the payment's
/// offset is out of range, each with probability about 2⁻¹²⁸, so running out means the RNG is
/// broken.
const RANDOM_DRAWS: usize = 64;

// ------------------------------------------------------------------------------------------
// The options entry, §2
// ------------------------------------------------------------------------------------------

/// The options-entry bit for the channel option: the recipient opens a channel from every
/// schemeId 3 payment it matches, and scans schemeId 5 memos on it. §2.
pub const OPTION_CHANNEL: u8 = 0x01;
/// The options-entry bit for the blob option, which ERC-BBBB defines: the recipient reads
/// schemeId 3 payments in the blob form ([`crate::blob`]). §2.
pub const OPTION_BLOB: u8 = 0x02;

/// What a recipient opts into with its options entry, `registerKeys(5, entry)`. §2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Options {
    /// [`OPTION_CHANNEL`]: memos may be sent on the channels this recipient's schemeId 3
    /// payments open.
    pub channel: bool,
    /// [`OPTION_BLOB`]: this recipient may be paid in the blob form.
    pub blob: bool,
}

impl Options {
    /// Read a recipient's schemeId 5 entry. One byte gives its two bits, and other bits are
    /// ignored; an entry of any other length, empty included, opts into nothing. §2.
    #[must_use]
    pub fn read(entry: &[u8]) -> Self {
        match entry {
            [byte] => Self {
                channel: byte & OPTION_CHANNEL != 0,
                blob: byte & OPTION_BLOB != 0,
            },
            _ => Self::default(),
        }
    }

    /// The one-byte entry to register with ERC-6538 `registerKeys(5, entry)`. §2.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if no option is set: a recipient that takes neither registers
    /// nothing, or clears its entry.
    pub fn entry(self) -> Result<Vec<u8>, Error> {
        let byte =
            if self.channel { OPTION_CHANNEL } else { 0 } | if self.blob { OPTION_BLOB } else { 0 };
        if byte == 0 {
            return Err(Error::Malformed);
        }
        Ok(vec![byte])
    }
}

// ------------------------------------------------------------------------------------------
// Keys, §3: ERC-8441's
// ------------------------------------------------------------------------------------------

/// ERC-8441's registry blob: spending point, viewing point, ML-KEM `ek`. §3 order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetaAddress {
    /// Spending public key every payment address is derived from, the opening's and the
    /// memos'.
    pub spending: CompressedPoint,
    /// ECDH viewing point an opening's `ss_ec` is computed against.
    pub viewing_ec: CompressedPoint,
    /// ML-KEM-1024 encapsulation key, 1 568 bytes.
    ek: Vec<u8>,
}

impl MetaAddress {
    /// Construct a meta-address, checking the encapsulation-key length. FIPS 203's key check
    /// runs at encapsulation.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `ek` is not [`MlKem1024::EK_BYTES`] bytes.
    pub fn new(
        spending: CompressedPoint,
        viewing_ec: CompressedPoint,
        ek: Vec<u8>,
    ) -> Result<Self, Error> {
        if ek.len() != MlKem1024::EK_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            spending,
            viewing_ec,
            ek,
        })
    }

    /// ML-KEM-1024 encapsulation-key bytes.
    #[must_use]
    pub fn ek(&self) -> &[u8] {
        &self.ek
    }

    /// The registry encoding, ERC-6538 `registerKeys(3, meta)`. §3.
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        [
            self.spending.as_bytes().as_slice(),
            self.viewing_ec.as_bytes(),
            &self.ek,
        ]
        .concat()
    }

    /// Decode and validate a registry entry: exactly [`META_ADDRESS_BYTES`], both points
    /// compressed `0x02`/`0x03` and on the curve. §3.
    #[must_use]
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != META_ADDRESS_BYTES {
            return None;
        }
        Self::new(
            pqsa_ec::decode_point(&bytes[..33]).ok()?,
            pqsa_ec::decode_point(&bytes[33..66]).ok()?,
            bytes[66..].to_vec(),
        )
        .ok()
    }
}

/// Delegatable scan material, `viewing_ec ‖ d ‖ z`. §3. A scanner holding it opens every
/// channel and sees every payment, schemeId 3 and memos alike (Security Considerations).
#[derive(Clone)]
pub struct Tracking {
    /// Viewing scalar.
    pub viewing_ec_seed: Zeroizing<Bytes32>,
    /// ML-KEM `(d, z)` seed, 64 bytes. Not the 3 168-byte expanded key.
    pub kem_seed: Zeroizing<Vec<u8>>,
}

impl Tracking {
    /// The 96-byte tracking key, `viewing_ec ‖ d ‖ z`.
    #[must_use]
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new([self.viewing_ec_seed.as_slice(), &self.kem_seed].concat())
    }

    /// Split a 96-byte tracking key. Validity of `viewing_ec` is checked by [`bind`].
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `bytes` is not 96 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, Error> {
        if bytes.len() != 32 + MlKem1024::KEYGEN_SEED_BYTES {
            return Err(Error::Malformed);
        }
        let viewing: Bytes32 = bytes[..32].try_into().map_err(|_| Error::Malformed)?;
        Ok(Self {
            viewing_ec_seed: Zeroizing::new(viewing),
            kem_seed: Zeroizing::new(bytes[32..].to_vec()),
        })
    }
}

/// Derive `(meta, master, tracking)` from a 128-byte seed. Deterministic. ERC-8441's key
/// generation, §3.
///
/// # Errors
///
/// [`Error::Malformed`] on a wrong length; [`Error::NoValidScalar`] if `spending_seed` or
/// `viewing_ec_seed` is not a valid scalar; [`Error::SpendingKeyDelegated`] if
/// `spending_seed` equals `viewing_ec_seed`, `d` or `z`.
pub fn keygen(seed: &[u8]) -> Result<(MetaAddress, Master, Tracking), Error> {
    if seed.len() != KEYGEN_SEED_BYTES {
        return Err(Error::Malformed);
    }
    let spending_seed: &Bytes32 = seed[..32].try_into().map_err(|_| Error::Malformed)?;
    let viewing_ec_seed: &Bytes32 = seed[32..64].try_into().map_err(|_| Error::Malformed)?;
    reject_if_spending_key_is_delegated(spending_seed, &seed[32..])?;
    let spending = pqsa_ec::public_point(spending_seed)?;
    let viewing_ec = pqsa_ec::public_point(viewing_ec_seed)?;
    let (ek, kem_seed) = MlKem1024::keygen(&seed[64..])?;
    Ok((
        MetaAddress::new(spending, viewing_ec, ek)?,
        Master {
            spending_seed: Zeroizing::new(*spending_seed),
        },
        Tracking {
            viewing_ec_seed: Zeroizing::new(*viewing_ec_seed),
            kem_seed,
        },
    ))
}

/// A tracking key checked against a meta-address, plus what scanning reuses.
///
/// Only [`bind`] builds one: comparing the recomputed `viewing_ec·G` and `ek` with the
/// registered values before scanning (§6) is not skippable here. A corrupted `(d, z)`
/// otherwise expands into a valid key pair for a different key and every scan finds nothing,
/// with no error anywhere.
#[derive(Clone)]
pub struct Scanner {
    kem_seed: Zeroizing<Vec<u8>>,
    viewing_ec_seed: Zeroizing<Bytes32>,
    ek: Vec<u8>,
    viewing_pk_ec: CompressedPoint,
    spending: CompressedPoint,
}

/// Recompute `ek` from `(d, z)` and require it equal `registered`. §6.
///
/// # Errors
///
/// [`Error::Malformed`] if `kem_seed` has the wrong length;
/// [`Error::TrackingKeyMismatch`] if the recomputed key differs from `registered`.
pub fn verified_ek(kem_seed: &[u8], registered: &[u8]) -> Result<Vec<u8>, Error> {
    let (ek, _) = MlKem1024::keygen(kem_seed)?;
    if ek.as_slice() != registered {
        return Err(Error::TrackingKeyMismatch);
    }
    Ok(ek)
}

impl Scanner {
    /// The recipient's spending point, from the meta-address: the payee of the channels this
    /// scanner opens.
    #[must_use]
    pub fn spending(&self) -> CompressedPoint {
        self.spending
    }
}

/// Check `tracking` against `meta` and cache what scanning reuses. §6.
///
/// # Errors
///
/// [`Error::TrackingKeyMismatch`] if `viewing_ec·G` or the recomputed `ek` differs from the
/// registered value; [`Error::NoValidScalar`] if `viewing_ec` is not a valid scalar.
pub fn bind(tracking: &Tracking, meta: &MetaAddress) -> Result<Scanner, Error> {
    let viewing_pk_ec = pqsa_ec::public_point(&tracking.viewing_ec_seed)?;
    if viewing_pk_ec != meta.viewing_ec {
        return Err(Error::TrackingKeyMismatch);
    }
    Ok(Scanner {
        ek: verified_ek(&tracking.kem_seed, &meta.ek)?,
        kem_seed: tracking.kem_seed.clone(),
        viewing_ec_seed: tracking.viewing_ec_seed.clone(),
        viewing_pk_ec,
        spending: meta.spending,
    })
}

// ------------------------------------------------------------------------------------------
// The combiner, §4
// ------------------------------------------------------------------------------------------

/// `hybrid_combine(DS, ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)` =
/// `SHA3-256(DS ‖ ss_ec ‖ ss_pq ‖ epk ‖ ct ‖ viewing_pk_ec ‖ ek)`. ERC-8441's combiner, §4.
///
/// # Errors
///
/// [`Error::Malformed`] if `ct` or `ek` has the wrong length.
pub fn hybrid_combine(
    domain_separator: &[u8],
    ss_ec: &Bytes32,
    ss_pq: &Bytes32,
    epk: &CompressedPoint,
    ct: &[u8],
    viewing_pk_ec: &CompressedPoint,
    ek: &[u8],
) -> Result<Zeroizing<Bytes32>, Error> {
    if ct.len() != MlKem1024::CT_BYTES || ek.len() != MlKem1024::EK_BYTES {
        return Err(Error::Malformed);
    }
    let mut h = Sha3_256::new();
    h.update(domain_separator);
    h.update(ss_ec);
    h.update(ss_pq);
    h.update(epk.as_bytes());
    h.update(ct);
    h.update(viewing_pk_ec.as_bytes());
    h.update(ek);
    let digest = Zeroizing::new(h.finalize());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest);
    Ok(out)
}

/// ERC-8441's payment secret, `hybrid_combine("pq-stealth/hybrid-payment/v1", …)`. §4.
///
/// # Errors
///
/// [`Error::Malformed`] if `ct` or `ek` has the wrong length.
pub fn payment_secret(
    ss_ec: &Bytes32,
    ss_pq: &Bytes32,
    epk: &CompressedPoint,
    ct: &[u8],
    viewing_pk_ec: &CompressedPoint,
    ek: &[u8],
) -> Result<Zeroizing<Bytes32>, Error> {
    hybrid_combine(DS_PAYMENT, ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
}

/// The channel key, `hybrid_combine("pq-stealth/pairwise/v1", …)`. §4.
///
/// # Errors
///
/// [`Error::Malformed`] if `ct` or `ek` has the wrong length.
pub fn channel_key(
    ss_ec: &Bytes32,
    ss_pq: &Bytes32,
    epk: &CompressedPoint,
    ct: &[u8],
    viewing_pk_ec: &CompressedPoint,
    ek: &[u8],
) -> Result<Zeroizing<Bytes32>, Error> {
    hybrid_combine(DS_CHANNEL, ss_ec, ss_pq, epk, ct, viewing_pk_ec, ek)
}

// ------------------------------------------------------------------------------------------
// The opening, §5 and §6
// ------------------------------------------------------------------------------------------

/// A schemeId 3 payment, which under the channel option also opens a channel. ERC-8441's
/// announcement, unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// The sender's ephemeral point.
    pub epk: CompressedPoint,
    /// ML-KEM ciphertext, 1 568 bytes.
    ct: Vec<u8>,
    /// `metadata[0]`: the view tag of ERC-8441's payment secret.
    pub view_tag: [u8; VIEW_TAG_BYTES],
    /// ERC-5564 `stealthAddress`: the address of ERC-8441's payment secret.
    pub stealth_address: [u8; 20],
}

impl Opening {
    /// Construct an opening, checking the ciphertext length.
    ///
    /// # Errors
    ///
    /// [`Error::Malformed`] if `ct` is not [`MlKem1024::CT_BYTES`] bytes.
    pub fn new(
        epk: CompressedPoint,
        ct: Vec<u8>,
        view_tag: [u8; VIEW_TAG_BYTES],
        stealth_address: [u8; 20],
    ) -> Result<Self, Error> {
        if ct.len() != MlKem1024::CT_BYTES {
            return Err(Error::Malformed);
        }
        Ok(Self {
            epk,
            ct,
            view_tag,
            stealth_address,
        })
    }

    /// ML-KEM-1024 ciphertext bytes.
    #[must_use]
    pub fn ct(&self) -> &[u8] {
        &self.ct
    }

    /// `(stealthAddress, ephemeralPubKey, metadata)` for `announce(3, …)`: `epk ‖ ct`, then
    /// the view tag. ERC-5564's token metadata, if any, is the caller's to append.
    #[must_use]
    pub fn to_bytes(&self) -> ([u8; 20], Vec<u8>, Vec<u8>) {
        (
            self.stealth_address,
            [self.epk.as_bytes().as_slice(), &self.ct].concat(),
            self.view_tag.to_vec(),
        )
    }

    /// Parse a schemeId 3 announcement's fields. [`None`] for every shape that is a skip:
    /// `metadata` empty, an `ephemeralPubKey` of other than 1 601 bytes, or an `epk` that is
    /// not a valid compressed point. Bytes after `metadata[0]` are ignored.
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
        let (epk, ct) = ephemeral_pub_key.split_at(33);
        Self::new(
            pqsa_ec::decode_point(epk).ok()?,
            ct.to_vec(),
            view_tag,
            *stealth_address,
        )
        .ok()
    }

    /// [`Self::from_bytes`], after checking that the event's `schemeId` is 3.
    #[must_use]
    pub fn from_event(
        scheme_id: u64,
        stealth_address: &[u8; 20],
        ephemeral_pub_key: &[u8],
        metadata: &[u8],
    ) -> Option<Self> {
        if scheme_id != SCHEME_ID {
            return None;
        }
        Self::from_bytes(stealth_address, ephemeral_pub_key, metadata)
    }
}

/// Pay `meta` under schemeId 3 with randomness from the operating system's CSPRNG, and open
/// a channel with the same encapsulation. §5.
///
/// This is the sender for real payments. `esk` and ML-KEM's `m` are drawn again if `esk` or
/// the payment's offset is out of range, as ERC-8441 requires.
///
/// # Errors
///
/// [`Error::Kem`] if `ek` fails FIPS 203's encapsulation key check; [`Error::Rng`] if the RNG
/// fails.
pub fn open_random(meta: &MetaAddress) -> Result<(Opening, SenderChannel), Error> {
    let mut esk = Zeroizing::new([0u8; 32]);
    for _ in 0..RANDOM_DRAWS {
        pqsa_core::os_random(esk.as_mut())?;
        let epk = match pqsa_ec::public_point(&esk) {
            Ok(epk) => epk,
            Err(Error::NoValidScalar) => continue,
            Err(other) => return Err(other),
        };
        match finish_open(meta, &esk, epk, MlKem1024::encapsulate_random) {
            Err(Error::SeedRejected) => continue,
            other => return other,
        }
    }
    Err(Error::Rng)
}

/// [`open_random`] with the randomness fixed by `seed` = `esk(32) ‖ m(32)`. Deterministic.
///
/// For test vectors, reproducible fixtures and rebuilding an opening a sender made (Rationale:
/// re-delivering an opening). Real payments use [`open_random`]: both ERCs require CSPRNG
/// randomness, and the same seed twice repeats the payment and the channel.
///
/// # Errors
///
/// [`Error::Malformed`] on a wrong seed length; [`Error::SeedRejected`] if `esk` or the
/// payment's offset is out of range (draw again); [`Error::Kem`] if `ek` fails FIPS 203's
/// encapsulation key check.
pub fn open(meta: &MetaAddress, seed: &[u8]) -> Result<(Opening, SenderChannel), Error> {
    if seed.len() != OPENING_SEED_BYTES {
        return Err(Error::Malformed);
    }
    let esk: &Bytes32 = seed[..32].try_into().map_err(|_| Error::Malformed)?;
    let epk = pqsa_ec::public_point(esk).map_err(|e| match e {
        Error::NoValidScalar => Error::SeedRejected,
        other => other,
    })?;
    finish_open(meta, esk, epk, |ek| MlKem1024::encapsulate(ek, &seed[32..]))
}

/// §5 once `esk` is chosen: ECDH, encapsulation, ERC-8441's payment, then the channel key.
fn finish_open(
    meta: &MetaAddress,
    esk: &Bytes32,
    epk: CompressedPoint,
    encapsulate: impl FnOnce(&[u8]) -> Result<(Vec<u8>, Zeroizing<Bytes32>), Error>,
) -> Result<(Opening, SenderChannel), Error> {
    let ss_ec = pqsa_ec::ecdh(esk, &meta.viewing_ec)?;
    let (ct, ss_pq) = encapsulate(&meta.ek)?;
    let ss_3 = payment_secret(&ss_ec, &ss_pq, &epk, &ct, &meta.viewing_ec, &meta.ek)?;
    // An out-of-range offset rejects this randomness, not the meta-address, as in ERC-8441.
    let stealth_address = stealth_address_of(&meta.spending, &ss_3).map_err(|e| match e {
        Error::NoValidScalar => Error::SeedRejected,
        other => other,
    })?;
    let k_pairwise = channel_key(&ss_ec, &ss_pq, &epk, &ct, &meta.viewing_ec, &meta.ek)?;
    Ok((
        Opening::new(epk, ct, view_tag_of(&ss_3), stealth_address)?,
        SenderChannel::new(k_pairwise, meta.spending),
    ))
}

/// Scan a schemeId 3 announcement: match ERC-8441's payment (the view tag, then the address
/// decides) and, on a match, open its channel in `book`. §6.
///
/// Returns the schemeId 3 payment as the channel's counter 0, once: an opening whose channel
/// `book` already holds returns [`None`] and changes nothing. A replay re-delivers an opening
/// to a scanner that missed it, and opens the channel there.
pub fn admit(book: &mut ScannerChannels, scanner: &Scanner, opening: &Opening) -> Option<Match> {
    let m = authenticate(scanner, opening)?;
    book.open(m.channel_key.as_deref()?, scanner.spending)
        .then_some(m)
}

/// §6 without the book: match ERC-8441's payment and, on a match, derive its channel key.
/// Opens nothing and reports nothing; [`admit`] is this, then [`ScannerChannels::open`].
///
/// For deciding whether data delivered for an opening authenticates (ERC-BBBB §7), as
/// [`crate::blob::UnresolvedOpenings`] does, apart from whether its channel is already open.
pub fn authenticate(scanner: &Scanner, opening: &Opening) -> Option<Match> {
    let ss_ec = pqsa_ec::ecdh(&scanner.viewing_ec_seed, &opening.epk).ok()?;
    let ss_pq = MlKem1024::decapsulate(&scanner.kem_seed, &opening.ct).ok()?;
    match_secrets(
        &ss_ec,
        &ss_pq,
        opening,
        &scanner.viewing_pk_ec,
        &scanner.ek,
        &scanner.spending,
    )
}

/// §6 from the two shared secrets on: ERC-8441's payment secret, its view tag, its address,
/// and only then the channel key. Split out so the vectors whose KEM key exists only in
/// expanded form can start from a given `ss_pq`.
pub(crate) fn match_secrets(
    ss_ec: &Bytes32,
    ss_pq: &Bytes32,
    opening: &Opening,
    viewing_pk_ec: &CompressedPoint,
    ek: &[u8],
    spending: &CompressedPoint,
) -> Option<Match> {
    let ss_3 = payment_secret(ss_ec, ss_pq, &opening.epk, &opening.ct, viewing_pk_ec, ek).ok()?;
    if view_tag_of(&ss_3) != opening.view_tag {
        return None;
    }
    let stealth_address = stealth_address_of(spending, &ss_3).ok()?;
    if stealth_address != opening.stealth_address {
        return None;
    }
    let channel_key =
        channel_key(ss_ec, ss_pq, &opening.epk, &opening.ct, viewing_pk_ec, ek).ok()?;
    Some(Match {
        stealth_address,
        shared_secret: ss_3,
        counter: 0,
        channel_id: channel_id(&channel_key),
        channel_key: Some(channel_key),
    })
}

redacted_debug!(Tracking, secrets: [viewing_ec_seed, kem_seed], shown: []);
redacted_debug!(Scanner, secrets: [kem_seed, viewing_ec_seed], shown: [ek, viewing_pk_ec, spending]);
