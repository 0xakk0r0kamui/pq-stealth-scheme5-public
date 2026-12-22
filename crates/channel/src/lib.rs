//! schemeId 5: stealth payments on a pairwise channel. A sender pays a recipient with one-byte
//! memos from a 32-byte channel key the two already share, however they came to share it.
//! ERC-8441's schemeId 3 gets two options: every payment can also open a channel, and its
//! ciphertext can be carried in an EIP-4844 blob.
//!
//! Specification: two documents.
//!
//! | module | specified by | what it holds |
//! |---|---|---|
//! | [`pairwise`] | ERC-WWWW, `spec/ERC-WWWW-schemeid5.md`, §3 to §6 | the hash chain, the channel id, the sender's counter, the scanner's window, role tags |
//! | [`sap`] | ERC-WWWW, `spec/ERC-WWWW-schemeid5.md` | the offset and view tag (§1), payment secrets (§3), memos, the sender's and scanner's channels, handover (§6), the spend key |
//! | [`scheme3`] | ERC-KKKK, `spec/ERC-KKKK-erc8441-channels.md`, §2 to §6 | the options entry, ERC-8441's keys, combiner, payment and match, and the channel key |
//! | [`blob`] | ERC-BBBB, `spec/ERC-BBBB-erc8441-blobs.md`, §2 to §7 | the ciphertext's layout in a blob, the blob form of a schemeId 3 announcement, and held announcements and their recovery |
//!
//! A bare section number in a module is its own document's.
//!
//! Whatever establishes a channel hands it a key and the recipient's spending point:
//! [`sap::SenderChannel::new`] on the sender's side, [`sap::ScannerChannels::open`] on the
//! recipient's. [`scheme3`] establishes one from every schemeId 3 payment, whose announcement is
//! unchanged, for a recipient whose schemeId 5 entry opts in ([`scheme3::Options`]). [`blob`]
//! carries the same payment with its ciphertext in an EIP-4844 blob, and recovers it once the
//! blob is pruned.
//!
//! | | opening | later payments | account |
//! |---|---|---|---|
//! | a schemeId 3 payment | 1 602 B, unchanged | 1 B memo, the view tag | plain EOA |
//! | the same, in the blob form | 68 B, with `ct` in a blob | 1 B memo, the view tag | plain EOA |
//! | any other way to share a key | off chain | 1 B memo, the view tag | plain EOA |
//!
//! # Role separation
//!
//! ERC-WWWW §6 requires that a scanner's channel state cannot hold a channel opened as a sender:
//! the channel key is symmetric, so a sender's own memos match its own derivation, and a shared
//! list reports the counterparty's funds as the user's own. [`sap::SenderChannel`] and
//! [`sap::ScannerChannel`] are different types with no conversion between them, and the
//! persistence path is role-tagged: each `to_bytes` writes its role first
//! ([`pairwise::ROLE_SENDER`], [`pairwise::ROLE_SCANNER`]) and each `from_bytes` refuses the
//! other role. The tag catches a wrong file being restored; it cannot stop a holder of the
//! secrets from relabelling them on purpose.
//!
//! # Example
//!
//! ```
//! use pqsa_channel::{sap, scheme3};
//! use zeroize::Zeroizing;
//!
//! # fn main() -> Result<(), pqsa_core::Error> {
//! // Public example seed.
//! let seed = Zeroizing::new((0u8..128).map(|i| i.wrapping_mul(7).wrapping_add(3)).collect::<Vec<_>>());
//! let (meta, master, tracking) = scheme3::keygen(&seed)?;
//! let entry = scheme3::Options { channel: true, blob: false }.entry()?;
//!
//! // Sender: the recipient opted into channels, so its schemeId 3 payment opens one.
//! assert!(scheme3::Options::read(&entry).channel);
//! let (opening, mut channel) = scheme3::open_random(&meta)?;
//! // Once the opening is in a finalized block, counter 0 is the highest one included.
//! let memo = channel.pay(0, None)?.expect("counter 1 is inside the window");
//!
//! // Recipient: bind the tracking key once, then scan.
//! let scanner = scheme3::bind(&tracking, &meta)?;
//! let mut book = sap::ScannerChannels::default();
//! let base = scheme3::admit(&mut book, &scanner, &opening).expect("ours");
//! let later = book.match_memo(&memo).expect("ours");
//! assert_eq!((base.counter, later.counter), (0, 1));
//!
//! let key = sap::spend_key(&master, &later)?;
//! assert_eq!(sap::spend_key_bytes(&key).len(), 32);
//!
//! // A key shared any other way opens a channel just the same.
//! let shared = Zeroizing::new([0x42; 32]);
//! let mut direct = sap::SenderChannel::new(shared.clone(), scanner.spending());
//! book.open(&shared, scanner.spending());
//! let memo = direct.pay(0, None)?.expect("counter 1 is inside the window");
//! assert_eq!(book.match_memo(&memo).expect("ours").counter, 1);
//! # Ok(())
//! # }
//! ```

/// `Debug` that prints secrets as `[REDACTED]`. Wire types keep derived `Debug`.
macro_rules! redacted_debug {
    ($ty:ident, secrets: [$($sf:ident),*], shown: [$($pf:ident),*]) => {
        impl core::fmt::Debug for $ty {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                let mut d = f.debug_struct(stringify!($ty));
                $( d.field(stringify!($pf), &self.$pf); )*
                $( d.field(stringify!($sf), &"[REDACTED]"); let _ = &self.$sf; )*
                d.finish()
            }
        }
    };
}

pub mod blob;
pub mod pairwise;
pub mod sap;
pub mod scheme3;

#[cfg(test)]
mod spec_vectors;

#[cfg(test)]
mod tests;
