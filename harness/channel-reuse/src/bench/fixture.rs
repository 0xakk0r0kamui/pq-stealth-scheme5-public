//! Only public wire data reaches the scanner; expected routing stays in the fixture.
use super::Config;
use crate::{
    Address,
    crypto::Recipient,
    scanner::{Kind, Wire},
};
use pqsa_channel::sap::SenderChannel;
use pqsa_core::Bytes32;

pub(super) struct Event {
    pub wire: Wire,
    pub expected: Option<(Address, Bytes32, u128)>,
}

pub(super) fn stream(cfg: &Config, recipient: &Recipient) -> (Vec<Event>, usize, usize) {
    let mut relevant: Vec<_> = (0..cfg.messages).map(|_| None).collect();
    let active = cfg.relationships.min(cfg.messages);
    let (mut before, mut after) = (0, 0);
    for r in 0..active {
        let indices = (r..cfg.messages).step_by(cfg.relationships);
        if cfg.kind == Kind::Fresh {
            for i in indices {
                let (opening, _) = recipient.opening(cfg.trial, i as u64, false);
                relevant[i] = Some(Event {
                    expected: Some((opening.stealth_address, [0; 32], 0)),
                    wire: Wire::Opening(opening),
                });
            }
        } else {
            let mut sender = SenderChannel::new(cfg.root(r), recipient.meta.spending);
            before = sender.to_bytes().len();
            for i in indices {
                let counter = sender.next_counter();
                let memo = sender
                    .pay(counter - 1, None)
                    .unwrap()
                    .expect("previous payment finalized");
                relevant[i] = Some(Event {
                    wire: Wire::Memo(memo),
                    expected: Some((memo.stealth_address, *sender.id(), counter)),
                });
            }
            after += sender.to_bytes().len();
        }
    }
    after += (cfg.relationships - active) * before;
    let foreign_seed = cfg.trial ^ 0x464f5245;
    let foreign = Recipient::new(foreign_seed);
    let mut events = Vec::with_capacity(cfg.messages * (1 + cfg.unrelated));
    let mut n = 0_u64;
    for payment in relevant {
        events.push(payment.unwrap());
        for _ in 0..cfg.unrelated {
            let wire = if n.is_multiple_of(2) {
                Wire::Opening(foreign.opening(foreign_seed, n, false).0)
            } else {
                let mut sender =
                    SenderChannel::new(cfg.root(usize::MAX - n as usize), foreign.meta.spending);
                Wire::Memo(sender.pay(0, None).unwrap().unwrap())
            };
            events.push(Event {
                wire,
                expected: None,
            });
            n += 1;
        }
    }
    (events, before * cfg.relationships, after)
}
