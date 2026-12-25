// SPDX-License-Identifier: Apache-2.0
//! Build a blob from the collector's ciphertext and verify Anvil's cell proofs.
use c_kzg::{Blob, Bytes48, CELLS_PER_EXT_BLOB, ethereum_kzg_settings};
use pqsa_channel::blob;
use serde::Deserialize;
use serde_json::json;
use std::{error::Error, io};

#[derive(Deserialize)]
struct CellProofs {
    commitment: String,
    cell_proofs: Vec<String>,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let (ciphertext, verify_cells) = match args.as_slice() {
        [ct] => (ct, false),
        [ct, flag] if flag == "--verify-cells" => (ct, true),
        _ => return Err("usage: blob-fixture <ciphertext-hex> [--verify-cells]".into()),
    };
    let ciphertext = hex::decode(ciphertext)?;
    let mut payload = ciphertext.clone();
    payload.resize(
        blob::FIELD_ELEMENTS_PER_CT * blob::PAYLOAD_BYTES_PER_FIELD_ELEMENT,
        0,
    );
    let mut bytes = vec![0; blob::BYTES_PER_BLOB];
    bytes[1..9].copy_from_slice(&(payload.len() as u64).to_be_bytes());
    blob::place(&mut bytes, 1, &ciphertext)?;
    assert_eq!(
        blob::ct_at(&bytes, 1).ok_or("fixture ciphertext cannot be decoded")?,
        ciphertext
    );
    let body = Blob::from_bytes(&bytes)?;
    let settings = ethereum_kzg_settings(0);
    let commitment = settings.blob_to_kzg_commitment(&body)?.to_bytes();
    if verify_cells {
        let supplied: CellProofs = serde_json::from_reader(io::stdin().lock())?;
        if Bytes48::from_hex(&supplied.commitment)? != commitment
            || supplied.cell_proofs.len() != CELLS_PER_EXT_BLOB
        {
            return Err("cell proof set does not match the fixture commitment".into());
        }
        let proofs: Vec<_> = supplied
            .cell_proofs
            .iter()
            .map(|p| Bytes48::from_hex(p))
            .collect::<Result<_, _>>()?;
        let cells = settings.compute_cells(&body)?;
        let indices: Vec<_> = (0..CELLS_PER_EXT_BLOB as u64).collect();
        if !settings.verify_cell_kzg_proof_batch(
            &[commitment; CELLS_PER_EXT_BLOB],
            &indices,
            cells.as_ref(),
            &proofs,
        )? {
            return Err("invalid cell proofs".into());
        }
        println!("{}", json!({"verified_cell_proofs": proofs.len()}));
        return Ok(());
    }
    let proof = settings
        .compute_blob_kzg_proof(&body, &commitment)?
        .to_bytes();
    assert!(settings.verify_blob_kzg_proof(&body, &commitment, &proof)?);
    let versioned_hash = blob::versioned_hash(commitment.as_ref());
    println!(
        "{}",
        json!({
            "payload": hex::encode(payload), "commitment": format!("0x{}", hex::encode(commitment.as_ref())),
            "proof": format!("0x{}", hex::encode(proof.as_ref())), "versioned_hash": format!("0x{}", hex::encode(versioned_hash)),
        })
    );
    Ok(())
}
