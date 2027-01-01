//! Construct a candidate from the authenticated task and a completed native pair.
//! Neither signing nor submission authorizes selection or disclosure.
use kryvola_protocol::{Error, Trust, parse_manifest, sign_receipt};
use ring::signature::Ed25519KeyPair;
use serde_json::{Value, json};

pub struct Candidate {
    pub manifest: Vec<u8>,
    pub wire: Vec<u8>,
}

fn digest(domain: &[u8], bytes: &[u8]) -> String {
    blake3::Hasher::new()
        .update(domain)
        .update(bytes)
        .finalize()
        .to_hex()
        .to_string()
}

fn manifest_id(bytes: &[u8]) -> String {
    digest(b"kryvola/manifest/v2\0", bytes)
}

const ELEMENT_MAX: usize = 1 << 20;

// Check the child output without deserializing native objects in the parent.
pub fn check_pair(mut bytes: &[u8]) -> Result<(), Error> {
    for _ in 0..2 {
        let (len, rest) = bytes.split_first_chunk::<8>().ok_or(Error::Format)?;
        let n = u64::from_le_bytes(*len);
        if !(1..=ELEMENT_MAX as u64).contains(&n) {
            return Err(Error::Format);
        }
        bytes = rest.get(n as usize..).ok_or(Error::Format)?;
    }
    if !bytes.is_empty() {
        return Err(Error::Format);
    }
    Ok(())
}

/// Input is the daemon-authorized ciphertext manifest. The caller must verify
/// native compatibility and supply the execution claim without output IDs.
pub fn candidate(
    input: &[u8],
    pair: &[u8],
    mut claim: Value,
    upload: &str,
    key: &Ed25519KeyPair,
    trust: &Trust<'_>,
) -> Result<Candidate, Error> {
    check_pair(pair)?;
    let mut output = parse_manifest(input)?;
    if output["artifact_kind"] != "CIPHERTEXT"
        || output["shape"] != json!(["2"])
        || output["tenant_scope"] != claim["tenant_scope"]
        || output["key_context_digest"] != claim["key_context_digest"]
        || claim["input_manifest_digests"] != json!([manifest_id(input)])
        || claim.get("output_manifest_digests").is_some()
        || claim["assurance"] != "CONFIDENTIALITY_ONLY"
        || claim["evidence_status"] != "NOT_REQUESTED"
        || claim["evidence_journal_digests"] != json!([])
    {
        return Err(Error::Scope);
    }
    let size = pair.len() as u64;
    let chunk = blake3::Hasher::new()
        .update(b"kryvola/chunk/v1\0")
        .update(&0u64.to_le_bytes())
        .update(&size.to_le_bytes())
        .update(pair)
        .finalize();
    output["producer_identity"] = json!(trust.signer);
    output["serialized_bytes"] = json!(size.to_string());
    output["max_expanded_bytes"] = json!((2 * (8 + ELEMENT_MAX)).to_string());
    output["full_blob_digest"] = json!(digest(b"kryvola/blob/v1\0", pair));
    output["ordered_chunk_entries"] = json!([{
        "index":"0","byte_offset":"0","byte_length":size.to_string(),
        "chunk_digest":chunk.to_hex().as_str()
    }]);
    output.sort_all_objects();
    let manifest = serde_json::to_vec(&output).map_err(|_| Error::Format)?;
    parse_manifest(&manifest)?;
    claim["output_manifest_digests"] = json!([manifest_id(&manifest)]);
    let wire = sign_receipt(&claim, upload, key, trust)?;
    Ok(Candidate { manifest, wire })
}

#[cfg(test)]
mod tests {
    use super::*;
    use kryvola_protocol::verify_receipt;
    use ring::signature::KeyPair;

    fn fixture() -> (Vec<u8>, Value, Vec<u8>) {
        let v: Value = serde_json::from_str(include_str!(
            "../../../spec/fixtures/canonical/modular-v2.json"
        ))
        .unwrap();
        let corpus: Value = serde_json::from_str(include_str!(
            "../../../spec/fixtures/canonical/approval-receipt-v3.json"
        ))
        .unwrap();
        let mut input = v["objects"][0]["value"].clone();
        let mut claim = corpus["objects"][1]["value"].clone();
        input["tenant_scope"] = claim["tenant_scope"].clone();
        input["key_context_digest"] = claim["key_context_digest"].clone();
        input["shape"] = json!(["2"]);
        let input = serde_json::to_vec(&input).unwrap();
        claim["input_manifest_digests"] = json!([manifest_id(&input)]);
        claim
            .as_object_mut()
            .unwrap()
            .remove("output_manifest_digests");
        let pair = [
            1u64.to_le_bytes().as_slice(),
            b"x",
            &1u64.to_le_bytes(),
            b"y",
        ]
        .concat();
        (input, claim, pair)
    }

    #[test]
    fn commits_actual_result_and_verifies_against_engine_identity() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let mut trust = Trust {
            key: key.public_key().as_ref(),
            signer: "engine-1",
            key_id: "key-1",
            key_epoch: "1",
        };
        let (input, claim, pair) = fixture();
        let candidate = candidate(&input, &pair, claim, "upload-1", &key, &trust).unwrap();
        let signed = verify_receipt(&candidate.wire, "tenant-1", &trust).unwrap();
        let payload: Value = serde_json::from_slice(&signed.payload).unwrap();
        assert_eq!(
            payload["output_manifest_digests"],
            json!([manifest_id(&candidate.manifest)])
        );
        let m = parse_manifest(&candidate.manifest).unwrap();
        assert_eq!(m["producer_identity"], "engine-1");
        assert_eq!(
            m["full_blob_digest"],
            blake3::hash(&[b"kryvola/blob/v1\0".as_slice(), &pair].concat())
                .to_hex()
                .as_str()
        );
        let hash = blake3::hash(
            &[
                b"kryvola/chunk/v1\0".as_slice(),
                &[0; 8],
                &18u64.to_le_bytes(),
                &pair,
            ]
            .concat(),
        );
        assert_eq!(
            m["ordered_chunk_entries"][0]["chunk_digest"],
            hash.to_hex().as_str()
        );
        let mut request: Value = serde_json::from_slice(&candidate.wire).unwrap();
        request["attempt"]["fence"] = json!("2");
        assert!(
            verify_receipt(&serde_json::to_vec(&request).unwrap(), "tenant-1", &trust).is_err()
        );
        trust.key = &[8; 32];
        assert!(verify_receipt(&candidate.wire, "tenant-1", &trust).is_err());
    }

    #[test]
    fn rejects_incomplete_pair_and_substitution() {
        let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).unwrap();
        let trust = Trust {
            key: key.public_key().as_ref(),
            signer: "engine-1",
            key_id: "key-1",
            key_epoch: "1",
        };
        let (input, claim, mut pair) = fixture();
        let check = |data: &[u8], claim| candidate(&input, data, claim, "upload-1", &key, &trust);
        for n in 0..pair.len() {
            assert!(check(&pair[..n], claim.clone()).is_err());
        }
        for field in [
            "tenant_scope",
            "key_context_digest",
            "signer",
            "input_manifest_digests",
        ] {
            let mut other = claim.clone();
            other[field] = json!("other");
            assert!(check(&pair, other).is_err());
        }
        pair.push(0);
        assert!(check(&pair, claim.clone()).is_err());
        pair[..8].fill(255);
        assert!(check(&pair, claim).is_err());
    }
}
