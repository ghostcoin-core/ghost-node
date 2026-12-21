//! Consume the public Go registration fixture. This example has no wallet
//! inputs. Its deterministic proof seeds are for this public test only.
use std::{env, fs, path::Path, time::Instant};

use ghost_proofs::{
    PROTOCOL_VERSION_2, STATEMENT_VERSION_2,
    ffi::{RootPath, is_production_root_key, root_key_to_bytes},
    layers::{self, Binding, LayerKey, LayerKind, LayerShape},
    mldsa::{self, SignedTx},
};

fn stage(
    path: &Path,
    key: &LayerKey,
    binding: &Binding,
    tx: &SignedTx,
    prove: impl FnOnce() -> Vec<u8>,
) -> Vec<u8> {
    let timer = Instant::now();
    eprintln!(
        "{} estimated bytes {}",
        path.display(),
        layers::modeled_prover_bytes(key)
    );
    let proof = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => prove(),
        Err(err) => panic!("{}: {err}", path.display()),
    };
    let values = [tx.public_values()];
    let start = layers::START_DIGEST;
    if key.kind() == LayerKind::Batch {
        layers::verify_batch(key, binding, 0, &start, &values, &proof)
    } else {
        let claim = mldsa::claim_of(&start, &values);
        layers::verify_layer(key, binding, 0, &claim, &proof)
    }
    .expect("verified intermediate proof");
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, &proof).expect("checkpoint");
    fs::rename(tmp, path).expect("install checkpoint");
    eprintln!(
        "{} verified {} bytes in {:.1?}",
        path.display(),
        proof.len(),
        timer.elapsed()
    );
    proof
}

fn main() {
    let mut args = env::args_os().skip(1);
    let data = fs::read(args.next().expect("input file")).expect("Go fixture");
    let target = args.next().expect("--check or output directory");
    assert!(args.next().is_none());
    assert_eq!(data.len(), 11 + 84 + 1312 + 2420);
    let binding = Binding {
        chain_id: data[..8].try_into().unwrap(),
        protocol_version: PROTOCOL_VERSION_2,
        statement_version: STATEMENT_VERSION_2,
    };
    assert_eq!(data[8..10], binding.protocol_version);
    assert_eq!(data[10], binding.statement_version);
    let tx = SignedTx::new(
        data[11..31].try_into().unwrap(),
        data[95..1407].to_vec(),
        data[63..95].to_vec(),
        data[1407..].to_vec(),
    );
    assert_eq!(
        tx.key_id[..],
        data[31..63],
        "registration and proof key disagree"
    );
    assert!(tx.verifies(), "transaction signature and context");
    eprintln!("verified registered key and payment signature");
    if target == "--check" {
        return;
    }
    let dir = Path::new(&target);
    fs::create_dir_all(dir).expect("output directory");
    let start = layers::START_DIGEST;
    let claim = mldsa::claim_of(&start, &[tx.public_values()]);
    let chunk = mldsa::chunk_key(mldsa::DESIGN_CHUNK, mldsa::TX_HASH_BYTES, LayerShape::WIDE)
        .expect("chunk key");
    let chunk_proof = stage(
        &dir.join("chunk.bin"),
        chunk.layer_key(),
        &binding,
        &tx,
        || {
            mldsa::prove_chunk(
                &chunk,
                &binding,
                0,
                &start,
                std::slice::from_ref(&tx),
                [0x71; 32],
            )
            .expect("chunk")
        },
    );
    let batch_key =
        mldsa::chunk_batch_key(&chunk, mldsa::DESIGN_CHUNKS_PER_BATCH, LayerShape::WIDE)
            .expect("batch key");
    let batch = stage(&dir.join("batch.bin"), &batch_key, &binding, &tx, || {
        layers::prove_layer(
            &batch_key,
            chunk.layer_key(),
            &binding,
            0,
            &[(chunk_proof, claim)],
            [0x72; 32],
        )
        .expect("batch")
    });
    drop(chunk);
    let root_key = layers::root_key(&batch_key, mldsa::DESIGN_BATCHES_PER_ROOT, LayerShape::WIDE)
        .expect("root key");
    let root = stage(&dir.join("root.bin"), &root_key, &binding, &tx, || {
        layers::prove_layer(
            &root_key,
            &batch_key,
            &binding,
            0,
            &[(batch, claim)],
            [0x73; 32],
        )
        .expect("root")
    });
    drop(batch_key);
    let shrink_key = layers::shrink_key(&root_key, LayerShape::SHRINK).expect("shrink key");
    let key = root_key_to_bytes(&shrink_key, RootPath::Public).expect("public root key");
    assert!(
        is_production_root_key(RootPath::Public, &key),
        "production verification key"
    );
    stage(&dir.join("shrink.bin"), &shrink_key, &binding, &tx, || {
        layers::prove_layer(
            &shrink_key,
            &root_key,
            &binding,
            0,
            &[(root, claim)],
            [0x74; 32],
        )
        .expect("shrink")
    });
}
