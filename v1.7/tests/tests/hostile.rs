//! A stranger's own coordinator (`tests/hostile`, test only) beside the
//! real one: same DNA hash, same network. On v1.7 the integrity rules refuse
//! each write it tries, so the writer's own conductor refuses to commit it.
//!
//! Build first, with build.sh's RUSTFLAGS: `cargo build --release --target
//! wasm32-unknown-unknown` in `v1.7`, and the same in `tests/hostile` with
//! `CARGO_TARGET_DIR=../../target`.

use holochain::prelude::*;
use holochain::sweettest::*;
use signing_coordinator::{SealInput, SetThumbnailInput, SignAndCreateInput};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

const ZOME: &str = "signing";

async fn dna_with(coordinators: &[(&str, &str)]) -> DnaFile {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../workdir/flowsta_signing_v1_7.dna");
    let mut dna = SweetDnaFile::from_bundle(&path).await.expect("v1.7/workdir/flowsta_signing_v1_7.dna loads");
    let release = Path::new(env!("CARGO_MANIFEST_DIR")).join("../target/wasm32-unknown-unknown/release");
    let mut zomes = Vec::new();
    let mut wasms = Vec::new();
    for (zome, file) in coordinators {
        let wasm = DnaWasm::from(std::fs::read(release.join(file)).unwrap_or_else(|_| panic!("{file} is built")));
        let hash = holo_hash::WasmHash::with_data(&wasm).await;
        zomes.push((ZomeName::from(*zome), ZomeDef::Wasm(WasmZomeDef::new(hash, Some(vec!["signing_integrity".into()]))).into()));
        wasms.push(wasm);
    }
    dna.update_coordinators(zomes, wasms).await.unwrap();
    dna
}

fn sign_input(hash_byte: u8) -> SignAndCreateInput {
    SignAndCreateInput {
        file_hash: vec![hash_byte; 32],
        signed_at: SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64,
        intent: None,
        ai_generation: None,
        content_rights: None,
        integrity_report: None,
        perceptual_hash: None,
        supersedes: None,
        expires_at: None,
        tags: None,
        comment: None,
    }
}

#[derive(serde::Serialize, Debug)]
struct FileLinkInput {
    file_hash: Vec<u8>,
    signature_action: ActionHash,
}

#[derive(serde::Serialize, Debug)]
struct AgentLinkInput {
    agent: AgentPubKey,
    signature_action: ActionHash,
}

#[derive(serde::Serialize, Debug)]
struct ThumbnailUpdateInput {
    thumbnail_action: ActionHash,
    signature_action: ActionHash,
}

#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_writes_are_refused() {
    let ours = dna_with(&[(ZOME, "signing_coordinator.wasm")]).await;
    let hostile = dna_with(&[(ZOME, "signing_coordinator.wasm"), ("hostile", "signing_hostile_test.wasm")]).await;
    assert_eq!(ours.dna_hash(), hostile.dna_hash());
    let mut conductor = SweetConductor::standard().await;
    let alice = conductor.setup_app("alice", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (az, mz, mh) = (alice.zome(ZOME), mallory.zome(ZOME), mallory.zome("hostile"));
    let alice_key = alice.agent_pubkey().clone();

    let sig7: ActionHash = conductor.call(&az, "sign_and_create", sign_input(7)).await;
    let thumb: ActionHash = conductor
        .call(&az, "set_thumbnail", SetThumbnailInput { signature_action: sig7.clone(), thumbnail: "data:image/png;base64,QUxJQ0U=".into() })
        .await;
    let sig8: ActionHash = conductor.call(&mz, "sign_and_create", sign_input(8)).await;

    async fn refused<I: serde::Serialize + std::fmt::Debug>(conductor: &SweetConductor, zome: &SweetZome, f: &str, input: I, expect: &str) {
        let r: Result<ActionHash, _> = conductor.call_fallible(zome, f, input).await;
        let e = format!("{:?}", r.expect_err(f));
        assert!(e.contains(expect), "{f}: expected \"{expect}\", got {e}");
    }
    refused(&conductor, &mh, "forge_revocation", sig7.clone(), "Only the signer revokes").await;
    refused(&conductor, &mh, "delete_record", sig7.clone(), "never deleted").await;
    refused(&conductor, &mh, "update_thumbnail", ThumbnailUpdateInput { thumbnail_action: thumb.clone(), signature_action: sig7.clone() }, "Only a thumbnail's author updates it").await;
    refused(&conductor, &mh, "link_file", FileLinkInput { file_hash: vec![9; 32], signature_action: sig7.clone() }, "filed by its own author").await;
    refused(&conductor, &mh, "link_agent", AgentLinkInput { agent: alice_key.clone(), signature_action: sig8.clone() }, "from the base its record names").await;
    let r: Result<u32, _> = conductor.call_fallible(&mh, "remove_file_links", vec![7u8; 32]).await;
    let e = format!("{:?}", r.expect_err("remove_file_links"));
    assert!(e.contains("never removed"), "remove_file_links: {e}");
}

#[derive(serde::Serialize, Debug)]
struct ForgedSealInput {
    root: Vec<u8>,
    identity: AgentPubKey,
    how: String,
}

#[derive(serde::Serialize, Debug)]
struct SealLinkInput {
    root: Vec<u8>,
    seal_action: ActionHash,
}

/// Seals a stranger tries with a coordinator of their own. Each is refused
/// for its own reason; a true seal written the same way is accepted, so the
/// refusals are the rules' and not the test zome's.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_seals_are_refused() {
    let ours = dna_with(&[(ZOME, "signing_coordinator.wasm")]).await;
    let hostile = dna_with(&[(ZOME, "signing_coordinator.wasm"), ("hostile", "signing_hostile_test.wasm")]).await;
    let mut conductor = SweetConductor::standard().await;
    let alice = conductor.setup_app("alice", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (az, mz, mh) = (alice.zome(ZOME), mallory.zome(ZOME), mallory.zome("hostile"));
    let (alice_key, mallory_key) = (alice.agent_pubkey().clone(), mallory.agent_pubkey().clone());
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;

    let alices_root = vec![5u8; 32];
    let alices: ActionHash = conductor.call(&az, "seal", SealInput { root: alices_root.clone(), identity: alice_key.clone(), sealed_at: now(), certificate: None }).await;

    let forge = |how: &str, identity: &AgentPubKey, root: Vec<u8>| ForgedSealInput { root, identity: identity.clone(), how: how.into() };
    let valid: ActionHash = conductor.call(&mh, "forge_seal", forge("valid", &mallory_key, vec![6u8; 32])).await;

    async fn refused<I: serde::Serialize + std::fmt::Debug>(conductor: &SweetConductor, zome: &SweetZome, f: &str, input: I, expect: &str) {
        let what = format!("{f} {input:?}");
        let r: Result<ActionHash, _> = conductor.call_fallible(zome, f, input).await;
        let e = format!("{:?}", r.expect_err(&what));
        assert!(e.contains(expect), "{what}: expected \"{expect}\", got {e}");
    }
    refused(&conductor, &mh, "forge_seal", forge("bare_root", &mallory_key, vec![6u8; 32]), "over the seal's statement").await;
    refused(&conductor, &mh, "forge_seal", forge("for_another", &alice_key, vec![6u8; 32]), "carries the device's certificate").await;
    refused(&conductor, &mh, "forge_seal", forge("own_certificate", &alice_key, vec![6u8; 32]), "not signed by the identity, for this device").await;
    refused(&conductor, &mh, "forge_seal", forge("no_sign", &alice_key, vec![6u8; 32]), "does not let the device sign").await;
    refused(&conductor, &mh, "forge_seal", forge("old", &mallory_key, vec![6u8; 32]), "within ten minutes").await;
    refused(&conductor, &mh, "forge_seal", forge("short_root", &mallory_key, vec![6u8; 31]), "exactly 32 bytes").await;
    refused(&conductor, &mh, "forge_seal", forge("carried", &mallory_key, vec![6u8; 32]), "not carried on this version").await;

    // Alice's seal filed again by a stranger, under its own root or another.
    refused(&conductor, &mh, "link_seal", SealLinkInput { root: alices_root.clone(), seal_action: alices.clone() }, "filed by its own author").await;
    refused(&conductor, &mh, "link_seal", SealLinkInput { root: vec![4u8; 32], seal_action: alices.clone() }, "filed by its own author").await;
    // The stranger's own true seal filed under a root it does not name (Alice's).
    refused(&conductor, &mh, "link_seal", SealLinkInput { root: alices_root.clone(), seal_action: valid.clone() }, "from the base its record names").await;
    // A seal is not replaced, not deleted, and its link is not removed.
    refused(&conductor, &mh, "update_seal", SealLinkInput { root: vec![6u8; 32], seal_action: valid.clone() }, "Only a thumbnail is updated").await;
    refused(&conductor, &mh, "update_seal", SealLinkInput { root: alices_root.clone(), seal_action: alices.clone() }, "Only a thumbnail is updated").await;
    refused(&conductor, &mh, "delete_record", alices.clone(), "never deleted").await;
    let r: Result<u32, _> = conductor.call_fallible(&mh, "remove_seal_links", alices_root.clone()).await;
    let e = format!("{:?}", r.expect_err("remove_seal_links"));
    assert!(e.contains("never removed"), "remove_seal_links: {e}");

    // After all of it a reader finds Alice's seal under her root, alone and hers.
    let found: Vec<Record> = conductor.call(&mz, "get_seals_for_root", alices_root.clone()).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].action().author(), &alice_key);
    assert_eq!(found[0].action_address(), &alices);
}

#[derive(serde::Serialize, Debug)]
struct DisguisedSignatureInput {
    own_signature: ActionHash,
    file_hash: Vec<u8>,
    signer: AgentPubKey,
}

/// A record is read as the kind it was written as. Without that, a
/// stranger writes a revocation of a signature of their own that also holds
/// a signature record's fields, naming someone else as the signer of any
/// file, and files it where signatures are read: the revocation rules pass,
/// and nobody checked the 64 bytes it calls a signature.
#[tokio::test(flavor = "multi_thread")]
async fn nobody_is_made_the_signer_of_a_file_by_a_record_of_another_kind() {
    let ours = dna_with(&[(ZOME, "signing_coordinator.wasm")]).await;
    let hostile = dna_with(&[(ZOME, "signing_coordinator.wasm"), ("hostile", "signing_hostile_test.wasm")]).await;
    let mut conductor = SweetConductor::standard().await;
    let alice = conductor.setup_app("alice", [&ours]).await.unwrap().into_cells().remove(0);
    let mallory = conductor.setup_app("mallory", [&hostile]).await.unwrap().into_cells().remove(0);
    let (az, mz, mh) = (alice.zome(ZOME), mallory.zome(ZOME), mallory.zome("hostile"));
    let alice_key = alice.agent_pubkey().clone();
    let own: ActionHash = conductor.call(&mz, "sign_and_create", sign_input(8)).await;
    let file = vec![5u8; 32];

    let disguise = || DisguisedSignatureInput { own_signature: own.clone(), file_hash: file.clone(), signer: alice_key.clone() };
    for link in ["none", "file", "agent"] {
        let r: Result<ActionHash, _> = conductor.call_fallible(&mh, "disguised_signature", (disguise(), link.to_string())).await;
        assert!(r.is_err(), "a revocation holding a signature's fields was written and filed ({link}): {r:?}");
    }
    // An honest revocation of the stranger's own signature, filed as a
    // signature of a file, as a thumbnail; a signature filed as a revocation.
    let revocation: ActionHash = conductor.call(&mz, "revoke_signature", signing_coordinator::RevokeInput { signature_action: own.clone(), reason: None }).await;
    for (base, target, kind) in [(None, revocation.clone(), "file"), (Some(own.clone()), revocation.clone(), "thumbnail"), (Some(own.clone()), own.clone(), "revocation")] {
        let r: Result<ActionHash, _> = conductor.call_fallible(&mh, "link_as", (file.clone(), base, target, kind.to_string())).await;
        assert!(r.is_err(), "a record of one kind was filed as another ({kind}): {r:?}");
    }

    let found: Vec<Record> = conductor.call(&az, "get_signatures_for_hash", file.clone()).await;
    assert!(found.is_empty(), "the file reads as signed: {found:?}");
    let history: Vec<Record> = conductor.call(&az, "get_signatures_for_agent", alice_key.clone()).await;
    assert!(history.is_empty(), "alice's history holds a record she never wrote");
}

/// A held record is a peer's word that it holds records at a time, by its
/// own clock. Anyone writes one and anyone links a record to one that
/// lists it; nothing else passes.
#[tokio::test(flavor = "multi_thread")]
async fn a_held_record_says_only_what_its_writer_held_and_when() {
    use signing_coordinator::FileHeldInput;
    use signing_integrity::Held;
    let ours = dna_with(&[(ZOME, "signing_coordinator.wasm")]).await;
    let hostile = dna_with(&[(ZOME, "signing_coordinator.wasm"), ("hostile", "signing_hostile_test.wasm")]).await;
    let mut conductor = SweetConductor::standard().await;
    let alice = conductor.setup_app("alice", [&ours]).await.unwrap().into_cells().remove(0);
    let node = conductor.setup_app("node", [&hostile]).await.unwrap().into_cells().remove(0);
    let (az, nz, nh) = (alice.zome(ZOME), node.zome(ZOME), node.zome("hostile"));
    let now = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as i64;

    let before = now();
    let sig: ActionHash = conductor.call(&az, "sign_and_create", sign_input(3)).await;
    let other: ActionHash = conductor.call(&az, "sign_and_create", sign_input(4)).await;

    // A node holds both (given twice and out of order), and the signer files the link.
    let held: ActionHash = conductor.call(&nz, "hold", vec![other.clone(), sig.clone(), other.clone()]).await;
    let _: ActionHash = conductor.call(&az, "file_held", FileHeldInput { record: sig.clone(), held: held.clone() }).await;
    let _: ActionHash = conductor.call(&az, "file_held", FileHeldInput { record: sig.clone(), held: held.clone() }).await;
    let found: Vec<Record> = conductor.call(&az, "get_held_for_record", sig.clone()).await;
    assert_eq!(found.len(), 1, "one held record, linked twice, is one word");
    assert_eq!(found[0].action().author(), node.agent_pubkey(), "the word is the node's, not the signer's");
    let said: Held = found[0].entry().to_app_option().unwrap().unwrap();
    assert_eq!(said.records.len(), 2);
    assert!(said.records[0] < said.records[1]);
    assert!(said.held_at >= before && said.held_at <= now());
    let none: Vec<Record> = conductor.call(&az, "get_held_for_record", other.clone()).await;
    assert!(none.is_empty(), "a record nobody linked has no held record to show");

    async fn refused<I: serde::Serialize + std::fmt::Debug>(conductor: &SweetConductor, zome: &SweetZome, f: &str, input: I, expect: &str) {
        let r: Result<ActionHash, _> = conductor.call_fallible(zome, f, input).await;
        let e = format!("{:?}", r.expect_err(f));
        assert!(e.contains(expect), "{f}: expected \"{expect}\", got {e}");
    }
    let (low, high) = if sig < other { (sig.clone(), other.clone()) } else { (other.clone(), sig.clone()) };
    // A time that is not the writer's own clock now: an hour back, an hour on.
    for at in [now() - 3_600_000, now() + 3_600_000, 0] {
        refused(&conductor, &nh, "write_held", Held { held_at: at, records: vec![low.clone()] }, "within ten minutes").await;
    }
    refused(&conductor, &nh, "write_held", Held { held_at: now(), records: vec![] }, "1 to 512").await;
    refused(&conductor, &nh, "write_held", Held { held_at: now(), records: vec![high.clone(), low.clone()] }, "ascending order").await;
    refused(&conductor, &nh, "write_held", Held { held_at: now(), records: vec![low.clone(), low.clone()] }, "ascending order").await;
    // A record pointed at a held record that does not list it, or at something that is no held record.
    let only_other: ActionHash = conductor.call(&nz, "hold", vec![other.clone()]).await;
    refused(&conductor, &nh, "link_held", (sig.clone(), only_other.clone()), "that lists it").await;
    refused(&conductor, &nh, "link_held", (sig.clone(), other.clone()), "that lists it").await;
    // A held record is never changed or taken away.
    refused(&conductor, &nh, "update_held", (held.clone(), Held { held_at: now(), records: vec![low.clone()] }), "Only a thumbnail is updated").await;
    refused(&conductor, &nh, "delete_record", held.clone(), "never deleted").await;
}
