//! Test only. What a stranger can write against the signing integrity zome
//! with a coordinator of their own: the network checks no author on a
//! delete, an update or a link removal, and none on who revokes. The
//! sweettests run this beside the real coordinator to check that readers
//! are not fooled by any of it.

use hdk::prelude::*;
use signing_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegritySigning(signing_integrity::EntryTypes),
}

fn now_ms() -> ExternResult<i64> {
    Ok(sys_time()?.as_millis())
}

/// The coordinator's file-hash base (`hash_to_36_bytes`).
fn file_base(file_hash: &[u8]) -> ExternalHash {
    let mut bytes = vec![0x84, 0x24, 0x24];
    bytes.extend_from_slice(file_hash);
    bytes.push(0x00);
    ExternalHash::from_raw_36(bytes)
}

fn remove_all(base: AnyLinkableHash, link_type: LinkTypes) -> ExternResult<u32> {
    let links = get_links(LinkQuery::try_new(base, link_type)?, GetStrategy::Network)?;
    for link in &links {
        delete_link(link.create_link_hash.clone(), GetOptions::default())?;
    }
    Ok(links.len() as u32)
}

/// A revocation of someone else's signature.
#[hdk_extern]
pub fn forge_revocation(signature_action: ActionHash) -> ExternResult<ActionHash> {
    let revocation = RevocationEntry { signature_action: signature_action.clone(), revoked_at: now_ms()?, reason: Some("forged".into()), carried_from: None };
    let hash = create_entry(&EntryZomes::IntegritySigning(EntryTypes::RevocationEntry(revocation)))?;
    create_link(signature_action, hash.clone(), LinkTypes::SignatureToRevocation, ())?;
    Ok(hash)
}

/// Delete someone else's record.
#[hdk_extern]
pub fn delete_record(hash: ActionHash) -> ExternResult<ActionHash> {
    delete_entry(hash)
}

#[hdk_extern]
pub fn remove_file_links(file_hash: Vec<u8>) -> ExternResult<u32> {
    remove_all(file_base(&file_hash).into(), LinkTypes::FileHashToSignature)
}

#[hdk_extern]
pub fn remove_agent_links(agent: AgentPubKey) -> ExternResult<u32> {
    remove_all(agent.into(), LinkTypes::AgentToSignature)
}

#[hdk_extern]
pub fn remove_revocation_links(signature_action: ActionHash) -> ExternResult<u32> {
    remove_all(signature_action.into(), LinkTypes::SignatureToRevocation)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct FileLinkInput {
    pub file_hash: Vec<u8>,
    pub signature_action: ActionHash,
}

/// File someone's signature under another file's hash.
#[hdk_extern]
pub fn link_file(input: FileLinkInput) -> ExternResult<ActionHash> {
    create_link(file_base(&input.file_hash), input.signature_action, LinkTypes::FileHashToSignature, ())
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AgentLinkInput {
    pub agent: AgentPubKey,
    pub signature_action: ActionHash,
}

/// File a signature under someone else's signing history.
#[hdk_extern]
pub fn link_agent(input: AgentLinkInput) -> ExternResult<ActionHash> {
    create_link(input.agent, input.signature_action, LinkTypes::AgentToSignature, ())
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ThumbnailUpdateInput {
    pub thumbnail_action: ActionHash,
    pub signature_action: ActionHash,
}

/// Replace someone else's thumbnail by updating it.
#[hdk_extern]
pub fn update_thumbnail(input: ThumbnailUpdateInput) -> ExternResult<ActionHash> {
    let thumbnail = SignatureThumbnail { signature_action: input.signature_action, thumbnail: "data:image/png;base64,Zm9yZ2Vk".into(), updated_at: now_ms()?, carried_from: None };
    update_entry(input.thumbnail_action, &EntryZomes::IntegritySigning(EntryTypes::SignatureThumbnail(thumbnail)))
}

#[derive(Serialize, Deserialize, Debug)]
pub struct ForgedSealInput {
    pub root: Vec<u8>,
    /// The identity the seal claims (the caller's own key, or someone else's).
    pub identity: AgentPubKey,
    /// Which forgery: see `forge_seal`.
    pub how: String,
}

/// A seal the real coordinator would never write. `how`:
/// - `valid`: a true seal by the caller for itself (shows the others fail
///   for their own reason, not because this zome cannot write a seal);
/// - `bare_root`: signed over the root's bytes, not the labeled statement;
/// - `for_another`: names someone else's identity, with no certificate;
/// - `own_certificate`: names someone else's identity, with a certificate
///   the caller signed itself;
/// - `no_sign`: a certificate that does not let the device sign;
/// - `old`: dated an hour before the record;
/// - `short_root`: a root of 31 bytes;
/// - `carried`: marked as carried from another network.
#[hdk_extern]
pub fn forge_seal(input: ForgedSealInput) -> ExternResult<ActionHash> {
    let me = agent_info()?.agent_initial_pubkey;
    let mut sealed_at = now_ms()?;
    if input.how == "old" {
        sealed_at -= 60 * 60 * 1000;
    }
    let statement = seal_statement(&input.root, &input.identity, sealed_at);
    let signature = match input.how.as_str() {
        "bare_root" => sign_raw(me.clone(), input.root.clone())?,
        _ => sign_raw(me.clone(), statement.into_bytes())?,
    };
    let certificate = match input.how.as_str() {
        "own_certificate" | "no_sign" => {
            let mut certificate = SealCertificate {
                install_id: "forged".into(),
                capabilities: if input.how == "no_sign" { "login,read".into() } else { "approve,login,read,sign".into() },
                issued_at: sealed_at as u64,
                identity_signature: Vec::new(),
                more: None,
            };
            let registered = register_statement(&input.identity, &me, &certificate);
            certificate.identity_signature = sign_raw(me.clone(), registered.into_bytes())?.0.to_vec();
            Some(certificate)
        }
        _ => None,
    };
    let carried_from = match input.how.as_str() {
        "carried" => Some(CarriedFrom {
            original_dna: "1.6".into(),
            original_action_hash: ActionHash::from_raw_36(vec![7; 36]),
            original_author: me.clone(),
            original_timestamp: Timestamp::from_micros(sealed_at * 1000),
            original_action: Vec::new(),
            original_signature: signature.clone(),
            original_entry: Vec::new(),
            witness: me.clone(),
            certificate: None,
        }),
        _ => None,
    };
    let seal = Seal { root: input.root.clone(), identity: input.identity, sealed_at, signature: signature.0.to_vec(), certificate, carried_from };
    let hash = create_entry(&EntryZomes::IntegritySigning(EntryTypes::Seal(seal)))?;
    if input.how == "valid" {
        create_link(file_hash_base(&input.root), hash.clone(), LinkTypes::SealRootToSeal, ())?;
    }
    Ok(hash)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct SealLinkInput {
    pub root: Vec<u8>,
    pub seal_action: ActionHash,
}

/// File a seal under a root (someone else's seal, or a root it does not name).
#[hdk_extern]
pub fn link_seal(input: SealLinkInput) -> ExternResult<ActionHash> {
    create_link(file_hash_base(&input.root), input.seal_action, LinkTypes::SealRootToSeal, ())
}

/// Replace a seal by updating it.
#[hdk_extern]
pub fn update_seal(input: SealLinkInput) -> ExternResult<ActionHash> {
    let me = agent_info()?.agent_initial_pubkey;
    let sealed_at = now_ms()?;
    let signature = sign_raw(me.clone(), seal_statement(&input.root, &me, sealed_at).into_bytes())?;
    let seal = Seal { root: input.root, identity: me, sealed_at, signature: signature.0.to_vec(), certificate: None, carried_from: None };
    update_entry(input.seal_action, &EntryZomes::IntegritySigning(EntryTypes::Seal(seal)))
}

#[hdk_extern]
pub fn remove_seal_links(root: Vec<u8>) -> ExternResult<u32> {
    remove_all(file_hash_base(&root).into(), LinkTypes::SealRootToSeal)
}

#[derive(Serialize, Deserialize, Debug)]
pub struct DisguisedSignatureInput {
    /// A signature the caller made itself (a revocation has to name one).
    pub own_signature: ActionHash,
    pub file_hash: Vec<u8>,
    /// Who the forged signature claims signed.
    pub signer: AgentPubKey,
}

/// A revocation's fields and a signature's fields in one entry.
#[derive(Serialize, Deserialize, Debug)]
struct RevocationThatLooksLikeASignature {
    signature_action: ActionHash,
    revoked_at: i64,
    reason: Option<String>,
    file_hash: Vec<u8>,
    signature: Vec<u8>,
    signer: AgentPubKey,
    signed_at: i64,
}

/// A record declared as a revocation (of the caller's own signature, so
/// the revocation rules pass) that also holds a signature record's fields:
/// someone else as the signer of a file, with 64 bytes nobody signed. Then
/// filed where signatures are read from. `link` is `none` to stop at the
/// record, `file` or `agent`.
#[hdk_extern]
pub fn disguised_signature(input: (DisguisedSignatureInput, String)) -> ExternResult<ActionHash> {
    let (input, link) = input;
    let now = now_ms()?;
    let disguise = RevocationThatLooksLikeASignature {
        signature_action: input.own_signature,
        revoked_at: now,
        reason: None,
        file_hash: input.file_hash.clone(),
        signature: vec![9; 64],
        signer: input.signer.clone(),
        signed_at: now,
    };
    let bytes = holochain_serialized_bytes::encode(&disguise).map_err(|e| wasm_error!(e))?;
    let scoped = ScopedEntryDefIndex::try_from(UnitEntryTypes::RevocationEntry)?;
    let hash = create(CreateInput::new(
        EntryDefLocation::app(scoped.zome_index, scoped.zome_type),
        EntryVisibility::Public,
        Entry::App(AppEntryBytes(SerializedBytes::from(UnsafeBytes::from(bytes)))),
        ChainTopOrdering::default(),
    ))?;
    match link.as_str() {
        "file" => create_link(file_base(&input.file_hash), hash.clone(), LinkTypes::FileHashToSignature, ())?,
        "agent" => create_link(input.signer, hash.clone(), LinkTypes::AgentToSignature, ())?,
        _ => return Ok(hash),
    };
    Ok(hash)
}

/// File an honest record where another kind is read: `kind` is `file`
/// (a signature of this file), `revocation` or `thumbnail` (of the record
/// `base` names).
#[hdk_extern]
pub fn link_as(input: (Vec<u8>, Option<ActionHash>, ActionHash, String)) -> ExternResult<ActionHash> {
    let (file_hash, base, target, kind) = input;
    match kind.as_str() {
        "file" => create_link(file_base(&file_hash), target, LinkTypes::FileHashToSignature, ()),
        "revocation" => create_link(base.ok_or(wasm_error!("no base"))?, target, LinkTypes::SignatureToRevocation, ()),
        _ => create_link(base.ok_or(wasm_error!("no base"))?, target, LinkTypes::SignatureToThumbnail, ()),
    }
}

/// A held record as given, whatever it says.
#[hdk_extern]
pub fn write_held(held: Held) -> ExternResult<ActionHash> {
    create_entry(&EntryZomes::IntegritySigning(EntryTypes::Held(held)))
}

/// Point any record at any other as a held record that lists it.
#[hdk_extern]
pub fn link_held(input: (ActionHash, ActionHash)) -> ExternResult<ActionHash> {
    create_link(input.0, input.1, LinkTypes::RecordToHeld, ())
}

/// Replace a held record by updating it.
#[hdk_extern]
pub fn update_held(input: (ActionHash, Held)) -> ExternResult<ActionHash> {
    update_entry(input.0, &EntryZomes::IntegritySigning(EntryTypes::Held(input.1)))
}
