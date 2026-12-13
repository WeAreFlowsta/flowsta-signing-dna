use hdk::prelude::*;
use signing_integrity::*;

#[hdk_dependent_entry_types]
enum EntryZomes {
    IntegritySigning(signing_integrity::EntryTypes),
}

// ── Input Types ─────────────────────────────────────────────────────

/// Input for revoke_signature (Phase 2 — coordinator function added via hot-swap)
#[derive(Serialize, Deserialize, Debug)]
pub struct RevokeInput {
    pub signature_action: ActionHash,
    pub reason: Option<String>,
}

/// Input for sign_and_create — accepts everything except the signature,
/// which the conductor generates using the agent's key in the lair keystore.
#[derive(Serialize, Deserialize, Debug)]
pub struct SignAndCreateInput {
    pub file_hash: Vec<u8>,
    pub signed_at: i64,
    pub intent: Option<SigningIntent>,
    pub ai_generation: Option<AiGeneration>,
    pub content_rights: Option<ContentRights>,
    pub integrity_report: Option<IntegrityReport>,
    pub perceptual_hash: Option<PerceptualHash>,
    // v1.3 extensions
    pub supersedes: Option<ActionHash>,
    pub expires_at: Option<i64>,
    pub tags: Option<Vec<String>>,
    pub comment: Option<String>,
}

/// Input for set_thumbnail
#[derive(Serialize, Deserialize, Debug)]
pub struct SetThumbnailInput {
    pub signature_action: ActionHash,
    pub thumbnail: String,
}

// ── Create ──────────────────────────────────────────────────────────

/// Sign a file hash and create a SignatureRecord in one step.
/// The conductor signs the hash using the agent's key from the lair keystore.
/// No external signature needed — the zome handles both signing and committing.
#[hdk_extern]
pub fn sign_and_create(input: SignAndCreateInput) -> ExternResult<ActionHash> {
    if input.file_hash.len() != 32 {
        return Err(wasm_error!("file_hash must be exactly 32 bytes"));
    }

    // Sign the file hash using the conductor's lair keystore (agent's own key)
    let my_key = agent_info()?.agent_initial_pubkey;
    let sig = sign_raw(my_key.clone(), input.file_hash.clone())?;

    let record = SignatureRecord {
        file_hash: input.file_hash,
        signature: sig.0.to_vec(),
        signer: my_key,
        signed_at: input.signed_at,
        intent: input.intent,
        ai_generation: input.ai_generation,
        content_rights: input.content_rights,
        integrity_report: input.integrity_report,
        perceptual_hash: input.perceptual_hash,
        supersedes: input.supersedes,
        expires_at: input.expires_at,
        tags: input.tags,
        comment: input.comment,
        carried_from: None,
    };

    create_signature(record)
}

/// Create a new SignatureRecord and add lookup links.
///
/// The caller must provide a valid Ed25519 signature over the file_hash.
/// Validation ensures: signer == author, signature verifies, file_hash is 32 bytes.
///
/// Creates links:
/// - FileHashToSignature: file_hash bytes -> ActionHash (exact verification lookup)
/// - AgentToSignature: AgentPubKey -> ActionHash (signing history)
/// - PerceptualBandToSignature: band bytes -> ActionHash (fuzzy matching, 4 bands if perceptual hash present)
#[hdk_extern]
pub fn create_signature(record: SignatureRecord) -> ExternResult<ActionHash> {
    if record.carried_from.is_some() {
        return Err(wasm_error!("carried records are created through carry_signature"));
    }
    commit_signature(record)
}

/// Commit a SignatureRecord (native or carried) and its lookup links. The
/// signing-history link is from the record's signer: for a carried record
/// that is the original author, so their history finds it on this network.
fn commit_signature(record: SignatureRecord) -> ExternResult<ActionHash> {
    // Commit the entry (validation runs automatically)
    let action_hash = create_entry(&EntryZomes::IntegritySigning(
        EntryTypes::SignatureRecord(record.clone()),
    ))?;

    // Link from file_hash for exact verification lookup
    let file_hash_linkable = ExternalHash::from_raw_36(hash_to_36_bytes(&record.file_hash));
    create_link(
        file_hash_linkable,
        action_hash.clone(),
        LinkTypes::FileHashToSignature,
        (),
    )?;

    // Link from the signer for signing history (re-derived for this DNA's
    // DHT location, as get_signatures_for_agent does for lookups)
    let signer_here = AgentPubKey::from_raw_32(record.signer.get_raw_32().to_vec());
    create_link(
        signer_here,
        action_hash.clone(),
        LinkTypes::AgentToSignature,
        (),
    )?;

    // Create LSH band links for perceptual/fuzzy matching
    if let Some(ref phash) = record.perceptual_hash {
        for band in &phash.bands {
            let band_linkable = ExternalHash::from_raw_36(hash_to_36_bytes_padded(band));
            create_link(
                band_linkable,
                action_hash.clone(),
                LinkTypes::PerceptualBandToSignature,
                (),
            )?;
        }
    }

    Ok(action_hash)
}

// ── Read ────────────────────────────────────────────────────────────

/// Get all signatures for a given file hash.
/// Used by the verification page to look up who signed a file.
#[hdk_extern]
pub fn get_signatures_for_hash(file_hash: Vec<u8>) -> ExternResult<Vec<Record>> {
    if file_hash.len() != 32 {
        return Err(wasm_error!("file_hash must be exactly 32 bytes"));
    }

    let file_hash_linkable = ExternalHash::from_raw_36(hash_to_36_bytes(&file_hash));
    let records = kept_targets(file_hash_linkable, LinkTypes::FileHashToSignature, GetStrategy::default(), GetOptions::default())?;
    // Only signatures of this file.
    Ok(records
        .into_iter()
        .filter(|r| signature_of(r).is_some_and(|s| s.file_hash == file_hash))
        .collect())
}

/// Fuzzy lookup: find signatures with similar perceptual hashes.
/// Accepts the LSH bands from the query file's perceptual hash.
/// Queries each band and returns all candidate signatures (may include duplicates).
/// The caller should compute Hamming distance on the full hash to filter.
#[hdk_extern]
pub fn get_signatures_by_perceptual_bands(bands: Vec<Vec<u8>>) -> ExternResult<Vec<Record>> {
    let mut seen_hashes = std::collections::HashSet::new();
    let mut records: Vec<Record> = Vec::new();

    for band in bands {
        let band_linkable = ExternalHash::from_raw_36(hash_to_36_bytes_padded(&band));
        for record in kept_targets(band_linkable, LinkTypes::PerceptualBandToSignature, GetStrategy::default(), GetOptions::default())? {
            // Deduplicate — same signature may appear via multiple band matches
            if signature_of(&record).is_none() || !seen_hashes.insert(record.action_address().get_raw_39().to_vec()) {
                continue;
            }
            records.push(record);
        }
    }

    Ok(records)
}

/// Get all signatures created by a specific agent.
/// Used for cross-agent signature views (showing linked agents' signatures).
/// The signing DNA is public, so any agent can read another agent's signature links.
///
/// Accepts an AgentPubKey from any DNA context — reconstructs it with the correct
/// DHT location for this DNA using from_raw_32 (the last 4 bytes of a 39-byte
/// AgentPubKey encode a DNA-specific DHT location, so keys from other DNAs need
/// to be re-derived).
#[hdk_extern]
pub fn get_signatures_for_agent(agent: AgentPubKey) -> ExternResult<Vec<Record>> {
    // Re-derive the AgentPubKey for this DNA's DHT location.
    // Input may have DHT location bytes from a different DNA (e.g. identity DNA).
    let local_agent = AgentPubKey::from_raw_32(agent.get_raw_32().to_vec());
    signed_by(local_agent, GetStrategy::default(), GetOptions::default())
}

/// Get all signatures created by the calling agent.
/// Used by the Vault signing history page.
#[hdk_extern]
pub fn get_my_signatures(_: ()) -> ExternResult<Vec<Record>> {
    // Own-agent links and records are always self-authored: read them from
    // the local databases only. A network lookup here can hang for minutes
    // on a cold conductor and never returns anything the chain doesn't
    // already hold.
    let my_pub_key = agent_info()?.agent_initial_pubkey;
    signed_by(my_pub_key, GetStrategy::Local, GetOptions::local())
}

/// Get signatures created by the calling agent since a given timestamp.
/// Used by the API to poll for new signatures that arrived via gossip
/// (e.g. signed in Vault, gossipped to server) for webhook delivery.
/// Returns signatures with signed_at >= since_ms.
#[hdk_extern]
pub fn get_my_signatures_since(since_ms: i64) -> ExternResult<Vec<Record>> {
    // Same self-authored rule as get_my_signatures; records that arrive by
    // gossip are integrated into the local database before they are
    // queryable either way.
    let my_pub_key = agent_info()?.agent_initial_pubkey;
    Ok(signed_by(my_pub_key, GetStrategy::Local, GetOptions::local())?
        .into_iter()
        .filter(|r| signature_of(r).is_some_and(|s| s.signed_at >= since_ms))
        .collect())
}

// ── Revocation (Phase 2 — coordinator functions) ────────────────────

/// Revoke a signature by creating a RevocationEntry.
/// Only the original signer can revoke their own signature.
#[hdk_extern]
pub fn revoke_signature(input: RevokeInput) -> ExternResult<ActionHash> {
    let my_pub_key = agent_info()?.agent_initial_pubkey;

    // Get the original signature record to verify ownership
    let record = get(input.signature_action.clone(), GetOptions::default())?
        .ok_or(wasm_error!("Signature record not found"))?;

    let entry = record
        .entry()
        .as_option()
        .ok_or(wasm_error!("No entry data found"))?;

    let signature_record = SignatureRecord::try_from(entry)
        .map_err(|_| wasm_error!("Entry is not a SignatureRecord"))?;

    if my_pub_key != signature_record.signer {
        return Err(wasm_error!(
            "Only the original signer can revoke this signature"
        ));
    }

    let now = sys_time()?;
    let now_ms = now.as_seconds_and_nanos().0 * 1000
        + (now.as_seconds_and_nanos().1 as i64) / 1_000_000;

    let revocation = RevocationEntry {
        signature_action: input.signature_action.clone(),
        revoked_at: now_ms,
        reason: input.reason,
        carried_from: None,
    };

    let revocation_hash = create_entry(&EntryZomes::IntegritySigning(
        EntryTypes::RevocationEntry(revocation),
    ))?;

    // Link from the original signature to the revocation for lookup
    create_link(
        input.signature_action,
        revocation_hash.clone(),
        LinkTypes::SignatureToRevocation,
        (),
    )?;

    Ok(revocation_hash)
}

/// Get all revocations for a given signature (see `revocations_by_signer`).
#[hdk_extern]
pub fn get_revocations_for_signature(signature_action: ActionHash) -> ExternResult<Vec<Record>> {
    revocations_by_signer(signature_action, GetStrategy::default(), GetOptions::default())
}

/// LOCAL variant for the signer's own view: a signature's revocation can
/// only ever be authored by its signer, so for own records the local
/// database is complete — no network round-trip. The network variant
/// above stays for cross-agent verification surfaces.
#[hdk_extern]
pub fn get_own_revocations_for_signature(
    signature_action: ActionHash,
) -> ExternResult<Vec<Record>> {
    revocations_by_signer(signature_action, GetStrategy::Local, GetOptions::local())
}

// ── Carried records (the move from v1.4, v1.5 and v1.6) ─────────────

/// A carried record's original, as its author signed it on the network it
/// came from: the integrity zome checks all of it (its `CarriedFrom` without
/// the witness, which is the calling agent).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Original {
    /// "1.4" (Holochain 0.6), "1.5" or "1.6" (0.7). A v1.6 original is the
    /// record as v1.6 holds it, whether it was signed there or was itself a
    /// carried copy: the proof inside a copy is checked with it.
    pub dna: String,
    pub action_hash: ActionHash,
    pub author: AgentPubKey,
    pub timestamp: Timestamp,
    #[serde(with = "serde_bytes")]
    pub action: Vec<u8>,
    pub signature: Signature,
    #[serde(with = "serde_bytes")]
    pub entry: Vec<u8>,
}

impl Original {
    fn carried(self) -> ExternResult<CarriedFrom> {
        Ok(CarriedFrom {
            original_dna: self.dna,
            original_action_hash: self.action_hash,
            original_author: self.author,
            original_timestamp: self.timestamp,
            original_action: self.action,
            original_signature: self.signature,
            original_entry: self.entry,
            witness: agent_info()?.agent_initial_pubkey,
            certificate: None,
        })
    }
}

/// Input for carry_signature: the record's fields (`carried_from` `None`)
/// and its original.
#[derive(Serialize, Deserialize, Debug)]
pub struct CarrySignatureInput {
    pub record: SignatureRecord,
    pub original: Original,
}

/// Input for carry_revocation / carry_thumbnail: the fields, with
/// `signature_action` the copy here of the signature the original named (use
/// `get_carried` on that signature's original hash first), and the original.
#[derive(Serialize, Deserialize, Debug)]
pub struct CarryRevocationInput {
    pub signature_action: ActionHash,
    pub revoked_at: i64,
    pub reason: Option<String>,
    pub original: Original,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct CarryThumbnailInput {
    pub signature_action: ActionHash,
    pub thumbnail: String,
    pub updated_at: i64,
    pub original: Original,
}

/// The record's ActionHash on this network for an action hash on the
/// previous one, when THIS agent carried it; `None` otherwise.
///
/// Coordinator rev 2: a LOCAL read. The index link is written by the
/// witness, and the only question the carries ask is "did I carry this
/// already" - a network lookup here waited the full request timeout on a
/// conductor with no warm peers (240 s per record, Vault 1.7.0 live test,
/// 2026-10-26), the same hang the v1.4 self-authored lookups had.
///
/// Coordinator rev 3: this agent's own index links.
#[hdk_extern]
pub fn get_carried(original_action_hash: ActionHash) -> ExternResult<Option<ActionHash>> {
    let me = agent_info()?.agent_initial_pubkey;
    let details = get_links_details(
        LinkQuery::try_new(carried_base(&original_action_hash), LinkTypes::CarriedIndex)?,
        GetStrategy::Local,
    )?;
    for (create, removals) in details.into_inner() {
        if *create.action().author() != me || removals.iter().any(|r| *r.action().author() == me) {
            continue;
        }
        if let ActionData::CreateLink(link) = &create.action().data {
            if let Ok(hash) = ActionHash::try_from(link.target_address.clone()) {
                return Ok(Some(hash));
            }
        }
    }
    Ok(None)
}

fn index_carried(original_action_hash: &ActionHash, new_action_hash: &ActionHash) -> ExternResult<()> {
    create_link(
        carried_base(original_action_hash),
        new_action_hash.clone(),
        LinkTypes::CarriedIndex,
        (),
    )?;
    Ok(())
}

/// Carry a signature with its original. The calling agent is the witness;
/// the signer stays the original author. Idempotent by the original's
/// action hash: a second carry returns the first.
#[hdk_extern]
pub fn carry_signature(input: CarrySignatureInput) -> ExternResult<ActionHash> {
    let original_hash = input.original.action_hash.clone();
    if let Some(existing) = get_carried(original_hash.clone())? {
        return Ok(existing);
    }
    if input.record.carried_from.is_some() {
        return Err(wasm_error!("the record's carried_from is set here, not by the caller"));
    }
    let mut record = input.record;
    record.carried_from = Some(input.original.carried()?);
    let hash = commit_signature(record)?;
    index_carried(&original_hash, &hash)?;
    Ok(hash)
}

/// Carry a revocation with its original (the signer's).
#[hdk_extern]
pub fn carry_revocation(input: CarryRevocationInput) -> ExternResult<ActionHash> {
    let original_hash = input.original.action_hash.clone();
    if let Some(existing) = get_carried(original_hash.clone())? {
        return Ok(existing);
    }
    let revocation = RevocationEntry {
        signature_action: input.signature_action.clone(),
        revoked_at: input.revoked_at,
        reason: input.reason,
        carried_from: Some(input.original.carried()?),
    };
    let hash = create_entry(&EntryZomes::IntegritySigning(EntryTypes::RevocationEntry(revocation)))?;
    create_link(input.signature_action, hash.clone(), LinkTypes::SignatureToRevocation, ())?;
    index_carried(&original_hash, &hash)?;
    Ok(hash)
}

/// Carry a thumbnail with its original (the latest one the previous network
/// held, as a record of its own).
#[hdk_extern]
pub fn carry_thumbnail(input: CarryThumbnailInput) -> ExternResult<ActionHash> {
    let original_hash = input.original.action_hash.clone();
    if let Some(existing) = get_carried(original_hash.clone())? {
        return Ok(existing);
    }
    let thumbnail = SignatureThumbnail {
        signature_action: input.signature_action.clone(),
        thumbnail: input.thumbnail,
        updated_at: input.updated_at,
        carried_from: Some(input.original.carried()?),
    };
    let hash = create_entry(&EntryZomes::IntegritySigning(EntryTypes::SignatureThumbnail(thumbnail)))?;
    create_link(input.signature_action, hash.clone(), LinkTypes::SignatureToThumbnail, ())?;
    index_carried(&original_hash, &hash)?;
    Ok(hash)
}

// ── Seals (v1.7) ────────────────────────────────────────────────────

/// Input for seal: what is sealed (32 bytes), whose seal it is, the time,
/// and the calling device's certificate (`None` only when the identity's
/// own key calls).
#[derive(Serialize, Deserialize, Debug)]
pub struct SealInput {
    pub root: Vec<u8>,
    pub identity: AgentPubKey,
    pub sealed_at: i64,
    pub certificate: Option<SealCertificate>,
}

/// Publish a seal: the calling agent signs the seal's statement with its
/// own key and files the record under its root.
#[hdk_extern]
pub fn seal(input: SealInput) -> ExternResult<ActionHash> {
    if input.root.len() != 32 {
        return Err(wasm_error!("root must be exactly 32 bytes"));
    }
    let my_key = agent_info()?.agent_initial_pubkey;
    let statement = seal_statement(&input.root, &input.identity, input.sealed_at);
    let signature = sign_raw(my_key, statement.into_bytes())?;
    let seal = Seal {
        root: input.root.clone(),
        identity: input.identity,
        sealed_at: input.sealed_at,
        signature: signature.0.to_vec(),
        certificate: input.certificate,
        carried_from: None,
    };
    let hash = create_entry(&EntryZomes::IntegritySigning(EntryTypes::Seal(seal)))?;
    create_link(file_hash_base(&input.root), hash.clone(), LinkTypes::SealRootToSeal, ())?;
    Ok(hash)
}

/// Every seal of a root. Used to check a proof: who sealed it, and when.
#[hdk_extern]
pub fn get_seals_for_root(root: Vec<u8>) -> ExternResult<Vec<Record>> {
    if root.len() != 32 {
        return Err(wasm_error!("root must be exactly 32 bytes"));
    }
    let records = kept_targets(file_hash_base(&root), LinkTypes::SealRootToSeal, GetStrategy::default(), GetOptions::default())?;
    Ok(records
        .into_iter()
        .filter(|r| typed::<Seal>(r, UnitEntryTypes::Seal).ok().flatten().is_some_and(|seal| seal.root == root))
        .collect())
}

// ── Held ────────────────────────────────────────────────────────────

/// Write this agent's word that it holds these records now. Each is read
/// first from this agent's own store, so the word is only given for a
/// record it has and has not refused. Records are listed in order, each once.
#[hdk_extern]
pub fn hold(records: Vec<ActionHash>) -> ExternResult<ActionHash> {
    let mut records = records;
    records.sort();
    records.dedup();
    if records.is_empty() || records.len() > HELD_MAX {
        return Err(wasm_error!(format!("hold takes 1 to {HELD_MAX} records")));
    }
    for hash in &records {
        if !here_and_not_refused(hash) {
            return Err(wasm_error!("a record to hold is not held here"));
        }
    }
    let held = Held { held_at: sys_time()?.as_millis(), records };
    create_entry(&EntryZomes::IntegritySigning(EntryTypes::Held(held)))
}

/// True when this agent's own store has the record and has not refused
/// it. Never asked of the network: a word is for what is here. A record
/// this agent's own checks refused, or that is still waiting for them,
/// is not here.
///
/// What this does not say: that this agent ran the network's rules on
/// the record itself. A record a peer handed over while another was
/// being checked sits in the same store with its author's signature
/// checked and nothing more. So a held record is a word on *when*, never
/// on *whether*: a reader starts from a record it has checked by the
/// rules itself, and asks only the time of this.
fn here_and_not_refused(hash: &ActionHash) -> bool {
    matches!(
        get_details(hash.clone(), GetOptions::local()),
        Ok(Some(Details::Record(details))) if details.validation_status == ValidationStatus::Valid
    )
}

/// The most held records one lookup returns.
const HELD_READ_MAX: usize = 64;

#[derive(Serialize, Deserialize, Debug)]
pub struct FileHeldInput {
    pub record: ActionHash,
    pub held: ActionHash,
}

/// Point a record at a held record that lists it, so a reader finds it.
#[hdk_extern]
pub fn file_held(input: FileHeldInput) -> ExternResult<ActionHash> {
    create_link(input.record, input.held, LinkTypes::RecordToHeld, ())
}

/// The held records that list a record: who says they held it, and by when.
/// Whose word counts is the reader's to decide.
#[hdk_extern]
pub fn get_held_for_record(record: ActionHash) -> ExternResult<Vec<Record>> {
    let records = kept_targets(record.clone(), LinkTypes::RecordToHeld, GetStrategy::default(), GetOptions::default())?;
    let mut seen = Vec::new();
    Ok(records
        .into_iter()
        .filter(|r| typed::<Held>(r, UnitEntryTypes::Held).ok().flatten().is_some_and(|held| held.records.contains(&record)))
        // The same held record linked more than once is one word.
        .filter(|r| {
            let new = !seen.contains(r.action_address());
            seen.push(r.action_address().clone());
            new
        })
        .take(HELD_READ_MAX)
        .collect())
}

// ── A node's word ───────────────────────────────────────────────────
//
// A record's own time is its writer's clock. A peer that is always on
// (a node) gives its word that it held the record by a time of its own.
// The writer asks the node with a direct signal (the conductor carries
// it; no function here is involved), the program that runs the node
// collects what it was asked and writes one `Held` for the lot every ten
// minutes, and the writer finds that record on the node's chain and
// files the link to it. Nothing here makes a node's word count: a reader
// decides whose it believes.

/// Hold those of these records that are in this agent's own store and
/// not refused there, and say which. For the program that runs a node:
/// one it was asked for and does not have yet waits for a later round,
/// and does not stop the rest. A node that stores only part of the
/// network holds only what falls in its part.
#[hdk_extern]
pub fn hold_those_here(records: Vec<ActionHash>) -> ExternResult<Option<(ActionHash, Vec<ActionHash>)>> {
    let mut records = records;
    records.sort();
    records.dedup();
    if records.len() > HELD_MAX {
        return Err(wasm_error!(format!("hold_those_here takes up to {HELD_MAX} records")));
    }
    let here: Vec<ActionHash> = records.into_iter().filter(here_and_not_refused).collect();
    if here.is_empty() {
        return Ok(None);
    }
    let held = Held { held_at: sys_time()?.as_millis(), records: here.clone() };
    Ok(Some((create_entry(&EntryZomes::IntegritySigning(EntryTypes::Held(held)))?, here)))
}

/// The most of a node's held records one search reads.
const HELD_SEARCH_MAX: usize = 200;

#[derive(Serialize, Deserialize, Debug)]
pub struct HeldByInput {
    pub node: AgentPubKey,
    pub record: ActionHash,
    /// Unix milliseconds: held records older than this are not read. The
    /// asker gives a time a little before the record itself was written
    /// (never the time it asked: someone else may have asked first).
    pub since: i64,
}

/// The earliest held record on a node's chain, at or after `since`, that
/// lists this record: its hash, to file with [`file_held`], and its time.
/// Read from the node's own chain as the network holds it, newest first.
#[hdk_extern]
pub fn held_by(input: HeldByInput) -> ExternResult<Option<(ActionHash, i64)>> {
    let held_type: EntryType = UnitEntryTypes::Held.try_into()?;
    let activity = get_agent_activity(input.node.clone(), ChainQueryFilter::new().entry_type(held_type), ActivityRequest::Full, GetOptions::default())?;
    let mut found = None;
    // Each hash once before the cap, so a list padded with repeats reads
    // as far back as an honest one.
    let mut hashes: Vec<ActionHash> = Vec::new();
    for (_, hash) in activity.valid_activity.into_iter().rev() {
        if !hashes.contains(&hash) {
            hashes.push(hash);
        }
        if hashes.len() == HELD_SEARCH_MAX {
            break;
        }
    }
    for hash in hashes {
        let Some(record) = get(hash.clone(), GetOptions::default())? else { continue };
        if record.action().author() != &input.node {
            continue;
        }
        let Some(held) = typed::<Held>(&record, UnitEntryTypes::Held)? else { continue };
        if held.held_at < input.since {
            break;
        }
        if held.records.contains(&input.record) {
            found = Some((hash, held.held_at));
        }
    }
    Ok(found)
}

/// The seals this agent wrote, from its own chain (a local read).
#[hdk_extern]
pub fn get_my_seals(_: ()) -> ExternResult<Vec<Record>> {
    let filter = ChainQueryFilter::new().entry_type(UnitEntryTypes::Seal.try_into()?).include_entries(true);
    query(filter)
}

// ── Export (for future migration) ───────────────────────────────────

/// Export all signature records created by the calling agent.
/// Used for data portability and DNA migration.
#[hdk_extern]
pub fn export_all_data(_: ()) -> ExternResult<Vec<SignatureRecord>> {
    let my_pub_key = agent_info()?.agent_initial_pubkey;
    Ok(signed_by(my_pub_key, GetStrategy::default(), GetOptions::default())?
        .iter()
        .filter_map(signature_of)
        .collect())
}

// ── Thumbnails ─────────────────────────────────────────────────────

/// Set or update the thumbnail for a signature.
/// No ownership check — the agent is authenticated via lair (only the cell
/// owner can create entries). The signature may live on a different conductor
/// (e.g. Website signature edited from Vault), so `get(action_hash)` would
/// fail for cross-conductor action hashes.
#[hdk_extern]
pub fn set_thumbnail(input: SetThumbnailInput) -> ExternResult<ActionHash> {
    let now = sys_time()?;
    let now_ms = now.as_seconds_and_nanos().0 * 1000
        + (now.as_seconds_and_nanos().1 as i64) / 1_000_000;

    let thumbnail = SignatureThumbnail {
        signature_action: input.signature_action.clone(),
        thumbnail: input.thumbnail,
        updated_at: now_ms,
        carried_from: None,
    };

    // Check if a thumbnail already exists (update it). Thumbnail links on
    // own signatures are self-authored — a LOCAL read is complete, and a
    // network read here hung for minutes on cold conductors.
    // Update a thumbnail this agent wrote (readers follow its author's
    // updates).
    let my_pub_key = agent_info()?.agent_initial_pubkey;
    let mine = kept_targets(input.signature_action.clone(), LinkTypes::SignatureToThumbnail, GetStrategy::Local, GetOptions::local())?
        .into_iter()
        .find(|r| *r.action().author() == my_pub_key);

    let thumbnail_hash = if let Some(existing) = mine {
        // An edit updates the latest version, so the edits form one chain.
        let latest = latest_thumbnail(&existing, GetOptions::local())?.unwrap_or(existing);
        update_entry(
            latest.action_address().clone(),
            &EntryZomes::IntegritySigning(EntryTypes::SignatureThumbnail(thumbnail)),
        )?
    } else {
        let hash = create_entry(&EntryZomes::IntegritySigning(
            EntryTypes::SignatureThumbnail(thumbnail),
        ))?;
        // Link from signature to thumbnail
        create_link(
            input.signature_action,
            hash.clone(),
            LinkTypes::SignatureToThumbnail,
            (),
        )?;
        hash
    };

    Ok(thumbnail_hash)
}

/// Get the thumbnail for a signature.
#[hdk_extern]
pub fn get_thumbnail(signature_action: ActionHash) -> ExternResult<Option<Record>> {
    // Thumbnails are written by the signature's owner; for own records the
    // local database is complete. For linked-agent history a remote-authored
    // thumbnail becomes visible once gossip integrates it — additive
    // catch-up, same as the rest of the linked view.
    // The signer's own thumbnail when there is one.
    let thumbnails = kept_targets(signature_action.clone(), LinkTypes::SignatureToThumbnail, GetStrategy::Local, GetOptions::local())?;
    let signer = kept_record(signature_action, GetOptions::local())?
        .as_ref()
        .and_then(signature_of)
        .map(|s| s.signer.get_raw_32().to_vec());
    let by_signer = thumbnails.iter().find(|t| signer.as_deref() == Some(t.action().author().get_raw_32()));
    let Some(first) = by_signer.or(thumbnails.first()).cloned() else {
        return Ok(None);
    };

    latest_thumbnail(&first, GetOptions::local())
}

/// A thumbnail's latest version: from its first record, at each step its
/// author's newest update (a record's updates come in no set order).
fn latest_thumbnail(first: &Record, options: GetOptions) -> ExternResult<Option<Record>> {
    let author = first.action().author().clone();
    let mut current_hash = first.action_address().clone();
    loop {
        match get_details(current_hash.clone(), options.clone())? {
            Some(Details::Record(record_details)) => {
                match record_details.updates.iter().filter(|u| *u.action().author() == author).max_by_key(|u| u.action().timestamp()) {
                    Some(update) => current_hash = update.action_address().clone(),
                    None => return Ok(Some(record_details.record)),
                }
            }
            _ => return Ok(None),
        }
    }
}

// ── Helpers ─────────────────────────────────────────────────────────

// Readers go by the details: a record or link counts as deleted or removed
// when its own author did so, and each record found must be what its
// lookup says it is.

/// A record, unless its own author deleted it. The details are read here
/// first (a node that holds a record is one of its authorities, or wrote
/// it); only a record not held here is asked of the network, whose details
/// read waits on every authority (tens of seconds on a 0.7 network).
fn kept_record(hash: ActionHash, options: GetOptions) -> ExternResult<Option<Record>> {
    let details = match get_details(hash.clone(), GetOptions::local())? {
        Some(details) => Some(details),
        None => get_details(hash, options)?,
    };
    match details {
        Some(Details::Record(details)) => {
            let author = details.record.action().author().clone();
            let deleted = details.deletes.iter().any(|d| *d.action().author() == author);
            Ok((!deleted).then_some(details.record))
        }
        _ => Ok(None),
    }
}

/// The records `base`'s links of `link_type` point at, skipping a link its
/// own author removed and a record its own author deleted.
fn kept_targets(
    base: impl Into<AnyLinkableHash>,
    link_type: LinkTypes,
    strategy: GetStrategy,
    options: GetOptions,
) -> ExternResult<Vec<Record>> {
    let mut records = Vec::new();
    for (create, removals) in get_links_details(LinkQuery::try_new(base, link_type)?, strategy)?.into_inner() {
        let author = create.action().author();
        if removals.iter().any(|r| r.action().author() == author) {
            continue;
        }
        let ActionData::CreateLink(link) = &create.action().data else { continue };
        let Ok(hash) = ActionHash::try_from(link.target_address.clone()) else { continue };
        if let Some(record) = kept_record(hash, options.clone())? {
            records.push(record);
        }
    }
    Ok(records)
}

fn signature_of(record: &Record) -> Option<SignatureRecord> {
    record.entry().as_option().and_then(|e| SignatureRecord::try_from(e).ok())
}

/// `agent`'s signatures: the records its signing-history links point at
/// whose signer is `agent`.
fn signed_by(agent: AgentPubKey, strategy: GetStrategy, options: GetOptions) -> ExternResult<Vec<Record>> {
    let raw = agent.get_raw_32().to_vec();
    Ok(kept_targets(agent, LinkTypes::AgentToSignature, strategy, options)?
        .into_iter()
        .filter(|r| signature_of(r).is_some_and(|s| s.signer.get_raw_32() == raw.as_slice()))
        .collect())
}

/// A signature's revocations: those written by its signer, or by whoever
/// wrote this copy of it (a carried copy's witness, whose own carry of the
/// revocation travels with it).
fn revocations_by_signer(signature_action: ActionHash, strategy: GetStrategy, options: GetOptions) -> ExternResult<Vec<Record>> {
    let Some(signature) = kept_record(signature_action.clone(), options.clone())? else {
        return Ok(Vec::new());
    };
    let Some(signer) = signature_of(&signature).map(|s| s.signer) else {
        return Ok(Vec::new());
    };
    let may_revoke = [signer.get_raw_32().to_vec(), signature.action().author().get_raw_32().to_vec()];
    Ok(kept_targets(signature_action.clone(), LinkTypes::SignatureToRevocation, strategy, options)?
        .into_iter()
        .filter(|r| {
            let names_it = r
                .entry()
                .as_option()
                .and_then(|e| RevocationEntry::try_from(e).ok())
                .is_some_and(|rev| rev.signature_action == signature_action);
            names_it && may_revoke.iter().any(|k| k.as_slice() == r.action().author().get_raw_32())
        })
        .collect())
}

/// Convert a 32-byte hash to a 36-byte ExternalHash representation.
/// ExternalHash uses: 3-byte prefix + 32-byte hash + 1-byte padding.
/// The prefix for ExternalHash is [0x84, 0x24, 0x24].
fn hash_to_36_bytes(hash: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(36);
    bytes.extend_from_slice(&[0x84, 0x24, 0x24]); // ExternalHash prefix
    bytes.extend_from_slice(hash);
    // Pad to 36 bytes if needed (32-byte hash + 3-byte prefix = 35, need 1 more)
    bytes.push(0x00);
    bytes
}

/// Convert a variable-length band to a 36-byte ExternalHash representation.
/// Pads shorter inputs with zeros to fill the 32-byte hash portion.
fn hash_to_36_bytes_padded(data: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(36);
    bytes.extend_from_slice(&[0x84, 0x24, 0x24]); // ExternalHash prefix
    bytes.extend_from_slice(&data[..data.len().min(32)]);
    // Pad to 36 total bytes
    while bytes.len() < 36 {
        bytes.push(0x00);
    }
    bytes
}
