# Security Policy

## Reporting a vulnerability

Please do not open a public issue for a security problem. Report it privately in one of two ways:

- **GitHub:** open the **Security** tab of this repository and choose **Report a vulnerability**. Only you and we can see the report.
- **Email:** security@flowsta.com

Please include what you found, the version, the steps to reproduce it, and what it could lead to.

## What to expect

- We reply within five working days to say we have your report.
- We tell you what we found and when a fix is planned.
- Once a fix is released we publish a security advisory and credit you in it, unless you prefer not to be named.
- We do not run a bug bounty program and do not pay for reports.

## Please

- Test only with your own accounts, identities and devices.
- Do not access or change other people's data, and do not disrupt the live service.
- Give us time to release a fix before you publish.

## Supported Versions

| Version | Status | Support |
|---------|--------|---------|
| v1.4 | ✅ Current | Actively maintained |
| v1.3 | ⚠️ Deprecated | Security fixes only |
| v1.2 | ⚠️ Deprecated | Security fixes only |
| v1.1 | ❌ End of Life | No support |
| v1.0 | ❌ End of Life | No support |

## Security Model

### Public by Design

The **Flowsta Signing DNA** stores signatures on a **public DHT** by design. A signature isn't useful if it can't be verified by anyone.

- ✅ All signatures are **fully readable by anyone** on the DHT
- ✅ **Every signature is cryptographically bound** to its signer's Ed25519 agent key
- ✅ **Censorship-resistant** — once published, signatures cannot be deleted
- ✅ **Revocation is itself a signed action** — it doesn't delete the original, it publishes a counter-entry

### What's Stored

✅ **By design** (public and permanent):
- SHA-256 file hashes
- Ed25519 signatures by the signer's Holochain agent key
- Intent strings (`Authorship`, `Approval`, `Witness`, `Receipt`, `Agreement`)
- AI generation disclosure (`None`, `Assisted`, `Generated`)
- Content rights manifests (license, AI training policy)
- Perceptual hash bands (for fuzzy lookup of modified images/audio/video)
- Revocation entries (action hash + optional reason)
- Signer-attached thumbnails (≤ 15 KB data URIs)

❌ **Never store on this DNA** (use the Private DNA instead):
- Email addresses or email hashes
- Personal Identifiable Information (PII)
- Authentication credentials
- Recovery phrases
- Display names or personal identifiers

### Critical Property: Signatures Are Forever

Once a signature is committed to the DHT, it is **public and permanent**. This is the point — verifiers need to be able to check it. Design accordingly:

- Users who sign something are committing to a public, immutable record
- Revocation does not delete — it publishes a new entry that anyone checking the signature will see alongside it
- Applications integrating Sign It should make this clear to users before they sign

## Known Security Considerations

### 1. DHT Data is Permanent

Once data is published to the DHT, it **cannot be fully deleted**. Other nodes may retain copies. This is by design for signatures (the whole point is verifiability after the fact), but integrators should be explicit with users about what signing means.

### 2. Only the Signer Can Sign

Signatures are created using the signer's own Holochain agent private key, which lives in Lair keystore on the signer's machine. The signing API requires authentication (JWT session or OAuth with `sign` scope); the public DHT rejects any signature not cryptographically bound to its signer's agent key.

### 3. Only the Signer Can Revoke

Revocation entries must be signed by the same agent key that created the original signature. Others cannot revoke a signature they did not create.

### 4. Thumbnail Integrity

Thumbnails are stored as data URIs attached to a signature by the original signer only. They are not content-verified against the signed file — they are a visual aid chosen by the signer, not a proof.

### 5. Agent Keys

Holochain agent keys (public keys) are visible on the DHT. This is expected and does not compromise security:
- They are designed to be public
- They're used for signing DHT operations
- Private keys are stored securely in Lair keystore

## Security Best Practices for Integrators

If you're integrating this DNA into your application:

### ✅ Do:
- Validate all data before storing on DHT
- Be explicit with users that signatures are public and permanent
- Verify signatures against the signer's agent public key before trusting them
- Treat revocation as a signal to check, not a guarantee of deletion
- Implement rate limiting on write operations

### ❌ Don't:
- Store PII on this DNA (use the [Private DNA](https://github.com/WeAreFlowsta/flowsta-private-dna))
- Assume a signature is valid without verifying the agent key
- Assume a revoked signature is gone — it's visible forever, with a revocation beside it
- Trust DHT data without validation
- Use v1.0 or v1.1 (deprecated)

## Vulnerability Examples

### High Severity
- Ability to forge a signature under another user's agent key
- Ability to revoke another user's signature
- DOS attacks that prevent DHT operations
- Data injection attacks that corrupt signature entries

### Medium Severity
- Information disclosure beyond public DHT design
- Validation bypass on content rights or intent fields
- Improper error handling leaking internal state

### Low Severity
- Documentation errors
- Non-exploitable edge cases
- Performance issues without security impact

---

**Maintained by**: [Flowsta Security Team](https://flowsta.com)
