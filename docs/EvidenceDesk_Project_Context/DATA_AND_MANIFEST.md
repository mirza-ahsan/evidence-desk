# Synthetic Data, Timeline and Trusted Manifest

## Input boundary
Support **one documented synthetic JSON artifact format**. No direct acquisition from live browser databases and no multiple browser-specific formats. Package includes the JSON artifact (history, downloads, bookmarks) and a separate trusted manifest.

The exact JSON schema, field names, required/optional fields, limits and event identity rules must be agreed before implementation. Do not let modules invent incompatible schemas.

## Event handling
- Recognize history, download and bookmark event types.
- Preserve source event type and useful source fields.
- Validate required fields and safely handle missing/invalid optional fields.
- Normalize valid timestamps to UTC and preserve original timestamps.
- Document exact duplicate detection.
- Include all three event types in the unified timeline.

**No bookmark fallback:** parsing/storage-only bookmarks would leave FR-4 and T3 partially unmet. Bookmark timeline integration and duplicate handling are required.

## Timestamp policy
Convert timestamps with explicit offsets to UTC. Fixtures should include ISO-8601 `Z` and explicit offsets. For timezone-naive timestamps, either require an explicit timezone or reject them; never silently guess. Preserve original timestamp. Document invalid timestamp behavior.

## Deduplication — team decision required
Agree fields defining an exact duplicate for each event type, whether cross-type duplicates are possible, how conflicts are treated and what source records are retained. Identical URLs alone do not necessarily mean duplicates; visits at different times may be distinct. Do not invent the fingerprint before agreement.

## Trusted manifest
**Creation:** trusted fixture-preparation process creates the manifest after generating the approved artifact.  
**Separation:** keep manifest as a separate file and protect its reference copy in a controlled fixture directory/read-only location. Never derive the expected digest from the uploaded artifact during verification.  
**SHA-256 proves:** uploaded bytes match the expected digest recorded in the manifest, if they match. A mismatch means bytes differ.  
**SHA-256 does not prove:** creator identity, trustworthy origin, provenance, or that artifact and manifest were not both replaced before submission. If one person can replace both before upload, the comparison does not establish authenticity. Digital signatures/full chain-of-custody are outside this MVP.

## Manifest schema
A minimal manifest may include schema/version, artifact identifier or filename, expected SHA-256 digest and optional fixture-preparation metadata. These are proposals, not finalized field names. Agree the format and validation rules before coding.

### Local registration workflow

Create a case in the web app and copy its case number. The local operator
registers a manifest from the protected fixture directory:

```sh
uv run evidence-desk register-manifest --case CASE_NUMBER /path/to/trusted-manifest.json
```

The command uses the existing manifest parser and stores a case-specific copy
of the expected digest. The case owner can review the registered filename,
digest, and schema version on the case page. Keep source manifests under
operator control. Access to the CLI or database is part of the trust boundary.

Registering the same reference again is safe. A different manifest for the same
case and filename is rejected. The command records successful registrations in
the audit log. Registration does not verify artifact bytes. The manifest schema
still needs team ratification before browser upload depends on it.
