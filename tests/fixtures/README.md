# Test fixtures

These are synthetic inputs, trusted manifests and expected outcomes. They are defined by `docs/contracts/artifact-and-manifest.md` §4 and generated deterministically by `scripts/make_fixtures.py` (session S03).

```text
tests/fixtures/
├── normal/      # normal-01 … normal-04
├── adverse/     # adverse-01 … adverse-04 (03 matches only in bookmarks; 04 sits exactly on the threshold)
├── edge/        # timezones, missing fields, duplicates, timestamps with no timezone
├── security/    # tampered, malformed, wrong schema, not JSON, empty
├── manifests/   # <id>.manifest.json for every fixture except security-tampered
└── expected/
    └── outcomes.json
```

Oversized and too-many-events inputs are generated inside tests and never committed. Do not add real browsing data. Do not hand-edit generated files: change the generator and run it again.
