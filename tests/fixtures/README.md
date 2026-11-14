# Test fixtures

Sanitized, synthetic inputs and expected outcomes will live here once the artifact and
manifest schemas are ratified.

Planned layout:

```text
tests/fixtures/
├── normal/          # valid history, download, and bookmark records
├── adverse/         # seeded rule matches, including at least one bookmark
├── missing-fields/  # missing optional and malformed required fields
├── duplicate/       # exact duplicates across all event types
├── security/        # tampered, malformed, oversized, repeated submissions
└── expected/        # one expected-outcome document per fixture
```

Do not add real browsing data. Keep expected outcomes deterministic and free of secrets.
