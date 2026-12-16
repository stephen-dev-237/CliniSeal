# CliniSeal

CliniSeal is a local synthetic insurance evidence lab. Sign 100 observations, authorize a limited disclosure, verify a range without showing the measurement, then correct the source and follow affected receipts. No package installation is required with Node.js 24.

## Run the workspace

Run `node server.js` or double-click **Start.cmd** on Windows. Open the complete **demo** link printed in the terminal. Select **Create one** and choose a username and password (12 or more characters). The link supplies your role invitation. You can also use Continue with invitation. The other links restrict access by role. Keep the terminal private. Stop with Ctrl+C. Signing identities and data survive restarts under .local/live. Access tokens change on each launch.

1. Sign the report. The fixture contains a glucose observation, an HbA1c observation and 98 synthetic haemoglobin observations.
2. Request the hidden glucose range. The inclusive bounds of 100 and 150 mg/dL are an arbitrary test predicate. Allow one release, review the proof, release it and verify the receipt. Each proof operation takes several seconds.
3. Repeat with exact values for two disclosed observations. Compare the receipts.
4. Change obs-0 to 151 and sign the correction. After the worker runs, refresh. Both original receipts require review. Verify one online to see superseded. Offline verification reports unknown currency. A fresh hidden-range request now fails at proof generation.
5. Verify witnessed history. Switch to Beacon Lab for an independent issuer.

## Reproduce from the terminal

```sh
node --test
node demo.js
node verify.js exports/range/receipt.json exports/range/trust.json exports/range/registry.pem exports/range/policy.json
node benchmark.js
node browser-check.mjs
```

The demo creates a temporary installation and writes pre-correction packages under exports. It prints affected receipts after correction. The verifier only needs verify.js, verifier.js, core.js and range.js. For genuine trust separation, provision registry.pem and your expected policy independently. The example files originate from the demo. Use the literal argument embedded as the second argument to read a dashboard export's signed trust snapshot. Supply a separate pin and policy. The registry snapshot reports its signing time. Offline checks cannot detect subsequent revocations or corrections.

Browser checks launch headless Edge with a temporary profile. Set EDGE_PATH for a nonstandard installation. The optional Compose jobs run isolated terminal demonstrations and tests with `docker compose run --rm workflow` and `docker compose run --rm checks`. The interactive server runs on loopback on the host.

## Evidence and trust

* Two laboratory processes, hospital, payer, consent, registry, audit and witness run as separate Node workers with per-process SQLite files. The coordinating process authenticates role tokens, signs local HTTP commands and checks signed responses. It serializes actions. All processes share one OS user. The controller is trusted and can see the source report.
* reports.js accepts a narrow synthetic FHIR collection with a DiagnosticReport and linked numeric Observations for the configured patient, encounter and organization. Supported LOINC codes are 1558-6, 4548-4 and 718-7 with the fixture units. Input is converted to thousandths from parsed numeric values. This adapter assumes synthetic input and does not validate general FHIR profiles.
* Each leaf includes metric, unit, scale, observation identity, collection time and a fresh Pedersen commitment. SHA-256 hashes domain-separated leaf and parent arrays. Odd nodes advance unchanged. The lab signs the root, subject, encounter, report, revision, issuer and key identifier using Ed25519. core.js sorts object keys for this protocol's restricted JSON. Signatures use compact UTF-8 JSON bytes.
* The hidden predicate uses two nonnegative distances to public bounds. Each distance is represented by weighted bit commitments whose product must match the adjusted lab commitment. A Fiat–Shamir Schnorr OR proof binds each bit to the certificate, authorization, leaf, side and position. Secrets and raw measurements stay out of the range package. The lab generates proofs. The metric, range, timestamps, identifiers and success of the predicate remain public. This custom BigInt proof is experimental, variable-time and unaudited.
* An authorization binds one request to a root, insurer, purpose, claim, fields and expiry. Withdrawal is possible before consumption. The release digest binds the preview. Retrying an identical release returns its stored packet. A crash after consent consumption may require retrying before expiry or issuing a new request.
* Corrections supersede the whole signed report. Every dependent receipt is flagged, including when another field changed. SQLite transactions persist events together with state. The relay retries unacknowledged events and consumers deduplicate. Review flags are eventual. Online verification uses a fresh signed status challenge.
* The log records hashes of signed events. Its witness retains a checkpoint and verifies the prefix on each subsequent checkpoint. Exports contain the full sequence of opaque hashes plus the signed receipt event. The verifier recomputes the tree and checks that event against the actual receipt. Keep a previous signed head for cross-checking with audit(). The local witness shares the host's rollback risk.

## HTTP commands

POST JSON to /api/{action} with Authorization Bearer followed by the role token. Use state for the role-filtered workspace. Request IDs are durable. Select lab or lab2 with the lab field.

| Role | Actions | Inputs |
|---|---|---|
| Laboratory | issue, correct | optional bundle, or observation id, revision and value |
| Laboratory | rotate, revoke | rotate returns previous key ID, revoke accepts that retired id |
| Payer | request, verify, export | mode exact or range and optional request id, then id and optional offline flag |
| Patient | grant, withdraw | request id and optional seconds between 1 and 3600 |
| Hospital | preview, release | request id, then id and reviewed digest |
| Auditor | audit, trust | empty object |
| Demo | pause, flush | paused boolean, optional interrupt to simulate a lost acknowledgement |

Use synthetic records only. Private keys are stored locally in SQLite under the current account. No external identity provider, managed key vault, production authorization, independent operational witness or third-party cryptographic review is included. The local pipeline uses Node JavaScript, SQLite and a durable polling relay. Measurements in benchmark.js cover local operations and Merkle leaf counts, not concurrent patient workloads.

## Render demo hosting

Deploy render.yaml from the root of a connected Git repository. Free hosting uses ephemeral storage. Restarts and redeploys can erase SQLite accounts, keys and reports. Keep the role links in service logs private. For Google sign-in, configure GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET in the service environment and register https://YOUR-HOST/auth/callback with Google. Open an invitation link for first use. Use synthetic data only.
