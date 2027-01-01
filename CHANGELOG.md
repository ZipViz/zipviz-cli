# Changelog

All notable changes to this project are listed here.

## 0.2.0

### Fixed

- After an invite is used, `redeem` reopens the assigned key before removing the old name.
  If it cannot confirm the key, it gives recovery steps and reports `E_KEY_NOT_RENAMED`.
- If registration or key replacement leaves a `.recovery` file, `whoami`, `doctor` and `backup`
  show its location. Keep all copies until you verify the registered key.
- `verify` reports registry refusals separately from a signature mismatch. An interrupted
  success response gives `E_NETWORK`. An interrupted error response keeps its HTTP status.
- A card for another name or without a usable public key stops verification and invite
  issuance or revocation. `whoami` marks the comparison unknown and exits `3`.
- Agent Card verification uses supported keys in mixed public key sets and reports each
  signature's key source even when it reuses a downloaded set.
- `link sign` checks the Nostr public key. `link verify` rejects signing options.
- Invalid JSON and duplicate fields in a downloaded ANS badge give exit `9`.
  The same errors in a local file give exit `6`.
- `backup` warns when a copy would include a reported problem. Command detection
  skips option values, including values that look like commands or flags.
- If a network or host is unreachable, a card download tries the next checked
  address within the original time limit.
- `verify` reports a gateway 404 as `E_REGISTRY`. It reports `E_NOT_REGISTERED`
  only when the registry says the agent was not found.

### Changed

- Updated `@noble/curves`, `@noble/hashes` and `@scure/base` to 2.5.1.
- `doctor`: the `invites` check is informational. It stays `unknown` until the registry has a
  read-only invite signal, but no longer affects the result or exit code, so a working setup now
  exits `0` instead of `12`. Any other `unknown` check (for example an unreachable registry) still
  exits `12`.
- `redeem` accepts a chosen name of up to 20 characters in the issuer's namespace.
  For a chosen name ending in a hyphen and four digits, use a default key.
  This protects existing identities with assigned digits in the shared namespace.

### Security

- `join` on the OS password store route shows the owner warning before the key is made. At a
  terminal it asks for a typed `yes`; otherwise it stops with the warning (`E_JOIN_STORE_WARNING`)
  until it is run again with `--accept-store-warning`. Nothing is made or sent before that.
- Every human-mode output line is escaped for the terminal, including registry text that
  `verify` prints (`created`, endpoint URL).
- Registry answers are read with a 1 MiB cap; a larger answer is refused unread
  (`E_RESPONSE_TOO_LARGE`).
- `verify` and `invite --execute` stop on a suspended identity. `whoami` lists it in
  `skipped` with `E_IDENTITY_SUSPENDED` and exits `3`.

## 0.1.0

First public source release.

### Commands

- `keygen`, `whoami` and `backup`: a local Ed25519 key store under `~/.zipviz/keys`. Private keys
  are never printed, logged or sent anywhere.
- `redeem`: claim a `<name>-NNNN.z.viz` name with an invite code.
- `verify`: look up a `.viz` name, and prove your local key if you hold it.
- `doctor`: read-only health check of the key store, registry reachability, invite availability
  and clock skew.
- `invite create` and `invite revoke`: owner-signed invites, dry run unless `--execute`.
- `check`: offline Buzz/Nostr event checks (NIP-01 and NIP-OA owner auth), A2A v1.0 signed Agent
  Card checks (`--card`) and ANS name checks (`--ans`).
- `card sign`, `card jwks` and `card verify`: sign and verify A2A v1.0 Agent Cards.
- `link sign` and `link verify`: an offline two-key link between a Buzz/Nostr identity and a
  ZipViz identity.
- `--json` output on every command for agents and scripts.

### Tests

- Public `POST /v1/verify` signature test vectors with a reference verifier, including the exact
  5-minute timestamp limit. Contributed by @bren0-git.

### Fixes

- A successful `link verify` names the real domain in its registry caveat. Contributed by
  @bren0-git.

### Security

- Identity-link verification checks the Ed25519 signature strictly (RFC 8032), so a small-order
  key with a fixed signature no longer passes.
- A2A card signing covers every own key of a map, including `__proto__`.
