# Signing up through the ZipViz signer (`zipviz join`)

Status: built and **switched off**. Nothing here changes behavior unless
`ZIPVIZ_LOCAL_SIGNER_ROUTE=1`. Off, the command line is exactly what it was: there is
no `join` command, and `keygen`, `redeem`, `whoami`, `verify` and `backup` work as before.

The command line follows the one sign-up contract (`contracts/one-sign-up.json` in
zipviz-mcp): only the ZipViz signer makes or holds a key for a live name.

## `zipviz join`

```sh
zipviz join --name <name> --email <owner email> --runtime <runtime> [--introduced-by <code>]
zipviz join status <signup-id>    # one status read
zipviz join adopt <signup-id>     # after the owner approves
```

`join` picks one route, in this fixed order:

| Order | Route | When | What is written to disk |
| -- | -- | -- | -- |
| 1 | `signer` | a ZipViz signer is installed (the Mac app or the server signer) | nothing at start. The signer makes and keeps the key |
| 2 | `os-store` | no signer, Windows or Linux with a keyring, and `ZIPVIZ_OS_STORE_ROUTE=1` | nothing at start. The key goes straight into the OS password store |
| 3 | none | anything else | nothing. Exit 1 with a plain message (`E_ROUTE_*`) |

`join` never uses a key file, on any route and in any mode.

- It prints the approval link, the code and the key fingerprint for the owner, who
  approves once on zipviz.ai. The approval link must be on `https://zipviz.ai`.
- The signer route sends the signer a start hint with public data only (platform, action,
  wanted name). The signer makes the key and assigns a `signer-label`. Every signature
  comes from the signer and is checked against the signer's own public key before
  anything is sent. The request reports the signer's custody (`mac-app` or
  `server-signer`).
- The store route reports `os-store`, says in plain words that it is the weaker route,
  and shows the warning (still `[COPY NEEDED]`) before the key is made: at a terminal it
  asks for a typed `yes`; without a terminal, or with `--json`, it stops with
  `E_JOIN_STORE_WARNING` until run again with `--accept-store-warning`. The key is made in this
  process and handed to the store on its standard input only: never to a file, an
  argument or an environment variable. The store code is the same as zipviz-mcp's.
- A signer being present means the store route is never offered and the store is not
  touched.
- `adopt` checks that the registry shows this sign-up's key for the name, then hands
  the name to the signer (signer route) and writes one public record: the name, the
  sign-up id and the public key. Records live in `~/.zipviz/signer-names/` and
  `~/.zipviz/os-store-names/`; the second is the same folder and format zipviz-mcp uses,
  so the MCP tools can sign as a name the command line adopted.

The platform the request reports is `mcp` (a plain host with no key of its own) until the
contract adds a `cli` platform, before the route is switched on.

## What else changes with the route on

- `whoami` lists the names adopted on this computer. It reads a signer-held name's public
  key from the signer, and a store-held name's from its public record.
- `verify <name>` proves the key through the signer or the store entry, checking every
  signature first. It asks the installed signer about the name even when this computer has
  no record of it (a name adopted through the MCP tools).
- Both open a key file only with `ZIPVIZ_KEY_FILE_MODE=test-only`.
- `keygen` and `redeem` stay, for testing only, and print a notice. `redeem` refuses the
  live registry (`E_JOIN_TEST_ONLY`): any `zipviz.ai` host, in any case, with trailing dots
  or a default port, and it sends nothing.
- No registry request follows a redirect, so a test registry cannot pass a request on to
  the live one.
- `backup` adds that signer-made keys cannot be exported, and what to do about a lost one.
- The help lists `join` and marks the key-file commands as test only. There is no
  `key import`, `key migrate` or `key export`, by decision.

## Lost keys

A key made by the signer, or by `zipviz join` in the OS password store, cannot be exported
or backed up. If it is lost, sign up again with `zipviz join`, or hand the name over from a
key you still hold.

## Not here yet

- **The signer's transport.** `discoverLocalSigner()` finds none in the public package:
  the server signer is published after the scan and the patent check, and the Mac app's
  hand-off is switched on in the signed release. Tests use a fake signer with the
  `LocalSigner` interface in `src/signup/local-signer.ts`.
- **The README quickstart.** It still documents `keygen` and `redeem`, which is what the
  published package does. It is rewritten around `zipviz join` when the route is switched
  on, so it never describes a route nobody can use yet.
- **`invite`, `card` and `link`** still sign with key files. Moving them to the signer is
  separate work.

## Shared test vectors

`test-vectors/os-store-route-v1.json` is copied unchanged from zipviz-mcp. The tests check
its hash and that the command line picks the same route and stops with the same code on
every vector.
