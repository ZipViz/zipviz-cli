import { homedir } from "node:os";
import path from "node:path";
import { Api, DEFAULT_API, parseApiOrigin, type FetchFn } from "./api.js";
import { flagValue, GLOBAL_FLAGS, parseArgs, type FlagSpec } from "./args.js";
import * as commands from "./commands.js";
import { cardCommand, checkCard } from "./card.js";
import { CliError, writeFailure } from "./errors.js";
import { KeyStore } from "./keys.js";
import { Output, type Result, type Writer } from "./output.js";
import { createInterface } from "node:readline/promises";
import { escapeTerminal } from "./terminal.js";
import { checkAns } from "./ans/command.js";
import { check, MAX_INPUT_BYTES, readLimited } from "./check.js";
import { linkCommand } from "./link/index.js";
import { doctor } from "./doctor.js";
import { backup } from "./backup.js";
import type { NetDeps } from "./net/fetch.js";
import { VERSION } from "./version.js";
import { join } from "./signup/join.js";
import type { LocalSigner } from "./signup/local-signer.js";
import { signerRouteEnabled } from "./signup/local-signer.js";
import type { ToolRunner } from "./signup/os-store.js";
import * as routed from "./signup/routed.js";

export { VERSION };

export type Deps = {
  fetch: FetchFn;
  stdout: Writer;
  stderr: Writer;
  /** Directory holding `keys/`; defaults to ~/.zipviz. */
  zipvizHome: string;
  readStdin?: () => Promise<Uint8Array>;
  net?: NetDeps;
  /** Local clock in epoch ms; `doctor` uses it to measure skew. Defaults to Date.now. */
  now?: () => number;
  /** Environment the sign-up route reads its switches from. Defaults to process.env. */
  env?: Readonly<Record<string, string | undefined>>;
  /** Defaults to process.platform. */
  platform?: string;
  /** Undefined: discover the installed ZipViz signer. Null: none. Tests pass a fake. */
  signer?: LocalSigner | null;
  /** Runs one OS password store tool; tests pass a fake store. */
  storeRunner?: ToolRunner;
  /** Whether this machine has an OS password store, without touching it. */
  storeAvailable?: () => boolean;
  uuid?: () => string;
  /**
   * Asks one question at an interactive terminal and returns the typed line.
   * Undefined when there is no terminal (a pipe, CI or an agent): nothing is asked.
   */
  ask?: (question: string) => Promise<string | null>;
};

export const USAGE = `zipviz ${VERSION} — local Ed25519 identity for the ZipViz .viz registry

usage:
  zipviz keygen [--name <label>] [--force]     create a local key; prints the public key only
                                               --force replaces a key; if that would or may lose a
                                               registered name, it stops unless you add --lose-name
  zipviz redeem <code> --name <chosen name>    redeem an invite and print the assigned domain
  zipviz verify <name>                         look up a .viz name (and prove your local key, if you hold it)
  zipviz whoami [--name <full name>]           local keys and their registry status; with --name, save your
                                               key under that name if the registry lists it with your key
                                               (for a sign-up whose answer never came)
  zipviz doctor                                read-only health check: key store safety, registry
                                               reachability, invite availability, clock skew
                                               exit 0 nothing failed or unknown, apart from the
                                               informational invites check; 11 a check failed;
                                               12 none failed but another check is unknown
  zipviz backup                                where your keys live and how to back up / restore them
                                               (prints guidance only; never reads or copies key bytes)
  zipviz check <file|->                       verify a Buzz/Nostr event offline (NIP-01 + NIP-OA owner auth)
  zipviz check --card <domain> [--key <file> | --jwks <file>] [--allow-jku-host <host>]... [--require-all]
                                               fetch and verify an A2A v1.0 signed Agent Card
  zipviz check --ans <ans-name> --ca <pem> --ra-jwk <file> --kms-jwk <file> (--bundle <file> | --cert <pem> (--badge <file> | --badge-url <https-url>))
                                               check an ANS name; trust anchors are the pinned files, not the bundle
  zipviz card sign <card.json|-> --key <file> [--kid <kid>] [--jku <https-url>] [--append]
  zipviz card jwks --key <file> [--kid <kid>]
  zipviz card verify <card.json|-> (--key <file> | --jwks <file>) [--require-all]
  zipviz link sign <domain> --nostr-pubkey <hex> [--issued-at <unix-seconds>]
  zipviz link verify <file|->                  verify a Buzz<->ZipViz identity link offline (both signatures)
  zipviz invite create <issuer> [--ttl <s>] [--aud <host>] [--execute]
  zipviz invite revoke <issuer> --invite-id <uuid> [--aud <host>] [--execute]
                                               owner-signed; dry run unless --execute;
                                               aud defaults to the --api host

global options:
  --api <origin>   registry origin (default ${DEFAULT_API}; https, or http://localhost / http://127.0.0.1)
  --json           machine-readable output on stdout (for agents and scripts; check the exit code too)
  --help           show this help

Keys live in ~/.zipviz/keys and never leave this machine.
There is no register command: direct registration is operator-gated, not self-serve.`;

/**
 * Help with the local signer route on (ZIPVIZ_LOCAL_SIGNER_ROUTE=1). There is
 * no key import, migrate or export command, by decision.
 */
export const USAGE_SIGNER_ROUTE = `zipviz ${VERSION}: identity for the ZipViz .viz registry, kept by the ZipViz signer

usage:
  zipviz join --name <name> --email <owner email> --runtime <runtime> [--introduced-by <code>]
              [--accept-store-warning]
                                               sign up: the ZipViz signer makes and keeps the key, and
                                               this prints the approval link, code and key fingerprint
                                               for the owner. No signer on Windows or Linux with a
                                               keyring: the OS password store holds the key (the
                                               weaker route). The owner sees a warning first and must
                                               type yes, or pass --accept-store-warning, before the
                                               key is made. No private key is written to a file.
  zipviz join status <signup-id>               check a sign-up once
  zipviz join adopt <signup-id>                after the owner approves: check the registry and take the name
  zipviz verify <name>                         look up a .viz name (and prove the key, if this computer holds it)
  zipviz whoami                                names adopted on this computer and their registry status
  zipviz keygen [--name <label>] [--force]     test only: create a key file
  zipviz redeem <code> --name <chosen name>    test only: claim an invite with a key file (never the live registry)
  zipviz doctor                                read-only health check
  zipviz backup                                key files and how to back them up (test only); signer-made
                                               keys cannot be exported
  zipviz check <file|->                       verify a Buzz/Nostr event offline (NIP-01 + NIP-OA owner auth)
  zipviz check --card <domain> [--key <file> | --jwks <file>] [--allow-jku-host <host>]... [--require-all]
  zipviz check --ans <ans-name> --ca <pem> --ra-jwk <file> --kms-jwk <file> (--bundle <file> | --cert <pem> (--badge <file> | --badge-url <https-url>))
  zipviz card sign|jwks|verify ...             as above
  zipviz link sign|verify ...                  as above
  zipviz invite create|revoke <issuer> ...     as above

runtimes: claude, codex, buzz, openclaw, hermes, other

global options:
  --api <origin>   registry origin (default ${DEFAULT_API}; https, or http://localhost / http://127.0.0.1)
  --json           machine-readable output on stdout (for agents and scripts; check the exit code too)
  --help           show this help

Keys made by the signer never leave it and cannot be exported. If one is lost, sign up again
with zipviz join, or hand the name over from a key you still hold.`;

type Command = { spec: FlagSpec; handler: (ctx: commands.Context, deps: Deps) => Promise<Result> };

const COMMANDS: Record<string, Command> = {
  keygen: { spec: { bool: ["force", "lose-name"], value: ["name"] }, handler: commands.keygen },
  redeem: { spec: { value: ["name"] }, handler: commands.redeem },
  verify: { spec: {}, handler: commands.verify },
  whoami: { spec: { value: ["name"] }, handler: commands.whoami },
  doctor: { spec: {}, handler: doctor },
  backup: { spec: {}, handler: backup },
  check: {
    spec: {
      bool: ["require-all"],
      value: ["card", "key", "jwks", "ans", "bundle", "cert", "ca", "badge", "badge-url", "ra-jwk", "kms-jwk"],
      repeat: ["allow-jku-host"],
    },
    handler: check,
  },
  card: {
    spec: { bool: ["append", "require-all"], value: ["key", "kid", "jku", "jwks"] },
    handler: cardCommand,
  },
  invite: { spec: { bool: ["execute"], value: ["ttl", "invite-id", "aud"] }, handler: commands.invite },
  link: { spec: { value: ["nostr-pubkey", "issued-at"] }, handler: linkCommand },
};

/** Only with the local signer route on. */
const JOIN_SPEC: FlagSpec = { bool: ["accept-store-warning"], value: ["name", "email", "runtime", "introduced-by"] };

// Skip option values during command discovery, even when they look like flags.
const VALUE_OPTIONS = new Set([
  ...GLOBAL_FLAGS.value,
  ...[...Object.values(COMMANDS).map((command) => command.spec), JOIN_SPEC]
    .flatMap((spec) => [...(spec.value ?? []), ...(spec.repeat ?? [])]),
].map((name) => `--${name}`));

function optionAndCommandIndexes(argv: readonly string[]): number[] {
  const indexes: number[] = [];
  for (let i = 0; i < argv.length; i++) {
    indexes.push(i);
    if (VALUE_OPTIONS.has(argv[i]!)) i++;
  }
  return indexes;
}

export function defaultDeps(): Deps {
  return {
    fetch: (input, init) => fetch(input, init),
    stdout: (s) => process.stdout.write(s),
    stderr: (s) => process.stderr.write(s),
    zipvizHome: path.join(homedir(), ".zipviz"),
    readStdin: () => readLimited(process.stdin, MAX_INPUT_BYTES),
    ...(process.stdin.isTTY && process.stderr.isTTY ? { ask: askAtTerminal } : {}),
  };
}

/** One line from the terminal, with the question on stderr. */
async function askAtTerminal(question: string): Promise<string | null> {
  const prompt = createInterface({ input: process.stdin, output: process.stderr, terminal: true });
  try { return await prompt.question(question); } catch { return null; } finally { prompt.close(); }
}

export async function run(argv: readonly string[], deps: Deps): Promise<number> {
  const env = deps.env ?? process.env;
  const signerRoute = signerRouteEnabled(env);
  const usage = signerRoute ? USAGE_SIGNER_ROUTE : USAGE;
  const json = argv.includes("--json");
  const out = new Output(json, deps.stdout, deps.stderr);
  const ask = deps.ask;
  // JSON callers are programs: they are never prompted.
  const confirmStoreWarning = json || !ask ? undefined : async (lines: readonly string[]) => {
    for (const line of lines) deps.stderr(`${escapeTerminal(line)}\n`);
    const answer = await ask("Type yes to keep the new key in this computer's password store: ");
    return answer?.trim() === "yes";
  };
  const signup = {
    env, platform: deps.platform ?? process.platform, zipvizHome: deps.zipvizHome, signer: deps.signer,
    storeRunner: deps.storeRunner, storeAvailable: deps.storeAvailable, uuid: deps.uuid, now: deps.now, confirmStoreWarning,
  };
  const indexes = optionAndCommandIndexes(argv);
  const has = (flag: string) => indexes.some((i) => argv[i] === flag);
  const nameIndex = indexes.find((i) => !argv[i]!.startsWith("-")) ?? -1;
  const name = nameIndex === -1 ? undefined : argv[nameIndex];
  let label = name ?? "zipviz";
  try {
    if (has("--version")) {
      return out.success("version", { data: { version: VERSION }, lines: [VERSION] });
    }
    const command: Command | undefined = name === undefined ? undefined
      : signerRoute && name === "join" ? { spec: JOIN_SPEC, handler: (ctx) => join(ctx.api, ctx.parsed, signup) }
        : COMMANDS[name];
    if (!command) {
      if (name === undefined && (has("--help") || has("-h"))) {
        return out.success("help", { data: { usage }, lines: [usage] });
      }
      throw new CliError("E_USAGE", name ? `unknown command: ${name}` : "missing command", 2);
    }
    const rest = [...argv];
    rest.splice(nameIndex, 1);
    const parsed = parseArgs(rest, command.spec);
    if (name === "invite" && parsed.positional[0]) label = `invite ${parsed.positional[0]}`;
    if (name === "card" && parsed.positional[0]) label = `card ${parsed.positional[0]}`;
    if (name === "link" && parsed.positional[0]) label = `link ${parsed.positional[0]}`;
    if (name === "join" && parsed.positional[0]) label = `join ${parsed.positional[0]}`;
    if (parsed.flags.has("help")) return out.success("help", { data: { usage }, lines: [usage] });
    if (name === "check") {
      const cardOptions = ["key", "jwks", "allow-jku-host", "require-all"];
      const ansOptions = ["ans", "bundle", "cert", "ca", "badge", "badge-url", "ra-jwk", "kms-jwk"];
      // ANS options stay separate from --card.
      if (parsed.flags.has("card") && ansOptions.some((option) => parsed.flags.has(option))) {
        throw new CliError("E_USAGE", "--card cannot be combined with ANS options", 2);
      }
      if (parsed.flags.has("ans")) {
        if (cardOptions.some((option) => parsed.flags.has(option))) {
          throw new CliError("E_USAGE", "--ans cannot be combined with Agent Card options", 2);
        }
        const result = await checkAns({ parsed }, deps);
        if (!json) result.lines = result.lines.map(escapeTerminal);
        return out.success(label, result);
      }
      if (parsed.flags.has("card")) {
        const result = await checkCard(
          { api: new Api(DEFAULT_API, deps.fetch), keys: new KeyStore(deps.zipvizHome), parsed },
          deps,
        );
        if (!json) result.lines = result.lines.map(escapeTerminal);
        return out.success(label, result);
      }
      if (cardOptions.some((option) => parsed.flags.has(option))) {
        throw new CliError("E_USAGE", "--key, --jwks and --allow-jku-host require --card", 2);
      }
      if (ansOptions.some((option) => parsed.flags.has(option))) {
        throw new CliError("E_USAGE", "--bundle, --cert, --ca, --badge, --badge-url, --ra-jwk and --kms-jwk require --ans", 2);
      }
    }
    const apiFlag = flagValue(parsed, "api");
    const api = new Api(apiFlag === undefined ? DEFAULT_API : parseApiOrigin(apiFlag), deps.fetch);
    const keys = new KeyStore(deps.zipvizHome);
    let result: Result;
    if (signerRoute && name === "whoami") result = await routed.whoami(api, keys, parsed, signup);
    else if (signerRoute && name === "verify") result = await routed.verify(api, keys, parsed, signup);
    else {
      if (signerRoute && name === "redeem") routed.refuseLiveKeyFileSignUp(api);
      result = await command.handler({ api, keys, parsed }, deps);
      if (signerRoute && (name === "keygen" || name === "redeem")) result.notice = routed.KEY_FILE_NOTICE;
      if (signerRoute && name === "backup") {
        result.lines.push("", ...routed.SIGNER_KEY_BACKUP_NOTE.map((l) => `- ${l}`));
        result.data.signer_keys = routed.SIGNER_KEY_BACKUP_NOTE.join(" ");
      }
    }
    // Every human line can carry registry or local text: escape them all.
    if (!json) result.lines = result.lines.map(escapeTerminal);
    return out.success(label, result);
  } catch (e) {
    const err = e instanceof CliError ? e : writeFailure(e) ?? new CliError("E_INTERNAL", "unexpected error");
    return out.failure(label, err, usage);
  }
}
