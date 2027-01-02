// What changes in the existing commands when the local signer route
// is on (ZIPVIZ_LOCAL_SIGNER_ROUTE=1). Off, none of this runs.
//
// - whoami and verify read the public details from the signer, or from the
//   public record of a name adopted through the OS password store. They open a
//   key file only with ZIPVIZ_KEY_FILE_MODE=test-only.
// - keygen and redeem stay, for testing only, with a notice. redeem never
//   sends a key-file sign-up to the live registry.
// - backup says that signer-made keys cannot be exported, and what to do
//   about a lost one.
import { DEFAULT_API, type Api } from "../api.js";
import type { Parsed } from "../args.js";
import * as commands from "../commands.js";
import { CliError } from "../errors.js";
import type { KeyStore } from "../keys.js";
import type { Result } from "../output.js";
import { keyFileTestMode } from "./local-signer.js";
import { JOIN_MESSAGES, localNames, proverFor, signerPublicKey, type SignupDeps } from "./join.js";

const LIVE_DOMAIN = "zipviz.ai";

/** Draft wording; it may change. */
export const KEY_FILE_NOTICE =
  "notice: test only. Key files are for testing; sign up a real agent with zipviz join, which keeps the key in the ZipViz signer.";

/** Draft wording; it may change. */
export const SIGNER_KEY_BACKUP_NOTE = [
  "Keys made by the ZipViz signer, or by zipviz join in the OS password store, cannot be exported or backed up.",
  "If such a key is lost, sign up again with zipviz join, or hand the name over from a key you still hold.",
  "The backup steps above cover key files only, which are for testing.",
];

/**
 * True when an origin is the live registry or any other zipviz.ai host, in any
 * spelling: case, trailing dots and a default port are all normalized away.
 */
export function isLiveRegistry(origin: string): boolean {
  const host = new URL(origin).hostname.toLowerCase().replace(/\.+$/, "");
  return origin === DEFAULT_API || host === LIVE_DOMAIN || host.endsWith(`.${LIVE_DOMAIN}`);
}

export function refuseLiveKeyFileSignUp(api: Api): void {
  if (isLiveRegistry(api.origin)) throw new CliError("E_JOIN_TEST_ONLY", JOIN_MESSAGES.E_JOIN_TEST_ONLY!, 1);
}

const NO_NAMES = "no names adopted on this computer (run: zipviz join --name <name> --email <owner email> --runtime <runtime>)";

export async function whoami(api: Api, keys: KeyStore, parsed: Parsed, deps: SignupDeps): Promise<Result> {
  if (parsed.positional.length !== 0) throw new CliError("E_USAGE", "usage: zipviz whoami", 2);
  const testMode = keyFileTestMode(deps.env);
  if (parsed.flags.has("name") && !testMode) throw new CliError("E_USAGE", "whoami --name is for key files only", 2);
  const { recovery } = await keys.list(testMode);
  try {
    return await listNames(api, keys, parsed, deps, recovery);
  } catch (e) {
    if (!recovery || !(e instanceof CliError)) throw e;
    throw new CliError(e.code, `${e.message} ${recovery}`, e.exitCode, e.httpStatus);
  }
}

async function listNames(api: Api, keys: KeyStore, parsed: Parsed, deps: SignupDeps, recovery?: string): Promise<Result> {
  const names = await localNames(deps);
  const identities: Record<string, unknown>[] = [];
  const lines = [`registry ${api.origin}`];
  const skipped: unknown[] = [];
  let finished: unknown;
  for (const n of names) {
    // The signer is the source of truth for a signer-held name's key.
    const publicKey = n.route === "signer" ? await signerPublicKey(n.domain, deps) : n.publicKey;
    const card = await api.card(n.domain);
    const registeredKey = card && commands.cardKey(card, n.domain);
    if (registeredKey instanceof CliError) {
      const error = { code: registeredKey.code, message: registeredKey.message };
      skipped.push({ key_id: n.domain, ...error });
      identities.push({ domain: n.domain, route: n.route, public_key: publicKey, registered: null, key_matches: null, error });
      lines.push(`${n.domain}  ${publicKey ?? "-"}  (${n.route}, unknown: ${error.message})`);
      continue;
    }
    const matches = registeredKey && publicKey ? registeredKey.toLowerCase() === publicKey : null;
    identities.push({ domain: n.domain, route: n.route, public_key: publicKey, registered: card !== null, key_matches: matches });
    const status = publicKey === null ? "signer not reachable" : card === null ? "not registered"
      : matches ? "registered, key matches" : "registered, KEY MISMATCH";
    lines.push(`${n.domain}  ${publicKey ?? "-"}  (${n.route}, ${status})`);
  }
  if (keyFileTestMode(deps.env)) {
    try {
      const files = await commands.whoami({ api, keys, parsed });
      const fileIds = (files.data.identities as Record<string, unknown>[]).map((i) => ({ ...i, route: "key-file" }));
      identities.push(...fileIds);
      lines.push(...files.lines.slice(1).map((l) => `${l}  [key file, test only]`));
      skipped.push(...files.data.skipped as unknown[]);
      finished = files.data.finished;
    } catch (e) {
      if (!(e instanceof CliError && e.code === "E_NO_KEY")) throw e;
    }
  }
  if (!recovery && identities.length === 0) throw new CliError("E_NO_KEY", NO_NAMES);
  const exitCode = recovery || skipped.length ? commands.WHOAMI_PARTIAL_EXIT : 0;
  return { data: { api: api.origin, identities, skipped, ...(finished ? { finished } : {}) }, lines, exitCode, notice: recovery };
}

export async function verify(api: Api, keys: KeyStore, parsed: Parsed, deps: SignupDeps): Promise<Result> {
  const domain = commands.verifyTarget(parsed);
  const prover = await proverFor(domain, deps);
  if (prover) return commands.verifyWith(api, domain, prover);
  if (keyFileTestMode(deps.env)) return commands.verify({ api, keys, parsed });
  return commands.verifyWith(api, domain, null);
}
