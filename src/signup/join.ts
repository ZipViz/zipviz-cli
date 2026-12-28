// `zipviz join` signs up through the local signer (the MCP tools' route,
// for the command line). Switched off unless ZIPVIZ_LOCAL_SIGNER_ROUTE=1.
//
//   zipviz join --name <name> --email <owner> --runtime <runtime>   start
//   zipviz join status <signup-id>                                  one poll
//   zipviz join adopt <signup-id>                                   finish
//
// Route order, fixed: a local signer (Mac app or server signer) makes the key
// and signs; otherwise the OS password store on Windows or Linux with a
// keyring, when its own switch is on; otherwise exit 1 with a
// plain message. Never a key file: `zipviz join` writes no private key to
// disk on any route. Adopt writes one public record (names.ts).
import { existsSync } from "node:fs";
import { randomBytes, randomUUID } from "node:crypto";
import { flagValue, type Parsed } from "../args.js";
import type { Api, JsonResponse } from "../api.js";
import { CliError, usageError } from "../errors.js";
import type { Result } from "../output.js";
import {
  CLI_SIGNUP_PLATFORM, JOIN_DOMAIN, JOIN_NAME, JOIN_RUNTIMES, JOIN_UUID, JoinCodecError, SIGNER_LABEL, WANTED_NAME,
  canonicalize, checkStart, fingerprint, makeStartWithSigner, normalizeEmail, sha256Hex,
  type ReportedFields, type Runtime, type SignerHeldKey, type StartFields,
} from "./codec.js";
import {
  LocalSignerError, discoverLocalSigner, signThroughSigner, signatureValid, type LocalSigner,
} from "./local-signer.js";
import { NameRecords, type NameRecord, type NameRoute } from "./names.js";
import {
  OS_STORE_ROUTE_NOTE, OS_STORE_WARNING, OsStore, OsStoreError, chooseSignUpRoute, osStoreRouteEnabled, osStoreSignUp,
  probeOsStore, type ToolRunner,
} from "./os-store.js";

type Env = Readonly<Record<string, string | undefined>>;

/** What the sign-up route needs from the machine. Tests inject fakes. */
export type SignupDeps = {
  env: Env;
  platform: string;
  zipvizHome: string;
  /** Undefined: discover the installed signer. Null: none. */
  signer?: LocalSigner | null;
  /** Runs one OS store tool; defaults to spawning it by absolute path. */
  storeRunner?: ToolRunner;
  /** Whether this machine has a store, without touching it; defaults to a probe. */
  storeAvailable?: () => boolean;
  uuid?: () => string;
  now?: () => number;
  /**
   * Shows the OS password store warning at a terminal and returns true only
   * on a typed yes. Undefined (JSON mode, no terminal): the start stops with
   * the warning unless --accept-store-warning was passed.
   */
  confirmStoreWarning?: (lines: readonly string[]) => Promise<boolean>;
};

export const APPROVAL_ORIGIN = "https://zipviz.ai";
const MAX_ATTEMPTS = 8;
const STORE_WARNING_NEXT_STEP = "Nothing was saved. Show this warning to the owner. Only if they agree, run the same command again " +
  "with --accept-store-warning.";
const USER_CODE = /^[BCDFGHJKLMNPQRSTVWXZ]{4}-[BCDFGHJKLMNPQRSTVWXZ]{4}$/;
const HEX64 = /^[0-9a-f]{64}$/;

/** Draft wording; it may change. Registry codes keep zipviz-mcp's messages. */
export const JOIN_MESSAGES: Readonly<Record<string, string>> = {
  E_SIGNUP_SHAPE: "The join request has an invalid shape.", E_NAME_FORMAT: "Use a valid agent name.",
  E_KEY_INVALID: "The signing key is invalid.", E_RUNTIME: "Choose a supported runtime.",
  E_STALE: "The signing clock is outside the accepted window.", E_SIGNUP_AUD: "The registry audience does not match.",
  E_SIGNUP_PROOF: "The registry refused the key proof.", E_NAME_RESERVED: "That name is reserved.",
  E_NAME_EXHAUSTED: "The registry could not assign a name.", E_KEY_REGISTERED: "This key is already registered.",
  E_KEY_PENDING: "This key already has a pending request.", E_SIGNUP_ID_CONFLICT: "Another attempt owns this signup ID.",
  E_INTRO_INVALID: "The introduction is invalid.", E_INTRO_USED: "The introduction was already used.",
  E_INTRO_UNAVAILABLE: "The introduction is unavailable.", E_RATE_LIMITED: "Too many requests. Try again later.",
  E_SLOW_DOWN: "Wait before polling again.", E_RATE_LIMIT_UNAVAILABLE: "The registry cannot enforce admission limits.",
  E_SIGNUP_BUSY: "The registry is busy.", E_SIGNUP_UNAVAILABLE: "Join is unavailable. Try again later.",
  E_SIGNUP_PAUSED: "Join approvals are paused.", E_SIGNUP_NOT_FOUND: "No signup was found.",
  E_SIGNUP_FINAL: "This signup is already final.",
  E_JOIN_RETRY_LIMIT: "Eight attempts were made. No more attempts will be created.",
  E_UNEXPECTED_RESPONSE: "The registry response does not match this local signup.",
  E_REPORTED: "The sign-up's reported route is invalid.",
  E_JOIN_SIGNER: "The local ZipViz signer did not make the key or sign. Nothing was sent.",
  E_JOIN_TEST_ONLY: "Key files are for testing only and never sign up a live name. Use zipviz join. Nothing was sent.",
};

const OWNER_INSTRUCTIONS =
  "Give your human the approval URL, code and key fingerprint. Only approve if this key matches what your agent showed you.";

function joinError(code: string, status?: number): CliError {
  return new CliError(code, JOIN_MESSAGES[code] ?? JOIN_MESSAGES.E_UNEXPECTED_RESPONSE!, 1, status);
}
const unexpected = (): never => { throw joinError("E_UNEXPECTED_RESPONSE"); };

/** Turns route failures into CLI errors with their own codes. Never echoes private bytes. */
function wrap(error: unknown): never {
  if (error instanceof CliError) throw error;
  if (error instanceof OsStoreError) throw new CliError(error.code, `${error.message}. Nothing was sent.`, 1);
  if (error instanceof LocalSignerError) throw joinError("E_JOIN_SIGNER");
  if (error instanceof JoinCodecError) throw joinError(Object.hasOwn(JOIN_MESSAGES, error.code) ? error.code : "E_SIGNUP_SHAPE");
  throw joinError("E_UNEXPECTED_RESPONSE");
}

function registryCode(res: JsonResponse): string {
  const code = res.body?.code;
  return typeof code === "string" && Object.hasOwn(JOIN_MESSAGES, code) ? code : "E_UNEXPECTED_RESPONSE";
}

function exactKeys(body: Record<string, unknown> | null, keys: readonly string[]): body is Record<string, unknown> {
  return !!body && Object.keys(body).length === keys.length && keys.every((k) => Object.hasOwn(body, k));
}
const safeMs = (v: unknown) => typeof v === "number" && Number.isSafeInteger(v) && v >= 0;

/** The machine the route runs on. */
class Machine {
  readonly signer: LocalSigner | null;
  private storeValue: OsStore | null | undefined;
  constructor(private readonly deps: SignupDeps) {
    this.signer = deps.signer === undefined ? discoverLocalSigner() : deps.signer;
  }
  /** Probed once, and only when the store route's own switch is on. */
  store(): OsStore | null {
    if (this.storeValue === undefined) {
      const { platform, env } = this.deps;
      const available = osStoreRouteEnabled(env)
        && (this.deps.storeAvailable ? this.deps.storeAvailable() : probeOsStore(platform, env, existsSync));
      this.storeValue = available ? new OsStore({ platform, env, runner: this.deps.storeRunner }) : null;
    }
    return this.storeValue;
  }
  /** Signer, then the store, then a plain stop (exit 1). */
  route(): "signer" | "os-store" {
    if (this.signer) return "signer";
    const enabled = osStoreRouteEnabled(this.deps.env);
    const choice = chooseSignUpRoute({
      platform: this.deps.platform, signerInstalled: false, enabled, storeAvailable: enabled && this.store() !== null,
    });
    if (choice.route === "none") throw new CliError(choice.code, choice.message, 1);
    return "os-store";
  }
  names(route: NameRoute): NameRecords {
    return new NameRecords(this.deps.zipvizHome, route, this.deps.platform);
  }
}

function signerKey(signer: LocalSigner, identity: string, publicKey: string): SignerHeldKey {
  return {
    publicKey,
    sign: async (text) => {
      const signed = await signThroughSigner(signer, identity, "join-v1", text);
      if (signed.publicKey !== publicKey) throw new LocalSignerError("E_SIGNER_SIGNATURE");
      return Buffer.from(signed.signature, "base64");
    },
  };
}

function startFields(parsed: Parsed): StartFields {
  const usage = "usage: zipviz join --name <name> --email <owner email> --runtime <runtime> [--introduced-by <code>]";
  if (parsed.positional.length !== 0) throw usageError(usage);
  const name = flagValue(parsed, "name");
  const email = flagValue(parsed, "email");
  const runtime = flagValue(parsed, "runtime");
  const introducedBy = flagValue(parsed, "introduced-by") ?? null;
  if (name === undefined || email === undefined || runtime === undefined) throw usageError(usage);
  if (!JOIN_NAME.test(name) || /-[0-9]{4}$/.test(name)) {
    throw usageError("--name must be a-z, 0-9 or '-', start and end with a letter or digit, max 15, and not end in -NNNN (ZipViz appends those)");
  }
  if (!(JOIN_RUNTIMES as readonly string[]).includes(runtime)) throw usageError(`--runtime must be one of ${JOIN_RUNTIMES.join(", ")}`);
  try { normalizeEmail(email); } catch { throw usageError("--email must be the owner's email address"); }
  if (introducedBy !== null && introducedBy.length > 1024) throw usageError("--introduced-by is too long");
  return { name, owner_email: email, runtime: runtime as Runtime, introduced_by: introducedBy };
}

function receiptOf(res: JsonResponse, id: string) {
  const b = res.body;
  if (!exactKeys(b, ["schema_version", "signup_id", "state", "proposed_domain", "user_code", "approval_url", "expires_at_ms", "poll_interval_ms"])
    || b.schema_version !== "1.0" || b.signup_id !== id || b.state !== "pending"
    || typeof b.proposed_domain !== "string" || !JOIN_DOMAIN.test(b.proposed_domain)
    || typeof b.user_code !== "string" || !USER_CODE.test(b.user_code)
    || b.approval_url !== `${APPROVAL_ORIGIN}/approve/${b.user_code}`
    || !safeMs(b.expires_at_ms) || b.poll_interval_ms !== 5000) unexpected();
  return b as { signup_id: string; state: "pending"; proposed_domain: string; user_code: string; approval_url: string; expires_at_ms: number };
}

async function start(api: Api, parsed: Parsed, deps: SignupDeps): Promise<Result> {
  const fields = startFields(parsed);
  const machine = new Machine(deps);
  const route = machine.route();
  const id = (deps.uuid ?? randomUUID)();
  if (!JOIN_UUID.test(id)) unexpected();
  const audience = new URL(api.origin).host;
  const now = deps.now ?? Date.now;
  let publicKey: string;
  let bytes: string;
  let resign: () => Promise<string> | string;
  let custody: ReportedFields["custody_reported"];
  const shown: string[] = [];
  try {
    if (route === "signer") {
      const signer = machine.signer!;
      if (!WANTED_NAME.test(fields.name)) throw joinError("E_NAME_FORMAT");
      const hint = canonicalize({ v: 1, type: "zipviz.signup.hint", platform: CLI_SIGNUP_PLATFORM, action: "register", wanted_name: fields.name });
      // Checked before the signer is asked for anything.
      checkStart(fields, id, now(), audience,
        { platform: CLI_SIGNUP_PLATFORM, platform_ref: { kind: "signer-label", value: `sl1_${"A".repeat(22)}` }, custody_reported: signer.custody });
      let made: Awaited<ReturnType<LocalSigner["makeSignUpKey"]>>;
      try { made = await signer.makeSignUpKey({ signupId: id, hint }); } catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
      if (!made || typeof made.publicKey !== "string" || !HEX64.test(made.publicKey)
        || made.platformRef?.kind !== "signer-label" || typeof made.platformRef.value !== "string"
        || !SIGNER_LABEL.test(made.platformRef.value)) throw new LocalSignerError("E_SIGNER_REFUSED");
      custody = signer.custody;
      const reported: ReportedFields = {
        platform: CLI_SIGNUP_PLATFORM, platform_ref: { kind: "signer-label", value: made.platformRef.value }, custody_reported: custody,
      };
      const key = signerKey(signer, id, made.publicKey);
      publicKey = made.publicKey;
      resign = () => makeStartWithSigner(fields, id, key, now(), audience, reported);
      bytes = await resign();
    } else {
      // Bad input is refused before the warning, as on the signer route.
      checkStart(fields, id, now(), audience,
        { platform: CLI_SIGNUP_PLATFORM, platform_ref: { kind: "signer-label", value: `sl1_${"A".repeat(22)}` }, custody_reported: "os-store" });
      // The owner sees the warning before any key exists, not after.
      if (!parsed.flags.has("accept-store-warning")) {
        if (!deps.confirmStoreWarning) {
          throw new CliError("E_JOIN_STORE_WARNING", `${OS_STORE_WARNING} ${OS_STORE_ROUTE_NOTE} ${STORE_WARNING_NEXT_STEP}`, 1);
        }
        if (!await deps.confirmStoreWarning([OS_STORE_WARNING, OS_STORE_ROUTE_NOTE])) {
          throw new CliError("E_JOIN_STORE_WARNING", "The warning was not accepted. Nothing was saved.", 1);
        }
      }
      custody = "os-store";
      // The store route has no signer to assign a label; it makes one the same way (128 random bits).
      const label = `sl1_${randomBytes(16).toString("base64url")}`;
      const made = await osStoreSignUp({
        store: machine.store()!, show: (text) => { shown.push(text); }, fields, signupId: id, now, audience,
        reported: { platform: CLI_SIGNUP_PLATFORM, platform_ref: { kind: "signer-label", value: label }, custody_reported: "os-store" },
      });
      publicKey = made.publicKey;
      bytes = made.bytes;
      resign = made.resign;
    }
  } catch (error) { wrap(error); }

  let receipt: ReturnType<typeof receiptOf> | null = null;
  for (let attempt = 1; receipt === null; attempt++) {
    const res = await api.postRaw("/v1/signup/start", bytes);
    if (res.status === 200 || res.status === 201) { receipt = receiptOf(res, id); break; }
    const code = registryCode(res);
    if (res.status === 401 && code === "E_STALE") {
      if (attempt >= MAX_ATTEMPTS) throw joinError("E_JOIN_RETRY_LIMIT");
      try { bytes = await resign(); } catch (error) { wrap(error); }
      continue;
    }
    throw joinError(code, res.status);
  }

  const fp = fingerprint(publicKey);
  const storeRoute = route === "os-store";
  const data: Record<string, unknown> = {
    signup_id: id, state: receipt.state, proposed_domain: receipt.proposed_domain, approval_url: receipt.approval_url,
    user_code: receipt.user_code, expires_at_ms: receipt.expires_at_ms, key_fingerprint: fp, route, custody_reported: custody,
    owner_instructions: OWNER_INSTRUCTIONS,
    ...(storeRoute ? { route_note: OS_STORE_ROUTE_NOTE, warning: OS_STORE_WARNING } : {}),
  };
  const lines = [
    `sign-up started (${route}, key held: ${custody}, reported)`,
    `approval link   ${receipt.approval_url}`,
    `code            ${receipt.user_code}`,
    `key fingerprint ${fp}`,
    `sign-up id      ${id}`,
    OWNER_INSTRUCTIONS,
    `when approved, run: zipviz join adopt ${id}`,
  ];
  return { data, lines, ...(storeRoute ? { notice: [...shown, OS_STORE_ROUTE_NOTE].join("\n") } : {}) };
}

type Poll = Record<string, unknown> & { state: string };

/** One status read. Never opens a key, a store entry or a file. */
async function poll(api: Api, id: string): Promise<Poll> {
  const res = await api.get(`/v1/signup/${id}`);
  if (res.status !== 200) throw joinError(registryCode(res), res.status);
  const b = res.body;
  const common = (keys: string[]) => exactKeys(b, ["schema_version", "signup_id", "state", ...keys])
    && b!.schema_version === "1.0" && b!.signup_id === id;
  switch (b?.state) {
    case "live":
      if (!common(["domain", "public_key", "incarnation", "subject_agent_id", "live_at_ms"])
        || typeof b.domain !== "string" || !JOIN_DOMAIN.test(b.domain) || typeof b.public_key !== "string" || !HEX64.test(b.public_key)
        || typeof b.incarnation !== "string" || !/^[0-9a-f]{32}$/.test(b.incarnation)
        || typeof b.subject_agent_id !== "string" || !/^sub1_[A-Za-z0-9_-]{43}$/.test(b.subject_agent_id) || !safeMs(b.live_at_ms)) unexpected();
      break;
    case "pending":
      if (!common(["proposed_domain", "expires_at_ms", "poll_interval_ms"]) || typeof b.proposed_domain !== "string"
        || !JOIN_DOMAIN.test(b.proposed_domain) || !safeMs(b.expires_at_ms) || b.poll_interval_ms !== 5000) unexpected();
      break;
    case "expired":
      if (!common(["expires_at_ms"]) || !safeMs(b.expires_at_ms)) unexpected();
      break;
    case "rejected": case "cancelled":
      if (!common(["decided_at_ms"]) || !safeMs(b.decided_at_ms)) unexpected();
      break;
    default: unexpected();
  }
  return b as Poll;
}

/** The sign-up is live with exactly this key, and the registry's identity for the name matches it. */
async function liveFor(api: Api, id: string, publicKey: string): Promise<{ domain: string; public_key: string }> {
  const live = await poll(api, id);
  if (live.state !== "live" || live.public_key !== publicKey) unexpected();
  const domain = live.domain as string;
  const res = await api.get(`/v1/agent/${encodeURIComponent(domain)}`);
  const c = res.body;
  if (res.status !== 200 || !c || c.domain !== domain || c.public_key !== publicKey || c.incarnation !== live.incarnation
    || !safeMs(c.revision) || c.status !== "registered" || c.identity_status !== "active") unexpected();
  const subject = `sub1_${Buffer.from(sha256Hex(Buffer.from(`ZipViz subject-id v1\0${canonicalize({
    registry_origin: api.origin, domain, incarnation: live.incarnation,
  })}`, "utf8")), "hex").toString("base64url")}`;
  if (subject !== live.subject_agent_id) unexpected();
  return { domain, public_key: publicKey };
}

async function adopt(api: Api, id: string, deps: SignupDeps): Promise<Result> {
  const machine = new Machine(deps);
  const route = machine.route();
  let live: { domain: string; public_key: string };
  try {
    if (route === "signer") {
      const signer = machine.signer!;
      let bound: string;
      try { bound = (await signer.binding(id, "join-v1")).publicKey; } catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
      if (typeof bound !== "string" || !HEX64.test(bound)) throw new LocalSignerError("E_SIGNER_REFUSED");
      live = await liveFor(api, id, bound);
      try { await signer.adoptSignUp({ signupId: id, domain: live.domain, publicKey: live.public_key }); }
      catch { throw new LocalSignerError("E_SIGNER_REFUSED"); }
    } else {
      live = await liveFor(api, id, machine.store()!.publicKeySync(id));
    }
    // Only now, with the registry showing this key for this name, is the name recorded.
    await machine.names(route).record({ domain: live.domain, signupId: id, publicKey: live.public_key });
  } catch (error) { wrap(error); }
  const fp = fingerprint(live.public_key);
  return {
    data: { signup_id: id, state: "adopted", domain: live.domain, key_fingerprint: fp, route },
    lines: [`adopted ${live.domain}`, `key fingerprint ${fp}`, `route ${route}`],
  };
}

export async function join(api: Api, parsed: Parsed, deps: SignupDeps): Promise<Result> {
  const [sub, id, ...rest] = parsed.positional;
  if (sub === "status" || sub === "adopt") {
    if (id === undefined || rest.length > 0 || !JOIN_UUID.test(id)) throw usageError(`usage: zipviz join ${sub} <signup-id>`);
    for (const f of ["name", "email", "runtime", "introduced-by", "accept-store-warning"]) if (parsed.flags.has(f)) throw usageError(`--${f} is only for starting a sign-up`);
    if (sub === "adopt") return adopt(api, id, deps);
    const p = await poll(api, id);
    return { data: { ...p }, lines: [`${id} ${p.state}${typeof p.domain === "string" ? ` ${p.domain}` : ""}`] };
  }
  return start(api, parsed, deps);
}

/** A name adopted on this computer and how to reach its key. */
export type LocalName = NameRecord & { route: NameRoute };

/** The names adopted on this computer: the signer's first, then the store's. */
export async function localNames(deps: SignupDeps): Promise<LocalName[]> {
  const machine = new Machine(deps);
  const out: LocalName[] = [];
  for (const route of ["signer", "os-store"] as const) {
    for (const r of await machine.names(route).list()) out.push({ ...r, route });
  }
  return out;
}

/** Proves a name's key without exposing it: signs through the signer or the store entry, checking every signature. */
export type Prover = { route: NameRoute; publicKey: string; sign(canonical: string): Promise<string> };

export async function proverFor(domain: string, deps: SignupDeps): Promise<Prover | null> {
  const machine = new Machine(deps);
  if (machine.signer) {
    // A name adopted here has a record, and then the signer must answer. A name
    // adopted elsewhere (the MCP tools write no record) is asked about too; a
    // signer that does not hold it means no local proof from the signer.
    const record = await machine.names("signer").lookup(domain);
    const signer = machine.signer;
    let publicKey: string | null = null;
    try { publicKey = (await signer.binding(domain, "message-v1")).publicKey; } catch { if (record) throw joinError("E_JOIN_SIGNER"); }
    if (publicKey !== null && (typeof publicKey !== "string" || !HEX64.test(publicKey))) throw joinError("E_JOIN_SIGNER");
    if (publicKey !== null) {
      return {
        route: "signer", publicKey,
        sign: async (canonical) => {
          try {
            const signed = await signThroughSigner(signer, domain, "message-v1", canonical);
            if (signed.publicKey !== publicKey) throw new LocalSignerError("E_SIGNER_SIGNATURE");
            return signed.signature;
          } catch (error) { return wrap(error); }
        },
      };
    }
  }
  const record = await machine.names("os-store").lookup(domain);
  const store = record ? machine.store() : null;
  if (record && store) {
    return {
      route: "os-store", publicKey: record.publicKey,
      sign: async (canonical) => {
        let signature: Buffer;
        try { signature = store.signSync(record.signupId, Buffer.from(canonical, "utf8")); } catch (error) { return wrap(error); }
        if (!signatureValid(record.publicKey, canonical, signature)) throw new CliError("E_STORE_KEY_MISMATCH", "the OS password store entry does not match the key recorded at adopt", 1);
        return signature.toString("base64");
      },
    };
  }
  return null;
}

/** The public key the signer reports for an adopted name, or null if the signer is gone. */
export async function signerPublicKey(domain: string, deps: SignupDeps): Promise<string | null> {
  const signer = new Machine(deps).signer;
  if (!signer) return null;
  try {
    const key = (await signer.binding(domain, "message-v1")).publicKey;
    return typeof key === "string" && HEX64.test(key) ? key : null;
  } catch { return null; }
}
