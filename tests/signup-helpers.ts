// Test helpers for zipviz join: a synthetic registry sign-up API, a fake local signer
// and a fake OS password store. Test identities only (*.z.viz on a fake
// registry, owner addresses under example.test). Nothing here reaches a network.
import {
  createHash, createPrivateKey, createPublicKey, generateKeyPairSync, randomBytes, randomUUID, sign, verify, type KeyObject,
} from "node:crypto";
import { mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { run, type Deps } from "../src/main.js";
import type { LocalSigner, SignerPurpose } from "../src/signup/local-signer.js";
import type { StoreCall, ToolResult } from "../src/signup/os-store.js";
import { FakeRegistry } from "./harness.js";

export const OWNER_EMAIL = "owner@example.test";
export const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function rawPublic(key: KeyObject): string {
  const der = createPublicKey(key).export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32).toString("hex");
}

/** Every encoding of a private key a leak scan looks for. */
export function secretEncodings(key: KeyObject): string[] {
  const der = key.export({ format: "der", type: "pkcs8" });
  const seed = der.subarray(der.length - 32);
  const pem = key.export({ format: "pem", type: "pkcs8" }).toString();
  return [
    der.toString("base64"), der.toString("hex"), der.toString("base64url"),
    seed.toString("base64"), seed.toString("hex"), seed.toString("base64url"),
    pem.split("\n")[1]!,
  ];
}

/** Independent RFC 8785 spelling for the small closed objects these tests see. */
export function jcs(value: unknown): string {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(jcs).join(",")}]`;
  const object = value as Record<string, unknown>;
  return `{${Object.keys(object).sort().map((k) => `${JSON.stringify(k)}:${jcs(object[k])}`).join(",")}}`;
}

const sha256 = (input: string | Buffer) => createHash("sha256").update(input).digest("hex");
const rawKey = (hex: string) =>
  createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });

type Signup = {
  id: string; name: string; publicKey: string; body: Record<string, unknown>; userCode: string;
  state: "pending" | "live" | "cancelled"; domain: string | null; incarnation: string;
};

/**
 * The registry's sign-up routes on top of the existing fake: start (checks the
 * proof and the bound digest itself), status, and the identity lookup that
 * adopt reads. Approve flips a sign-up live, as an owner on zipviz.ai would.
 */
export class FakeSignupRegistry extends FakeRegistry {
  signups = new Map<string, Signup>();
  /** Raw request bodies the start route received, for leak scans. */
  startBodies: string[] = [];
  /** Answer the next N starts with 401 E_STALE. */
  staleStarts = 0;
  /** Lookup answers with this key instead of the live one (a mismatch test). */
  lookupKeyOverride: string | null = null;
  /** The redirect mode of every request, to prove the route never follows one. */
  redirectModes: string[] = [];

  approve(id: string, digits = "1234"): string {
    const s = this.signups.get(id)!;
    s.state = "live";
    s.domain = `${s.name}-${digits}.z.viz`;
    this.addAgent(s.domain, s.publicKey);
    return s.domain;
  }

  subject(origin: string, domain: string, incarnation: string): string {
    const bytes = `ZipViz subject-id v1\0${jcs({ registry_origin: origin, domain, incarnation })}`;
    return `sub1_${Buffer.from(sha256(Buffer.from(bytes, "utf8")), "hex").toString("base64url")}`;
  }

  /** The sign-up routes; everything else goes to the parent fake (cards, verify, invites). */
  signupFetch = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = (init?.method ?? "GET").toUpperCase();
    const body = typeof init?.body === "string" ? init.body : null;
    const p = url.pathname;
    this.redirectModes.push(init?.redirect ?? "follow");
    if (method === "POST" && p === "/v1/signup/start") {
      this.requests.push({ method, url: url.toString(), headers: {}, body });
      this.startBodies.push(body ?? "");
      if (this.staleStarts > 0) { this.staleStarts -= 1; return json({ code: "E_STALE" }, 401); }
      const request = JSON.parse(body ?? "{}") as Record<string, unknown>;
      if (jcs(request) !== body) return json({ code: "E_SIGNUP_SHAPE" }, 400);
      const proof = request.proof as Record<string, unknown>;
      const { signature, ...unsigned } = proof;
      const sig = signature as { value_base64url: string; key_id: string };
      const publicKey = proof.public_key as string;
      const bound: Record<string, unknown> = {
        introduced_by: request.introduced_by, owner_email: request.owner_email, runtime: request.runtime,
      };
      for (const k of ["platform", "platform_ref", "custody_reported"]) if (k in request) bound[k] = request[k];
      const signed = Buffer.from(`ZipViz signup-start v1\0${jcs(unsigned)}`, "utf8");
      if (proof.bound_digest !== sha256(jcs(bound)) || sig.key_id !== `sha256:${sha256(Buffer.from(publicKey, "hex"))}`
        || proof.audience !== url.host
        || !verify(null, signed, rawKey(publicKey), Buffer.from(sig.value_base64url, "base64url"))) {
        return json({ code: "E_SIGNUP_PROOF" }, 403);
      }
      const id = proof.signup_id as string;
      const userCode = "BCDF-GHJK";
      this.signups.set(id, {
        id, name: request.name as string, publicKey, body: request, userCode, state: "pending", domain: null,
        incarnation: randomBytes(16).toString("hex"),
      });
      return json({
        schema_version: "1.0", signup_id: id, state: "pending", proposed_domain: `${request.name as string}-0000.z.viz`,
        user_code: userCode, approval_url: `https://zipviz.ai/approve/${userCode}`, expires_at_ms: 4_102_444_800_000,
        poll_interval_ms: 5000,
      }, 201);
    }
    const status = p.match(/^\/v1\/signup\/([0-9a-f-]{36})$/);
    if (method === "GET" && status) {
      this.requests.push({ method, url: url.toString(), headers: {}, body });
      const s = this.signups.get(status[1]!);
      if (!s) return json({ code: "E_SIGNUP_NOT_FOUND" }, 404);
      if (s.state === "pending") {
        return json({ schema_version: "1.0", signup_id: s.id, state: "pending", proposed_domain: `${s.name}-0000.z.viz`,
          expires_at_ms: 4_102_444_800_000, poll_interval_ms: 5000 });
      }
      if (s.state === "cancelled") return json({ schema_version: "1.0", signup_id: s.id, state: "cancelled", decided_at_ms: 1 });
      return json({
        schema_version: "1.0", signup_id: s.id, state: "live", domain: s.domain, public_key: s.publicKey,
        incarnation: s.incarnation, subject_agent_id: this.subject(url.origin, s.domain!, s.incarnation), live_at_ms: 1,
      });
    }
    const lookup = p.match(/^\/v1\/agent\/([^/]+)$/);
    if (method === "GET" && lookup) {
      this.requests.push({ method, url: url.toString(), headers: {}, body });
      const domain = decodeURIComponent(lookup[1]!);
      const s = [...this.signups.values()].find((x) => x.domain === domain);
      if (!s) return json({ error: "Agent not found" }, 404);
      return json({
        domain, public_key: this.lookupKeyOverride ?? s.publicKey, incarnation: s.incarnation, revision: 1,
        status: "registered", identity_status: "active", description: "fixture",
      });
    }
    return this.fetch(input, init);
  };
}

/** A local signer stand-in. It holds every key in memory; nothing touches disk. */
export class FakeSigner implements LocalSigner {
  readonly custody: "mac-app" | "server-signer";
  readonly keys = new Map<string, KeyObject>();
  readonly made: KeyObject[] = [];
  readonly calls: string[] = [];
  hints: string[] = [];
  /** Signs with a different key than it reports (a broken or hostile signer). */
  lie = false;

  constructor(custody: "mac-app" | "server-signer" = "mac-app") { this.custody = custody; }

  async makeSignUpKey(request: { signupId: string; hint: string }) {
    this.calls.push("makeSignUpKey");
    this.hints.push(request.hint);
    const { privateKey } = generateKeyPairSync("ed25519");
    this.keys.set(request.signupId, privateKey);
    this.made.push(privateKey);
    return {
      publicKey: rawPublic(privateKey),
      platformRef: { kind: "signer-label" as const, value: `sl1_${randomBytes(16).toString("base64url")}` },
    };
  }

  async binding(identity: string, purpose: SignerPurpose) {
    void purpose;
    this.calls.push(`binding:${identity}`);
    const key = this.keys.get(identity);
    if (!key) throw new Error("not held");
    const publicKey = rawPublic(key);
    return { keyId: `sha256:${sha256(Buffer.from(publicKey, "hex"))}`, publicKey };
  }

  async sign(identity: string, _purpose: SignerPurpose, canonical: string) {
    this.calls.push(`sign:${identity}`);
    const key = this.lie ? generateKeyPairSync("ed25519").privateKey : this.keys.get(identity);
    if (!key) throw new Error("not held");
    return sign(null, Buffer.from(canonical, "utf8"), key).toString("base64");
  }

  async adoptSignUp(request: { signupId: string; domain: string; publicKey: string }) {
    this.calls.push(`adopt:${request.domain}`);
    const key = this.keys.get(request.signupId);
    if (!key || rawPublic(key) !== request.publicKey) throw new Error("refused");
    this.keys.set(request.domain, key);
  }
}

/**
 * An in-memory OS password store behind the real OsStore driver: it answers
 * the same tool calls secret-tool (Linux) or the PowerShell script (Windows)
 * would, and records every call so tests can scan them.
 */
export class FakeStoreTool {
  readonly entries = new Map<string, string>();
  readonly calls: StoreCall[] = [];
  missing = false;
  refuseRead = false;
  refuseWrite = false;
  badSecret = false;

  constructor(readonly platform: "linux" | "win32" = "linux") {}

  private account(call: StoreCall): string {
    if (this.platform === "linux") return call.args[call.args.length - 1]!;
    const script = Buffer.from(call.args[call.args.length - 1]!, "base64").toString("utf16le");
    return /\$target = 'ai\.zipviz\.signing-key\/([0-9a-f-]{36})'/.exec(script)![1]!;
  }

  private op(call: StoreCall): "read" | "write" {
    if (this.platform === "linux") return call.args[0] === "lookup" ? "read" : "write";
    const script = Buffer.from(call.args[call.args.length - 1]!, "base64").toString("utf16le");
    return script.startsWith("$op = 'read'") ? "read" : "write";
  }

  runner = (call: StoreCall): ToolResult => {
    this.calls.push(call);
    if (this.missing) return { status: null, stdout: "", missing: true };
    const account = this.account(call);
    if (this.op(call) === "read") {
      if (this.refuseRead) return { status: 2, stdout: "", missing: false };
      const secret = this.entries.get(account);
      if (secret === undefined) return { status: 1, stdout: "", missing: false };
      return { status: 0, stdout: this.badSecret ? "not-a-key" : secret, missing: false };
    }
    if (this.refuseWrite) return { status: 2, stdout: "", missing: false };
    this.entries.set(account, call.input.replace(/\r?\n$/, ""));
    return { status: 0, stdout: "", missing: false };
  };

  /** The private keys the store holds, for leak scans. */
  keys(): KeyObject[] {
    // Test-only: rebuild the stored keys so a scan knows what to look for.
    return [...this.entries.values()].map((secret) =>
      createPrivateKey({ key: Buffer.from(secret, "base64"), format: "der", type: "pkcs8" }));
  }
}

/** Every file under a directory, recursively. */
export function filesUnder(dir: string): string[] {
  let out: string[] = [];
  let entries: string[];
  try { entries = readdirSync(dir); } catch { return out; }
  for (const name of entries) {
    const full = path.join(dir, name);
    if (statSync(full).isDirectory()) out = out.concat(filesUnder(full));
    else out.push(full);
  }
  return out;
}

/** True when any file under `dir` holds any encoding of any of the keys. */
export function anyKeyOnDisk(dir: string, keys: KeyObject[]): boolean {
  const needles = keys.flatMap(secretEncodings);
  return filesUnder(dir).some((file) => {
    const text = readFileSync(file).toString("latin1");
    return text.includes("PRIVATE KEY") || needles.some((n) => text.includes(n));
  });
}

export type SignupHarness = {
  home: string;
  registry: FakeSignupRegistry;
  signer: FakeSigner | null;
  store: FakeStoreTool;
  env: Record<string, string | undefined>;
  setSigner: (signer: FakeSigner | null) => void;
  /** null: no store on this machine. */
  setStoreAvailable: (available: boolean) => void;
  setPlatform: (platform: string) => void;
  /** An interactive terminal answering prompts; undefined means none (as in a pipe or CI). */
  setAsk: (ask: ((question: string) => Promise<string | null>) | undefined) => void;
  cli: (...argv: string[]) => Promise<{ code: number; out: string; err: string }>;
  cliJson: (...argv: string[]) => Promise<{ code: number; body: Record<string, unknown>; err: string }>;
  cleanup: () => void;
};

/**
 * A CLI wired to the fake registry, signer and store. The route switch is on;
 * the store route switch is on unless a test turns it off.
 */
export function makeSignupHarness(opts: { signer?: FakeSigner | null; platform?: "linux" | "win32" } = {}): SignupHarness {
  const home = mkdtempSync(path.join(tmpdir(), "zipviz-cli-signup-"));
  const registry = new FakeSignupRegistry();
  const env: Record<string, string | undefined> = {
    ZIPVIZ_LOCAL_SIGNER_ROUTE: "1", ZIPVIZ_OS_STORE_ROUTE: "1", DBUS_SESSION_BUS_ADDRESS: "unix:path=/run/user/1000/bus",
  };
  let platform: string = opts.platform ?? "linux";
  let signer: FakeSigner | null = opts.signer === undefined ? new FakeSigner() : opts.signer;
  let storeAvailable = true;
  let ask: ((question: string) => Promise<string | null>) | undefined;
  const store = new FakeStoreTool(platform === "win32" ? "win32" : "linux");
  const deps = (): Deps => ({
    fetch: (input, init) => registry.signupFetch(input, init),
    stdout: (s) => out.push(s),
    stderr: (s) => err.push(s),
    zipvizHome: path.join(home, ".zipviz"),
    env,
    platform,
    signer,
    storeRunner: store.runner,
    storeAvailable: () => storeAvailable,
    uuid: randomUUID,
    ask,
  });
  const out: string[] = [];
  const err: string[] = [];
  const cli = async (...argv: string[]) => {
    const o = out.length;
    const e = err.length;
    const code = await run(argv, deps());
    return { code, out: out.slice(o).join(""), err: err.slice(e).join("") };
  };
  const cliJson = async (...argv: string[]) => {
    const r = await cli(...argv, "--json");
    return { code: r.code, body: JSON.parse(r.out) as Record<string, unknown>, err: r.err };
  };
  const harness: SignupHarness = {
    home, registry, store, env,
    get signer() { return signer; },
    setSigner: (s) => { signer = s; },
    setStoreAvailable: (a) => { storeAvailable = a; },
    setPlatform: (p) => { platform = p; },
    setAsk: (a) => { ask = a; },
    cli, cliJson,
    cleanup: () => rmSync(home, { recursive: true, force: true }),
  };
  return harness;
}

export const JOIN_ARGS = ["join", "--name", "fixture", "--email", OWNER_EMAIL, "--runtime", "other"] as const;
/** The store route also needs the owner's acceptance of the warning. */
export const STORE_JOIN_ARGS = [...JOIN_ARGS, "--accept-store-warning"] as const;
