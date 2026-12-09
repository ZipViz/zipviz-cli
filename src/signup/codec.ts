// ELU-1249: the registry sign-up request, as the command line builds it.
//
// Ported from zipviz-mcp's join codec (ELU-1248 #224, reviewed by G at
// ccc49f47), without zod: the same bytes, the same bound digest, the same
// reported fields (ELU-1244 AskFields, bound by the ELU-1245 rule). Signing
// here takes either an Ed25519 key read back from the OS password store, or
// a key the local signer holds, which this package never sees.
import { createHash, createPublicKey, sign, verify, type KeyObject } from "node:crypto";

export const JOIN_UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export const JOIN_DOMAIN = /^[a-z0-9-]{1,20}\.z\.viz$/;
/** The name a sign-up asks for: the registry appends -NNNN. Same rule as zipviz_join_start. */
export const JOIN_NAME = /^[a-z0-9](?:[a-z0-9-]{0,13}[a-z0-9])?$/;
export const JOIN_RUNTIMES = ["claude", "codex", "buzz", "openclaw", "hermes", "other"] as const;
export type Runtime = (typeof JOIN_RUNTIMES)[number];
export const JOIN_BODY_MAX_BYTES = 4096;
/** The signing domain from zipviz-mcp's owner-proof formats. */
const START_DOMAIN = "ZipViz signup-start v1";
const SPKI_ED25519 = Buffer.from("302a300506032b6570032100", "hex");
const HEX64 = /^[0-9a-f]{64}$/;

/** ELU-1244 custody labels and the signer-label format, from contracts/one-sign-up.json. */
export const CUSTODY_LABELS = ["mac-app", "server-signer", "os-store", "session", "app-session", "file-legacy"] as const;
export type CustodyLabel = (typeof CUSTODY_LABELS)[number];
export const SIGNER_LABEL = /^sl1_[A-Za-z0-9_-]{22}$/;
/** Contract StartHint.wanted_name. */
export const WANTED_NAME = /^[a-z0-9](?:[a-z0-9-]{0,18}[a-z0-9])?$/;

/**
 * The contract platform the command line reports. The contract has no "cli"
 * platform; a plain command line, like a plain MCP host, gives the agent no
 * key or id of its own, so the signer assigns a signer-label. Open question on
 * ELU-1249: confirm "mcp", or add a platform to the contract (ELU-1244).
 */
export const CLI_SIGNUP_PLATFORM = "mcp";

export type SignerLabelRef = { kind: "signer-label"; value: string };
export type ReportedFields = { platform: typeof CLI_SIGNUP_PLATFORM; platform_ref: SignerLabelRef; custody_reported: CustodyLabel };
export type StartFields = { name: string; owner_email: string; runtime: Runtime; introduced_by: string | null };

/** Safe codes only; never echoes private bytes. */
export class JoinCodecError extends Error {
  constructor(readonly code: string) {
    super(code);
    this.name = "JoinCodecError";
  }
}
function fail(code = "E_SIGNUP_SHAPE"): never { throw new JoinCodecError(code); }

function wellFormed(value: string): void {
  for (let i = 0; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = value.charCodeAt(++i);
      if (!(next >= 0xdc00 && next <= 0xdfff)) fail();
    } else if (code >= 0xdc00 && code <= 0xdfff) fail();
  }
}

/** RFC 8785 spelling for the small closed join objects; no coercion or toJSON. */
export function canonicalize(value: unknown): string {
  const seen = new Set<object>();
  function encode(item: unknown, depth: number): string {
    if (depth > 32) fail();
    if (item === null) return "null";
    if (typeof item === "string") { wellFormed(item); return JSON.stringify(item); }
    if (typeof item === "boolean") return JSON.stringify(item);
    if (typeof item === "number" && Number.isFinite(item)) return JSON.stringify(item);
    if (typeof item !== "object" || seen.has(item) || Object.getOwnPropertySymbols(item).length > 0) fail();
    seen.add(item);
    try {
      if (Array.isArray(item)) {
        if (Object.keys(item).length !== item.length || Object.keys(item).some((key, index) => key !== String(index))) fail();
        return `[${item.map((child) => encode(child, depth + 1)).join(",")}]`;
      }
      if (Object.getPrototypeOf(item) !== Object.prototype && Object.getPrototypeOf(item) !== null) fail();
      return `{${Object.keys(item).sort().map((key) => {
        wellFormed(key);
        return `${JSON.stringify(key)}:${encode((item as Record<string, unknown>)[key], depth + 1)}`;
      }).join(",")}}`;
    } finally { seen.delete(item); }
  }
  return encode(value, 0);
}

export const sha256Hex = (input: string | Uint8Array): string => createHash("sha256").update(input).digest("hex");

export function keyId(publicKey: string): string {
  if (!HEX64.test(publicKey)) fail("E_KEY_INVALID");
  return `sha256:${sha256Hex(Buffer.from(publicKey, "hex"))}`;
}

/** The fingerprint the owner compares on the approval page: four groups of four. */
export function fingerprint(publicKey: string): string {
  return keyId(publicKey).slice(7, 23).match(/.{4}/g)!.join(" ");
}

export function publicKeyOf(key: KeyObject): string {
  if (key.asymmetricKeyType !== "ed25519") fail("E_KEY_INVALID");
  const der = (key.type === "public" ? key : createPublicKey(key)).export({ format: "der", type: "spki" });
  if (der.length !== 44 || !der.subarray(0, 12).equals(SPKI_ED25519)) fail("E_KEY_INVALID");
  return der.subarray(12).toString("hex");
}

export function rawPublicKey(hex: string): KeyObject {
  return createPublicKey({ key: Buffer.concat([SPKI_ED25519, Buffer.from(hex, "hex")]), format: "der", type: "spki" });
}

/** Same rule as the registry: trimmed, lower case, one @, a dot after it. */
export function normalizeEmail(email: string): string {
  if (typeof email !== "string") fail();
  const normalized = email.trim().toLowerCase();
  if (normalized.length < 3 || normalized.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalized)) fail();
  return normalized;
}

function reportedValid(reported: ReportedFields): boolean {
  return reported.platform === CLI_SIGNUP_PLATFORM
    && (CUSTODY_LABELS as readonly string[]).includes(reported.custody_reported)
    && !!reported.platform_ref && Object.keys(reported.platform_ref).sort().join(",") === "kind,value"
    && reported.platform_ref.kind === "signer-label" && SIGNER_LABEL.test(reported.platform_ref.value);
}

export function boundDigest(fields: Record<string, unknown>): string {
  const bound: Record<string, unknown> = {
    introduced_by: fields.introduced_by, owner_email: normalizeEmail(fields.owner_email as string), runtime: fields.runtime,
  };
  for (const name of ["platform", "platform_ref", "custody_reported"]) if (fields[name] !== undefined) bound[name] = fields[name];
  return sha256Hex(canonicalize(bound));
}

function signingBytes(unsigned: Record<string, unknown>, domain: string): string {
  const object = { ...unsigned };
  delete object.signature;
  return `${domain}\0${canonicalize(object)}`;
}

function bounded(bytes: string): string {
  if (Buffer.byteLength(bytes, "utf8") > JOIN_BODY_MAX_BYTES) fail();
  return bytes;
}

/** Every check made before signing, with no key: callers run it before touching a store or signer. */
export function checkStart(fields: StartFields, signupId: string, issuedAt: number, audience: string, reported: ReportedFields): void {
  if (!fields || typeof fields !== "object") fail();
  if (!JOIN_UUID.test(signupId) || !Number.isSafeInteger(issuedAt) || issuedAt < 0) fail();
  if (typeof audience !== "string" || audience.length < 1 || audience.length > 253) fail();
  if (typeof fields.name !== "string" || !JOIN_NAME.test(fields.name) || /-[0-9]{4}$/.test(fields.name)) fail("E_NAME_FORMAT");
  if (!(JOIN_RUNTIMES as readonly string[]).includes(fields.runtime)) fail("E_RUNTIME");
  if (!(fields.introduced_by === null || (typeof fields.introduced_by === "string" && fields.introduced_by.length <= 1024))) fail();
  if (!reportedValid(reported)) fail("E_REPORTED");
  normalizeEmail(fields.owner_email);
}

function startParts(fields: StartFields, signupId: string, publicKey: string, issuedAt: number, audience: string,
  reported: ReportedFields): { normalized: Record<string, unknown>; unsigned: Record<string, unknown> } {
  checkStart(fields, signupId, issuedAt, audience, reported);
  if (!HEX64.test(publicKey)) fail("E_KEY_INVALID");
  const normalized = {
    name: fields.name, owner_email: normalizeEmail(fields.owner_email), runtime: fields.runtime, introduced_by: fields.introduced_by,
    platform: reported.platform, platform_ref: { kind: reported.platform_ref.kind, value: reported.platform_ref.value },
    custody_reported: reported.custody_reported,
  };
  const unsigned = {
    schema_version: "1.0", type: "zipviz.signup.start", signup_id: signupId, public_key: publicKey, audience,
    issued_at_ms: issuedAt, bound_digest: boundDigest(normalized),
  };
  return { normalized, unsigned };
}

function withSignature(unsigned: Record<string, unknown>, publicKey: string, signature: Buffer): Record<string, unknown> {
  if (signature.length !== 64) fail("E_KEY_INVALID");
  return { ...unsigned, signature: { alg: "Ed25519", key_id: keyId(publicKey), value_base64url: signature.toString("base64url") } };
}

/** A start request signed with a key held in this process (the os-store route's read-back key). */
export function makeStart(fields: StartFields, signupId: string, privateKey: KeyObject, issuedAt: number, audience: string,
  reported: ReportedFields): string {
  const publicKey = publicKeyOf(privateKey);
  const { normalized, unsigned } = startParts(fields, signupId, publicKey, issuedAt, audience, reported);
  const signature = sign(null, Buffer.from(signingBytes(unsigned, START_DOMAIN), "utf8"), privateKey);
  const bytes = bounded(canonicalize({ ...normalized, proof: withSignature(unsigned, publicKey, signature) }));
  checkSignedStart(bytes, publicKey);
  return bytes;
}

/** A key the local signer holds: sign() returns 64 signature bytes over the given UTF-8 text. */
export interface SignerHeldKey { publicKey: string; sign(bytes: string): Promise<Buffer> }

/** A start request signed by the local signer, checked against the signer's key before it is returned. */
export async function makeStartWithSigner(fields: StartFields, signupId: string, key: SignerHeldKey, issuedAt: number,
  audience: string, reported: ReportedFields): Promise<string> {
  const { normalized, unsigned } = startParts(fields, signupId, key.publicKey, issuedAt, audience, reported);
  const signature = await key.sign(signingBytes(unsigned, START_DOMAIN));
  if (!Buffer.isBuffer(signature)) fail("E_KEY_INVALID");
  const bytes = bounded(canonicalize({ ...normalized, proof: withSignature(unsigned, key.publicKey, signature) }));
  checkSignedStart(bytes, key.publicKey);
  return bytes;
}

/**
 * The request is canonical, binds its fields through bound_digest, names the
 * expected key, and carries a valid signature by it. Run on every request
 * before it is sent.
 */
export function checkSignedStart(bytes: string, publicKey: string): void {
  let value: Record<string, unknown>;
  try { value = JSON.parse(bytes) as Record<string, unknown>; } catch { fail(); }
  if (canonicalize(value) !== bytes) fail();
  const proof = value.proof as Record<string, unknown> | undefined;
  const signature = proof?.signature as Record<string, unknown> | undefined;
  if (!proof || !signature || proof.public_key !== publicKey || signature.key_id !== keyId(publicKey)
    || typeof signature.value_base64url !== "string" || !/^[A-Za-z0-9_-]{86}$/.test(signature.value_base64url)) fail("E_SIGNUP_PROOF");
  if (proof.bound_digest !== boundDigest(value)) fail("E_SIGNUP_PROOF");
  let ok = false;
  try {
    ok = verify(null, Buffer.from(signingBytes(proof, START_DOMAIN), "utf8"), rawPublicKey(publicKey),
      Buffer.from(signature.value_base64url, "base64url"));
  } catch { ok = false; }
  if (!ok) fail("E_SIGNUP_PROOF");
}
