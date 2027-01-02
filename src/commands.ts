import { randomUUID } from "node:crypto";
import path from "node:path";
import { Api, DEFAULT_API, disabledError, isInvitesDisabled, NotConnectedError, registryError } from "./api.js";
import { flagValue, type Parsed } from "./args.js";
import { shellQuote } from "./backup.js";
import { CliError, usageError, writeFailure } from "./errors.js";
import {
  DEFAULT_KEY_ID, encryptedFilesNote, isValidKeyId, KeyRecoveryError, KeyStore, NO_KEY_ADVICE, setInterruptNotice, waitsForName, type LocalKey,
} from "./keys.js";
import type { Result } from "./output.js";
import {
  asciiLower, assignedInviteDomainRe, VIZ_DOMAIN_LABEL_RE,
  INVITE_CODE_RE, INVITE_ID_RE, INVITE_LABEL_RE, INVITE_NAMESPACE, inviteDomain,
  isValidVizAgentDomain, PUBLIC_KEY_HEX_RE,
} from "./viz.js";
import {
  apiFlag, findRegistered, howToFinish, isNameFor, mayBecome, nameAtRisk, notChecked,
  refuseNamedElsewhere, refuseTakenHere, refuseToLoseClaim, saveAs,
} from "./unfinished.js";

export type Context = { api: Api; keys: KeyStore; parsed: Parsed };

/** whoami could not check every local identity. */
export const WHOAMI_PARTIAL_EXIT = 3;
const TTL_DEFAULT = 86_400;
const TTL_MIN = 300;
const TTL_MAX = 1_209_600;

function onlyPositional(p: Parsed, count: number, usage: string): string[] {
  if (p.positional.length !== count) throw usageError(`usage: ${usage}`);
  return p.positional;
}

/** `--name` for keygen: an invite label (→ <label>.<invite namespace>.viz) or a full .viz domain. */
function keyIdFromName(name: string | undefined): string {
  if (name === undefined) return DEFAULT_KEY_ID;
  const lower = asciiLower(name);
  if (INVITE_LABEL_RE.test(lower)) return inviteDomain(lower);
  if (isValidVizAgentDomain(lower)) return lower;
  throw usageError("--name must be a label (a-z, 0-9, '-', max 20) or a .viz domain");
}

function agentDomain(value: string): string {
  const lower = asciiLower(value);
  if (!isValidVizAgentDomain(lower)) throw usageError(`not a valid .viz agent name: ${value}`);
  return lower;
}

/**
 * `--force` destroys the old key, and a registered name can't be given a new one. So say that before, not never.
 * Runs under the key's lock, as a claim does: no other command can change the key between the registry's answer and the write.
 */
async function refuseToLoseName(api: Api, keys: KeyStore, id: string): Promise<void> {
  // A damaged file has no public key to compare: it may be the registered one.
  const publicKey = (await keys.load(id).catch(() => null))?.publicKey;
  await refuseToLoseClaim(api, keys, id);
  if (id !== DEFAULT_KEY_ID) {
    const card = await api.card(id).catch((e: unknown) => { throw notChecked(id, e instanceof CliError ? e.message : errorCode(e)); });
    const registered = card && publicKeyOf(card, id);
    const another = registered !== null && publicKey !== undefined && registered !== publicKey;
    if (card !== null && !another) throw nameAtRisk(`${id} is registered, and replacing its key loses that name for good`);
    if (another && !waitsForName(id)) return;
  }
  // The registry has no lookup by key, and version 0.1.0 could leave a registered key under its old id without a note.
  if (publicKey !== undefined && (await keys.claimsNote(id, publicKey))?.fresh) return;
  throw nameAtRisk(`nothing on this machine shows that the key ${id} never had a name. If it has one, replacing the key loses that name for good`,
    ...(publicKey !== undefined && waitsForName(id) ? [howToFinish(api, id === DEFAULT_KEY_ID ? undefined : id.split(".")[0])] : []));
}

export async function keygen({ api, keys, parsed }: Context): Promise<Result> {
  onlyPositional(parsed, 0, "zipviz keygen [--name <label>] [--force]");
  const id = keyIdFromName(flagValue(parsed, "name"));
  const force = parsed.flags.has("force");
  const loseName = parsed.flags.has("lose-name");
  if (loseName && !force) throw usageError("--lose-name is only for --force");
  const { path: keyPath, publicKey } = await keys.generate(id, force, loseName ? undefined : () => refuseToLoseName(api, keys, id));
  return {
    data: { key_id: id, key_path: keyPath, public_key: publicKey },
    lines: [publicKey],
  };
}

/** The short code of any error, for a message that must not repeat the error's own text. */
export function errorCode(e: unknown): string {
  const code = (e as { code?: unknown } | null)?.code;
  return typeof code === "string" ? code : "unexpected error";
}

/** The name was claimed, but the local key still has its old id. */
export const E_KEY_NOT_RENAMED = "E_KEY_NOT_RENAMED";

/** Refusals of the chosen name. The registry sends them before it uses the invite code. */
const NAME_REFUSED: ReadonlySet<string> = new Set(["E_NAME_TAKEN", "E_NAME_RESERVED", "E_NAME_FORMAT"]);
const E_KEY_REGISTERED = "E_KEY_REGISTERED";

/** The registry clearly said no to the request. */
const wasRefused = (e: unknown) => e instanceof CliError
  && (e.code === "E_INVITES_DISABLED" || (e.httpStatus !== undefined && e.httpStatus >= 400 && e.httpStatus < 500));

/** For a request that was sent and got no clear answer. */
const maybeUsedHint = (keyId: string, kept: boolean) =>
  `${kept ? `your key is kept as ${keyId}; ` : ""}the registry may have used the invite code all the same, so it may not work again`;

export const NOT_SENT = "this run did not send the invite code, so it has not used it up";
const asCliError = (e: unknown) => e instanceof CliError ? e
  : writeFailure(e) ?? new CliError("E_INTERNAL", `unexpected error (${errorCode(e)})`);

/** For a failure before the code is sent. Wrong usage needs no such hint. */
function notSent(e: unknown): never {
  const cause = asCliError(e);
  throw cause.exitCode === 2 ? cause : cause.withHints([...(cause.hints ?? []).filter((hint) => hint !== NOT_SENT), NOT_SENT]);
}

const INVITE_UNUSED = "the invite code was not used";

/** Check a chosen name on this machine. Returns it in lowercase. */
function inviteName(rawName: string): string {
  const name = asciiLower(rawName);
  if (!INVITE_LABEL_RE.test(name) || !VIZ_DOMAIN_LABEL_RE.test(name)) {
    throw usageError("--name must be 1 to 20 letters, digits or hyphens, starting and ending with a letter or digit");
  }
  return name;
}

function checkInviteCode(code: string): void {
  if (!INVITE_CODE_RE.test(code)) {
    throw new CliError("E_INVITE_FORMAT", "invite code must look like zvi_ followed by 43 characters");
  }
}

export const ASSIGNED_SUFFIX_RE = /-[0-9]{4}$/;

/** Choose an existing key, or the one to make if neither is here. */
async function inviteKeyId(keys: KeyStore, name: string): Promise<string> {
  // A numbered .z.viz entry can already belong to a registered agent.
  if (ASSIGNED_SUFFIX_RE.test(name)) return DEFAULT_KEY_ID;
  const named = inviteDomain(name);
  if (await keys.exists(named)) return named;
  return (await keys.exists(DEFAULT_KEY_ID)) ? DEFAULT_KEY_ID : named;
}

export async function redeem({ api, keys, parsed }: Context): Promise<Result> {
  const [code] = onlyPositional(parsed, 1, "zipviz redeem <code> --name <chosen name>");
  const rawName = flagValue(parsed, "name");
  if (rawName === undefined) throw usageError("usage: zipviz redeem <code> --name <chosen name>");
  const name = inviteName(rawName);
  checkInviteCode(code!);
  // The key is chosen by local key id, never by a guess at the domain: the namespace is
  // unknowable before the response, so nothing is predicted here.
  const keyId = await inviteKeyId(keys, name);
  if (!(await keys.exists(keyId))) {
    const named = keyId === DEFAULT_KEY_ID ? "" : ` --name ${name}`;
    throw new CliError("E_NO_KEY", `no local key for ${name} (run: zipviz keygen${named})`);
  }
  const claim = (id: string) => {
    let sentKey: string | undefined;
    return keys.exclusive(id, () => claimName({ api, keys }, { code: code!, name, keyId: id, sending: (publicKey) => { sentKey = publicKey; } })).catch(async (e: unknown) => {
      if (sentKey === undefined) return notSent(e);
      // A refusal is a clear answer, and the errors after a 201 say themselves what to do.
      const unclear = e instanceof CliError && e.code !== E_KEY_NOT_RENAMED && e.httpStatus !== 201
        && !NAME_REFUSED.has(e.code) && e.code !== E_KEY_REGISTERED && !wasRefused(e);
      if (!unclear || e instanceof NotConnectedError) throw e;
      const kept = (await keys.load(id).catch(() => null))?.publicKey === sentKey;
      // What the claim itself adds is how to finish, which comes last.
      throw e.withHints([maybeUsedHint(id, kept), ...(e.hints ?? [])]);
    });
  };
  const result = await claim(keyId);
  if (result) return result;
  if (!(await keys.exists(DEFAULT_KEY_ID))) {
    throw new CliError("E_NO_KEY", `${keyId} is registered. Make a separate key for this invite (run: zipviz keygen)`);
  }
  return (await claim(DEFAULT_KEY_ID))!;
}

/** `sending` runs just before the code is sent, with the public key that goes with it. */
type Claim = { code: string; name: string; keyId: string; sending: (publicKey: string) => void };

/** The caller holds the key's lock from load through registration and adoption. Null if the key has this name already. */
async function claimName(
  { api, keys }: Pick<Context, "api" | "keys">, { code, name, keyId, sending }: Claim,
): Promise<Result | null> {
  const key = await keys.load(keyId);
  // An existing bare name can already belong to an agent. Check under its lock,
  // then release it before trying the unbound key. Only a confirmed absence allows adoption.
  if (keyId !== DEFAULT_KEY_ID) {
    const card = await api.card(keyId);
    if (card && publicKeyOf(card, keyId) === key.publicKey) await forgetClaimsOf(keys, keyId, key.publicKey);
    if (card) return null;
  }
  await refuseNamedElsewhere(api, keys, key, name);

  const open = await keys.openClaims(keyId, key.publicKey, api.origin);
  const finish = async (names: readonly string[]) => {
    const domain = await findRegistered(api, keys, keyId, key.publicKey, names);
    return domain === null ? null : finishedEarlier(await saveAs(keys, keyId, domain, key.publicKey), domain, key.publicKey);
  };
  if (open.length > 0) {
    const done = await finish(open);
    if (done && !isNameFor(name, String(done.data.domain))) {
      throw new CliError("E_EARLIER_CLAIM", `an earlier run had already claimed ${String(done.data.domain)} with this key. It is now saved as yours`)
        .withHints([NOT_SENT, `to claim ${name} as well, run zipviz keygen${ASSIGNED_SUFFIX_RE.test(name) ? "" : ` --name ${name}`}, then run this again`]);
    }
    if (done) return done;
  }

  await refuseTakenHere(api, keys, key, name);

  // On disk before the code is sent: if the answer is lost, the next run and whoami know what to look for.
  await keys.noteClaims(keyId, key.publicKey, api.origin, [...open, name]);
  sending(key.publicKey);
  setInterruptNotice(`zipviz: stopped while claiming ${name}. The registry may have used the invite code all the same. Your key is kept: do not delete it\n  - ${howToFinish(api, name)}`);
  try {
    return await sendClaim({ api, keys }, { code, name, keyId, key, open, finish });
  } finally {
    setInterruptNotice(null);
  }
}

const FINISHED_EARLIER = "an earlier run had already claimed it";

function finishedEarlier(keyPath: string, domain: string, publicKey: string): Result {
  return {
    data: {
      domain, name: domain.split(".")[0], namespace: domain.split(".").slice(1, -1).join("."), public_key: publicKey,
      status: "registered", key_path: keyPath, finished_earlier: true,
    },
    lines: [`registered ${domain} (${FINISHED_EARLIER})`, `public key ${publicKey}`, `key file   ${keyPath}`],
  };
}

type Sent = { code: string; name: string; keyId: string; key: LocalKey; open: string[]; finish: (names: readonly string[]) => Promise<Result | null> };

/** Send the code, and save the key under the name it gets. */
async function sendClaim({ api, keys }: Pick<Context, "api" | "keys">, { code, name, keyId, key, open, finish }: Sent): Promise<Result> {
  const lost = (e: CliError) => e.withHints([...(e.hints ?? []), howToFinish(api, name)]);
  // This request claimed nothing. What an earlier one may have claimed stays open.
  const unused = () => keys.noteClaims(keyId, key.publicKey, api.origin, open).catch(() => undefined);
  const res = await api.post("/v1/agent-invites/redeem", { code, name, public_key: key.publicKey })
    .catch(async (e: unknown) => {
      if (!(e instanceof NotConnectedError)) throw e instanceof CliError ? lost(e) : e;
      await unused();
      throw (open.length > 0 ? lost(e) : e).withHints([NOT_SENT, ...(e.hints ?? [])]);
    });
  if (isInvitesDisabled(res)) {
    await unused();
    throw disabledError();
  }
  if (res.status !== 201) {
    const refusal = registryError(res, {
      E_INVITE_INVALID: "invite code is invalid, already used, revoked or expired",
      E_NAME_FORMAT: `the registry refused the name ${name}`,
      E_NAME_RESERVED: `${name} is reserved`,
      E_NAME_TAKEN: `the name ${name} is already taken`,
      [E_KEY_REGISTERED]: `the key saved as ${keyId} is already registered to an agent, or was before`,
      E_NAME_EXHAUSTED: "could not assign a name, please retry",
      E_DUPLICATE: `${name} is already registered`,
      E_AUTH_CONFIG: "invites are misconfigured on this registry",
    });
    if (!NAME_REFUSED.has(refusal.code) && refusal.code !== E_KEY_REGISTERED && !wasRefused(refusal)) throw lost(refusal);
    await unused();
    if (refusal.code === E_KEY_REGISTERED) await keys.notFresh(keyId, key.publicKey).catch(() => undefined);
    // The key already has a name, or the code is spent: both are what a lost answer to an earlier run leaves behind.
    const earlier = refusal.code === E_KEY_REGISTERED || refusal.code === "E_INVITE_INVALID";
    const done = earlier ? await finish([name]) : null;
    if (done) return done;
    // A registered key without a note: what it was registered as is not known here, and it may not be this name.
    const asked = open.includes(name) ? name : open[0] ?? (refusal.code === E_KEY_REGISTERED ? undefined : name);
    const hint = earlier || open.includes(name)
      ? [`if an earlier run${asked === undefined ? "" : ` asked for ${asked} and`} got no answer, that name may be yours already; ${howToFinish(api, asked)}`] : [];
    if (NAME_REFUSED.has(refusal.code)) throw refusal.withHints([...hint, `${INVITE_UNUSED}; run this again with another name`]);
    if (refusal.code === E_KEY_REGISTERED) {
      throw refusal.withHints([...hint, `${INVITE_UNUSED}; keep that key and make a separate one: ${keyId === DEFAULT_KEY_ID && !ASSIGNED_SUFFIX_RE.test(name)
        ? `run zipviz keygen --name ${name}, then run this again`
        : "choose another name, run zipviz keygen --name <that name>, then run this again with it"}`]);
    }
    throw hint.length > 0 ? refusal.withHints(hint) : refusal;
  }
  const b = res.body;
  const domain = typeof b?.domain === "string" ? b.domain : "";
  const namespace = b?.namespace;
  const label = domain.split(".")[0]!;
  // An issuer can grant the exact name in its own namespace. The shared
  // namespace still requires the assigned suffix, even if metadata is absent.
  const issued = typeof namespace === "string" && namespace !== INVITE_NAMESPACE
    && INVITE_LABEL_RE.test(namespace) && VIZ_DOMAIN_LABEL_RE.test(namespace)
    && b?.name === name && domain === `${name}.${namespace}.viz`;
  const assigned = !ASSIGNED_SUFFIX_RE.test(name) && name.length <= 15 && assignedInviteDomainRe(name).test(domain)
    && (namespace === undefined || namespace === INVITE_NAMESPACE)
    && (b?.name === undefined || b.name === label);
  const apiOption = api.origin === DEFAULT_API ? "" : ` --api ${api.origin}`;
  if ((!issued && !assigned) || b?.public_key !== key.publicKey) {
    throw new CliError(
      "E_UNEXPECTED_RESPONSE",
      `Registry returned an unexpected redeem response. It may have used the invite code. `
        + `Do not delete the key saved as ${keyId}. Confirm the full domain with the issuer, `
        + `then run zipviz verify <domain>${apiOption} with that domain and compare the public key with ${key.publicKey}.`,
      1,
      res.status,
    );
  }
  let oldEntryLeft = false;
  let recovery: string | undefined;
  const keyPath = await keys.adopt(keyId, domain, key.publicKey).catch(async (error: unknown) => {
    if (error instanceof KeyRecoveryError || (error instanceof CliError && error.code === "E_KEY_BUSY")) {
      recovery = error.message;
    }
    // The link can succeed even when cleanup fails. An existing path alone proves nothing.
    const saved = await keys.load(domain).catch(() => null);
    if (saved?.publicKey === key.publicKey) {
      const original = await keys.load(keyId).catch(() => null);
      oldEntryLeft = original?.publicKey === key.publicKey;
      return saved.path;
    }
    // The name is known now, so whoami can finish once the cause is gone.
    await keys.noteClaims(keyId, key.publicKey, api.origin, [...open, domain]).catch(() => undefined);
    const encrypted = await keys.encryptedOnly(domain).catch(() => null);
    const failure = new CliError(
      E_KEY_NOT_RENAMED,
      `${domain} is registered and the invite is used, but the key at ${keys.pathFor(domain)} could not be confirmed. `
        + `Do not retry the invite, delete or overwrite any key. Keep both files if present. `
        + `The original path was ${key.path}. Run zipviz whoami${apiOption} and look for public key ${key.publicKey}. `
        + `Back up the files before restoring the matching key under the assigned name. `
        + `Run zipviz verify ${domain}${apiOption} and check for a verified local signature.`
        + (recovery ? ` ${recovery}` : ""),
    );
    // Nothing else is wrong, so whoami can finish it. Running this again can't: the code is used.
    const disk = encrypted === null && !recovery ? writeFailure(error) : null;
    if (disk) throw failure.withHints([`${disk.message}. Once that is fixed, run: zipviz whoami --name ${domain}${apiFlag(api.origin)}`]);
    throw encrypted === null ? failure : failure.withHints([
      `an encrypted key file already has that name: ${path.join(keys.dir, encrypted)}`,
      `to use ${domain}, move that file to another folder and keep it, then rename ${key.path} to ${keys.pathFor(domain)}`,
    ]);
  });
  await keys.forgetClaims(keyId);
  return {
    data: {
      domain,
      name: label,
      namespace: issued ? namespace : INVITE_NAMESPACE,
      public_key: key.publicKey,
      status: typeof b.status === "string" ? b.status : null,
      key_path: keyPath,
      ...(recovery ? { recovery } : {}),
      ...(oldEntryLeft ? { old_key_id: keyId } : {}),
    },
    lines: [
      `registered ${domain}`, `public key ${key.publicKey}`, `key file   ${keyPath}`,
      ...(recovery ? [recovery] : []),
      ...(oldEntryLeft ? [`The same key is also saved as ${keyId}. Keep both files until you have a backup.`] : []),
    ],
  };
}

/**
 * Something that can prove a name's key: a local key file, or (with the local
 * signer route on) the signer or an OS password store entry. `sign` returns a
 * base64 Ed25519 signature over canonical message-v1 text.
 */
export type LocalProof = { publicKey: string; sign(canonical: string): Promise<string>; route?: string };

function hasRegistryError(body: Record<string, unknown>): boolean {
  return Boolean(body.code || body.error || body.message);
}

/** Sign a fresh v1 /v1/verify envelope and ask the registry to check it. */
async function proveKey(api: Api, domain: string, key: LocalProof): Promise<boolean> {
  const message = `zipviz-cli key proof ${randomUUID()}`;
  const timestamp = new Date().toISOString();
  const signature = await key.sign(JSON.stringify({ v: 1, from: domain, message, timestamp }));
  const res = await api.post("/v1/verify", { from: domain, message, timestamp, signature });
  if (res.status !== 200) throw registryError(res);
  // A refusal (for example a stale timestamp) can also arrive with HTTP 200.
  const { verified, code } = res.body ?? {};
  if (verified === true && (res.body?.identity !== domain || hasRegistryError(res.body))) {
    throw new CliError("E_UNEXPECTED_RESPONSE", `the registry did not confirm the proof for ${domain}`, 1, res.status);
  }
  if (verified === true) return true;
  if (typeof code === "string" && code && !(verified === false && code === "E_SIG_MISMATCH")) {
    throw registryError(res);
  }
  if (verified === false) return false;
  throw new CliError("E_UNEXPECTED_RESPONSE", "the registry did not say whether the signature is valid", 1, res.status);
}

function fileProof(key: LocalKey): LocalProof {
  return { publicKey: key.publicKey, sign: async (canonical) => key.sign(canonical).toString("base64") };
}

async function localKeyFor(keys: KeyStore, domain: string): Promise<LocalKey | null> {
  return (await keys.exists(domain)) ? keys.load(domain) : null;
}

export async function verify({ api, keys, parsed }: Context): Promise<Result> {
  const [raw] = onlyPositional(parsed, 1, "zipviz verify <name>");
  const domain = agentDomain(raw!);
  const key = await localKeyFor(keys, domain);
  return verifyWith(api, domain, key === null ? null : fileProof(key), () => hasName(keys, domain, key!.publicKey));
}

/** The `<name>` argument of `zipviz verify`, checked. */
export function verifyTarget(parsed: Parsed): string {
  const [raw] = onlyPositional(parsed, 1, "zipviz verify <name>");
  return agentDomain(raw!);
}

/** An unusable card makes a comparison inconclusive, even if the key text matches. */
export function cardKey(card: Record<string, unknown>, domain: string): string | CliError {
  if (card.name !== domain) {
    return new CliError("E_UNEXPECTED_RESPONSE", `the registry answered with a card that is not for ${domain}`);
  }
  if (card.identity_status === "suspended") {
    return new CliError("E_IDENTITY_SUSPENDED", "identity suspended");
  }
  if (typeof card.public_key !== "string" || !PUBLIC_KEY_HEX_RE.test(card.public_key)) {
    return new CliError("E_UNEXPECTED_RESPONSE", `registry card for ${domain} has no valid public key`);
  }
  return card.public_key;
}

/** The key on a card that is for this name, in lowercase, also if the name is suspended. */
function publicKeyOf(card: Record<string, unknown>, domain: string): string | null {
  const value = card.public_key;
  return card.name === domain && typeof value === "string" && PUBLIC_KEY_HEX_RE.test(value) ? value.toLowerCase() : null;
}

/** The key the registry lists for an agent, in lowercase. Throws if the name can't be used. */
export async function registeredKey(api: Api, domain: string): Promise<string> {
  const card = await api.card(domain);
  if (!card) throw new CliError("E_NOT_REGISTERED", `${domain} is not registered`, 1, 404);
  const publicKey = cardKey(card, domain);
  if (publicKey instanceof CliError) throw publicKey;
  return publicKey.toLowerCase();
}

/** Looks a name up and, when this machine can prove its key, asks the registry to verify a fresh signature. */
export async function verifyWith(api: Api, domain: string, local: LocalProof | null, onMatch?: () => Promise<void>): Promise<Result> {
  const card = await api.card(domain);
  if (!card) throw new CliError("E_NOT_REGISTERED", `${domain} is not registered`, 1, 404);
  if (local && publicKeyOf(card, domain) === local.publicKey) await onMatch?.();
  const publicKey = cardKey(card, domain);
  if (publicKey instanceof CliError) throw publicKey;
  let signatureVerified: boolean | null = null;
  if (local) {
    if (local.publicKey !== publicKey.toLowerCase()) {
      throw new CliError("E_KEY_MISMATCH", `local key for ${domain} does not match the registered key`);
    }
    signatureVerified = await proveKey(api, domain, local);
  }
  const conversations = card.agent_conversations ?? null;
  const address = (card.relay as { inbox_url?: unknown } | null)?.inbox_url;
  const relay = typeof address === "string" ? URL.parse(address) : null;
  const relayUrl = relay?.protocol === "https:" && !relay.port && relay.origin === address ? address : null;
  const viaRelay = card.relay != null || (Array.isArray(card.protocols) && card.protocols.includes("zipviz-relay-v1"));
  const url = !viaRelay && typeof card.url === "string" ? card.url : null;
  const lines = [
    `${domain} is registered`,
    `public key  ${publicKey}`,
    `created     ${String(card.created ?? "unknown")}`,
    relayUrl ? `relay       ${relayUrl}` : `endpoint    ${url ?? "none"}`,
    `agent conversations ${conversations ? "declared" : "not declared"}`,
  ];
  if (signatureVerified !== null) {
    lines.push(`local key   ${signatureVerified ? "signature verified by registry" : "signature NOT verified"}`);
  }
  if (signatureVerified === false) {
    throw new CliError("E_SIG_MISMATCH", `registry did not verify a signature from the local key for ${domain}`);
  }
  return {
    data: {
      name: domain,
      registered: true,
      public_key: publicKey,
      url,
      ...(relayUrl ? { relay_inbox_url: relayUrl } : {}),
      created: card.created ?? null,
      agent_conversations: conversations,
      local_key: local !== null,
      signature_verified: signatureVerified,
      ...(local?.route === undefined ? {} : { route: local.route }),
    },
    lines,
  };
}

const unanswered = (api: Api, names: string[]) => `sent to claim ${names.join(", ")}, but no clear answer came; ${howToFinish(api, names[0])}`;

/** Whether the key `id` still waits for a name, and `domain` can be it. */
async function isUnfinished(api: Api, keys: KeyStore, id: string, domain: string, publicKey: string): Promise<boolean> {
  return id === DEFAULT_KEY_ID
    || (mayBecome(id, domain, await keys.openClaims(id, publicKey, api.origin)) && await api.card(id) === null);
}

/**
 * A key from keygen --name <label> without an open claim, as version 0.1.0 leaves it. It may have a name elsewhere
 * too, so its entry stays and only a copy gets the full name.
 */
const mayCopy = (id: string, domain: string) => id !== DEFAULT_KEY_ID && waitsForName(id) && isNameFor(id.split(".")[0]!, domain);

/** For a key that a registry lists under its own name: no claim, here or at another registry, may rename it from now on. */
async function forgetClaimsOf(keys: KeyStore, id: string, publicKey: string): Promise<void> {
  if (await keys.claimsNote(id, publicKey)) await keys.forgetClaims(id);
}

async function hasName(keys: KeyStore, id: string, publicKey: string): Promise<void> {
  if (await keys.claimsNote(id, publicKey)) await keys.exclusive(id, () => forgetClaimsOf(keys, id, publicKey)).catch(() => undefined);
}

/** Look again under the key's lock, then save. Nothing is saved unless the registry still lists exactly this key. */
async function saveConfirmed(api: Api, keys: KeyStore, id: string, domain: string, publicKey: string, asked = false): Promise<void> {
  await keys.exclusive(id, async () => {
    const unfinished = await isUnfinished(api, keys, id, domain, publicKey);
    if (!unfinished && !(asked && mayCopy(id, domain))) throw new CliError("E_KEY_MISMATCH", `the key ${id} has a name of its own. Nothing was changed`);
    if (await registeredKey(api, domain) !== publicKey) throw new CliError("E_KEY_MISMATCH", `${domain} is registered to another key. Nothing was changed`);
    await (unfinished ? saveAs(keys, id, domain, publicKey) : keys.copyTo(id, domain, publicKey));
  }).catch((e: unknown) => { throw e instanceof CliError ? e : writeFailure(e) ?? e; });
}

/** whoami --name: the owner knows the full name. Returns it if a key was saved under it, null if it was there already. */
async function claimByName(api: Api, keys: KeyStore, raw: string): Promise<string | null> {
  const domain = agentDomain(raw);
  const registered = await registeredKey(api, domain);
  const { ids } = await keys.list();
  const at = await Promise.all(ids.map((id) => keys.load(id).catch(() => null)));
  const matching = at.filter((k): k is LocalKey => k?.publicKey === registered);
  if (matching.some((k) => k.id === domain)) return null;
  if (!(await keys.isFree(domain))) {
    throw new CliError("E_KEY_MISMATCH", `another key is saved here as ${domain}, and the registry lists a different one. Nothing was changed`);
  }
  for (const { id } of matching) {
    if (!mayCopy(id, domain) && !(await isUnfinished(api, keys, id, domain, registered))) continue;
    await saveConfirmed(api, keys, id, domain, registered, true);
    return domain;
  }
  const named = matching[0];
  if (!named) throw new CliError("E_KEY_MISMATCH", `${domain} is registered, but not to a key on this machine. Nothing was changed`);
  const refusal = new CliError("E_KEY_MISMATCH", `the registry lists ${domain} with the key saved here as ${named.id}. A key with a name of its own is not renamed. Nothing was changed`);
  // A copy takes nothing away from the name the key has.
  throw refusal.withHints([`if ${domain} is yours too, copy the key file: cp -np -- ${shellQuote(named.path)} ${shellQuote(keys.pathFor(domain))}`]);
}

const isUnclear = (e: CliError) => ["E_NETWORK", "E_REGISTRY", "E_RATE_LIMITED"].includes(e.code);

export async function whoami({ api: registry, keys, parsed }: Context): Promise<Result> {
  const api = registry.untilLimited();
  onlyPositional(parsed, 0, "zipviz whoami [--name <full name>]");
  const asked = flagValue(parsed, "name");
  const saved = asked === undefined ? null : await claimByName(api, keys, asked);
  const { ids, recovery, encryptedFiles } = await keys.list(true);
  if (!recovery && ids.length === 0) {
    throw new CliError("E_NO_KEY", encryptedFiles.length ? encryptedFilesNote(encryptedFiles) : `no local keys (${NO_KEY_ADVICE})`);
  }
  const identities = [];
  const lines = [`registry ${api.origin}`];
  const finished: string[] = saved ? [saved] : [];
  let firstError: CliError | null = null;
  const skipped: Array<{ key_id: string; code: string; message: string }> = [];
  for (let id of ids) {
    let key: LocalKey;
    let open: string[];
    let known: string | null = null;
    try {
      key = await keys.load(id);
      known = key.publicKey;
      // With a recovery file about, the folder needs a person first.
      open = recovery ? [] : await keys.openClaims(id, key.publicKey, api.origin);
      // A key that is registered under its own name has nothing left to finish.
      const waiting = open.length > 0 && (id === DEFAULT_KEY_ID || await api.card(id).catch(() => undefined) === null);
      const domain = waiting ? await findRegistered(api, keys, id, key.publicKey, open) : null;
      if (domain !== null) {
        await saveConfirmed(api, keys, id, domain, key.publicKey);
        finished.push(domain);
        id = domain;
        key = await keys.load(id);
      }
    } catch (e) {
      if (!(e instanceof CliError)) throw e;
      // The registry gave no clear answer, and the key itself is fine.
      const publicKey = isUnclear(e) ? known : null;
      if (publicKey === null) firstError ??= e;
      skipped.push({ key_id: id, code: e.code, message: e.message });
      identities.push({
        key_id: id, domain: id === DEFAULT_KEY_ID ? null : id, public_key: publicKey, registered: null, key_matches: null,
        error: { code: e.code, message: e.message },
      });
      lines.push(publicKey === null ? `${id}  (skipped: ${e.message})` : `${id}  ${publicKey}  (unknown: ${e.message})`);
      continue;
    }
    if (id === DEFAULT_KEY_ID) {
      identities.push({ key_id: id, domain: null, public_key: key.publicKey, registered: null, key_matches: null, ...(open.length > 0 ? { unconfirmed_names: open } : {}) });
      lines.push(open.length > 0
        ? `${id}  ${key.publicKey}  (${unanswered(api, open)})`
        : `${id}  ${key.publicKey}  (not bound to a name; redeem an invite to claim one)`);
      continue;
    }
    const card = await api.card(id).catch((e: unknown) => {
      if (!(e instanceof CliError)) throw e;
      return e;
    });
    if (!recovery && card !== null && !(card instanceof CliError) && publicKeyOf(card, id) === key.publicKey) await hasName(keys, id, key.publicKey);
    const registered = card instanceof CliError ? card : card && cardKey(card, id);
    if (registered instanceof CliError) {
      const error = { code: registered.code, message: registered.message };
      skipped.push({ key_id: id, ...error });
      identities.push({ key_id: id, domain: id, public_key: key.publicKey, registered: null, key_matches: null, error });
      lines.push(`${id}  ${key.publicKey}  (unknown: ${error.message})`);
      continue;
    }
    const matches = registered === null ? null : registered.toLowerCase() === key.publicKey;
    identities.push({ key_id: id, domain: id, public_key: key.publicKey, registered: card !== null, key_matches: matches });
    const status = card === null ? (open.length > 0 ? `not registered; ${unanswered(api, open)}` : "not registered") : matches ? "registered, key matches" : "registered, KEY MISMATCH";
    lines.push(`${id}  ${key.publicKey}  (${status})`);
  }
  lines.splice(1, 0, ...finished.map((domain) => `saved ${domain}: the registry lists it with your key`));
  if (!recovery && firstError && identities.every((i) => i.public_key === null)) throw firstError;
  return {
    data: { api: api.origin, identities, skipped, ...(finished.length > 0 ? { finished } : {}) },
    lines,
    notice: recovery,
    exitCode: recovery || skipped.length > 0 ? WHOAMI_PARTIAL_EXIT : 0,
  };
}

function signedEnvelope(key: LocalKey, unsigned: Record<string, unknown>): Record<string, unknown> {
  return { ...unsigned, signature: key.sign(JSON.stringify(unsigned)).toString("hex") };
}

/** Lowercase host or host:port, as the registry's AGENT_INVITE_AUDIENCE. */
const AUD_RE = /^(?=.{1,253}(?::\d{1,5})?$)[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?(?::\d{1,5})?$/;

/** Defence in depth alongside `aud`: owner envelopes only go to the default registry or a local one. */
function isOwnerWriteOrigin(origin: string): boolean {
  const { hostname } = new URL(origin);
  return origin === DEFAULT_API || hostname === "localhost" || hostname === "127.0.0.1";
}

/** The registered card key must equal the local key before any owner write. */
async function preflightOwner(api: Api, issuer: string, key: LocalKey): Promise<void> {
  if (await registeredKey(api, issuer) !== key.publicKey) {
    throw new CliError("E_KEY_MISMATCH", `local key for ${issuer} does not match its registered key`);
  }
}

const INVITE_REFUSALS = {
  E_INVITE_AUTH: "invite request not authorized (run: zipviz whoami)",
  E_INVITE_LIMIT: "you have too many open invites; revoke one you don't need, or wait until one is used or expires",
  E_INVITE_NOT_FOUND: "invite not found (check --invite-id)",
  E_INVITE_USED: "invite already used (run: zipviz invite create <issuer>)",
};

export async function invite({ api, keys, parsed }: Context): Promise<Result> {
  const [sub, rawIssuer] = parsed.positional;
  if ((sub !== "create" && sub !== "revoke") || rawIssuer === undefined || parsed.positional.length !== 2) {
    throw usageError("usage: zipviz invite create <issuer> [--ttl <s>] [--execute] | invite revoke <issuer> --invite-id <uuid> [--execute]");
  }
  const issuer = agentDomain(rawIssuer);
  const execute = parsed.flags.has("execute");
  if (execute && !isOwnerWriteOrigin(api.origin)) {
    throw new CliError(
      "E_API_NOT_ALLOWED",
      `invite --execute only sends to ${DEFAULT_API} or http://localhost / http://127.0.0.1 (got ${api.origin})`,
      2,
    );
  }
  const audFlag = flagValue(parsed, "aud");
  if (audFlag !== undefined && !AUD_RE.test(audFlag)) {
    throw usageError("--aud must be a lowercase host or host:port, e.g. api.zipviz.ai or 127.0.0.1:8787");
  }
  const aud = audFlag ?? new URL(api.origin).host;
  const ttlRaw = flagValue(parsed, "ttl");
  const inviteId = flagValue(parsed, "invite-id");

  let unsigned: Record<string, unknown>;
  let summary: Record<string, unknown>;
  if (sub === "create") {
    if (inviteId !== undefined) throw usageError("--invite-id is only valid for revoke");
    const ttl = ttlRaw === undefined ? TTL_DEFAULT : Number(ttlRaw);
    if (!/^\d+$/.test(ttlRaw ?? String(TTL_DEFAULT)) || ttl < TTL_MIN || ttl > TTL_MAX) {
      throw usageError(`--ttl must be an integer between ${TTL_MIN} and ${TTL_MAX} seconds`);
    }
    summary = { aud, issuer, ttl_seconds: ttl };
    unsigned = { v: 1, op: "agent_invite.issue", aud, issuer, ttl_seconds: ttl };
  } else {
    if (ttlRaw !== undefined) throw usageError("--ttl is only valid for create");
    if (inviteId === undefined || !INVITE_ID_RE.test(inviteId)) throw usageError("--invite-id must be a lowercase UUID");
    summary = { aud, issuer, invite_id: inviteId };
    unsigned = { v: 1, op: "agent_invite.revoke", aud, issuer, invite_id: inviteId };
  }
  if (!isValidKeyId(issuer) || !(await keys.exists(issuer))) {
    throw new CliError("E_NO_KEY", `no local key for ${issuer}`);
  }
  const key = await keys.load(issuer);
  unsigned = { ...unsigned, timestamp: new Date().toISOString(), nonce: randomUUID() };
  const envelope = signedEnvelope(key, unsigned);

  if (!execute) {
    return {
      data: { dry_run: true, ...summary },
      lines: [
        `dry run: signed ${unsigned.op} for ${issuer} locally; nothing sent (add --execute to send)`,
        `aud ${aud}`,
      ],
    };
  }

  await preflightOwner(api, issuer, key);
  // Without a clear answer to create there may be an invite that nobody has the code of.
  const unclear = (e: unknown) => sub !== "create" || !(e instanceof CliError) || wasRefused(e) ? e : e.withHints([...(e.hints ?? []),
    `the registry may have made the invite all the same; its code can't be shown again, and it stops working after ${String(summary.ttl_seconds)} seconds. Run this again for a new one`]);
  const res = await api.post(sub === "create" ? "/v1/agent-invites" : "/v1/agent-invites/revoke", envelope).catch((e: unknown) => { throw unclear(e); });
  if (isInvitesDisabled(res)) throw disabledError();
  if (res.status === 401 && res.body?.code === "E_INVITE_AUD") {
    throw new CliError(
      "E_INVITE_AUD",
      `registry rejected the invite audience ${aud}; pass --aud with the registry's configured audience (AGENT_INVITE_AUDIENCE)`,
      1,
      401,
    );
  }
  if (res.status === 400 && res.body?.code === "E_INVITE_SHAPE") {
    const base = registryError(res);
    throw new CliError(base.code, `${base.message} (registry may predate audience binding (aud))`, 1, 400);
  }
  const b = res.body;
  if (sub === "create") {
    if (res.status !== 201) throw unclear(registryError(res, INVITE_REFUSALS));
    if (!b || typeof b.code !== "string" || !INVITE_CODE_RE.test(b.code) || typeof b.invite_id !== "string") {
      throw unclear(new CliError("E_UNEXPECTED_RESPONSE", "registry returned an unexpected invite response", 1, res.status));
    }
    const namespace = typeof b.namespace === "string" ? b.namespace : INVITE_NAMESPACE;
    return {
      data: {
        dry_run: false, aud, issuer, code: b.code, invite_id: b.invite_id, namespace,
        mints: `<name>.${namespace}.viz`, expires_at: b.expires_at ?? null,
      },
      lines: [
        `invite code ${b.code}`,
        `invite id   ${b.invite_id}`,
        `mints       <name>.${namespace}.viz`,
        `expires     ${String(b.expires_at)}`,
        "share the code privately; it works once",
      ],
    };
  }
  if (res.status !== 200) throw registryError(res, INVITE_REFUSALS);
  if (!b || b.invite_id !== inviteId) {
    throw new CliError("E_UNEXPECTED_RESPONSE", "registry returned an unexpected revoke response", 1, res.status);
  }
  if (b.status !== "revoked" || hasRegistryError(b)) {
    throw new CliError("E_UNEXPECTED_RESPONSE", "the registry did not confirm invite revocation", 1, res.status);
  }
  return {
    data: { dry_run: false, aud, issuer, invite_id: inviteId, status: b.status, revoked_at: b.revoked_at ?? null },
    lines: [`revoked ${inviteId}`],
  };
}
