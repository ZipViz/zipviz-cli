import path from "node:path";
import { DEFAULT_API, parseApiOrigin, type Api } from "./api.js";
import { shellQuote } from "./backup.js";
import { ASSIGNED_SUFFIX_RE, E_KEY_NOT_RENAMED, errorCode, NOT_SENT, registeredKey } from "./commands.js";
import { CliError } from "./errors.js";
import { DEFAULT_KEY_ID, type KeyStore, type LocalKey } from "./keys.js";
import { assignedInviteDomainRe, INVITE_LABEL_RE, INVITE_NAMESPACE, inviteDomain, isValidVizAgentDomain } from "./viz.js";

/**
 * Finishing a sign-up whose answer never came.
 *
 * The registry has no lookup by key, and the invite alone decides the middle part of the name
 * (<chosen>.<namespace>.viz). So the full name can only be tried where that part is known: the
 * shared namespace, or one that another key on this machine already has. For any other, the owner
 * gets it from whoever gave them the code. Either way the name only counts when the registry's own
 * card for exactly that name lists exactly this key.
 */

const MAX_NAMESPACES = 10;

/** Whether a registry can have given `domain` for the chosen name `label`. */
export const isNameFor = (label: string, domain: string) =>
  domain.split(".")[0] === label || (INVITE_LABEL_RE.test(label) && assignedInviteDomainRe(label).test(domain));

/**
 * Which saved key may be moved to `domain`: the unnamed one, or <label>.z.viz, where keygen --name <label>
 * keeps a key until it has a name, and then only for its own open claim (`names`). Any other key has its own name,
 * and no registry, --api or note can take that away.
 */
export function mayBecome(keyId: string, domain: string, names: readonly string[]): boolean {
  if (keyId === DEFAULT_KEY_ID) return true;
  const label = keyId.split(".")[0]!;
  return keyId === inviteDomain(label) && isNameFor(label, domain) && (names.includes(label) || names.includes(domain));
}

/** The flag that a printed command needs to go to this registry. */
export const apiFlag = (origin: string) => origin === DEFAULT_API ? "" : ` --api ${shellQuote(origin)}`;

/** The registry in a claims note, or null if it is damaged: then it is not for the screen, and not for a command. */
function notedRegistry(origin: string): string | null {
  try {
    return parseApiOrigin(origin) === origin ? origin : null;
  } catch {
    return null;
  }
}

/**
 * A key that has, or may have, a name at another registry stays as it is, and the invite code stays unused.
 * No other registry is asked: what is known is the note beside the key.
 */
export async function refuseNamedElsewhere(api: Api, keys: KeyStore, key: LocalKey, name: string): Promise<void> {
  const { id, publicKey } = key;
  const note = await keys.claimsNote(id, publicKey);
  const claim = note !== null && note.names.length > 0;
  if (claim ? note.api === api.origin : id === DEFAULT_KEY_ID || note?.fresh) return;
  const why = claim ? `the key ${id} was sent to ${notedRegistry(note.api) ?? "another registry"} to claim ${note.names.join(", ")} and no clear answer came, so it may have a name there`
    : `the key ${id} may have a name at another registry: nothing on this machine shows that it is new`;
  throw new CliError("E_KEY_MAY_HAVE_NAME", `${why}. A key with a name of its own is not renamed. Nothing was changed`).withHints([
    NOT_SENT,
    ...(claim ? [finishElsewhere(note.api, note.names[0]!)] : []),
    ...await useSeparateKey(keys, key, name),
  ]);
}

/**
 * The registry may give exactly the name that another key has here, as after keygen --name <full name>. The claimed key
 * could then not be saved, and the code would be used. A name that is registered already can't be given again.
 */
export async function refuseTakenHere(api: Api, keys: KeyStore, key: LocalKey, name: string): Promise<void> {
  // If the keys can't be listed, the claim stops here: one of them may have the name.
  const { ids, encryptedFiles } = await keys.list();
  // These are not in `ids`, and a claimed key is not saved beside one.
  const sealed = encryptedFiles.map((file) => file.slice(0, -".key.enc".length));
  for (const id of new Set([...ids, ...sealed])) {
    // <name>.z.viz is a key that waits for a name: inviteKeyId has dealt with it.
    if (id === key.id || id === inviteDomain(name) || id.split(".").length !== 3 || !isNameFor(name, id)) continue;
    if (await api.card(id) !== null) continue;
    if (sealed.includes(id)) await keys.refuseBesideEncrypted(id);
    const other = await keys.load(id);
    if (other.publicKey !== key.publicKey) await refuseNamedElsewhere(api, keys, other, name);
  }
}

export const notChecked = (id: string, reason: string) =>
  nameAtRisk(`could not check whether ${id} is registered (${reason}). If it is, replacing the key loses that name for good`);

export const nameAtRisk = (why: string, ...hints: string[]) => new CliError("E_NAME_AT_RISK", `${why}. Nothing was changed`)
  .withHints([...hints, "back up the old key first: zipviz backup shows how", "to replace it all the same, add --lose-name"]);

/** Before a key is replaced: one that waits for the answer to a claim, at any registry, is the only way to that name. */
export async function refuseToLoseClaim(api: Api, keys: KeyStore, id: string): Promise<void> {
  const publicKey = (await keys.load(id).catch(() => null))?.publicKey;
  if (publicKey === undefined) return;
  const note = await keys.claimsNote(id, publicKey);
  if (!note || note.names.length === 0) {
    const damaged = await keys.damagedNote(id, publicKey);
    if (damaged) throw notChecked(id, `cannot read the note ${damaged}`);
    return;
  }
  throw nameAtRisk(`the key ${id} was sent ${note.api === api.origin ? "" : `to ${notedRegistry(note.api) ?? "another registry"} `}to claim ${note.names.join(", ")} and no clear answer came. `
    + `If the claim worked, replacing the key loses that name for good`, finishElsewhere(note.api, note.names[0]!));
}

const finishElsewhere = (origin: string, name: string) =>
  `to finish that claim, ask whoever gave you the code for the full name it gives (${name.includes(".") ? name : `${name}.<their part>.viz`}), `
    + `then run this, which saves the key under that name if the registry lists it: zipviz whoami --name <full name>${notedRegistry(origin) === null ? " --api <origin>" : apiFlag(origin)}`;

/** Each command ends its line and can be copied as it is. */
async function useSeparateKey(keys: KeyStore, key: LocalKey, name: string): Promise<string[]> {
  if (key.id === DEFAULT_KEY_ID) {
    return [!ASSIGNED_SUFFIX_RE.test(name) && await keys.isFree(inviteDomain(name))
      ? `to use a separate key, run zipviz keygen --name ${name}, then run this again`
      : "to use a separate key, choose another name, run zipviz keygen --name <that name>, then run this again with it"];
  }
  const here = shellQuote(key.path);
  // Beside keys/, in the same private folder, and never the place of another key.
  const aside = shellQuote(path.join(path.dirname(keys.dir), `${path.basename(key.path)}.${key.publicKey.slice(0, 8)}.aside`));
  return [
    `to use a separate key, first move this one aside: mv -n -- ${here} ${aside}`,
    ...(key.id === inviteDomain(name) ? [`then make a new key: zipviz keygen --name ${name}`] : []),
    "then run this again",
    `then move it back. If it does not move, another key has its place: keep both files. mv -n -- ${aside} ${here}`,
  ];
}

/** Full names that `names` (chosen names, or full ones) can stand for, as far as this machine can know. */
async function fullNames(keys: KeyStore, names: readonly string[]): Promise<string[]> {
  const ids = await keys.list().then((found) => found.ids, () => []);
  const local = ids.map((id) => id.split(".")).filter((parts) => parts.length === 3).map((parts) => parts[1]!);
  const namespaces = [...new Set([INVITE_NAMESPACE, ...local])].slice(0, MAX_NAMESPACES);
  return [...new Set(names.flatMap((name) => name.includes(".") ? [name] : namespaces.map((ns) => `${name}.${ns}.viz`)))]
    .filter(isValidVizAgentDomain);
}

/** The one full name the registry lists with exactly this key, or null. Slow, broken and other answers find nothing. */
export async function findRegistered(api: Api, keys: KeyStore, keyId: string, publicKey: string, names: readonly string[]): Promise<string | null> {
  const found: string[] = [];
  for (const domain of await fullNames(keys, names)) {
    if (!mayBecome(keyId, domain, names)) continue;
    // A name that has a key here is not the one that is missing.
    if (!(await keys.isFree(domain).catch(() => false))) continue;
    try {
      if (await registeredKey(api, domain) === publicKey) found.push(domain);
    } catch (e) {
      if (!(e instanceof CliError)) throw e;
      if (e.code === "E_NETWORK") break;
    }
  }
  return found.length === 1 ? found[0]! : null;
}

/** Save the key under the name that the registry was just seen to list with it. The caller holds the key's lock. */
export async function saveAs(keys: KeyStore, keyId: string, domain: string, publicKey: string): Promise<string> {
  const path = await keys.adopt(keyId, domain, publicKey).catch((e: unknown) => {
    throw new CliError(E_KEY_NOT_RENAMED, `${domain} is registered to your key, but the key could not be saved under that name `
      + `(${e instanceof CliError ? e.message : errorCode(e)}). Do not delete any key`);
  });
  await keys.forgetClaims(keyId);
  return path;
}

/** How the owner finishes by hand. `name` is the chosen name, if known. */
export const howToFinish = (api: Api, name?: string) =>
  `to finish, ask whoever gave you the code for the full name it gives${name ? ` (${name.includes(".") ? name : `${name}.<their part>.viz`})` : ""}, `
    + `then run: zipviz whoami --name <full name>${api.origin === DEFAULT_API ? "" : " --api <origin>"}. If the registry lists that name with your key, it is saved as yours`;
