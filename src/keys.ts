import { createPrivateKey, createPublicKey, generateKeyPairSync, randomUUID, sign, type KeyObject } from "node:crypto";
import { closeSync, constants, linkSync, openSync, unlinkSync, writeFileSync, type BigIntStats } from "node:fs";
import { link, lstat, mkdir, open, readdir, rename, unlink } from "node:fs/promises";
import path from "node:path";
import { CliError } from "./errors.js";
import { isValidVizAgentDomain, VIZ_DOMAIN_LABEL_RE } from "./viz.js";

export const DEFAULT_KEY_ID = "default";

/** Key ids are a full .viz domain or `default`; the id is the file stem. */
export function isValidKeyId(id: string): boolean {
  return id === DEFAULT_KEY_ID || isValidVizAgentDomain(id);
}

// The DM service stores one file per X25519 key, including older keys for queued DMs.
// It supports more than two labels before .viz and shortens domains over 200 bytes.
function isRelayKeyFile(name: string): boolean {
  const prefix = /^(.+)\.x25519\.[0-9a-f]{16}\.key$/.exec(name)?.[1];
  if (!prefix || prefix.length > 200) return false;
  if (prefix.endsWith(".viz")) return prefix.slice(0, -4).split(".").every(label => VIZ_DOMAIN_LABEL_RE.test(label));
  // 183 bytes of the original domain, possibly mid-label, then a 16-hex domain hash.
  if (prefix.length !== 200 || !/\.[0-9a-f]{16}$/.test(prefix)) return false;
  const labels = prefix.slice(0, 183).split(".");
  const tail = labels.pop()!;
  return labels.every(label => VIZ_DOMAIN_LABEL_RE.test(label))
    && (tail === "" || VIZ_DOMAIN_LABEL_RE.test(tail) || /^[a-z0-9][a-z0-9-]{0,60}-$/.test(tail));
}

const unsafe = (message: string) => new CliError("E_KEY_UNSAFE", message);
const KEY_FILE_MAX_BYTES = 64 * 1024;
const ENCRYPTED_SUFFIX = ".key.enc";

/** A passphrase-encrypted key made by another CLI version, including one staged for rotation. */
function isEncryptedKeyFile(name: string): boolean {
  const stem = name.slice(0, -ENCRYPTED_SUFFIX.length);
  const staged = /^\.(.+)\.(?:pending|(?:pending|session)-[0-9a-f]{16})$/.exec(stem)?.[1];
  return isValidKeyId(staged ?? stem);
}

/** This CLI cannot open these files: say that they are here, and what to keep. */
export function encryptedFilesNote(files: string[]): string {
  const one = files.length === 1;
  return `Found ${files.length} encrypted key file${one ? "" : "s"}: ${files.join(", ")}. This version of zipviz cannot open ${one ? "it" : "them"}. `
    + `Keep both the file${one ? " and its passphrase" : "s and their passphrases"}.`;
}

function unreadable(what: string, e: unknown): CliError {
  return new CliError("E_KEY_UNREADABLE", `cannot open ${what}: ${(e as NodeJS.ErrnoException).code ?? "unknown error"}`);
}

async function readSafeFile(
  pathname: string,
  missing = () => new CliError("E_KEY_CONFLICT", `${pathname} disappeared`),
  label = pathname,
): Promise<Buffer> {
  let handle;
  try {
    handle = await open(pathname, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  } catch (e) {
    const code = (e as NodeJS.ErrnoException).code;
    if (code === "ENOENT") throw missing();
    if (code === "ELOOP") throw unsafe(`${label} is a symlink (ELOOP); refusing to follow it`);
    throw unreadable(label, e);
  }
  try {
    const st = await handle.stat();
    if (!st.isFile()) throw new CliError("E_KEY_UNSAFE", `${label} is not a regular file`);
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
      throw new CliError("E_KEY_UNSAFE", `${label} is not owned by this user`);
    }
    if ((st.mode & 0o077) !== 0) {
      const hint = label.startsWith("key ") ? ` (chmod 600 ${pathname})` : "";
      throw new CliError("E_KEY_UNSAFE", `${label} must not be readable by group or others${hint}`);
    }
    if (st.size > KEY_FILE_MAX_BYTES) throw new CliError("E_KEY_UNSAFE", `${label} exceeds the 64 KiB limit`);
    const bytes = await handle.readFile();
    if (bytes.byteLength > KEY_FILE_MAX_BYTES) throw new CliError("E_KEY_UNSAFE", `${label} exceeds the 64 KiB limit`);
    return bytes;
  } finally {
    await handle.close();
  }
}

async function readPrivateKey(
  pathname: string,
  missing: () => CliError,
  label: string,
  allowP256 = true,
): Promise<KeyObject> {
  const pem = await readSafeFile(pathname, missing, label);
  let privateKey: KeyObject;
  try {
    if (!/^-----BEGIN PRIVATE KEY-----/.test(pem.toString("utf8").trimStart())) {
      throw new Error("not PKCS#8");
    }
    privateKey = createPrivateKey({ key: pem, format: "pem" });
  } catch {
    throw new CliError("E_KEY_INVALID", `${label} is not a valid PKCS#8 PEM key`);
  }
  const type = privateKey.asymmetricKeyType;
  const isP256 = type === "ec" && privateKey.asymmetricKeyDetails?.namedCurve === "prime256v1";
  if (type !== "ed25519" && !(allowP256 && isP256)) {
    throw new CliError("E_KEY_INVALID", allowP256
      ? `${label} is not Ed25519 or P-256`
      : `${label} is not Ed25519`);
  }
  return privateKey;
}

export async function readPrivateKeyFile(pathname: string): Promise<KeyObject> {
  return readPrivateKey(pathname, () => new CliError("E_NO_KEY", `no key file at ${pathname}`), pathname);
}

export class KeyRecoveryError extends CliError {}

const sameFile = async (file: string, expected: BigIntStats) => {
  const current = await lstat(file, { bigint: true });
  return current.dev === expected.dev && current.ino === expected.ino;
};

/** Move the entry aside first so the final check covers the file actually being removed. */
async function retire(file: string, expected: BigIntStats, contents: Buffer, confirm: () => Promise<void>): Promise<void> {
  const saved = `${file}.${randomUUID()}.recovery`;
  const check = async () => {
    if (!await sameFile(saved, expected) || !contents.equals(await readSafeFile(saved))) {
      throw new CliError("E_KEY_CONFLICT", `${file} changed`);
    }
  };
  await rename(file, saved);
  try {
    await check();
    await confirm();
    await check();
  } catch (error) {
    // Restore only to an empty path. A later file at the original name stays in place.
    try {
      await link(saved, file);
      await check();
      if (!await sameFile(file, expected)) throw error;
      await unlink(saved);
    } catch {
      throw new KeyRecoveryError("E_KEY_CONFLICT", `Keep the recovery file ${saved} and check it before removing any key.`);
    }
    throw error;
  }
  await unlink(saved).catch(() => {
    throw new KeyRecoveryError("E_KEY_UNSAFE", `A copy remains at ${saved}. Check your backup before removing it.`);
  });
}

// Only a complete lock becomes visible at the shared name.
function publishLock(lock: string, owner: string): void {
  const temp = `${lock}.${randomUUID()}`;
  const fd = openSync(temp, "wx", 0o600);
  try {
    try {
      writeFileSync(fd, owner);
    } finally {
      closeSync(fd);
    }
    linkSync(temp, lock);
  } finally {
    try { unlinkSync(temp); } catch { /* A temporary file never blocks a writer. */ }
  }
}

// Older locks contain just the PID. Never remove a busy lock, even if its writer stopped.
async function lockBusy(lock: string): Promise<CliError> {
  const body = await readSafeFile(lock).then((b) => b.toString(), () => "");
  const match = /^([1-9][0-9]{0,9})(?: [a-f0-9-]{36})?\n?$/.exec(body);
  let status = "Cannot tell whether the writer is running";
  if (match) {
    const pid = Number(match[1]);
    try {
      process.kill(pid, 0);
      status = `Process ${pid} is running`;
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "EPERM") status = `Process ${pid} is running`;
      if (code === "ESRCH") status = `Process ${pid} has stopped`;
    }
  }
  return new CliError("E_KEY_BUSY", `${status}. Wait for any writer to finish. `
    + `Only after confirming no command is using the key, remove the leftover lock ${lock}. `
    + "Keep the key and check the registered name if an invite may have been used.");
}

// Let pending file operations finish before releasing either lock and re-raising a signal.
let writers = 0;
let interrupted: NodeJS.Signals | undefined;
const signals = ["SIGINT", "SIGTERM", "SIGHUP", "SIGQUIT"] as const;
function stop(signal: NodeJS.Signals): void {
  interrupted ??= signal;
}

export class KeyStore {
  readonly dir: string;

  constructor(zipvizHome: string) {
    this.dir = path.join(zipvizHome, "keys");
  }

  pathFor(id: string): string {
    if (!isValidKeyId(id)) throw new CliError("E_USAGE", `invalid key id: ${id}`, 2);
    return path.join(this.dir, `${id}.key`);
  }

  private levels(): Array<[string, number]> {
    return [
      [path.dirname(this.dir), 0o022],
      [this.dir, 0o077],
    ];
  }

  /**
   * Check one directory on an O_DIRECTORY|O_NOFOLLOW handle: a real directory owned
   * by this user with none of `mask`'s permission bits. With `fix`, tighten it to
   * 0700 via the handle instead of checking the mode. Returns false if absent.
   */
  private async checkOne(dir: string, mask: number, fix: boolean): Promise<boolean> {
    let handle;
    try {
      handle = await open(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "ENOENT") return false;
      if (code === "ELOOP" || code === "ENOTDIR") throw unsafe(`${dir} must be a real directory, not a symlink`);
      throw unreadable(dir, e);
    }
    try {
      const st = await handle.stat();
      if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
        throw unsafe(`${dir} is not owned by this user`);
      }
      if (fix) await handle.chmod(0o700);
      else if ((st.mode & mask) !== 0) throw unsafe(`${dir} is too permissive (chmod 700 ${dir})`);
    } finally {
      await handle.close();
    }
    return true;
  }

  /** Check ~/.zipviz then ~/.zipviz/keys; false if either is absent. */
  private async checkDir(): Promise<boolean> {
    for (const [dir, mask] of this.levels()) {
      if (!(await this.checkOne(dir, mask, false))) return false;
    }
    return true;
  }

  /** Create ~/.zipviz then ~/.zipviz/keys one level at a time, checking each before descending. */
  private async ensureDir(): Promise<void> {
    for (const [dir] of this.levels()) {
      try {
        await mkdir(dir, { mode: 0o700 });
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      }
      await this.checkOne(dir, 0, true);
    }
  }

  /** Whether a key file is present; reads nothing (load() does the safety checks). */
  async exists(id: string): Promise<boolean> {
    try {
      await lstat(this.pathFor(id));
      return true;
    } catch {
      return false;
    }
  }

  /** Serialize writes across CLI processes, including the wait for a registration response. */
  async exclusive<T>(id: string, action: () => Promise<T>): Promise<T> {
    if (!isValidKeyId(id)) throw new CliError("E_USAGE", `invalid key id: ${id}`, 2);
    if (!await this.checkDir()) throw new CliError("E_NO_KEY", `no local key ${id}`);
    const lock = path.join(this.dir, `.${id}.lock`);
    const owner = `${process.pid} ${randomUUID()}\n`;
    if (writers++ === 0) for (const signal of signals) process.on(signal, stop);
    let held = false;
    try {
      try {
        publishLock(lock, owner);
        held = true;
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "EEXIST") throw await lockBusy(lock);
        throw unreadable(lock, error);
      }
      return await action();
    } finally {
      if (held) {
        try {
          if ((await readSafeFile(lock)).toString() === owner) unlinkSync(lock);
        } catch { /* A leftover lock is reported on the next write. */ }
      }
      if (--writers === 0) {
        for (const signal of signals) process.off(signal, stop);
        const signal = interrupted;
        interrupted = undefined;
        if (signal) process.kill(process.pid, signal);
      }
    }
  }

  async generate(id: string, force: boolean): Promise<{ path: string; publicKey: string }> {
    const file = this.pathFor(id);
    await this.ensureDir();
    return this.exclusive(id, () => this.generateLocked(file, force));
  }

  private async generateLocked(file: string, force: boolean): Promise<{ path: string; publicKey: string }> {
    const previous = await lstat(file, { bigint: true }).catch((error: NodeJS.ErrnoException) => {
      if (error.code === "ENOENT") return null;
      throw unreadable(file, error);
    });
    if (previous && !force) throw new CliError("E_KEY_EXISTS", `a key already exists at ${file} (use --force to replace it)`);
    if (previous && !previous.isFile()) throw unsafe(`${file} is not a regular file`);
    const contents = previous && await readSafeFile(file);
    const { privateKey } = generateKeyPairSync("ed25519");
    const pem = privateKey.export({ format: "pem", type: "pkcs8" });
    const tmp = `${file}.${randomUUID()}.tmp`;
    const handle = await open(tmp, "wx", 0o600);
    try {
      try {
        await handle.writeFile(pem);
        await handle.sync();
      } finally {
        await handle.close();
      }
      const publish = () => link(tmp, file);
      if (previous && contents) await retire(file, previous, contents, publish);
      else await publish();
      await unlink(tmp);
    } catch (e) {
      await unlink(tmp).catch(() => undefined);
      if ((e as NodeJS.ErrnoException).code === "EEXIST") {
        throw new CliError("E_KEY_EXISTS", `a key already exists at ${file} (use --force to replace it)`);
      }
      throw e;
    }
    return { path: file, publicKey: publicKeyHex(privateKey) };
  }

  /** Load a key after checking it is a private, regular, user-owned file (checked on the open handle). */
  async load(id: string): Promise<LocalKey> {
    const file = this.pathFor(id);
    const missing = () => new CliError("E_NO_KEY", `no local key ${id} (run: zipviz keygen --name <label>)`);
    if (!(await this.checkDir())) throw missing();
    const privateKey = await readPrivateKey(file, missing, `key ${id}`, false);
    return new LocalKey(id, file, privateKey);
  }

  /** Keep the original until the assigned file opens as the key sent to the registry. */
  async adopt(from: string, to: string, publicKey: string): Promise<string> {
    return this.exclusive(to, () => this.adoptLocked(from, to, publicKey));
  }

  private async adoptLocked(from: string, to: string, publicKey: string): Promise<string> {
    const src = this.pathFor(from);
    const dst = this.pathFor(to);
    const changed = () => new CliError("E_KEY_CONFLICT", "key changed during registration");
    if ((await this.load(from)).publicKey !== publicKey) throw changed();
    await link(src, dst);
    const linked = await lstat(dst, { bigint: true });
    const contents = await readSafeFile(dst);
    const discardLink = async (file: string, keep: string) => {
      if (!await sameFile(keep, linked) || !await sameFile(file, linked)) throw changed();
      await retire(file, linked, contents, async () => {
        if (!await sameFile(keep, linked)) throw changed();
      });
    };
    try {
      if ((await this.load(to)).publicKey !== publicKey) throw changed();
    } catch (error) {
      await discardLink(dst, src);
      throw error;
    }
    await discardLink(src, dst);
    return dst;
  }

  /**
   * Metadata-only safety check of a listed key file, without opening it: the same
   * conventions load() enforces on its handle (regular file, not a symlink, owned by
   * this user, no group/other bits, owner-readable, at most 64 KiB), via lstat so nothing is followed.
   * Returns null when the entry passes, or the CliError load() would raise for it.
   * Point-in-time only: callers must not assume the entry stays this way.
   */
  async inspect(id: string, file = this.pathFor(id)): Promise<CliError | null> {
    return this.inspectFile(file, `key ${id}`);
  }

  private async inspectFile(file: string, label: string, relay = false): Promise<CliError | null> {
    let st;
    try {
      st = await lstat(file);
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") {
        return new CliError("E_NO_KEY", `${label} disappeared while being checked`);
      }
      return unreadable(label, e);
    }
    if (st.isSymbolicLink()) return unsafe(`${label} is a symlink; refusing to follow it`);
    if (!st.isFile()) return unsafe(`${label} is not a regular file`);
    if (typeof process.getuid === "function" && st.uid !== process.getuid()) {
      return unsafe(`${label} is not owned by this user`);
    }
    if ((st.mode & 0o077) !== 0) return unsafe(`${label} must not be readable by group or others`);
    // load() opens O_RDONLY, which fails with EACCES when the owner-read bit is unset
    // (e.g. mode 000 or 0100); classify it the same way without opening the file.
    if ((st.mode & 0o400) === 0) {
      return new CliError("E_KEY_UNREADABLE", `cannot open ${label}: EACCES (owner has no read permission)`);
    }
    if (relay && (st.nlink !== 1 || (st.mode & 0o100) !== 0)) {
      return unsafe("relay keys must have a single link and mode 0600 or 0400");
    }
    if (st.size > KEY_FILE_MAX_BYTES) return unsafe(`${label} exceeds the 64 KiB limit`);
    return null;
  }

  async list(showPublicKeys = false): Promise<{
    ids: string[]; relayKeys: number; recovery?: string; warning?: string;
    /** The .key.enc files, which this CLI cannot open. They are not in `ids`. */
    encryptedFiles: string[];
  }> {
    if (!(await this.checkDir())) return { ids: [], relayKeys: 0, encryptedFiles: [] };
    let names: string[];
    try {
      names = await readdir(this.dir);
    } catch (e) {
      throw unreadable(this.dir, e);
    }
    const ids: string[] = [];
    const encryptedFiles: string[] = [];
    let unknown = 0;
    let unknownEncrypted = 0;
    let relayKeys = 0;
    let relayError: CliError | null = null;
    for (const name of names.sort()) {
      if (name.endsWith(ENCRYPTED_SUFFIX)) {
        if (isEncryptedKeyFile(name)) encryptedFiles.push(name);
        else unknownEncrypted++;
      }
      if (!name.endsWith(".key")) continue;
      if (isRelayKeyFile(name)) {
        relayKeys++;
        relayError ??= await this.inspectFile(path.join(this.dir, name), "relay key", true);
        continue;
      }
      const id = name.slice(0, -4);
      if (isValidKeyId(id)) ids.push(id);
      else unknown++;
    }
    const unrecognized = (count: number, form: string) => count
      ? `Found ${count} unrecognized ${form} file name${count === 1 ? "" : "s"} in the key directory.` : undefined;
    const incomplete = names.some((name) => name.endsWith(".ref"))
      ? `The archive is incomplete. OS key references (.ref) do not contain signing keys. Those keys are in the system store `
        + `of the machine that made them, and this version of zipviz cannot open them or back them up.`
      : undefined;
    const warning = [incomplete, unrecognized(unknown, ".key"), unrecognized(unknownEncrypted, ENCRYPTED_SUFFIX), relayError?.message].filter(Boolean).join(" ") || undefined;
    const saved = [];
    for (const name of names.filter((n) => /\.key\..+\.recovery$/s.test(n)).sort()) {
      const file = path.join(this.dir, name);
      if (!showPublicKeys) saved.push(file);
      else {
        const key = await readPrivateKey(file, () => new CliError("E_NO_KEY", file), file, false)
          .then(publicKeyHex, () => "could not safely read this key");
        saved.push(`${file} (${key})`);
      }
    }
    if (!saved.length) return { ids, relayKeys, warning, encryptedFiles };
    return { ids, relayKeys, warning, encryptedFiles, recovery: `Keep and back up these recovery files: ${saved.join(", ")}. `
      + "Compare public keys with the registry before restoring a matching key to an unused .key path. Never overwrite a key."
      + (warning ? ` ${warning}` : "") };
  }
}

export function publicKeyHex(key: KeyObject): string {
  const der = createPublicKey(key).export({ format: "der", type: "spki" });
  return der.subarray(der.length - 32).toString("hex");
}

/** Holds the private KeyObject privately; only signatures and the public key leave. */
export class LocalKey {
  readonly #privateKey: KeyObject;
  readonly publicKey: string;

  constructor(readonly id: string, readonly path: string, privateKey: KeyObject) {
    this.#privateKey = privateKey;
    this.publicKey = publicKeyHex(privateKey);
  }

  sign(payload: string): Buffer {
    return sign(null, Buffer.from(payload, "utf8"), this.#privateKey);
  }

  toJSON(): { id: string; public_key: string } {
    return { id: this.id, public_key: this.publicKey };
  }
}
