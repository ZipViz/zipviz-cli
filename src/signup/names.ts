// ELU-1249: which names were adopted on this computer, and through which route.
//
// Public data only: the name, the sign-up id and the public key. No secret is
// ever written. Only `zipviz join adopt` writes a record, after the registry
// shows this key for this name, so a sign-up that was never adopted has none.
//
// - ~/.zipviz/os-store-names/: names whose key is in the OS password store.
//   Same folder, file names and record shape as zipviz-mcp's OsStoreNames
//   (ELU-1248), so the MCP tools can sign as a name the command line adopted.
// - ~/.zipviz/signer-names/: names the local signer holds. The signer is the
//   source of truth for the key; this record only lets whoami list the name.
//
// POSIX: owner-only folders (0700) and files (0600), no symlinks, a temporary
// file synced then renamed into place, the same checks as zipviz-mcp's
// JoinStore. Windows has no POSIX owner or mode bits: no links followed
// (symlinks and junctions are refused), the same write-then-rename, and the
// user profile's own access rules.
import { constants, type Stats } from "node:fs";
import { lstat, mkdir, open, readdir, rename, unlink } from "node:fs/promises";
import { createHash, randomUUID } from "node:crypto";
import path from "node:path";
import { CliError } from "../errors.js";
import { JOIN_DOMAIN, JOIN_UUID } from "./codec.js";

export type NameRoute = "os-store" | "signer";
export type NameRecord = { domain: string; signupId: string; publicKey: string };

const FOLDERS: Record<NameRoute, { dir: string; tag: string }> = {
  "os-store": { dir: "os-store-names", tag: "zipviz os-store name v1" },
  signer: { dir: "signer-names", tag: "zipviz signer name v1" },
};
const HEX64 = /^[0-9a-f]{64}$/;
const MAX_RECORD_BYTES = 4096;
const MAX_RECORDS = 256;

function fail(): never {
  throw new CliError("E_NAMES_UNSAFE", "the local record of adopted names is missing a safety check (owner, mode or link)");
}
const enoent = (e: unknown) => (e as NodeJS.ErrnoException)?.code === "ENOENT";
const eexist = (e: unknown) => (e as NodeJS.ErrnoException)?.code === "EEXIST";

/** A UUIDv4-shaped id derived from the name, so the record path is fixed. Same as zipviz-mcp. */
export function nameRecordId(tag: string, domain: string): string {
  const h = createHash("sha256").update(`${tag}\0${domain}`, "utf8").digest("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-4${h.slice(13, 16)}-${"89ab"[parseInt(h[16]!, 16) & 3]}${h.slice(17, 20)}-${h.slice(20, 32)}`;
}

export class NameRecords {
  private readonly root: string;
  private readonly pending: string;
  private readonly tag: string;
  private readonly posix: boolean;

  constructor(zipvizHome: string, readonly route: NameRoute, platform: string) {
    this.root = path.resolve(zipvizHome, FOLDERS[route].dir);
    this.pending = path.join(this.root, "pending");
    this.tag = FOLDERS[route].tag;
    this.posix = platform !== "win32" && typeof process.getuid === "function";
  }

  private owned(stat: Stats): boolean {
    return !this.posix || stat.uid === process.getuid!();
  }

  private async folders(create: boolean): Promise<boolean> {
    const parent = path.dirname(this.root);
    for (const dir of [parent, this.root, this.pending]) {
      if (create) {
        try { await mkdir(dir, { mode: 0o700 }); } catch (e) { if (!eexist(e)) throw e; }
      }
      let stat: Stats;
      try { stat = await lstat(dir); } catch (e) { if (enoent(e) && !create) return false; throw e; }
      if (stat.isSymbolicLink() || !stat.isDirectory() || !this.owned(stat)) fail();
      if (this.posix && dir === parent && (stat.mode & 0o022) !== 0) fail();
      if (this.posix && dir !== parent && (stat.mode & 0o777) !== 0o700) fail();
    }
    return true;
  }

  private checkFile(stat: Stats): void {
    if (stat.isSymbolicLink() || !stat.isFile() || !this.owned(stat) || stat.nlink !== 1) fail();
    if (this.posix && (stat.mode & 0o777) !== 0o600) fail();
  }

  async record(name: NameRecord): Promise<void> {
    if (!JOIN_DOMAIN.test(name.domain) || !JOIN_UUID.test(name.signupId) || !HEX64.test(name.publicKey)) fail();
    const bytes = Buffer.from(JSON.stringify({
      schema_version: "1.0", domain: name.domain, signup_id: name.signupId, public_key: name.publicKey,
    }), "utf8");
    await this.folders(true);
    const destination = path.join(this.pending, `${nameRecordId(this.tag, name.domain)}.json`);
    try { this.checkFile(await lstat(destination)); } catch (e) { if (!enoent(e)) throw e; }
    const temporary = path.join(this.pending, `.${randomUUID()}.tmp`);
    const handle = await open(temporary, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | (constants.O_NOFOLLOW ?? 0), 0o600);
    try {
      await handle.writeFile(bytes);
      await handle.sync();
      await handle.close();
      try { this.checkFile(await lstat(destination)); } catch (e) { if (!enoent(e)) throw e; }
      await rename(temporary, destination);
    } finally {
      await handle.close().catch(() => {});
      await unlink(temporary).catch((e: unknown) => { if (!enoent(e)) throw e; });
    }
  }

  private async read(file: string): Promise<NameRecord | null> {
    const stat = await lstat(file);
    this.checkFile(stat);
    if (stat.size > MAX_RECORD_BYTES) fail();
    const handle = await open(file, constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0));
    let text: string;
    try {
      const bytes = Buffer.alloc(MAX_RECORD_BYTES + 1);
      const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
      if (bytesRead > MAX_RECORD_BYTES) fail();
      text = bytes.subarray(0, bytesRead).toString("utf8");
    } finally { await handle.close(); }
    let v: Record<string, unknown>;
    try { v = JSON.parse(text) as Record<string, unknown>; } catch { return null; }
    if (!v || typeof v !== "object" || Object.keys(v).sort().join(",") !== "domain,public_key,schema_version,signup_id"
      || v.schema_version !== "1.0" || typeof v.domain !== "string" || !JOIN_DOMAIN.test(v.domain)
      || typeof v.signup_id !== "string" || !JOIN_UUID.test(v.signup_id)
      || typeof v.public_key !== "string" || !HEX64.test(v.public_key)) return null;
    if (path.basename(file) !== `${nameRecordId(this.tag, v.domain)}.json`) return null;
    return { domain: v.domain, signupId: v.signup_id, publicKey: v.public_key };
  }

  /** The adopted record for this name, or null. Never creates a folder. */
  async lookup(domain: string): Promise<NameRecord | null> {
    if (!JOIN_DOMAIN.test(domain) || !(await this.folders(false))) return null;
    const file = path.join(this.pending, `${nameRecordId(this.tag, domain)}.json`);
    try { await lstat(file); } catch (e) { if (enoent(e)) return null; throw e; }
    const record = await this.read(file);
    return record?.domain === domain ? record : null;
  }

  /** Every adopted record, sorted by name. Never creates a folder. */
  async list(): Promise<NameRecord[]> {
    if (!(await this.folders(false))) return [];
    const files = (await readdir(this.pending)).filter((f) => /^[0-9a-f-]{36}\.json$/.test(f)).sort().slice(0, MAX_RECORDS);
    const out: NameRecord[] = [];
    for (const f of files) {
      const r = await this.read(path.join(this.pending, f));
      if (r) out.push(r);
    }
    return out.sort((a, b) => a.domain.localeCompare(b.domain));
  }
}
