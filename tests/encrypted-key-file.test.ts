import { execFileSync } from "node:child_process";
import { chmodSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

/** This CLI finds passphrase-encrypted key files (.key.enc) made by another version. */
let h: Harness;
afterEach(() => h.cleanup());

const keysDir = () => path.join(h.home, ".zipviz", "keys");
const NEEDS = /This version of zipviz cannot open it\. Keep both the file and its passphrase\./;

/** A folder holding only `name`: a placeholder, since this CLI must never open it. */
async function encryptedKey(name: string): Promise<string> {
  h = makeHarness();
  expect((await h.cli("keygen")).code).toBe(0);
  unlinkSync(path.join(keysDir(), "default.key"));
  const file = path.join(keysDir(), name);
  writeFileSync(file, "placeholder for encrypted key bytes", { mode: 0o600 });
  return file;
}

type KeyStoreCheck = { status: string; code: string | null; message: string; keys: unknown[]; encrypted_key_files?: string[] };
const keyStore = async () => ((await h.cliJson("doctor")).body.checks as { key_store: KeyStoreCheck }).key_store;

describe("an encrypted key file this CLI cannot open", () => {
  it("backup lists the only key and says what to keep, in text and JSON", async () => {
    const file = await encryptedKey("default.key.enc");
    const { out } = await h.cli("backup");
    expect(out).not.toContain("none found");
    expect(out).toContain(`key file     ${file}  (encrypted`);
    expect(out).toMatch(NEEDS);
    const { code, body } = await h.cliJson("backup");
    expect(code).toBe(0);
    expect(body.key_files).toEqual([{ key_id: "default", path: file, safe: true, error: null, encrypted: true }]);
    expect(body.key_store_error).toBeNull();
    expect((body.backup_steps as string[]).join("\n")).toMatch(/not the passphrase/);
    expect((body.restore_steps as string[]).at(-2)).toMatch(/This version cannot check an encrypted key$/);
    expect((body.rules as string[]).join("\n")).toContain(".key.enc");
  });

  it("doctor says the key is there and what to keep, and does not suggest a new key", async () => {
    await encryptedKey("default.key.enc");
    const check = await keyStore();
    expect(check).toMatchObject({ status: "failed", code: "DOCTOR_KEY_ENCRYPTED", encrypted_key_files: ["default.key.enc"] });
    expect(check.message).toMatch(NEEDS);
    expect(check.message).not.toMatch(/no key files|run: zipviz keygen/);
    const { code, out } = await h.cli("doctor");
    expect(code).toBe(11);
    expect(out).toContain("default.key.enc");
  });

  it("the printed steps bring the file back unchanged with mode 0600", async () => {
    const file = await encryptedKey("leaf.z.viz.key.enc");
    const before = readFileSync(file);
    const { body } = await h.cliJson("backup");
    const destination = path.join(h.home, "new home");
    mkdirSync(destination);
    const execute = (step: string) => execFileSync("sh", ["-ec", step], {
      cwd: destination, env: { HOME: destination, PATH: process.env.PATH }, stdio: "ignore",
    });
    execute((body.backup_steps as string[])[0]!);
    renameSync(path.join(h.home, ".zipviz"), path.join(h.home, "offline"));
    const steps = body.restore_steps as string[];
    expect(steps.join("\n")).toContain('chmod 600 "$HOME/.zipviz/keys/leaf.z.viz.key.enc"');
    for (const step of steps) if (step.includes("tar -C") || step.includes("chmod ")) execute(step);
    const restored = path.join(destination, ".zipviz", "keys", "leaf.z.viz.key.enc");
    expect(lstatSync(restored).mode & 0o777).toBe(0o600);
    expect(readFileSync(restored)).toEqual(before);
  });

  it("names the encrypted key next to a plain one; doctor still passes the plain key", async () => {
    await encryptedKey("leaf.z.viz.key.enc");
    expect((await h.cli("keygen")).code).toBe(0);
    const { body } = await h.cliJson("backup");
    expect((body.key_files as Array<{ path: string }>).map((k) => path.basename(k.path))).toEqual(["default.key", "leaf.z.viz.key.enc"]);
    const check = await keyStore();
    expect(check).toMatchObject({ status: "ok", code: null, encrypted_key_files: ["leaf.z.viz.key.enc"] });
    expect(check.keys).toHaveLength(1);
    expect(check.message).toMatch(/^1 key file.*leaf\.z\.viz\.key\.enc/);
  });

  it("reports an encrypted key file that others can read, and leaves it as it was", async () => {
    const file = await encryptedKey("default.key.enc");
    chmodSync(file, 0o644);
    const { body } = await h.cliJson("backup");
    expect(body.key_store_error).toMatchObject({ code: "E_KEY_UNSAFE" });
    expect((body.restore_steps as string[]).join("\n")).toContain("permission step withheld");
    expect(await keyStore()).toMatchObject({ status: "failed", code: "E_KEY_UNSAFE", message: expect.stringContaining("default.key.enc") });
    expect(lstatSync(file).mode & 0o777).toBe(0o644);
  });

  it("finds a staged encrypted key and an encrypted file with an unusable name", async () => {
    const staged = await encryptedKey(".leaf.z.viz.pending-0123456789abcdef.key.enc");
    expect((await h.cli("backup")).out).toContain(".leaf.z.viz.pending-0123456789abcdef.key.enc  (encrypted");
    expect((await keyStore()).code).toBe("DOCTOR_KEY_ENCRYPTED");
    renameSync(staged, path.join(keysDir(), "$(copy) of.key.enc"));
    const { body } = await h.cliJson("backup");
    expect(body.key_store_error).toMatchObject({ code: "E_KEY_UNSAFE", message: expect.stringContaining("unrecognized .key.enc") });
    expect(JSON.stringify(body)).not.toContain("$(copy)");
    expect((await keyStore()).code).toBe("E_KEY_UNSAFE");
  });

  it("changes nothing without an encrypted file", async () => {
    const file = await encryptedKey("default.key.enc");
    renameSync(file, path.join(keysDir(), "notes.txt"));
    expect((await h.cli("backup")).out).toContain("none found yet");
    const check = await keyStore();
    expect(check.code).toBe("DOCTOR_NO_KEYS");
    expect(check).not.toHaveProperty("encrypted_key_files");
  });

  const note = "Found 1 encrypted key file: default.key.enc. This version of zipviz cannot open it.";

  it("whoami names it, and keygen makes no second key beside it without --force", async () => {
    const file = await encryptedKey("default.key.enc");
    const before = readFileSync(file);
    expect((await h.cliJson("whoami")).body).toMatchObject({ error: { code: "E_NO_KEY", message: expect.stringContaining(note) } });
    expect((await h.cliJson("keygen")).body).toMatchObject({ error: { code: "E_KEY_EXISTS", message: expect.stringContaining(note) } });
    expect(readdirSync(keysDir())).toEqual(["default.key.enc"]);
    expect((await h.cli("keygen", "--name", "leaf")).code).toBe(0);
    expect((await h.cli("keygen", "--force")).code).toBe(0);
    expect(readdirSync(keysDir()).sort()).toEqual(["default.key", "default.key.enc", "leaf.z.viz.key"]);
    expect(readFileSync(file)).toEqual(before);
  });

  it("redeem keeps the key where it is when one appears under the assigned name meanwhile, and the printed steps work", async () => {
    h = makeHarness();
    await h.cli("keygen");
    const assigned = path.join(keysDir(), "leaf-1000.z.viz.key");
    const fetch = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const response = await fetch(input, init);
      if (String(input).endsWith("/redeem")) writeFileSync(`${assigned}.enc`, "placeholder", { mode: 0o600 });
      return response;
    };
    const { body } = await h.cliJson("redeem", h.registry.mintCode("source.trial.viz"), "--name", "leaf");
    const from = path.join(keysDir(), "default.key");
    expect(body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED", hints: [
      `an encrypted key file already has that name: ${assigned}.enc`,
      `to use leaf-1000.z.viz, move that file to another folder and keep it, then rename ${from} to ${assigned}`,
    ] } });
    renameSync(`${assigned}.enc`, path.join(h.home, "kept-aside"));
    renameSync(from, assigned);
    expect((await h.cliJson("verify", "leaf-1000.z.viz")).body).toMatchObject({ signature_verified: true });
  });
});
