import { link, rename, symlink } from "node:fs/promises";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { KeyStore } from "../src/keys.js";
import { makeHarness, type Harness } from "./harness.js";

describe("saving a key after the registry has used the invite", () => {
  let h: Harness;
  let keys: KeyStore;
  let code: string;
  const domain = "leaf-1000.z.viz";
  const redeem = () => h.cliJson("redeem", code, "--name", "leaf");

  // A file written by an older client does not participate in the CLI lock.
  async function replace(id: string) {
    const other = await keys.generate("other.trial.viz", false);
    await rename(other.path, keys.pathFor(id));
    return other;
  }

  beforeEach(async () => {
    h = makeHarness();
    keys = new KeyStore(path.join(h.home, ".zipviz"));
    await keys.generate("default", false);
    code = h.registry.mintCode("source.trial.viz");
  });

  afterEach(() => {
    vi.restoreAllMocks();
    h.cleanup();
  });

  it("recognizes an interrupted move only after reopening the assigned key", async () => {
    await link(keys.pathFor("default"), keys.pathFor(domain));
    const result = await redeem();
    expect(result.code).toBe(0);
    expect(result.body).toMatchObject({ domain, old_key_id: "default", key_path: keys.pathFor(domain) });
    expect((await h.cliJson("verify", domain)).body.signature_verified).toBe(true);
    expect(await keys.exists("default")).toBe(true);
  });

  it.each(["different key", "symlink"])("keeps the source and explains recovery for a %s", async (kind) => {
    const original = await keys.load("default");
    // One that is there already stops the claim before the code is sent, so this comes while the registry answers.
    const fetch = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const response = await fetch(input, init);
      if (kind === "symlink") await symlink(original.path, keys.pathFor(domain));
      else await keys.generate(domain, false);
      return response;
    };
    const result = await redeem();
    expect(result.code).toBe(1);
    expect(result.body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    const message = JSON.stringify(result.body.error);
    for (const text of [domain, original.publicKey, original.path, "used", "Do not", "zipviz whoami", "zipviz verify"]) {
      expect(message).toContain(text);
    }
    expect(message).not.toContain(code);
    expect((await keys.load("default")).publicKey).toBe(original.publicKey);
    expect(h.registry.codes.get(code)?.used).toBe(true);
  });

  it("points recovery at the registry that used the invite", async () => {
    await keys.generate(domain, false);
    const api = "http://localhost:8787";
    const result = await h.cliJson("redeem", code, "--name", "leaf", "--api", api);
    const message = (result.body.error as { message: string }).message;
    expect(message).toContain(`zipviz whoami --api ${api}`);
    expect(message).toContain(`zipviz verify ${domain} --api ${api}`);
  });

  it("does not move a replacement key when the source changes during registration", async () => {
    const fetch = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const response = await fetch(input, init);
      await replace("default");
      return response;
    };
    expect((await redeem()).body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    expect(await keys.exists(domain)).toBe(false);
    expect((await keys.load("default")).publicKey).not.toBe(h.registry.agents.get(domain)?.public_key);
  });

  it("removes a replacement linked after the last source check and keeps it at its original path", async () => {
    const load = KeyStore.prototype.load;
    let replacement: string | undefined;
    vi.spyOn(KeyStore.prototype, "load").mockImplementation(async function (this: KeyStore, id) {
      const key = await load.call(this, id);
      if (id === "default" && h.registry.codes.get(code)?.used && !replacement) {
        replacement = (await replace("default")).publicKey;
      }
      return key;
    });
    expect((await redeem()).body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    expect(await keys.exists(domain)).toBe(false);
    expect((await keys.load("default")).publicKey).toBe(replacement);
  });

  it.each(["default", domain])("keeps both paths if %s changes during a failed check", async (id) => {
    const original = (await keys.load("default")).publicKey;
    const load = KeyStore.prototype.load;
    let replacement: string | undefined;
    vi.spyOn(KeyStore.prototype, "load").mockImplementation(async function (this: KeyStore, current) {
      if (current === domain && !replacement) {
        replacement = (await replace(id)).publicKey;
        throw new Error("cannot open");
      }
      return load.call(this, current);
    });
    const result = await redeem();
    expect(result.code).toBe(id === domain ? 1 : 0);
    expect((await keys.load(id)).publicKey).toBe(replacement);
    expect((await keys.load(id === domain ? "default" : domain)).publicKey).toBe(original);
  });

  it("keeps the original name if the new link cannot be opened", async () => {
    const load = KeyStore.prototype.load;
    vi.spyOn(KeyStore.prototype, "load").mockImplementation(async function (this: KeyStore, id) {
      if (id === domain) throw new Error("cannot open");
      return load.call(this, id);
    });
    expect((await redeem()).body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    expect(await keys.exists("default")).toBe(true);
    expect(await keys.exists(domain)).toBe(false);
  });

  it("does not unlink a new source file while checking the assigned key", async () => {
    const load = KeyStore.prototype.load;
    vi.spyOn(KeyStore.prototype, "load").mockImplementation(async function (this: KeyStore, id) {
      const key = await load.call(this, id);
      if (id === domain) await replace("default");
      return key;
    });
    const result = await redeem();
    expect(result.code).toBe(0);
    expect(result.body).not.toHaveProperty("old_key_id");
    expect(await keys.exists("default")).toBe(true);
    expect((await keys.load("default")).publicKey).not.toBe(result.body.public_key);
  });
});
