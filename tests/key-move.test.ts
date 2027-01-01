import { copyFile, mkdir, readdir, readFile, rename, stat, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { KeyStore } from "../src/keys.js";
import { makeHarness, type Harness } from "./harness.js";

const failWrite = vi.hoisted(() => ({ lock: false }));
vi.mock("node:fs", async (original) => {
  const fs = await original<typeof import("node:fs")>();
  return {
    ...fs,
    writeFileSync: (...args: Parameters<typeof fs.writeFileSync>) => {
      if (failWrite.lock) {
        fs.writeFileSync(args[0], "", args[2]);
        throw Object.assign(new Error(), { code: "ENOSPC" });
      }
      fs.writeFileSync(...args);
    },
  };
});

type FileHook = (file: string) => Promise<void>;
const change = vi.hoisted(() => ({ afterPublish: undefined as FileHook | undefined, beforeRemoval: undefined as FileHook | undefined }));
vi.mock("node:fs/promises", async (original) => {
  const fs = await original<typeof import("node:fs/promises")>();
  return {
    ...fs,
    link: async (from: string, to: string) => {
      await fs.link(from, to);
      await change.afterPublish?.(to);
    },
    unlink: async (file: string) => {
      await change.beforeRemoval?.(file);
      return fs.unlink(file);
    },
    rename: async (file: string, to: string) => {
      await change.beforeRemoval?.(file);
      return fs.rename(file, to);
    },
  };
});

describe("keeping key files during registration", () => {
  let h: Harness;
  let keys: KeyStore;
  let code: string;
  const domain = "leaf-1000.z.viz";
  const redeem = () => h.cliJson("redeem", code, "--name", "leaf");

  beforeEach(async () => {
    h = makeHarness();
    keys = new KeyStore(path.join(h.home, ".zipviz"));
    await keys.generate("default", false);
    code = h.registry.mintCode("source.trial.viz");
  });

  afterEach(() => {
    change.beforeRemoval = undefined;
    change.afterPublish = undefined;
    failWrite.lock = false;
    h.cleanup();
  });

  it("keeps the chosen key while the registry answers", async () => {
    const fetch = h.registry.fetch;
    let other: unknown;
    h.registry.fetch = async (input, init) => {
      const response = await fetch(input, init);
      other = await keys.generate("default", true).catch((error: unknown) => error);
      return response;
    };
    const result = await redeem();
    h.registry.fetch = fetch;
    expect(other).toMatchObject({ code: "E_KEY_BUSY" });
    expect(result.code).toBe(0);
    expect((await h.cliJson("verify", domain)).body.signature_verified).toBe(true);
    expect((await h.cli("keygen")).code).toBe(0);
  });

  it("keeps an existing lock and leaves the invite unused", async () => {
    const lock = path.join(keys.dir, ".default.lock");
    await writeFile(lock, "1\n", { mode: 0o600 });
    expect((await redeem()).body).toMatchObject({ error: { code: "E_KEY_BUSY" } });
    expect(h.registry.codes.get(code)?.used).toBe(false);
    expect((await stat(lock)).isFile()).toBe(true);
  });

  it.each(["whoami", "doctor", "backup"])("%s names a recovery file even with no active key", async (command) => {
    const key = await keys.load("default");
    const saved = key.path + ".interrupted.recovery";
    await rename(key.path, saved);
    const before = await stat(saved);
    const result = await h.cli(command);
    const json = JSON.stringify((await h.cliJson(command)).body);
    for (const output of [result.out + result.err, json]) {
      expect(output).toContain(saved);
      expect(output).toMatch(/back up/i);
      expect(output).not.toMatch(/none found yet|PRIVATE KEY/);
      if (command === "whoami") expect(output).toContain(key.publicKey);
      if (command === "backup") expect(output).not.toContain(key.publicKey);
    }
    if (command === "doctor") expect(result.code).toBe(11);
    expect(await stat(saved)).toMatchObject({ ino: before.ino, mtimeMs: before.mtimeMs });
  });

  it("reports recovery beside other keys even when the registry is offline", async () => {
    const saved = keys.pathFor("default") + ".other.recovery";
    await symlink(keys.pathFor("default"), saved);
    await keys.generate(domain, false);
    h.registry.fetch = async () => { throw new Error(); };
    for (const cmd of ["whoami", "doctor", "backup"]) {
      expect(JSON.stringify((await h.cliJson(cmd)).body)).toContain(saved);
    }
  });

  it("leaves no lock or temporary file after a failed lock write", async () => {
    failWrite.lock = true;
    await expect(keys.generate("default", true)).rejects.toMatchObject({ code: "E_KEY_UNREADABLE" });
    expect(await readdir(keys.dir)).toEqual(["default.key"]);
  });

  it("leaves a different owner's lock even on the same inode and PID", async () => {
    const lock = path.join(keys.dir, ".default.lock");
    const replacement = process.pid + " replacement\n";
    await keys.exclusive("default", () => writeFile(lock, replacement));
    expect(await readFile(lock, "utf8")).toBe(replacement);
  });

  it("waits for both writes to finish before passing on an interrupt", async () => {
    const prior = process.listeners("SIGINT");
    const kill = vi.spyOn(process, "kill").mockReturnValue(true);
    try {
      await keys.exclusive("default", () => keys.exclusive(domain, async () => {
        const stop = process.listeners("SIGINT").find((fn) => !prior.includes(fn))!;
        stop("SIGINT");
        expect(kill).not.toHaveBeenCalled();
        expect((await readdir(keys.dir)).filter((n) => n.endsWith(".lock"))).toHaveLength(2);
      }));
      expect(kill).toHaveBeenCalledExactlyOnceWith(process.pid, "SIGINT");
      expect(await readdir(keys.dir)).toEqual(["default.key"]);
    } finally {
      kill.mockRestore();
    }
  });

  it("reports a running writer and keeps its lock", async () => {
    await keys.exclusive("default", async () => {
      const error = (await redeem()).body.error;
      expect(error).toMatchObject({ code: "E_KEY_BUSY", message: expect.stringContaining("is running") });
      expect(JSON.stringify(error)).toContain(String(process.pid));
    });
  });

  it("reports the stopped writer and lock path after the invite is used", async () => {
    const lock = path.join(keys.dir, "." + domain + ".lock");
    await writeFile(lock, "2147483647\n", { mode: 0o600 });
    const { body } = await redeem();
    expect(body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    for (const text of ["used", "stopped", lock]) expect(JSON.stringify(body.error)).toContain(text);
    expect((await stat(lock)).isFile()).toBe(true);
  });

  it("keeps a key changed in place during forced replacement", async () => {
    const next = await keys.generate("other.trial.viz", false);
    change.beforeRemoval = async (file) => {
      if (file === keys.pathFor("default")) await copyFile(next.path, file);
    };
    await expect(keys.generate("default", true)).rejects.toMatchObject({ code: "E_KEY_CONFLICT" });
    expect((await keys.load("default")).publicKey).toBe(next.publicKey);
  });

  it("keeps a recovery file changed during publication", async () => {
    const next = await keys.generate("other.trial.viz", false);
    change.afterPublish = async (file) => {
      if (file !== keys.pathFor("default")) return;
      const saved = (await readdir(keys.dir)).find((n) => n.endsWith(".recovery"))!;
      await copyFile(next.path, path.join(keys.dir, saved));
    };
    await expect(keys.generate("default", true)).rejects.toMatchObject({ code: "E_KEY_CONFLICT" });
    expect((await h.cli("whoami")).out).toContain(next.publicKey);
  });

  it("keeps the copy set aside if the restored path changes during rollback", async () => {
    const next = await keys.generate("other.trial.viz", false);
    const last = await keys.generate("last.trial.viz", false);
    const file = keys.pathFor("default");
    change.beforeRemoval = async (from) => {
      if (from === file) await copyFile(next.path, file);
    };
    change.afterPublish = async (to) => {
      if (to === file) await rename(last.path, file);
    };
    await expect(keys.generate("default", true)).rejects.toMatchObject({ code: "E_KEY_CONFLICT" });
    expect((await keys.load("default")).publicKey).toBe(last.publicKey);
    expect((await readdir(keys.dir)).some((n) => n.endsWith(".recovery"))).toBe(true);
  });

  it("does not move a directory when asked to replace a file", async () => {
    const file = keys.pathFor("other.trial.viz");
    await mkdir(file);
    await expect(keys.generate("other.trial.viz", true)).rejects.toMatchObject({ code: "E_KEY_UNSAFE" });
    expect((await stat(file)).isDirectory()).toBe(true);
  });

  it("keeps a replacement made while a new key was being written", async () => {
    const next = await keys.generate("other.trial.viz", false);
    change.beforeRemoval = async (file) => {
      if (file !== keys.pathFor("default")) return;
      change.beforeRemoval = undefined;
      await rename(next.path, file);
    };
    await expect(keys.generate("default", true)).rejects.toMatchObject({ code: "E_KEY_CONFLICT" });
    expect((await keys.load("default")).publicKey).toBe(next.publicKey);
  });

  it.each(["default", domain])("preserves both keys when %s changes at cleanup", async (id) => {
    const first = (await keys.load("default")).publicKey;
    const next = await keys.generate("other.trial.viz", false);
    change.beforeRemoval = async (file) => {
      if (file !== keys.pathFor("default")) return;
      change.beforeRemoval = undefined;
      await rename(next.path, keys.pathFor(id));
    };
    const result = await redeem();
    expect(change.beforeRemoval).toBeUndefined();
    expect((await keys.load(id)).publicKey).toBe(next.publicKey);
    expect((await keys.load(id === "default" ? domain : "default")).publicKey).toBe(first);
    expect(result.code).toBe(id === domain ? 1 : 0);
  });
});
