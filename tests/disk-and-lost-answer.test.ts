import { chmodSync, existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
afterEach(() => {
  vi.restoreAllMocks();
  h.cleanup();
});

const keysDir = () => path.join(h.home, ".zipviz", "keys");
const files = () => (existsSync(keysDir()) ? readdirSync(keysDir()).sort() : []);
const asRoot = process.getuid?.() === 0;

/** Each key this process writes is cut off after 40 bytes with `code`, as on a full disk. Lock files fit, unless `locks`. */
async function cutWrites(code: string, locks = false) {
  const probe = await open(path.join(h.home, "probe"), "w");
  const proto = Object.getPrototypeOf(probe) as FileHandle;
  const real = proto.writeFile;
  await probe.close();
  return vi.spyOn(proto, "writeFile").mockImplementation(async function (this: FileHandle, data) {
    if (!locks && /^\d+ /.test(String(data))) return real.call(this, data);
    await real.call(this, String(data).slice(0, 40));
    throw Object.assign(new Error(`${code}: made up`), { code });
  });
}

describe("making a key when nothing can be written", () => {
  it.each([false, true])("keygen says that the disk is full and leaves no key file (lock file too: %s)", async (locks) => {
    h = makeHarness();
    await cutWrites("ENOSPC", locks);
    const { code, body } = await h.cliJson("keygen");
    expect(code).toBe(1);
    expect(body).toMatchObject({ ok: false, error: { code: "E_WRITE_FAILED", message: expect.stringContaining("the disk is full") } });
    expect(files()).toEqual([]);
  });

  it.skipIf(asRoot)("keygen says that the folder is read-only", async () => {
    h = makeHarness();
    chmodSync(h.home, 0o500);
    try {
      const { code, body } = await h.cliJson("keygen");
      expect(code).toBe(1);
      expect(body).toMatchObject({ ok: false, error: { code: "E_WRITE_FAILED", message: expect.stringContaining("the folder is read-only for you") } });
    } finally {
      chmodSync(h.home, 0o700);
    }
    expect(files()).toEqual([]);
  });

  it("keygen --force on a full disk keeps the key that was there", async () => {
    h = makeHarness();
    await h.cli("keygen");
    const file = path.join(keysDir(), "default.key");
    const before = [readFileSync(file, "utf8"), statSync(file).ino];
    await cutWrites("ENOSPC");
    const { body } = await h.cliJson("keygen", "--force");
    expect(body).toMatchObject({ error: { code: "E_WRITE_FAILED" } });
    expect([readFileSync(file, "utf8"), statSync(file).ino]).toEqual(before);
    expect(files()).toEqual(["default.key"]);
  });
});

describe("redeem without a clear answer", () => {
  const HINT = "your key is kept as default; the registry may have used the invite code all the same, so it may not work again";

  /** The registry does the work, but its answer is lost. */
  const loseAnswer = (answer: () => Response) => {
    const real = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const res = await real(input, init);
      return String(input).endsWith("/redeem") ? answer() : res;
    };
  };

  it.each([
    ["no answer", () => { throw new TypeError("fetch failed"); }, "E_NETWORK"],
    ["a 502", () => new Response("{}", { status: 502 }), undefined],
  ] as const)("%s: says that the code may be used, and keeps the key", async (_, answer, errorCode) => {
    h = makeHarness();
    await h.cli("keygen");
    const key = readFileSync(path.join(keysDir(), "default.key"), "utf8");
    const code = h.registry.mintCode("a.smc.viz");
    loseAnswer(answer);
    const { body } = await h.cliJson("redeem", code, "--name", "sophie");
    expect(h.registry.codes.get(code)?.used).toBe(true);
    expect(body).toMatchObject({ ok: false, error: { hints: [HINT, expect.stringContaining("zipviz whoami --name <full name>")], ...(errorCode ? { code: errorCode } : {}) } });
    expect(JSON.stringify(body)).not.toContain(code);
    expect(readFileSync(path.join(keysDir(), "default.key"), "utf8")).toBe(key);
  });

  it("a refusal, or a failure before the code is sent, gets no such hint", async () => {
    h = makeHarness();
    await h.cli("keygen", "--name", "sophie");
    const code = h.registry.mintCode("a.smc.viz");
    const used = (b: unknown) => JSON.stringify(b).includes("may have used the invite code");
    expect(used((await h.cliJson("redeem", `zvi_${"b".repeat(43)}`, "--name", "sophie")).body)).toBe(false);
    h.registry.extraRoute = () => { throw new TypeError("fetch failed"); };
    const { body } = await h.cliJson("redeem", code, "--name", "sophie");
    expect(body).toMatchObject({ error: { code: "E_NETWORK" } });
    expect(used(body)).toBe(false);
    expect(h.registry.codes.get(code)?.used).toBe(false);
  });
});
