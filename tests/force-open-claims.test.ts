import { spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeHarness, type Harness } from "./harness.js";
import { KeyStore } from "../src/keys.js";

const MAIN = "https://api.zipviz.ai";
const OTHER = "http://127.0.0.1:9999";
const api = (origin: string) => origin === MAIN ? [] : ["--api", origin];
let h: Harness;
afterEach(() => { vi.restoreAllMocks(); h.cleanup(); });

const root = () => path.join(h.home, ".zipviz");
const named = (id: string) => id === "default" ? [] : ["--name", "leaf"];
const noteOf = (id: string) => path.join(root(), `${id}.claims.json`);
/** Key files and notes. */
const saved = () => [[root(), noteFiles()], [path.join(root(), "keys"), readdirSync(path.join(root(), "keys"))]]
  .flatMap(([dir, names]) => (names as string[]).filter((f) => !f.startsWith(".")).sort().map((f) => [f, readFileSync(path.join(dir as string, f), "utf8")]));
const noteFiles = () => readdirSync(root()).filter((f) => f.endsWith(".claims.json"));

/** The registry at `origin` gives the name to the key, and its answer is lost. Returns the full name and the key. */
async function lostClaim(id: string, origin: string): Promise<{ domain: string; publicKey: string }> {
  const answers = h.registry.fetch;
  h.registry.fetch = async (input, init) => {
    const res = await answers(input, init);
    if (String(input).endsWith("/redeem")) throw new TypeError("fetch failed");
    return res;
  };
  await h.cli("redeem", h.registry.mintCode("a.smc.viz"), "--name", "leaf", ...api(origin));
  h.registry.fetch = answers;
  const [domain, agent] = [...h.registry.agents].at(-1)!;
  expect(JSON.parse(readFileSync(noteOf(id), "utf8"))).toMatchObject({ api: origin, names: ["leaf"], public_key: agent.public_key });
  return { domain, publicKey: agent.public_key };
}

/** The command stops, changes nothing, and what it prints finishes the sign-up. */
async function stops(claim: { domain: string; publicKey: string }, origin: string, ...command: string[]) {
  const before = saved();
  const { code, body } = await h.cliJson(...command);
  expect(saved()).toEqual(before);
  expect(code).toBe(1);
  expect(body).toMatchObject({ error: { code: "E_NAME_AT_RISK", message: expect.stringContaining("no clear answer came. If the claim worked, replacing the key loses that name for good. Nothing was changed") } });
  const hints = (body.error as { hints: string[] }).hints;
  expect(hints.at(-1)).toBe("to replace it all the same, add --lose-name");
  // The command is the end of its line, and a shell reads it as the right one.
  const next = hints[0]!.slice(hints[0]!.indexOf("zipviz whoami")).replace("<full name>", claim.domain);
  const shell = spawnSync("sh", ["-c", `zipviz() { printf '%s\\0' "$@"; }\n${next}`], { encoding: "utf8", cwd: h.home });
  const argv = shell.stdout.split("\0").slice(0, -1);
  expect(argv).toEqual(["whoami", "--name", claim.domain, ...api(origin)]);
  expect((await h.cliJson(...argv)).body).toMatchObject({ finished: [claim.domain] });
  expect((await h.cliJson("whoami", ...api(origin))).body.identities)
    .toContainEqual(expect.objectContaining({ key_id: claim.domain, public_key: claim.publicKey, key_matches: true }));
}

const CASES = ["default", "leaf.z.viz"].flatMap((id) => [[id, MAIN, MAIN], [id, OTHER, MAIN], [id, MAIN, OTHER], [id, OTHER, OTHER]] as const);

describe("keygen --force on a key whose claim has no answer", () => {
  it.each(CASES)("%s, claimed at %s, asked at %s", async (id, claimedAt, askedAt) => {
    h = makeHarness();
    await h.cli("keygen", ...named(id));
    const claim = await lostClaim(id, claimedAt);
    await stops(claim, claimedAt, "keygen", ...named(id), "--force", ...api(askedAt));
  });

  it("--lose-name replaces it all the same", async () => {
    h = makeHarness();
    await h.cli("keygen");
    const { publicKey } = await lostClaim("default", OTHER);
    const { body } = await h.cliJson("keygen", "--force", "--lose-name");
    expect(body).toMatchObject({ ok: true });
    expect(body.public_key).not.toBe(publicKey);
  });
});

describe("a claims note that can't be read or trusted", () => {
  const AT_RISK = (id: string) => `could not check whether ${id} is registered (cannot read the note `;
  const good = (publicKey: string) => ({ v: 1, public_key: publicKey, api: MAIN, names: ["leaf"] });
  const asRoot = process.getuid?.() === 0;
  const BROKEN: Array<[string, (file: string, publicKey: string) => void]> = [
    ["cut off", (f, k) => writeFileSync(f, JSON.stringify(good(k)).slice(0, 60), { mode: 0o600 })],
    ["empty", (f) => writeFileSync(f, "", { mode: 0o600 })],
    ["not an object", (f) => writeFileSync(f, "null", { mode: 0o600 })],
    ["without its key", (f, k) => writeFileSync(f, JSON.stringify({ ...good(k), public_key: "zz" }), { mode: 0o600 })],
    ["without names", (f, k) => writeFileSync(f, JSON.stringify({ ...good(k), names: "leaf" }), { mode: 0o600 })],
    ["with damaged names", (f, k) => writeFileSync(f, JSON.stringify({ ...good(k), names: ["../x", 3], fresh: true }), { mode: 0o600 })],
    ["with nothing in it", (f, k) => writeFileSync(f, JSON.stringify({ ...good(k), names: [] }), { mode: 0o600 })],
    ["readable by others", (f, k) => { writeFileSync(f, JSON.stringify(good(k)), { mode: 0o600 }); chmodSync(f, 0o644); }],
    ["a link", (f, k) => { writeFileSync(`${f}.real`, JSON.stringify(good(k)), { mode: 0o600 }); symlinkSync(`${f}.real`, f); }],
    ["a folder", (f) => mkdirSync(f)],
    ["locked away", (f, k) => { writeFileSync(f, JSON.stringify(good(k)), { mode: 0o600 }); chmodSync(f, asRoot ? 0o644 : 0); }],
  ];
  const keyText = (id: string, ending = ".key") => readFileSync(path.join(root(), "keys", `${id}${ending}`), "utf8");

  it.each(BROKEN.flatMap(([what, write]) => ["default", "leaf.z.viz"].map((id) => [what, id, write] as const)))(
    "%s: keygen --force keeps %s, and --lose-name replaces it", async (_what, id, write) => {
      h = makeHarness();
      const publicKey = String((await h.cliJson("keygen", ...named(id))).body.public_key);
      rmSync(noteOf(id), { force: true });
      write(noteOf(id), publicKey);
      const before = keyText(id);
      const { code, body } = await h.cliJson("keygen", ...named(id), "--force");
      expect(keyText(id)).toBe(before);
      expect(existsSync(noteOf(id))).toBe(true);
      expect(code).toBe(1);
      expect(body).toMatchObject({ error: { code: "E_NAME_AT_RISK", message: expect.stringContaining(AT_RISK(id)) } });
      expect((body.error as { hints: string[] }).hints.at(-1)).toBe("to replace it all the same, add --lose-name");
      expect((await h.cliJson("keygen", ...named(id), "--force", "--lose-name")).body).toMatchObject({ ok: true });
      expect(keyText(id)).not.toBe(before);
    });

  it.each(["https://x.example/; echo x", "--json", "ftp://x.example", ""])("a damaged address (%j) stops, and is not printed in a command", async (address) => {
    h = makeHarness();
    const publicKey = String((await h.cliJson("keygen")).body.public_key);
    writeFileSync(noteOf("default"), JSON.stringify({ ...good(publicKey), api: address }), { mode: 0o600 });
    for (const [code, command] of [["E_NAME_AT_RISK", ["keygen", "--force"]], ["E_KEY_MAY_HAVE_NAME", ["redeem", `zvi_${"b".repeat(43)}`, "--name", "leaf"]]] as const) {
      const { body } = await h.cliJson(...command);
      expect(body).toMatchObject({ error: { code, message: expect.stringContaining("was sent to another registry to claim leaf") } });
      const hint = (body.error as { hints: string[] }).hints.find((line) => line.includes("zipviz whoami"))!;
      expect(hint.endsWith("zipviz whoami --name <full name> --api <origin>")).toBe(true);
      if (address) expect(JSON.stringify((body.error as { hints: string[] }).hints)).not.toContain(address);
    }
  });
});

describe("--lose-name where it means nothing", () => {
  it("keygen --lose-name without --force is a usage error", async () => {
    h = makeHarness();
    expect(await h.cliJson("keygen", "--lose-name")).toMatchObject({ code: 2, body: { error: { code: "E_USAGE", message: "--lose-name is only for --force" } } });
  });
});

describe("a key kept in a form that this CLI can't open keeps its note", () => {
  /** A claim without an answer, for a key that is then here only under `ending`. */
  async function hidden(id: string, ending: string) {
    h = makeHarness();
    await h.cli("keygen", ...named(id));
    const claim = await lostClaim(id, OTHER);
    const file = path.join(root(), "keys", `${id}.key`);
    const pem = readFileSync(file, "utf8");
    rmSync(file);
    const kept = path.join(root(), "keys", `${id}${ending}`);
    writeFileSync(kept, "placeholder", { mode: 0o600 });
    return { claim, back: () => { rmSync(kept); writeFileSync(file, pem, { mode: 0o600 }); } };
  }

  it.each(["default", "leaf.z.viz"].flatMap((id) => [".key.enc", ".ref"].flatMap((ending) => [[], ["--force"], ["--force", "--lose-name"]].map((flags) => [id, ending, flags] as const))))(
    "%s%s: keygen %j makes no key in its place", async (id, ending, flags) => {
      const { claim, back } = await hidden(id, ending);
      const before = saved();
      const { code, body } = await h.cliJson("keygen", ...named(id), ...flags);
      expect(saved()).toEqual(before);
      expect(code).toBe(1);
      expect(body).toMatchObject({ error: { code: "E_KEY_EXISTS", message: expect.stringContaining(`${id}${ending}`) } });
      expect(JSON.stringify(body)).toContain("For a separate key, pass a different --name.");
      expect((await h.cliJson("keygen", "--name", "sage")).body).toMatchObject({ ok: true });
      back();
      expect((await h.cliJson("whoami", "--name", claim.domain, "--api", OTHER)).body).toMatchObject({ finished: [claim.domain] });
    });

  it("without a note --force still makes the second key", async () => {
    await hidden("leaf.z.viz", ".key.enc");
    rmSync(noteOf("leaf.z.viz"));
    expect((await h.cliJson("keygen", "--name", "leaf")).body).toMatchObject({ error: { code: "E_KEY_EXISTS" } });
    expect((await h.cliJson("keygen", "--name", "leaf", "--force")).body).toMatchObject({ ok: true });
  });
});

describe("--force while another command works on the same key", () => {
  const ID = "leaf.z.viz";
  /** The last answer printed: that of the command itself, not of the one that ran meanwhile. */
  const last = async (args: string[]) => JSON.parse((await h.cli(...args, "--json")).out.trim().split("\n").at(-1)!) as Record<string, unknown>;
  const force = ["keygen", "--name", "leaf", "--force"];
  async function setup(held: string) {
    h = makeHarness();
    await h.cli("keygen", "--name", "leaf");
    if (held === "no key") rmSync(path.join(root(), "keys", `${ID}.key`));
  }

  it.each(["another key", "no key"])("keeps a registered key that took the place of %s just before the lock", async (held) => {
    await setup(held);
    const original = KeyStore.prototype.generate;
    let before: unknown;
    vi.spyOn(KeyStore.prototype, "generate").mockImplementationOnce(async function (this: KeyStore, ...a) {
      const other = await h.cliJson(...force, "--lose-name");
      h.registry.addAgent(ID, String(other.body.public_key));
      before = saved();
      return original.apply(this, a);
    });
    const body = await last(force);
    expect(before).toBeDefined();
    expect(saved()).toEqual(before);
    expect(body).toMatchObject({ error: { code: "E_NAME_AT_RISK", message: `${ID} is registered, and replacing its key loses that name for good. Nothing was changed` } });
  });

  it("while the registry is asked, a second command for that key stops, and one for another key works", async () => {
    await setup("another key");
    const answers = h.registry.fetch;
    let same: unknown, different: unknown;
    h.registry.fetch = async (input, init) => {
      if (same === undefined) {
        same = null;
        same = (await h.cliJson(...force, "--lose-name")).body;
        different = (await h.cliJson("keygen", "--name", "sage")).body;
      }
      return answers(input, init);
    };
    expect(await last(force)).toMatchObject({ ok: true });
    expect(same).toMatchObject({ error: { code: "E_KEY_BUSY" } });
    expect(different).toMatchObject({ ok: true });
  });
});
