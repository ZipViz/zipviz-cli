import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

const OTHER = "http://127.0.0.1:9999";
const MAIN = "https://api.zipviz.ai";
const CODE = `zvi_${"b".repeat(43)}`;
let h: Harness;
/** Names per registry, and the redeems that arrived. Each registry gives <name>.<its namespace>.viz. */
let names: Record<string, Map<string, string>>;
let down: Set<string>;
let lose: Set<string>;
let sent: string[];
/** Every registry that was asked anything. */
let asked: Set<string>;

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
function twoRegistries() {
  names = { [MAIN]: new Map(), [OTHER]: new Map() };
  down = new Set();
  lose = new Set();
  sent = [];
  asked = new Set();
  h.registry.extraRoute = (method, url, body) => {
    asked.add(url.origin);
    if (down.has(url.origin)) throw new TypeError("fetch failed");
    const here = names[url.origin]!;
    const card = /^\/v1\/agent\/([^/]+)\/card$/.exec(url.pathname)?.[1];
    if (card) return here.has(card) ? json({ name: card, public_key: here.get(card) }) : json({ error: "Agent not found" }, 404);
    if (url.pathname === "/v1/verify") return json({ verified: true, identity: (JSON.parse(body!) as { from: string }).from });
    if (method !== "POST" || !url.pathname.endsWith("/redeem")) return undefined;
    sent.push(url.origin);
    const b = JSON.parse(body!) as { code: string; name: string; public_key: string };
    const namespace = url.origin === MAIN ? "acme" : "second";
    const domain = `${b.name}.${namespace}.viz`;
    here.set(domain, b.public_key);
    if (lose.has(url.origin)) throw new TypeError("fetch failed");
    return json({ domain, name: b.name, namespace, public_key: b.public_key, status: "registered" }, 201);
  };
}
beforeEach(() => { h = makeHarness(); twoRegistries(); });
afterEach(() => h.cleanup());

/** Start again in a home folder whose path a shell would take apart if it were not quoted. */
function oddHome() {
  h.cleanup();
  const outer = mkdtempSync(path.join(tmpdir(), "zipviz-odd-"));
  const odd = path.join(outer, `it's $HOME; a "b"  (é) & *`);
  mkdirSync(odd);
  vi.stubEnv("TMPDIR", odd);
  try {
    h = makeHarness();
  } finally {
    vi.unstubAllEnvs();
  }
  const { cleanup } = h;
  h.cleanup = () => { cleanup(); rmSync(outer, { recursive: true, force: true }); };
  twoRegistries();
}

const hintsOf = (body: Record<string, unknown>) => (body.error as { hints: string[] }).hints;
/** The command at the end of a hint, as printed. `which` of `count` hints that have one. */
function printed(hints: string[], command: string, which = 0, count = 1): string {
  const found = hints.flatMap((hint) => { const at = hint.indexOf(command); return at < 0 ? [] : [hint.slice(at)]; });
  expect(found, `${command} in ${hints.join(" | ")}`).toHaveLength(count);
  return found[which]!;
}
const moveAside = (hints: string[]) => run(printed(hints, "mv -n", 0, 2));
const moveBack = (hints: string[]) => run(printed(hints, "mv -n", 1, 2));
/** Hand a printed command to a real shell, with the placeholders filled in. zipviz itself runs here, with what the shell made of it. */
async function run(command: string, fill: Record<string, string> = {}): Promise<Record<string, unknown>> {
  const text = Object.entries(fill).reduce((c, [from, to]) => c.replace(from, to), command);
  const shell = spawnSync("sh", ["-c", `zipviz() { printf '%s\\0' "$@"; }\n${text}`], { encoding: "utf8", cwd: h.home });
  if (!command.startsWith("zipviz ")) return {};
  expect(shell.stderr).toBe("");
  return (await h.cliJson(...shell.stdout.split("\0").slice(0, -1))).body;
}

const keysDir = () => path.join(h.home, ".zipviz", "keys");
const contents = () => readdirSync(keysDir()).sort().map((f) => [f, readFileSync(path.join(keysDir(), f), "utf8")]);
const files = () => contents().map(([f]) => f);
const keygen = async (...args: string[]) => String((await h.cliJson("keygen", ...args)).body.public_key);
const note = (id: string) => path.join(h.home, ".zipviz", `${id}.claims.json`);
const api = (origin: string) => origin === MAIN ? [] : ["--api", origin];

/** Nothing renamed, no code sent, and a message that says so. */
async function stops(command: string, origin: string, ...say: string[]) {
  const before = contents();
  const { code, body } = await h.cliJson(command, CODE, "--name", "leaf", ...api(origin));
  expect(contents()).toEqual(before);
  expect(sent).toEqual([]);
  expect(code).toBe(1);
  expect(body).toMatchObject({ ok: false, error: { code: "E_KEY_MAY_HAVE_NAME" } });
  const text = JSON.stringify(body);
  for (const part of ["did not send the invite code", ...say]) expect(text).toContain(part);
  expect(text.split("did not send the invite code")).toHaveLength(2);
}

describe.each(["redeem"])("%s with a key that has, or may have, a name at another registry", (command) => {
  it("stops when whoami saw the key under its own name at the default registry", async () => {
    names[MAIN]!.set("leaf.z.viz", await keygen("--name", "leaf"));
    await h.cli("whoami");
    await stops(command, OTHER, "may have a name at another registry");
  });

  it("stops when whoami saw the key under its own name at another registry", async () => {
    names[OTHER]!.set("leaf.z.viz", await keygen("--name", "leaf"));
    await h.cli("whoami", "--api", OTHER);
    await stops(command, MAIN, "may have a name at another registry");
  });

  it("stops when verify saw it there", async () => {
    names[OTHER]!.set("leaf.z.viz", await keygen("--name", "leaf"));
    await h.cli("verify", "leaf.z.viz", "--api", OTHER);
    await stops(command, MAIN, "may have a name at another registry");
  });

  it("stops for a key that was restored or made by an older version, as nothing tells what it was used for", async () => {
    await keygen("--name", "leaf");
    rmSync(note("leaf.z.viz"), { force: true });
    await stops(command, MAIN, "may have a name at another registry");
  });

  it.each([[], ["--name", "leaf"]])("stops for a key whose claim at another registry has no answer (keygen %s %s)", async (...args) => {
    await keygen(...args);
    lose.add(OTHER);
    await h.cli(command, CODE, "--name", "leaf", "--api", OTHER);
    sent.length = 0;
    await stops(command, MAIN, `sent to ${OTHER} to claim leaf`, `zipviz whoami --name <full name> --api ${OTHER}`);
    // What is open there can still be finished.
    expect((await h.cliJson("whoami", "--name", "leaf.second.viz", "--api", OTHER)).body).toMatchObject({ finished: ["leaf.second.viz"] });
  });

  it("stops when the registry itself saw the key under its own name before", async () => {
    names[OTHER]!.set("leaf.z.viz", await keygen("--name", "leaf"));
    await keygen();
    await h.cli(command, CODE, "--name", "leaf", "--api", OTHER);
    sent.length = 0;
    await stops(command, MAIN, "may have a name at another registry");
  });

  it("stops when a registry said before that the key already belongs to an agent", async () => {
    await keygen("--name", "leaf");
    const registry = h.registry.extraRoute!;
    h.registry.extraRoute = (method, url, body) => method === "POST" ? json({ error: "registered", code: "E_KEY_REGISTERED" }, 409) : registry(method, url, body);
    expect((await h.cliJson(command, CODE, "--name", "leaf", "--api", OTHER)).body).toMatchObject({ error: { code: "E_KEY_REGISTERED" } });
    h.registry.extraRoute = registry;
    await stops(command, MAIN, "may have a name at another registry");
  });

  it.each([["leaf", "leaf", false], ["leaf-1234", "sage", false], ["leaf", "sage", true]])(
    "a default key that waits elsewhere: for %s, a separate key made for %s works", async (name, made, taken) => {
      const pub = await keygen();
      lose.add(OTHER);
      await h.cli(command, CODE, "--name", "leaf", "--api", OTHER);
      if (taken) names[MAIN]!.set("leaf.z.viz", await keygen("--name", "leaf"));
      const { body } = await h.cliJson(command, CODE, "--name", name);
      expect(body).toMatchObject({ error: { code: "E_KEY_MAY_HAVE_NAME" } });
      const advice = printed(hintsOf(body), "zipviz keygen --name");
      expect(advice).toContain(name === made ? ", then run this again" : ", then run this again with it");
      await run(advice.split(",")[0]!, { "<that name>": made });
      expect((await h.cliJson(command, CODE, "--name", made)).body).toMatchObject({ ok: true, domain: `${made}.acme.viz` });
      expect(files()).toContain("default.key");
      expect((await h.cliJson("whoami", "--name", "leaf.second.viz", "--api", OTHER)).body).toMatchObject({ finished: ["leaf.second.viz"] });
      expect((await h.cliJson("whoami", "--api", OTHER)).body.identities).toContainEqual(expect.objectContaining({ key_id: "leaf.second.viz", public_key: pub }));
    });

  it.each(["whoami", "verify", command])("a name seen by %s ends the claim that is open elsewhere, so nothing renames the key", async (seenBy) => {
    const pub = await keygen("--name", "leaf");
    await keygen();
    lose.add(MAIN);
    await h.cli("redeem", CODE, "--name", "leaf");
    lose.clear();
    names[OTHER]!.set("leaf.z.viz", pub);
    // At the registry that has the key, redeem goes on with the default key.
    if (seenBy === command) expect((await h.cliJson(command, CODE, "--name", "leaf", "--api", OTHER)).body).toMatchObject({ ok: true, domain: "leaf.second.viz" });
    else await h.cli(seenBy, ...(seenBy === "verify" ? ["leaf.z.viz"] : []), "--api", OTHER);
    sent.length = 0;
    await keygen("--name", "x.acme.viz");
    await h.cli("whoami");
    await h.cli("whoami", "--name", "leaf.acme.viz");
    expect(files()).toContain("leaf.z.viz.key");
    expect(existsSync(note("leaf.z.viz"))).toBe(false);
    await stops(command, MAIN, "may have a name at another registry");
  });
});

describe.each(["redeem"])("what %s prints, run as it is printed, with an odd path", (command) => {
  const at = (origin: string) => origin === MAIN ? "acme" : "second";
  const refused = async (origin: string) => {
    const { code, err } = await h.cli(command, CODE, "--name", "leaf", ...api(origin));
    expect(code).toBe(1);
    expect(err).toContain("may have a name");
    // As a person sees them.
    return err.trimEnd().split("\n  - ").slice(1);
  };
  const keyText = (file: string) => readFileSync(path.join(keysDir(), file), "utf8");

  /** The steps between the two moves: make a new key, then run the command again. */
  const claimAgain = async (hints: string[], origin: string) => {
    await run(printed(hints, "zipviz keygen"));
    expect(hints).toContain("then run this again");
    return (await h.cliJson(command, CODE, "--name", "leaf", ...api(origin))).body;
  };

  it.each([MAIN, OTHER])("moves a key aside and back: at %s", async (origin) => {
    oddHome();
    const file = "leaf.z.viz.key";
    const pub = await keygen("--name", "leaf");
    rmSync(note("leaf.z.viz"));
    const before = keyText(file);
    const hints = await refused(origin);
    await moveAside(hints);
    expect(files()).not.toContain(file);
    expect(await claimAgain(hints, origin)).toMatchObject({ ok: true, domain: `leaf.${at(origin)}.viz` });
    expect(sent).toEqual([origin]);
    await moveBack(hints);
    expect(keyText(file)).toBe(before);
    names[origin]!.set("leaf.z.viz", pub);
    expect((await h.cliJson("whoami", ...api(origin))).body.identities).toEqual(expect.arrayContaining([
      expect.objectContaining({ key_id: "leaf.z.viz", public_key: pub, key_matches: true }),
      expect.objectContaining({ key_id: `leaf.${at(origin)}.viz`, key_matches: true }),
    ]));
  });

  it("moving back never replaces the key that took the name meanwhile", async () => {
    oddHome();
    const pub = await keygen("--name", "leaf");
    rmSync(note("leaf.z.viz"));
    const before = keyText("leaf.z.viz.key");
    const hints = await refused(OTHER);
    await moveAside(hints);
    // Without an answer the new key stays as leaf.z.viz.
    lose.add(OTHER);
    await claimAgain(hints, OTHER);
    const made = keyText("leaf.z.viz.key");
    expect(made).not.toBe(before);
    await moveBack(hints);
    expect(keyText("leaf.z.viz.key")).toBe(made);
    const aside = path.join(h.home, ".zipviz", `leaf.z.viz.key.${pub.slice(0, 8)}.aside`);
    expect(readFileSync(aside, "utf8")).toBe(before);
  });

  it.each([[MAIN, OTHER], [OTHER, MAIN]])("finishes the claim at %s that stops one at %s", async (first, second) => {
    oddHome();
    for (const args of [["--name", "leaf"], []]) {
      const pub = await keygen(...args);
      lose.add(first);
      await h.cli("redeem", CODE, "--name", "leaf", ...api(first));
      const body = await run(printed(await refused(second), "zipviz whoami"), { "<full name>": `leaf.${at(first)}.viz` });
      expect(body).toMatchObject({ ok: true, api: first, finished: [`leaf.${at(first)}.viz`] });
      expect(body.identities).toEqual([expect.objectContaining({ key_id: `leaf.${at(first)}.viz`, public_key: pub })]);
      rmSync(path.join(keysDir(), `leaf.${at(first)}.viz.key`));
    }
  });

  it.each([MAIN, OTHER])("another name after an earlier claim goes to the same registry: %s", async (origin) => {
    oddHome();
    await keygen("--name", `x.${at(origin)}.viz`);
    await keygen();
    lose.add(origin);
    await h.cli("redeem", CODE, "--name", "leaf", ...api(origin));
    lose.clear();
    sent.length = 0;
    const { body } = await h.cliJson(command, CODE, "--name", "sage", ...api(origin));
    expect(body).toMatchObject({ error: { code: "E_EARLIER_CLAIM" } });
    await run(printed(hintsOf(body), "zipviz keygen").split(",")[0]!);
    expect((await h.cliJson(command, CODE, "--name", "sage", ...api(origin))).body).toMatchObject({ ok: true, domain: `sage.${at(origin)}.viz` });
    expect(sent).toEqual([origin]);
  });
});

describe("another --api is the only registry asked", () => {
  beforeEach(() => down.add(MAIN));

  it.each(["redeem"])("%s with a key made by keygen --name", async (command) => {
    await keygen("--name", "leaf");
    expect((await h.cliJson(command, CODE, "--name", "leaf", "--api", OTHER)).body).toMatchObject({ ok: true, domain: "leaf.second.viz" });
    expect([...asked]).toEqual([OTHER]);
  });

  it.each([[], ["--name", "leaf.second.viz"]])("whoami that finishes a lost answer: %j %j", async (...args) => {
    await keygen("--name", "x.second.viz");
    const pub = await keygen("--name", "leaf");
    writeFileSync(note("leaf.z.viz"), JSON.stringify({ v: 1, public_key: pub, api: OTHER, names: ["leaf"] }), { mode: 0o600 });
    names[OTHER]!.set("leaf.second.viz", pub);
    expect((await h.cliJson("whoami", ...args, "--api", OTHER)).body).toMatchObject({ finished: ["leaf.second.viz"] });
    expect([...asked]).toEqual([OTHER]);
  });
});

describe("an ordinary first sign-up still works in one go", () => {
  it.each([
    ["redeem", MAIN, ["--name", "leaf"]], ["redeem", OTHER, ["--name", "leaf"]], ["redeem", MAIN, []], ["redeem", OTHER, []],
  ] as Array<[string, string, string[]]>)("%s at %s after keygen %j", async (command, origin, args) => {
    await keygen(...args);
    const { code, body } = await h.cliJson(command, CODE, "--name", "leaf", ...api(origin));
    expect(body).toMatchObject({ ok: true, domain: `leaf.${origin === MAIN ? "acme" : "second"}.viz` });
    expect(code).toBe(0);
    expect(files()).toHaveLength(1);
    expect(existsSync(note("leaf.z.viz"))).toBe(false);
  });

  it("after a refused code, with the next one", async () => {
    await keygen("--name", "leaf");
    const registry = h.registry.extraRoute!;
    h.registry.extraRoute = (method, url, body) => method === "POST" ? json({ error: "invite code is invalid", code: "E_INVITE_INVALID" }, 404) : registry(method, url, body);
    expect((await h.cliJson("redeem", CODE, "--name", "leaf")).body).toMatchObject({ error: { code: "E_INVITE_INVALID" } });
    h.registry.extraRoute = registry;
    expect((await h.cliJson("redeem", CODE, "--name", "leaf")).body).toMatchObject({ ok: true, domain: "leaf.acme.viz" });
  });

  it("a mark for another key counts for nothing", async () => {
    await keygen("--name", "leaf");
    writeFileSync(note("leaf.z.viz"), JSON.stringify({ v: 1, public_key: "ee".repeat(32), api: MAIN, names: [], fresh: true }), { mode: 0o600 });
    await stops("redeem", MAIN, "may have a name at another registry");
  });
});
