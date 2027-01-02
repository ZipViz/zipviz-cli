import { execFileSync, spawn } from "node:child_process";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
beforeEach(() => { h = makeHarness(); });
afterEach(() => h.cleanup());

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
const keyFile = (id: string) => path.join(h.home, ".zipviz", "keys", `${id}.key`);
const files = () => readdirSync(path.join(h.home, ".zipviz", "keys")).sort();
const note = (id = "default") => path.join(h.home, ".zipviz", `${id}.claims.json`);
const redeems = () => h.registry.requests.filter((r) => r.url.endsWith("/redeem")).length;

/**
 * As zipviz-api does now: the invite's grant decides the middle part, a code works once, a key has one name.
 * `lose` drops the answer of a claim that was carried out.
 */
function issuerRegistry(ns = "acme") {
  const state = { lose: true, used: new Set<string>() };
  h.registry.extraRoute = (method, url, body) => {
    if (method !== "POST" || !url.pathname.endsWith("/redeem")) return undefined;
    const b = JSON.parse(body!) as { code: string; name: string; public_key: string };
    if (state.used.has(b.code)) return json({ error: "invite code is invalid", code: "E_INVITE_INVALID" }, 404);
    const domain = `${b.name}.${ns}.viz`;
    if (h.registry.agents.has(domain)) return json({ error: "name is taken", code: "E_NAME_TAKEN" }, 409);
    if ([...h.registry.agents.values()].some((a) => a.public_key === b.public_key)) return json({ error: "public key is already registered", code: "E_KEY_REGISTERED" }, 409);
    state.used.add(b.code);
    h.registry.addAgent(domain, b.public_key);
    if (state.lose) { state.lose = false; throw new TypeError("fetch failed"); }
    return json({ domain, name: b.name, namespace: ns, public_key: b.public_key, status: "registered" }, 201);
  };
  return state;
}
const newCode = () => h.registry.mintCode("boss.acme.viz");

/** A first run whose answer is lost. Returns the code and the key's public half and bytes. */
async function stuck(name = "leaf") {
  await h.cli("keygen");
  const code = newCode();
  const { body } = await h.cliJson("redeem", code, "--name", name);
  expect(body).toMatchObject({ ok: false, error: { code: "E_NETWORK" } });
  expect(h.registry.agents.has(`${name}.acme.viz`)).toBe(true);
  return { code, body, pem: readFileSync(keyFile("default"), "utf8") };
}

/** An agent of the same issuer is already on this machine, so the middle part of the name is known here. */
async function neighbour() {
  const { body } = await h.cliJson("keygen", "--name", "boss.acme.viz");
  h.registry.addAgent("boss.acme.viz", String(body.public_key));
}

describe("redeem after a lost answer", () => {
  it("says how to finish", async () => {
    issuerRegistry();
    const { body } = await stuck();
    expect(JSON.stringify(body)).toContain("(leaf.<their part>.viz), then run: zipviz whoami --name <full name>");
  });

  it("whoami --name with the full name from the issuer finishes the sign-up", async () => {
    issuerRegistry();
    const { pem } = await stuck();
    expect(statSync(note()).mode & 0o777).toBe(0o600);
    expect(readFileSync(note(), "utf8")).not.toContain("zvi_");

    const before = await h.cli("whoami");
    expect(before.out).toContain("sent to claim leaf, but no clear answer came");
    expect(files()).toEqual(["default.key"]);

    const r = await h.cli("whoami", "--name", "leaf.acme.viz");
    expect(r).toMatchObject({ code: 0 });
    expect(r.out).toContain("saved leaf.acme.viz: the registry lists it with your key");
    expect(r.out).toContain("registered, key matches");
    expect(files()).toEqual(["leaf.acme.viz.key"]);
    expect(readFileSync(keyFile("leaf.acme.viz"), "utf8")).toBe(pem);
    expect(existsSync(note())).toBe(false);
    expect((await h.cliJson("verify", "leaf.acme.viz")).body).toMatchObject({ ok: true, signature_verified: true });
  });

  it.each(["the same", "a new"])("running it again with %s code finishes when this machine knows the issuer, and sends no code", async (which) => {
    await neighbour();
    issuerRegistry();
    const { code } = await stuck();
    const sent = redeems();
    const second = which === "a new" ? newCode() : code;
    const { code: exit, body } = await h.cliJson("redeem", second, "--name", "leaf");
    expect(exit).toBe(0);
    expect(body).toMatchObject({ ok: true, domain: "leaf.acme.viz", finished_earlier: true });
    expect(redeems()).toBe(sent);
    expect(files()).toEqual(["boss.acme.viz.key", "leaf.acme.viz.key"]);
  });

  it("running it again without knowing the issuer says how to finish, not that it will work or to make another key first", async () => {
    issuerRegistry();
    const { code } = await stuck();
    for (const again of [code, newCode()]) {
      const { body } = await h.cliJson("redeem", again, "--name", "leaf");
      expect(body).toMatchObject({ ok: false });
      const hints = (body.error as { hints: string[] }).hints;
      expect(hints[0]).toContain("that name may be yours already");
      expect(hints[0]).toContain("zipviz whoami --name <full name>");
    }
    const other = await h.cliJson("redeem", newCode(), "--name", "sage");
    expect(other.body).toMatchObject({ error: { code: "E_KEY_REGISTERED", hints: [expect.stringContaining("that name may be yours already"), expect.anything()] } });
    expect(JSON.stringify(other.body)).toContain("asked for leaf and got no answer");
    expect(JSON.stringify(other.body)).not.toContain("sage.<their part>");
    // The name that is still open was not forgotten.
    expect(JSON.parse(readFileSync(note(), "utf8"))).toMatchObject({ names: ["leaf"] });
  });

  it("another name asked for is never answered with the earlier one", async () => {
    await neighbour();
    issuerRegistry();
    await stuck();
    const sent = redeems();
    const { code, body } = await h.cliJson("redeem", newCode(), "--name", "sage");
    expect(code).toBe(1);
    expect(body).toMatchObject({ error: { code: "E_EARLIER_CLAIM", message: expect.stringContaining("leaf.acme.viz") } });
    expect(JSON.stringify(body)).toContain("did not send the invite code");
    expect(redeems()).toBe(sent);
    expect(files()).toEqual(["boss.acme.viz.key", "leaf.acme.viz.key"]);
  });
});

describe("whoami finishes only on the registry's own word for exactly this key", () => {
  it("by itself when this machine knows the issuer", async () => {
    await neighbour();
    issuerRegistry();
    await stuck();
    const { code, body } = await h.cliJson("whoami");
    expect(code).toBe(0);
    expect(body).toMatchObject({ finished: ["leaf.acme.viz"] });
    expect(files()).toEqual(["boss.acme.viz.key", "leaf.acme.viz.key"]);
  });

  const card = (over: Record<string, unknown>) => (own: string) => json({ name: "leaf.acme.viz", public_key: own, ...over });
  it.each([
    ["another key", card({ public_key: "ee".repeat(32) })],
    ["another name", card({ name: "leaf.acme.viz.example" })],
    ["a broken key", (own: string) => json({ name: "leaf.acme.viz", public_key: own.slice(2) })],
    ["a suspended name", card({ identity_status: "suspended" })],
    ["no such name", () => json({ error: "Agent not found" }, 404)],
    ["a server error", (own: string) => json({ name: "leaf.acme.viz", public_key: own }, 500)],
    ["not JSON", () => new Response("<html>", { status: 200 })],
    ["no answer", () => { throw new TypeError("fetch failed"); }],
  ] as Array<[string, (own: string) => Response]>)("%s saves nothing", async (_, answer) => {
    await neighbour();
    issuerRegistry();
    const { pem } = await stuck();
    const own = h.registry.agents.get("leaf.acme.viz")!.public_key;
    h.registry.extraRoute = (_method, url) => url.pathname.includes("leaf.acme.viz") ? answer(own) : undefined;
    const auto = await h.cliJson("whoami");
    expect(auto.body).not.toHaveProperty("finished");
    const named = await h.cliJson("whoami", "--name", "leaf.acme.viz");
    expect(named.code).not.toBe(0);
    expect(named.body.ok).toBe(false);
    expect(files()).toEqual(["boss.acme.viz.key", "default.key"]);
    expect(readFileSync(keyFile("default"), "utf8")).toBe(pem);
    expect(existsSync(note())).toBe(true);
  });

  it("never moves a key over, or away from, a name that is here", async () => {
    await neighbour();
    issuerRegistry();
    await stuck();
    await h.cli("keygen", "--name", "leaf.acme.viz");
    const before = files().map((f) => readFileSync(path.join(h.home, ".zipviz", "keys", f), "utf8"));
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).toMatchObject({ error: { code: "E_KEY_MISMATCH" } });
    expect((await h.cliJson("whoami")).body).not.toHaveProperty("finished");
    // An older registry may list one key under two names.
    h.registry.addAgent("twin.acme.viz", h.registry.agents.get("boss.acme.viz")!.public_key);
    expect((await h.cliJson("whoami", "--name", "twin.acme.viz")).body).toMatchObject({ error: { code: "E_KEY_MISMATCH" } });
    expect(files().map((f) => readFileSync(path.join(h.home, ".zipviz", "keys", f), "utf8"))).toEqual(before);
  });

  const contents = () => files().map((f) => [f, readFileSync(path.join(h.home, ".zipviz", "keys", f), "utf8")]);
  const writeNote = (id: string, publicKey: unknown, names: string[], api = "https://api.zipviz.ai") =>
    writeFileSync(note(id), JSON.stringify({ v: 1, public_key: publicKey, api, names }), { mode: 0o600 });
  const OTHER = "http://127.0.0.1:9999";

  it.each(["alice.corp.viz", "leaf.z.viz"])("another --api never takes away %s, which is registered at its own registry", async (id) => {
    const key = String((await h.cliJson("keygen", "--name", id)).body.public_key);
    h.registry.addAgent(id, key);
    h.registry.extraRoute = (_method, url) => url.origin !== OTHER ? undefined
      : url.pathname.includes("leaf.second.viz") ? json({ name: "leaf.second.viz", public_key: key }) : json({ error: "Agent not found" }, 404);
    const before = contents();
    const { body } = await h.cliJson("whoami", "--name", "leaf.second.viz", "--api", OTHER);
    if (id === "leaf.z.viz") {
      // keygen --name leaf made it, so it gets the other name as well.
      expect(contents()).toEqual([["leaf.second.viz.key", before[0]![1]], ...before]);
      return expect(body).toMatchObject({ ok: true, finished: ["leaf.second.viz"] });
    }
    expect(contents()).toEqual(before);
    expect(body).toMatchObject({ error: { code: "E_KEY_MISMATCH", message: expect.stringContaining(`saved here as ${id}`), hints: [expect.stringContaining("cp -np -- ")] } });
  });

  it("a second name for a key never renames a key that has a name here", async () => {
    const key = String((await h.cliJson("keygen", "--name", "alice.corp.viz")).body.public_key);
    h.registry.addAgent("oak.acme.viz", key);
    const before = contents();
    const { body } = await h.cliJson("whoami", "--name", "oak.acme.viz");
    expect(contents()).toEqual(before);
    // The way out that it prints adds a file and takes none away.
    const hint = (body.error as { hints: string[] }).hints[0]!;
    execFileSync("bash", ["-c", hint.slice(hint.indexOf("cp "))]);
    expect(files()).toEqual(["alice.corp.viz.key", "oak.acme.viz.key"]);
    expect((await h.cliJson("verify", "oak.acme.viz")).body).toMatchObject({ signature_verified: true });
  });

  it.each([["alice.corp.viz", true], ["alice.corp.viz", false], ["leaf.z.viz", true]])("a note never takes the name %s away (registered: %s)", async (id, registered) => {
    const key = String((await h.cliJson("keygen", "--name", id)).body.public_key);
    if (registered) h.registry.addAgent(id, key);
    h.registry.addAgent("leaf.acme.viz", key);
    writeNote(id, key, ["leaf.acme.viz", "leaf"]);
    const before = contents();
    const { body } = await h.cliJson("whoami");
    expect(contents()).toEqual(before);
    expect(body).not.toHaveProperty("finished");
  });

  it("a key that got its own name just now is not renamed either", async () => {
    const key = String((await h.cliJson("keygen", "--name", "leaf")).body.public_key);
    h.registry.addAgent("leaf.z.viz", key);
    h.registry.addAgent("leaf.acme.viz", key);
    writeNote("leaf.z.viz", key, ["leaf.acme.viz"]);
    let asked = 0;
    h.registry.extraRoute = (_method, url) => url.pathname.includes("leaf.z.viz") && ++asked === 1 ? json({ error: "Agent not found" }, 404) : undefined;
    const before = contents();
    await h.cli("whoami");
    expect(contents()).toEqual(before);
  });

  it("the note goes once the key's own name is confirmed", async () => {
    const key = String((await h.cliJson("keygen", "--name", "leaf")).body.public_key);
    writeNote("leaf.z.viz", key, ["leaf"]);
    await h.cli("whoami");
    expect(existsSync(note("leaf.z.viz"))).toBe(true);
    h.registry.addAgent("leaf.z.viz", key);
    expect((await h.cliJson("whoami")).code).toBe(0);
    expect(existsSync(note("leaf.z.viz"))).toBe(false);
  });

  it("a long note leads to few lookups", async () => {
    const key = (await h.cliJson("keygen")).body.public_key;
    writeNote("default", key, Array.from({ length: 200 }, (_, i) => `leaf${i}`));
    h.registry.requests.length = 0;
    await h.cli("whoami");
    expect(h.registry.requests.length).toBeLessThanOrEqual(8);
  });

  it("a key made with keygen --name still gets the name it was sent for", async () => {
    await h.cli("keygen", "--name", "leaf");
    issuerRegistry();
    await h.cli("redeem", newCode(), "--name", "leaf");
    expect(files()).toEqual(["leaf.z.viz.key"]);
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).toMatchObject({ finished: ["leaf.acme.viz"] });
    expect(files()).toEqual(["leaf.acme.viz.key"]);
    expect(existsSync(note("leaf.z.viz"))).toBe(false);
  });

  it("a refused claim leaves no name in the note", async () => {
    await h.cli("keygen");
    await h.cli("redeem", `zvi_${"b".repeat(43)}`, "--name", "leaf");
    expect(JSON.parse(readFileSync(note(), "utf8"))).toMatchObject({ names: [], fresh: true });
    expect((await h.cli("whoami")).out).toContain("not bound to a name; redeem an invite");
  });

  it("a note for another key or registry, or a damaged one, is ignored", async () => {
    await neighbour();
    const { body } = await h.cliJson("keygen");
    h.registry.addAgent("leaf.acme.viz", String(body.public_key));
    const good = { v: 1, public_key: body.public_key, api: "https://api.zipviz.ai", names: ["leaf"] };
    for (const text of ["", "{", "null", JSON.stringify({ ...good, public_key: "ee".repeat(32) }), JSON.stringify({ ...good, api: "https://other.example" }), JSON.stringify({ ...good, names: ["../x", 3] })]) {
      writeFileSync(note(), text, { mode: 0o600 });
      expect((await h.cliJson("whoami")).body).not.toHaveProperty("finished");
    }
    writeFileSync(note(), JSON.stringify(good), { mode: 0o600 });
    expect((await h.cliJson("whoami")).body).toMatchObject({ finished: ["leaf.acme.viz"] });
  });

});

describe("keygen --force and a registered name", () => {
  const refused = async (...args: string[]) => {
    const before = files().map((f) => readFileSync(path.join(h.home, ".zipviz", "keys", f), "utf8"));
    const { body } = await h.cliJson("keygen", ...args, "--force");
    expect(body).toMatchObject({ error: { code: "E_NAME_AT_RISK", message: expect.stringContaining("loses that name for good") } });
    expect(files().map((f) => readFileSync(path.join(h.home, ".zipviz", "keys", f), "utf8"))).toEqual(before);
    expect((await h.cliJson("keygen", ...args, "--force", "--lose-name")).body).toMatchObject({ ok: true });
  };

  it("warns and stops for a registered key", async () => {
    await neighbour();
    await refused("--name", "boss.acme.viz");
  });

  it("warns and stops when it can't tell", async () => {
    await neighbour();
    h.registry.extraRoute = () => { throw new TypeError("fetch failed"); };
    await refused("--name", "boss.acme.viz");
  });

  it("warns and stops for a key whose claim has no answer", async () => {
    issuerRegistry();
    await stuck();
    await refused();
  });

  it("still replaces a key that no name depends on", async () => {
    await h.cli("keygen");
    expect((await h.cliJson("keygen", "--force")).body).toMatchObject({ ok: true });
    await h.cli("keygen", "--name", "boss.acme.viz");
    h.registry.addAgent("boss.acme.viz", "ee".repeat(32));
    expect((await h.cliJson("keygen", "--name", "boss.acme.viz", "--force")).body).toMatchObject({ ok: true });
  });
});

describe("restore steps with a damaged key in the way", () => {
  const sh = (home: string, command: string) => execFileSync("bash", ["-c", command], { cwd: home, env: { PATH: process.env.PATH, HOME: home }, stdio: "pipe" });

  it.runIf(process.platform === "linux")("as printed, they bring the good key back and keep the damaged file", async () => {
    await h.cli("keygen", "--name", "leaf.acme.viz");
    const good = readFileSync(keyFile("leaf.acme.viz"), "utf8");
    const first = (await h.cliJson("backup")).body;
    sh(h.home, (first.backup_steps as string[])[0]!);
    writeFileSync(keyFile("leaf.acme.viz"), good.slice(0, 30));
    expect((await h.cli("doctor")).out).toContain("zipviz backup prints the steps");
    const steps = ((await h.cliJson("backup")).body.restore_steps as string[]).filter((s) => /^(mv|mkdir|\[)/.test(s));
    expect(steps[0]).toMatch(/^mv -n /);
    for (const step of steps) sh(h.home, step);
    expect(readFileSync(keyFile("leaf.acme.viz"), "utf8")).toBe(good);
    const aside = files().filter((f) => f.startsWith("leaf.acme.viz.key.damaged-"));
    expect(aside).toHaveLength(1);
    expect(readFileSync(path.join(h.home, ".zipviz", "keys", aside[0]!), "utf8")).toBe(good.slice(0, 30));
    expect((await h.cliJson("whoami")).body).toMatchObject({ identities: [{ key_id: "leaf.acme.viz" }] });
  });

  it("works as printed when the home folder starts with a hyphen", async () => {
    await h.cli("keygen", "--name", "leaf.acme.viz");
    const step = ((await h.cliJson("backup")).body.restore_steps as string[]).find((s) => s.startsWith("mv "))!;
    execFileSync("bash", ["-c", `mkdir -- "$HOME" && cp -R .zipviz -- "$HOME/" && ${step}`], { cwd: h.home, env: { PATH: process.env.PATH, HOME: "-odd" }, stdio: "pipe" });
    expect(readdirSync(path.join(h.home, "-odd/.zipviz/keys"))).toEqual([expect.stringMatching(/^leaf\.acme\.viz\.key\.damaged-/)]);
  });

});

describe("invite create without a clear answer", () => {
  it.each([["no answer", () => { throw new TypeError("fetch failed"); }], ["a 502", () => json({}, 502)], ["an odd 201", () => json({}, 201)]] as Array<[string, () => Response]>)(
    "%s says that the invite may exist", async (_, answer) => {
      await neighbour();
      h.registry.extraRoute = (method) => method === "POST" ? answer() : undefined;
      const { body } = await h.cliJson("invite", "create", "boss.acme.viz", "--execute", "--ttl", "600");
      expect(body).toMatchObject({ ok: false, error: { hints: [expect.stringContaining("may have made the invite")] } });
      expect(JSON.stringify(body)).toContain("600 seconds");
    });

  it("a refusal does not", async () => {
    await neighbour();
    const { body } = await h.cliJson("invite", "create", "boss.acme.viz", "--execute");
    expect(body).toMatchObject({ ok: false });
    expect(JSON.stringify(body)).not.toContain("may have made");
  });
});

describe("the built command", () => {
  const root = path.resolve(import.meta.dirname, "..");
  let dir: string;
  let server: Server;
  let arrived: () => void;
  beforeAll(async () => {
    dir = mkdtempSync(path.join(root, "node_modules", ".finish-signup-"));
    mkdirSync(path.join(dir, "home"));
    writeFileSync(path.join(dir, "package.json"), '{"type":"module"}');
    execFileSync(process.execPath, [path.join(root, "node_modules/typescript/bin/tsc"), "-p", "tsconfig.build.json", "--outDir", path.join(dir, "dist")], { cwd: root });
    server = createServer(() => arrived()); // never answers
    await new Promise<void>((resolve) => { server.listen(0, "127.0.0.1", resolve); });
  }, 60_000);
  afterAll(() => {
    server?.closeAllConnections();
    server?.close();
    if (dir) rmSync(dir, { recursive: true, force: true });
  });
  const command = (argv: string[], stdout: "pipe" | number = "pipe") => spawn(process.execPath, [path.join(dir, "dist/cli.js"), ...argv], {
    env: { PATH: process.env.PATH, HOME: path.join(dir, "home"), USERPROFILE: path.join(dir, "home") }, stdio: ["ignore", stdout, "pipe"],
  });

  it.runIf(process.platform !== "win32").each(["SIGINT", "SIGTERM"] as const)("%s while waiting says that the code may be used and how to go on", async (signal) => {
    rmSync(path.join(dir, "home/.zipviz"), { recursive: true, force: true });
    const { port } = server.address() as AddressInfo;
    await new Promise((resolve) => { command(["keygen"]).on("close", resolve); });
    const child = command(["redeem", `zvi_${"b".repeat(43)}`, "--name", "leaf", "--api", `http://127.0.0.1:${port}`]);
    arrived = () => child.kill(signal);
    let err = "";
    child.stderr!.on("data", (d: Buffer) => { err += d.toString("utf8"); });
    const ended = await new Promise((resolve) => { child.on("close", (_code, by) => resolve(by)); });
    expect(ended).toBe(signal);
    expect(err).toContain("may have used the invite code");
    expect(err).toContain("zipviz whoami --name <full name> --api <origin>");
    expect(err).not.toMatch(/zvi_|\\x0a/);
    expect(readdirSync(path.join(dir, "home/.zipviz/keys"))).toEqual(["default.key"]);
    expect(JSON.parse(readFileSync(path.join(dir, "home/.zipviz/default.claims.json"), "utf8"))).toMatchObject({ names: ["leaf"] });
  }, 30_000);

  it.runIf(existsSync("/dev/full"))("backup into a full disk names the cause, with no stack trace", async () => {
    const full = openSync("/dev/full", "w");
    const child = command(["backup"], full);
    closeSync(full);
    let err = "";
    child.stderr!.on("data", (d: Buffer) => { err += d.toString("utf8"); });
    const code = await new Promise((resolve) => { child.on("close", resolve); });
    expect({ code, err }).toEqual({ code: 1, err: "zipviz: cannot write the output: the disk is full (ENOSPC)\n" });
  }, 30_000);
});
