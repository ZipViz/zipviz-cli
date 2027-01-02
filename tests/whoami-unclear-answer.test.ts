import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { inviteDomain as inv } from "../src/viz.js";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
beforeEach(() => { h = makeHarness(); });
afterEach(() => h.cleanup());

const TRY_LATER = "too many attempts; try again later";
const tooMany = () => Response.json({ error: "Too many requests", code: "E_RATE_LIMITED" }, { status: 429 });
/** The registry's public limit: so many reads a minute from one address, then its refusal. Returns how many were asked. */
function limit(max: number): () => number {
  let n = 0;
  h.registry.extraRoute = () => ++n > max ? tooMany() : undefined;
  return () => n;
}
/** A key that the registry lists under its own name. */
async function agent(name: string): Promise<string> {
  const publicKey = String((await h.cliJson("keygen", "--name", name)).body.public_key);
  h.registry.addAgent(inv(name), publicKey);
  return publicKey;
}
const unknown = (name: string, publicKey: string, code: string, message: string) => ({
  key_id: inv(name), domain: inv(name), public_key: publicKey, registered: null, key_matches: null, error: { code, message },
});
/** Every key file and claims note, with its contents. */
function onDisk() {
  const root = path.join(h.home, ".zipviz");
  return [root, path.join(root, "keys")].flatMap((dir) => readdirSync(dir, { withFileTypes: true }).filter((f) => f.isFile())
    .map((f) => [f.name, readFileSync(path.join(dir, f.name), "utf8")])).sort();
}

it("31 agents: whoami lists the 30 it could check, and the last as unknown", async () => {
  for (let i = 1; i <= 31; i++) await agent(`agent${i}`);
  limit(30);
  const { code, body } = await h.cliJson("whoami");
  expect(body.identities).toHaveLength(31);
  expect((body.identities as Array<{ key_matches: unknown }>).filter((i) => i.key_matches === true)).toHaveLength(30);
  expect(body.skipped).toEqual([expect.objectContaining({ code: "E_RATE_LIMITED", message: TRY_LATER })]);
  expect(code).toBe(3);
}, 20_000);

it.each([
  ["HTTP 503", () => new Response("busy", { status: 503 }), "E_REGISTRY", "registry card lookup returned HTTP 503"],
  ["no reply", () => { throw new TypeError("fetch failed"); }, "E_NETWORK", "could not reach https://api.zipviz.ai"],
])("%s for one agent: the others are still listed", async (_what, answer, code, message) => {
  await agent("ash");
  const pub = await agent("birch");
  await agent("cedar");
  h.registry.extraRoute = (_method, url) => url.pathname.includes(inv("birch")) ? answer() : undefined;
  const r = await h.cliJson("whoami");
  expect(r.body).toMatchObject({
    ok: true,
    identities: [{ key_id: inv("ash"), key_matches: true }, unknown("birch", pub, code, message), { key_id: inv("cedar"), key_matches: true }],
    skipped: [{ key_id: inv("birch"), code, message }],
  });
  expect(r.code).toBe(3);
  const text = await h.cli("whoami");
  expect(text.code).toBe(3);
  expect(text.out).toContain(`${inv("birch")}  ${pub}  (unknown: ${message})`);
});

it.each([["the registry's refusal", tooMany], ["a refusal without its code", () => new Response("slow down", { status: 429 })]])(
  "after %s, whoami asks nothing more and marks the rest unknown", async (_what, answer) => {
    await agent("ash");
    const birch = await agent("birch");
    const cedar = await agent("cedar");
    let asked = 0;
    h.registry.extraRoute = () => ++asked === 2 ? answer() : undefined;
    const r = await h.cliJson("whoami");
    expect(r.body.identities).toEqual([
      expect.objectContaining({ key_id: inv("ash"), key_matches: true }),
      unknown("birch", birch, "E_RATE_LIMITED", TRY_LATER), unknown("cedar", cedar, "E_RATE_LIMITED", TRY_LATER),
    ]);
    expect(r.code).toBe(3);
    expect(asked).toBe(2);
  });

it("verify says to try again later", async () => {
  await agent("ash");
  limit(0);
  const r = await h.cliJson("verify", inv("ash"));
  expect(r.body).toMatchObject({ ok: false, error: { code: "E_RATE_LIMITED", message: TRY_LATER, http_status: 429 } });
  expect(r.code).toBe(1);
});

it.each([
  ["too many requests", tooMany, "E_RATE_LIMITED"], ["HTTP 503", () => new Response("busy", { status: 503 }), "E_REGISTRY"],
  ["no reply", () => { throw new TypeError("fetch failed"); }, "E_NETWORK"],
])("%s: nothing is renamed, moved or cleared, whichever read it hits", async (_what, answer, code) => {
  // ash waits for an answer about ash.acme.viz, which the registry lists by now; birch has its own name and an old note.
  await h.cli("keygen", "--name", "boss.acme.viz");
  const ash = String((await h.cliJson("keygen", "--name", "ash")).body.public_key);
  const birch = await agent("birch");
  h.registry.addAgent("ash.acme.viz", ash);
  const note = (name: string, publicKey: string) => writeFileSync(path.join(h.home, ".zipviz", `${inv(name)}.claims.json`),
    JSON.stringify({ v: 1, public_key: publicKey, api: "https://api.zipviz.ai", names: [name] }), { mode: 0o600 });
  note("ash", ash);
  note("birch", birch);
  const before = onDisk();
  const ashFiles = () => onDisk().filter(([name]) => name!.startsWith("ash"));
  const ashBefore = ashFiles();

  // No read is answered.
  h.registry.extraRoute = answer;
  const none = await h.cliJson("whoami");
  expect(none.code).toBe(3);
  expect(none.body.identities).toHaveLength(3);
  expect(onDisk()).toEqual(before);

  // Each read about ash in turn is the last one answered, until all are and the claim is finished.
  let finished = false;
  let stopped = 0;
  for (let answered = 1; !finished; answered++) {
    let n = 0;
    h.registry.extraRoute = (_method, url) => url.pathname.includes("/ash.") && ++n > answered ? answer() : undefined;
    const { code: exit, body } = await h.cliJson("whoami");
    finished = body.finished !== undefined;
    if (finished) break;
    stopped++;
    expect(body.identities).toContainEqual(unknown("ash", ash, code, expect.any(String) as unknown as string));
    expect(body.identities).toHaveLength(3);
    expect(exit).toBe(3);
    expect(ashFiles()).toEqual(ashBefore);
  }
  expect(stopped).toBeGreaterThanOrEqual(3);
  expect(ashFiles().map(([name]) => name)).toEqual(["ash.acme.viz.key"]);
});

const silence = () => { throw new DOMException("The operation was aborted due to timeout", "TimeoutError"); };
it.each([
  ["no answer in time", silence],
  ["no connection in time", () => { throw new TypeError("fetch failed", { cause: Object.assign(new Error("Connect Timeout Error"), { code: "UND_ERR_CONNECT_TIMEOUT" }) }); }],
])("%s for two agents in a row: whoami does not wait for each of the rest", async (_what, answer) => {
  const names = ["ash", "birch", "cedar", "elm", "fir"];
  const keys: string[] = [];
  for (const name of names) keys.push(await agent(name));
  let asked = 0;
  h.registry.extraRoute = () => { asked++; return answer(); };
  const r = await h.cliJson("whoami");
  expect(asked).toBe(2);
  expect(r.body.identities).toEqual(names.map((name, i) => unknown(name, keys[i]!, "E_NETWORK", "could not reach https://api.zipviz.ai")));
  expect(r.code).toBe(3);
});

it("silence about single agents does not stop the others", async () => {
  for (const name of ["ash", "birch", "cedar", "elm"]) await agent(name);
  h.registry.extraRoute = (_method, url) => /ash|cedar/.test(url.pathname) ? silence() : undefined;
  const { body } = await h.cliJson("whoami");
  expect((body.identities as Array<{ key_matches: unknown }>).map((i) => i.key_matches)).toEqual([null, true, null, true]);
});
