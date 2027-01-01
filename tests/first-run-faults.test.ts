import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { createServer, type Server, type Socket } from "node:net";
import path from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

const full = vi.hoisted(() => ({ on: false }));
vi.mock("node:fs/promises", async (original) => {
  const real = await original<typeof import("node:fs/promises")>();
  const fail = (syscall: string) => { throw Object.assign(new Error(`ENOSPC: no space left on device, ${syscall}`), { code: "ENOSPC", syscall }); };
  return {
    ...real,
    link: async (...a: Parameters<typeof real.link>) => full.on ? fail("link") : real.link(...a),
    mkdir: async (...a: Parameters<typeof real.mkdir>) => full.on ? fail("mkdir") : real.mkdir(...a),
  };
});

const CODE = `zvi_${"b".repeat(43)}`;
const NOT_SENT = "this run did not send the invite code, so it has not used it up";
let h: Harness;
let server: Server | undefined;
afterEach(async () => {
  full.on = false;
  h.cleanup();
  if (server?.listening) await new Promise((done) => server!.close(done));
  server = undefined;
});
const setup = () => { h = makeHarness(); };
/** Notes with a name that is still open. */
const notes = () => readdirSync(path.join(h.home, ".zipviz")).filter((f) => f.endsWith(".claims.json")
  && (JSON.parse(readFileSync(path.join(h.home, ".zipviz", f), "utf8")) as { names: string[] }).names.length > 0);
const keyFiles = () => readdirSync(path.join(h.home, ".zipviz", "keys")).filter((f) => f.endsWith(".key")).sort();

describe.each(["redeem"])("%s when the registry gives no answer", (command) => {
  /** A port with this behavior behind it, reached with the real fetch. */
  async function listen(on: (socket: Socket) => void): Promise<number> {
    server = createServer(on);
    await new Promise<void>((done) => server!.listen(0, "127.0.0.1", done));
    return (server!.address() as { port: number }).port;
  }
  const useRealFetch = () => { h.registry.fetch = (input, init) => fetch(input as string, init); };
  const fails = (cause: unknown) => { h.registry.fetch = async () => { throw new TypeError("fetch failed", { cause }); }; };
  const error = (code: string, syscall?: string) => Object.assign(new Error(code), { code, ...(syscall ? { syscall } : {}) });

  async function claim(...more: string[]) {
    const { code, body } = await h.cliJson(command, CODE, "--name", "leaf", ...more);
    expect(code).toBe(1);
    expect(body).toMatchObject({ error: { code: "E_NETWORK" } });
    return JSON.stringify(body);
  }
  const notSent = (text: string) => {
    expect(text).not.toContain("may have used");
    expect(text).not.toContain("full name");
    expect(text.split(NOT_SENT)).toHaveLength(2);
    expect(notes()).toEqual([]);
    expect(keyFiles()).toEqual(["default.key"]);
  };
  const mayBeUsed = (text: string) => {
    expect(text).not.toContain(NOT_SENT);
    expect(text).toContain("the registry may have used the invite code all the same");
    expect(notes()).toEqual(["default.claims.json"]);
  };

  it.each(["127.0.0.1", "localhost"])("nothing listens at %s: the code was not sent, and the same command works later", async (host) => {
    setup();
    await h.cli("keygen");
    const port = await listen(() => undefined);
    await new Promise((done) => server!.close(done));
    const answers = h.registry.fetch;
    useRealFetch();
    notSent(await claim("--api", `http://${host}:${port}`));
    h.registry.fetch = answers;
    expect((await h.cli(command, h.registry.mintCode("a.smc.viz"), "--name", "leaf", "--api", `http://${host}:${port}`)).code).toBe(0);
  });

  it.each([
    ["the name can't be looked up", error("ENOTFOUND", "getaddrinfo")],
    ["the lookup gets no answer", error("EAI_AGAIN", "getaddrinfo")],
    ["there is no network", error("ENETUNREACH", "connect")],
    ["no address takes the connection", Object.assign(new AggregateError([error("ECONNREFUSED", "connect"), error("ENETUNREACH", "connect")]), { code: "ECONNREFUSED" })],
  ])("%s: the code was not sent", async (_what, cause) => {
    setup();
    await h.cli("keygen");
    fails(cause);
    notSent(await claim());
    expect((await h.cli("whoami")).out).toContain("not bound to a name");
  });

  it("a key made for the name: the lookup before it fails, so the code was not sent", async () => {
    setup();
    await h.cli("keygen", "--name", "leaf");
    for (const cause of [error("ENOTFOUND", "getaddrinfo"), error("ECONNRESET", "read"), undefined]) {
      fails(cause);
      const text = await claim();
      expect(text).not.toContain("may have used");
      expect(text.split(NOT_SENT)).toHaveLength(2);
    }
    expect(keyFiles()).toEqual(["leaf.z.viz.key"]);
  });

  it.each([[[]], [["--name", "leaf"]]])("an earlier claim that can't be saved stops before the new code is sent: keygen %j", async (args) => {
    setup();
    const publicKey = String((await h.cliJson("keygen", ...args)).body.public_key);
    const answers = h.registry.fetch;
    // The key for boss.acme.viz tells where to look for leaf.acme.viz.
    await h.cli("keygen", "--name", "boss.acme.viz");
    const id = args.length > 0 ? "leaf.z.viz" : "default";
    writeFileSync(path.join(h.home, ".zipviz", `${id}.claims.json`),
      JSON.stringify({ v: 1, public_key: publicKey, api: "https://api.zipviz.ai", names: ["leaf"] }), { mode: 0o600 });
    h.registry.addAgent("leaf.acme.viz", publicKey);
    h.registry.fetch = async (input, init) => {
      if (String(input).includes("leaf.acme.viz")) full.on = true;
      return answers(input, init);
    };
    const { code, body } = await h.cliJson(command, CODE, "--name", "leaf");
    expect(code).toBe(1);
    expect(body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    expect(h.registry.requests.filter((r) => r.method === "POST")).toEqual([]);
    expect(JSON.stringify(body).split(NOT_SENT)).toHaveLength(2);
  });

  it("a claim that was open before stays open", async () => {
    setup();
    await h.cli("keygen");
    fails(undefined);
    mayBeUsed(await claim());
    fails(error("ENOTFOUND", "getaddrinfo"));
    const text = await claim();
    expect(text).toContain(NOT_SENT);
    expect(text).toContain("zipviz whoami --name <full name>");
    expect(notes()).toEqual(["default.claims.json"]);
  });

  it.each([
    ["closes after it got the request", (s: Socket) => { s.once("data", () => s.destroy()); }],
    ["resets the connection after it got the request", (s: Socket) => { s.once("data", () => s.resetAndDestroy()); }],
    ["closes as soon as it is connected", (s: Socket) => { s.destroy(); }],
    ["sends half an answer", (s: Socket) => { s.once("data", () => s.end("HTTP/1.1 201 Created\r\ncontent-length: 500\r\n\r\n{")); }],
  ])("a registry that %s may have used the code", async (_what, on) => {
    setup();
    await h.cli("keygen");
    const port = await listen(on);
    useRealFetch();
    mayBeUsed(await claim("--api", `http://127.0.0.1:${port}`));
  });

  it.each(["destroy", "resetAndDestroy"] as const)("a registry that answers a lookup, takes the code on the same connection and is gone (%s)", async (end) => {
    setup();
    await h.cli("keygen", "--name", "leaf");
    const seen: string[] = [];
    const port = await listen((socket) => socket.on("error", () => undefined).on("data", (data) => {
      const line = data.toString().split("\r\n")[0]!;
      seen.push(line.split(" ")[0]!);
      if (line.startsWith("GET")) {
        const body = JSON.stringify({ error: "Agent not found" });
        socket.write(`HTTP/1.1 404 Not Found\r\ncontent-type: application/json\r\ncontent-length: ${body.length}\r\n\r\n${body}`);
      } else {
        // If the request were sent again, nobody would be there, which must not read as "never sent".
        server!.close();
        socket[end]();
      }
    }));
    useRealFetch();
    const text = await claim("--api", `http://127.0.0.1:${port}`);
    expect(seen).toEqual(["GET", "POST"]);
    expect(text).not.toContain(NOT_SENT);
    expect(text).toContain("the registry may have used the invite code all the same");
    expect(notes()).toEqual(["leaf.z.viz.claims.json"]);
  });

  it.each([
    ["no cause", undefined],
    ["a network error while it writes", error("ENETUNREACH", "write")],
    ["a refused connection without where it came from", error("ECONNREFUSED")],
    ["a certificate error", error("CERT_HAS_EXPIRED")],
    ["several errors, one of them after the connection", new AggregateError([error("ECONNREFUSED", "connect"), error("ECONNRESET", "read")])],
    ["an empty list of errors", new AggregateError([])],
  ])("%s: the code may have been used", async (_what, cause) => {
    setup();
    await h.cli("keygen");
    fails(cause);
    mayBeUsed(await claim());
  });
});

describe("invite create at the limit of open invites", () => {
  it("says what the limit is about and what to do", async () => {
    setup();
    const publicKey = String((await h.cliJson("keygen", "--name", "boss.acme.viz")).body.public_key);
    h.registry.addAgent("boss.acme.viz", publicKey);
    h.registry.extraRoute = (method) => method === "POST"
      ? Response.json({ error: "too many outstanding invites", code: "E_INVITE_LIMIT" }, { status: 429 }) : undefined;
    const r = await h.cliJson("invite", "create", "boss.acme.viz", "--execute");
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ error: { code: "E_INVITE_LIMIT", http_status: 429,
      message: "you have too many open invites; revoke one you don't need, or wait until one is used or expires" } });
  });
});

describe.each(["redeem"])("%s on a disk that fills up while the code is redeemed", (command) => {
  it.each([[], ["--api", "http://127.0.0.1:9999"], ["--api", "https://[::1]:8443"]])("gives the command that finishes it: %s %s", async (...api) => {
    setup();
    await h.cli("keygen");
    const answers = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const res = await answers(input, init);
      if (String(input).endsWith("/redeem")) full.on = true;
      return res;
    };
    const { code, body } = await h.cliJson(command, h.registry.mintCode("a.smc.viz"), "--name", "leaf", ...api);
    expect(code).toBe(1);
    expect(body).toMatchObject({ error: { code: "E_KEY_NOT_RENAMED" } });
    const hints = (body.error as { hints?: string[] }).hints ?? [];
    const next = hints[0]?.slice(hints[0].indexOf("zipviz whoami")) ?? "";
    expect(hints).toEqual([expect.stringMatching(/the disk is full \(ENOSPC\)/)]);
    // As a shell reads it. The brackets of an IPv6 address are a pattern unless they are quoted.
    const shell = spawnSync("sh", ["-c", `zipviz() { printf '%s\\0' "$@"; }\n${next}`], { encoding: "utf8", cwd: h.home });
    const argv = shell.stdout.split("\0").slice(0, -1);
    expect(argv).toEqual(["whoami", "--name", "leaf-1000.z.viz", ...api]);
    expect(next).toBe(`zipviz whoami --name leaf-1000.z.viz${api.length ? ` --api ${api[1]!.includes("[") ? `'${api[1]}'` : api[1]}` : ""}`);
    full.on = false;
    expect((await h.cliJson(...argv)).body).toMatchObject({ ok: true, finished: ["leaf-1000.z.viz"] });
    expect(keyFiles()).toEqual(["leaf-1000.z.viz.key"]);
    expect(statSync(path.join(h.home, ".zipviz", "keys", keyFiles()[0]!)).mode & 0o777).toBe(0o600);
  });
});
