import { createServer, type RequestListener, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, beforeEach, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
const servers: Server[] = [];
beforeEach(() => { h = makeHarness(); });
afterEach(async () => {
  h.cleanup();
  await Promise.all(servers.splice(0).map((s) => new Promise((done) => { s.closeAllConnections(); s.close(done); })));
});

async function listen(answer: RequestListener): Promise<string> {
  const server = createServer(answer);
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

it.each([
  ["verify", "leaf.acme.viz"],
  ["whoami", "--name", "leaf.acme.viz"],
  ["redeem", `zvi_${"A".repeat(43)}`, "--name", "leaf"],
])("%s is answered only by the address it was sent to", async (...command) => {
  await h.cli("keygen");
  let elsewhere = 0;
  const other = await listen((_req, res) => { elsewhere++; res.writeHead(404, { "content-type": "application/json" }).end('{"error":"Agent not found"}'); });
  const api = await listen((req, res) => { res.writeHead(307, { location: `${other}${req.url}` }).end(); });
  h.registry.fetch = (input, init) => fetch(input as string, init);
  const { code, body } = await h.cliJson(...command, "--api", api);
  expect(elsewhere).toBe(0);
  expect(code).toBe(1);
  expect(body).toMatchObject({ error: { code: "E_NETWORK" } });
});
