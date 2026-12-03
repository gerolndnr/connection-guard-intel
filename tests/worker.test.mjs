import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import test from "node:test";
import worker from "../worker/index.js";

const host = "https://intel.connectionguard.net/";
const hash = (body) => createHash("sha256").update(body).digest("hex");

function fixture(t, files, manifest, signature = "test signature") {
  const originalFetch = globalThis.fetch;
  const originalCaches = globalThis.caches;
  const cached = new Map(), upstream = [], pending = [];
  globalThis.caches = { default: {
    async match(request) { return cached.get(request.url)?.clone(); },
    async put(request, response) { cached.set(request.url, response); },
  } };
  globalThis.fetch = async (url) => {
    upstream.push(url);
    const name = new URL(url).pathname.split("/").pop();
    if (name === "manifest.json") return Response.json(manifest);
    if (name === "manifest.json.sig") return new Response(signature);
    return Object.hasOwn(files, name) ? new Response(files[name]) : new Response(null, { status: 404 });
  };
  t.after(async () => {
    await Promise.all(pending);
    globalThis.fetch = originalFetch;
    if (originalCaches === undefined) delete globalThis.caches;
    else globalThis.caches = originalCaches;
  });
  return {
    upstream,
    request: (path, method = "GET") => worker.fetch(new Request(host + path, { method }), {},
      { waitUntil(promise) { pending.push(promise); } }),
  };
}

test("the public routes deliver exactly the primary lists and published optional lists", async (t) => {
  const files = {
    "vpn.txt": "192.0.2.1\n", "tor.txt": "192.0.2.2\n",
    "relay.txt": "198.51.100.0/24\n", "hosting.txt": "203.0.113.0/24\n",
    "proxy.txt": "192.0.2.3\n", "booster.txt": "192.0.2.4\n", "mobile.txt": "2001:db8::/32\n",
    "p2p.txt": "192.0.2.6\n", "shared.txt": "192.0.2.5\n",
  };
  const entry = (name) => ({ file: name, sha256: hash(files[name]) });
  const { request, upstream } = fixture(t, files, {
    lists: { VPN: entry("vpn.txt"), TOR: entry("tor.txt"), RELAY: entry("relay.txt"), HOSTING: entry("hosting.txt") },
    additional_lists: { PROXY: entry("proxy.txt"), BOOSTER: entry("booster.txt"), MOBILE: entry("mobile.txt"),
      P2P: entry("p2p.txt"), SHARED: entry("shared.txt") },
  });
  const index = await (await request("")).text();
  for (const [name, body] of Object.entries(files).filter(([name]) => name !== "shared.txt")) {
    assert.ok(index.includes(name));
    const response = await request(name);
    assert.equal(response.status, 200);
    assert.equal(response.headers.get("etag"), `"${hash(body)}"`);
    assert.equal(await response.text(), body);
    assert.ok(upstream.some((url) => url.endsWith(`${name}?sha256=${hash(body)}`)));
  }
  assert.ok(!index.includes("shared.txt"));
  assert.equal((await request("shared.txt")).status, 404);
  assert.ok(!upstream.some((url) => url.includes("shared.txt")));
  const head = await request("mobile.txt", "HEAD");
  assert.equal(head.status, 200);
  assert.equal(head.headers.get("etag"), `"${hash(files["mobile.txt"])}"`);
  assert.equal(await head.text(), "");
  assert.equal(await (await request("manifest.json.sig")).text(), "test signature");
});

test("missing optional metadata does not affect the core, and wrong label bytes are not served", async (t) => {
  const files = { "vpn.txt": "192.0.2.1\n", "booster.txt": "outdated\n", "mobile.txt": "unlisted\n" };
  const { request, upstream } = fixture(t, files, {
    lists: { VPN: { sha256: hash(files["vpn.txt"]) } },
    additional_lists: { BOOSTER: { sha256: hash("192.0.2.4\n") } },
  });
  assert.equal((await request("vpn.txt")).status, 200);
  const mismatched = await request("booster.txt");
  assert.equal(mismatched.status, 503);
  assert.equal(mismatched.headers.get("retry-after"), "60");
  assert.equal((await request("mobile.txt")).status, 502);
  assert.ok(!upstream.some((url) => url.includes("mobile.txt")));
});

// The release list of the plugin repository: served only as a pair that verifies against a pinned key.
async function releaseKey() {
  const { generateKeyPairSync, sign } = await import("node:crypto");
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const spki = publicKey.export({ type: "spki", format: "der" }).toString("base64");
  // DER signature, base64 with a newline: what ci/release_index.py publishes.
  return { spki, sign: (body) => sign("sha256", Buffer.from(body), privateKey).toString("base64") + "\n" };
}

test("the release list and its signature are served as a verified pair from the plugin repository", async (t) => {
  const key = await releaseKey();
  const list = '{"schema":1,"issued":"2026-12-10T12:00:00Z","releases":[{"notes":{"de":["Schlüssel"]}}]}\n';
  const signature = key.sign(list); // ECDSA signatures differ each time: keep the published one
  const { upstream } = fixture(t, { "releases.json": list, "releases.json.sig": signature }, {});
  const pending = [];
  const ctx = { waitUntil(promise) { pending.push(promise); } };
  const request = (path, method = "GET") => worker.fetch(new Request(host + path, { method }), { RELEASE_KEYS: key.spki }, ctx);
  const served = await request("releases.json");
  assert.equal(served.status, 200);
  assert.equal(served.headers.get("content-type"), "application/json");
  assert.equal(await served.text(), list);
  assert.equal(await (await request("releases.json.sig")).text(), signature);
  assert.ok(upstream.every((url) => !url.includes("releases") || url.startsWith("https://raw.githubusercontent.com/gerolndnr/connection-guard/release-index/")));
  await Promise.all(pending);
  const before = upstream.length;
  assert.equal((await request("releases.json", "HEAD")).status, 200);
  assert.equal(upstream.length, before, "the verified pair is cached");
  assert.ok((await (await request("")).text()).includes("releases.json.sig"));
});

test("a list whose signature does not match, or no pinned key, is not served", async (t) => {
  const key = await releaseKey(), stranger = await releaseKey();
  const list = '{"schema":1,"releases":[]}\n';
  fixture(t, { "releases.json": list.replace("[]", '["changed"]'), "releases.json.sig": key.sign(list) }, {});
  const ctx = { waitUntil() {} };
  const stale = await worker.fetch(new Request(host + "releases.json"), { RELEASE_KEYS: key.spki }, ctx);
  assert.equal(stale.status, 503);
  assert.equal(stale.headers.get("retry-after"), "60");
  const signedByStranger = await worker.fetch(new Request(host + "releases.json.sig"), { RELEASE_KEYS: stranger.spki }, ctx);
  assert.equal(signedByStranger.status, 503);
  assert.equal((await worker.fetch(new Request(host + "releases.json"), {}, ctx)).status, 503, "the pinned production keys never signed this");
});
