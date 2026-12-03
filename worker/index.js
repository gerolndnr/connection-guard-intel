// intel.connectionguard.net: serves the latest build from the `lists` branch, cached at the edge.
// manifest.json and its signature are cached for one minute. Each list is cached under the sha256 the current manifest
// names for it, and only bytes that match that sha256 are served, so a manifest and its lists always belong together:
// right after a build, a list whose new bytes have not reached GitHub's CDN yet is answered with 503 (retry shortly)
// instead of the previous version.
// The plugin verifies manifest.json.sig and every list's sha256 itself; this Worker only delivers bytes.
const ORIGIN = "https://raw.githubusercontent.com/gerolndnr/connection-guard-intel/lists/";
const TEXT = "text/plain; charset=utf-8";
const LISTS = new Map([
  ["vpn.txt", ["lists", "VPN"]], ["tor.txt", ["lists", "TOR"]],
  ["relay.txt", ["lists", "RELAY"]], ["hosting.txt", ["lists", "HOSTING"]],
  ["proxy.txt", ["additional_lists", "PROXY"]],
  ["booster.txt", ["additional_lists", "BOOSTER"]], ["mobile.txt", ["additional_lists", "MOBILE"]],
  ["p2p.txt", ["additional_lists", "P2P"]],
]); // SHARED remains evaluation-only. tests/test_intel.py checks that every published category has a route here.
const META = new Map([["manifest.json", "application/json"], ["manifest.json.sig", TEXT]]);
const HEADERS = { "x-robots-tag": "noindex", "access-control-allow-origin": "*" };

// Connection Guard's release list for update notices and /cg update, from the branch `release-index` of the plugin
// repository (signed there by the workflow release-index.yml). The two halves are served only as a pair that verifies
// against a pinned release key, so a list and its signature always belong together: right after a new list is published,
// a pair whose halves have not both reached GitHub's CDN is answered with 503 (retry shortly). The plugin verifies the
// signature itself; this check only keeps the pair consistent.
const RELEASES = "https://raw.githubusercontent.com/gerolndnr/connection-guard/release-index/";
const RELEASE_FILES = new Map([["releases.json", "application/json"], ["releases.json.sig", TEXT]]);
// The public keys in core/src/main/resources/connectionguard-release-keys.pem (current, next); rotate both places together.
const RELEASE_KEYS = [
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE7a5cHYEg7+yFeT/XgtzPRCEYnUQ99xv5SOqvVrpBYs/QS2UCwmQ71XmWpqzugo/YQwnXIY4NoLtBdXVtqmdvzg==",
  "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtY7U3oto5QXHXGnjfAaTRZ76r7hlW3nQAYlqYBEceBU2QXyicegEbLYRp0zPuYx156/3jc8MtunrykLctauxZA==",
];
const RELEASE_MAX_BYTES = 262144; // ReleaseIndex.MAX_BYTES in the plugin

async function cached(key, load, ctx) {
  const request = new Request(key);
  let response = await caches.default.match(request);
  if (!response) {
    response = await load();
    if (response.ok) ctx.waitUntil(caches.default.put(request, response.clone()));
  }
  return response;
}

async function meta(name, ctx) {
  return cached(ORIGIN + name, async () => {
    const upstream = await fetch(ORIGIN + name);
    if (!upstream.ok) return new Response("lists temporarily unavailable\n", { status: 502 });
    return new Response(await upstream.arrayBuffer(), { headers: { ...HEADERS, "content-type": META.get(name), "cache-control": "public, max-age=60" } });
  }, ctx);
}

const hex = (buffer) => [...new Uint8Array(buffer)].map((b) => b.toString(16).padStart(2, "0")).join("");

async function list(name, ctx) {
  const manifest = await meta("manifest.json", ctx);
  if (!manifest.ok) return manifest;
  // Optional routes use `additional_lists` without changing the four-list contract of older clients.
  const parsed = await manifest.clone().json();
  const [group, category] = LISTS.get(name);
  const sha = parsed[group]?.[category]?.sha256;
  if (!/^[0-9a-f]{64}$/.test(sha ?? "")) return new Response("lists temporarily unavailable\n", { status: 502 });
  // Keyed by content hash, so a cached copy never outlives its manifest; the query also skips stale CDN copies.
  return cached(`${ORIGIN}${name}?sha256=${sha}`, async () => {
    const upstream = await fetch(`${ORIGIN}${name}?sha256=${sha}`);
    if (!upstream.ok) return new Response("lists temporarily unavailable\n", { status: 502 });
    const body = await upstream.arrayBuffer();
    if (hex(await crypto.subtle.digest("SHA-256", body)) !== sha) {
      return new Response("lists are being updated, retry in a minute\n", { status: 503, headers: { "retry-after": "60" } });
    }
    return new Response(body, { headers: { ...HEADERS, "content-type": TEXT, "cache-control": "public, max-age=86400", etag: `"${sha}"` } });
  }, ctx);
}

const bytes = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));

// DER SEQUENCE { INTEGER r, INTEGER s } (what Java and openssl write) -> r || s (what WebCrypto verifies).
function rawSignature(der) {
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) return null;
  const raw = new Uint8Array(64);
  let at = 2;
  for (let part = 0; part < 2; part++) {
    if (der[at] !== 0x02) return null;
    const length = der[at + 1];
    let value = der.subarray(at + 2, at + 2 + length);
    if (value.length !== length) return null;
    while (value.length > 32 && value[0] === 0) value = value.subarray(1);
    if (value.length > 32) return null;
    raw.set(value, part * 32 + 32 - value.length);
    at += 2 + length;
  }
  return at === der.length ? raw : null;
}

async function releaseSigned(body, signature, keys) {
  let raw;
  try { raw = rawSignature(bytes(signature)); } catch { return false; }
  if (raw === null) return false;
  for (const spki of keys) {
    const key = await crypto.subtle.importKey("spki", bytes(spki), { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    if (await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, raw, body)) return true;
  }
  return false;
}

async function releases(name, env, ctx) {
  const key = new Request(RELEASES + "verified-pair");
  let pair = await caches.default.match(key);
  if (!pair) {
    // A new query each minute skips copies GitHub's CDN still holds from before the last publication.
    const fresh = `?minute=${Math.floor(Date.now() / 60000)}`;
    const [list, sig] = await Promise.all([...RELEASE_FILES.keys()].map((file) => fetch(RELEASES + file + fresh)));
    if (!list.ok || !sig.ok) return new Response("release list temporarily unavailable\n", { status: 502 });
    const body = new Uint8Array(await list.arrayBuffer());
    const signature = (await sig.text()).trim();
    const keys = env?.RELEASE_KEYS ? String(env.RELEASE_KEYS).split(",") : RELEASE_KEYS; // tests only; production pins
    if (body.length > RELEASE_MAX_BYTES || !(await releaseSigned(body, signature, keys))) {
      return new Response("the release list is being updated, retry in a minute\n", { status: 503, headers: { "retry-after": "60" } });
    }
    let text;
    try { text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(body); }
    catch { return new Response("release list temporarily unavailable\n", { status: 502 }); }
    pair = Response.json({ list: text, signature }, { headers: { "cache-control": "public, max-age=60" } });
    ctx.waitUntil(caches.default.put(key, pair.clone()));
  }
  const { list, signature } = await pair.json();
  return new Response(name === "releases.json" ? list : signature + "\n",
    { headers: { ...HEADERS, "content-type": RELEASE_FILES.get(name), "cache-control": "public, max-age=60" } });
}

export default {
  async fetch(request, env, ctx) {
    if (request.method !== "GET" && request.method !== "HEAD") return new Response("method not allowed\n", { status: 405 });
    const name = new URL(request.url).pathname.slice(1);
    if (name === "") {
      return new Response(`Connection Guard Intel Local lists: ${[...LISTS.keys(), ...META.keys()].join(", ")}\n` +
        "Source and terms: https://github.com/gerolndnr/connection-guard-intel\n" +
        `Connection Guard release list for update notices: ${[...RELEASE_FILES.keys()].join(", ")}\n`, { headers: { "content-type": TEXT } });
    }
    let response;
    if (META.has(name)) response = await meta(name, ctx);
    else if (LISTS.has(name)) response = await list(name, ctx);
    else if (RELEASE_FILES.has(name)) response = await releases(name, env, ctx);
    else return new Response("not found\n", { status: 404 });
    return request.method === "HEAD" ? new Response(null, { status: response.status, headers: response.headers }) : response;
  },
};
