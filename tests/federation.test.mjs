// Federation end to end: two real Murmo servers (target/debug/murmo-server) that exchange envelopes, and the real
// client engine on each. Alice is on server A, Bob on server B; each client talks only to its own server. Covers
// lookup with `@server`, the request and acceptance, text both ways with receipts, files live and queued, that a
// server outside the federation policy is refused, that envelopes for a server that is down wait and go when it is
// back, a peer that changes its key, a slow peer, an open server and private addresses, and that nothing stays on
// either server once delivered.
//
//   cargo build && npm test

import "fake-indexeddb/auto";
import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, existsSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Api, ApiError } from "../client/js/api.js";
import * as id from "../client/js/identity.js";
import { Messenger, Store, setupDevice } from "../client/js/core.js";
import * as rc from "../client/vendor/rootcard/src/index.js";
import { frame, hkdf } from "../client/vendor/rootcard/src/crypto.js";
import * as p from "../client/js/protocol.js";

const PORT = 21000 + Math.floor(Math.random() * 1000);
const A = `http://127.0.0.1:${PORT}`;
const B = `http://127.0.0.1:${PORT + 1000}`;
const C = `http://127.0.0.1:${PORT + 2000}`; // a server that A does not federate with
const D = `http://127.0.0.1:${PORT + 3000}`; // a server with federation turned off (like one from before federation)
// Stand-ins on B's list that count how often B asks them for their key: E publishes a key that signs nothing it is
// sent with, F drops every connection (an unreachable server).
const E = `http://127.0.0.1:${PORT + 4000}`;
const F = `http://127.0.0.1:${PORT + 5000}`;
// Stand-ins on A's list: G is a peer whose key can be changed (as after a new host key), S answers too slowly.
const G = `http://127.0.0.1:${PORT + 6000}`;
const S = `http://127.0.0.1:${PORT + 7000}`;
// An open server (any public https server): the stand-ins and servers here are all on loopback, so none of them.
const O = `http://127.0.0.1:${PORT + 8000}`;
const asked = { E: 0, F: 0, G: 0, S: 0 };
const peerG = { seed: null, key: "", first: null, at: 0 };
const slow = [];
const standIns = [
  createServer((req, res) => {
    asked.E++;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ origins: [E], federation: { key: "A".repeat(43) } }));
  }),
  createServer((req) => {
    asked.F++;
    req.socket.destroy();
  }),
  createServer((req, res) => {
    asked.G++;
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ origins: [G], federation: { key: peerG.key } }));
  }),
  // Answers after 30 s, long after the 10 s a server waits for another (egress.rs).
  createServer((req, res) => {
    asked.S++;
    slow.push(setTimeout(() => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ origins: [S], federation: { key: "A".repeat(43) } }));
    }, 30000));
  }),
];
const dir = mkdtempSync(join(tmpdir(), "murmo-fed-"));
const apiA = new Api(A);
const apiB = new Api(B);
const apiC = new Api(C);
const apiD = new Api(D);
const apiO = new Api(O);
const servers = [];
const running = [];
let realms;

function start(origin, port, name, extra = {}) {
  const bin = new URL("../target/debug/murmo-server", import.meta.url).pathname;
  assert.ok(existsSync(bin), "run `cargo build` first");
  const s = spawn(bin, [], {
    env: {
      ...process.env, MURMO_ORIGIN: origin, MURMO_BIND: `127.0.0.1:${port}`, MURMO_DB: join(dir, `${name}.sqlite`),
      MURMO_HOST_KEY_FILE: join(dir, `${name}.key`), MURMO_CLIENT_DIR: "", MURMO_LIMIT_SCALE: "10", MURMO_REMOTE_HOMES: "",
      ...extra,
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  servers.push(s);
  return s;
}

async function up(a) {
  for (let i = 0; i < 100; i++) {
    try {
      return await a.rc("GET", "/host");
    } catch {
      await new Promise((r) => setTimeout(r, 100));
    }
  }
  throw new Error("server did not start");
}

before(async () => {
  // Plain http on loopback is only possible with an explicit list of origins (an open server needs public https).
  start(A, PORT, "a", { MURMO_FEDERATION: `${B},${C},${D},${G},${S}`, MURMO_FEDERATION_BLOCK: C });
  // B keeps less in its file queue than A: at most 1 MiB per device.
  start(B, PORT + 1000, "b", { MURMO_FEDERATION: `${A},${E},${F}`, MURMO_FILE_QUEUE_MB: "1" });
  await new Promise((r) => standIns[0].listen(PORT + 4000, "127.0.0.1", r));
  await new Promise((r) => standIns[1].listen(PORT + 5000, "127.0.0.1", r));
  await new Promise((r) => standIns[2].listen(PORT + 6000, "127.0.0.1", r));
  await new Promise((r) => standIns[3].listen(PORT + 7000, "127.0.0.1", r));
  start(C, PORT + 2000, "c", { MURMO_FEDERATION: A });
  start(D, PORT + 3000, "d", { MURMO_FEDERATION: "off" });
  start(O, PORT + 8000, "o", { MURMO_FEDERATION: "open" });
  await Promise.all([up(apiA), up(apiB), up(apiC), up(apiD), up(apiO)]);
  realms = (await apiA.info()).realms;
  // A learns G's first key now: it looks again at most once a minute, so the test of a new key comes a minute later.
  await newKeyG();
  peerG.first = peerG.seed;
  assert.equal((await fromG(peerG.first)).status, 200);
  peerG.at = Date.now();
});

after(() => {
  for (const m of running) m.stop();
  for (const s of servers) s.kill();
  for (const t of slow) clearTimeout(t);
  for (const s of standIns) s.closeAllConnections?.();
  for (const s of standIns) s.close();
});

function waitFor(target, type, pred = () => true, ms = 15000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error(`timeout waiting for ${type}`)), ms);
    const f = (e) => {
      if (pred(e.detail)) {
        clearTimeout(t);
        target.removeEventListener(type, f);
        resolve(e.detail);
      }
    };
    target.addEventListener(type, f);
  });
}

async function until(fn, ms = 15000) {
  const end = Date.now() + ms;
  for (;;) {
    const v = await fn();
    if (v) return v;
    if (Date.now() > end) throw new Error("condition not met in time");
    await new Promise((r) => setTimeout(r, 100));
  }
}

const PW = "correct horse battery staple";

/** Register `username` on the server of `api` and start its first device there. */
async function user(api, username) {
  const reg = await id.prepareRegistration(api, username, PW);
  const { handle } = await reg.finish();
  const login = await id.login(api, api.base, handle, PW);
  const secret = await id.localSecret(api, login);
  const store = await Store.open(login.state.account, `${username}-${api.origin}`);
  await store.unlock(secret);
  const setup = await setupDevice({ api, store, state: login.state, login, label: username });
  assert.ok(setup.ready);
  login.unlocked.contents.accountSeed.fill(0);
  const m = new Messenger({ api, store, account: login.state.account, handle, home: api.base, realms });
  running.push(m);
  const online = waitFor(m, "status", (s) => s === "online");
  await m.start();
  await online;
  return { m, handle };
}

let alice, bob, aliceHandle, bobHandle;

test("each server publishes a federation key", async () => {
  const [ia, ib] = await Promise.all([apiA.info(), apiB.info()]);
  assert.match(ia.federation.key, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(ia.federation.key, ib.federation.key);
});

test("an account on another server is found with @server, and only there", async () => {
  ({ m: alice, handle: aliceHandle } = await user(apiA, "Alice"));
  ({ m: bob, handle: bobHandle } = await user(apiB, "Bob"));
  // Without @, Bob is not on A.
  await assert.rejects(id.lookup(apiA, realms, bobHandle), (e) => e instanceof ApiError && e.code === "unknown_account");
  // Another server is only asked through the logged-in connection.
  await assert.rejects(id.lookup(apiA, realms, `${bobHandle}@127.0.0.1:${PORT + 1000}`), (e) => e.code === "unknown_account");
  const found = await id.lookup(apiA, realms, `${bobHandle}@127.0.0.1:${PORT + 1000}`, alice.remote);
  assert.equal(found.server, B);
  assert.equal(found.state.account, bob.me.account);
  // The own server's host means this server.
  const self = await id.lookup(apiA, realms, `${aliceHandle}@127.0.0.1:${PORT}`);
  assert.equal(self.server, null);
  // The full address also works with the server's lookup alone (clients from before federation send it as it is).
  assert.equal((await apiA.lookup(`${aliceHandle}@127.0.0.1:${PORT}`)).account, alice.me.account);
});

test("request, acceptance and text between servers", async () => {
  const incoming = waitFor(bob, "contacts", () => bob.contacts.get(alice.me.account)?.state === "incoming");
  const c = await alice.request(`${bobHandle}@127.0.0.1:${PORT + 1000}`, "Hej från server A");
  assert.equal(c.server, B);
  assert.equal(c.handle, `${bobHandle}@127.0.0.1:${PORT + 1000}`);
  await incoming;
  const ca = bob.contacts.get(alice.me.account);
  assert.equal(ca.server, A);
  assert.equal(ca.handle, `${aliceHandle}@127.0.0.1:${PORT}`);
  const accepted = waitFor(alice, "contacts", () => alice.contacts.get(bob.me.account)?.state === "accepted");
  await bob.accept(alice.me.account);
  await accepted;
  await alice.sendText(bob.me.account, "Hemligt över federationen");
  await until(async () => (await bob.messages(alice.me.account)).some((m) => m.text === "Hemligt över federationen"));
  await bob.sendText(alice.me.account, "Svar från B");
  await until(async () => (await alice.messages(bob.me.account)).some((m) => m.text === "Svar från B"));
  // Receipts come back across the servers too.
  await until(async () => (await alice.messages(bob.me.account)).every((m) => m.dir !== "out" || m.delivered > 0));
  assert.equal(await alice.safetyCode(bob.me.account), await bob.safetyCode(alice.me.account));
});

/** Random bytes of any length (getRandomValues gives at most 64 KiB per call). */
function noise(n) {
  const out = new Uint8Array(n);
  for (let i = 0; i < n; i += 65536) crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65536)));
  return out;
}

/** Wait until `m` has the file `name` from `conv` whole, and return its bytes. */
async function received(m, conv, name) {
  const msg = await until(async () => (await m.messages(conv)).find((x) => x.kind === "file" && x.file?.name === name && x.file.have));
  return new Uint8Array(await (await m.fileBlob(msg.file.f, "application/octet-stream")).arrayBuffer());
}

test("a file goes live to a device on another server", async () => {
  const bytes = noise(300_000);
  const r = await alice.sendFile(bob.me.account, new File([bytes], "live.bin", { type: "application/octet-stream" }));
  assert.equal(r.live, 1);
  assert.equal(r.waiting, 0);
  assert.deepEqual(await received(bob, alice.me.account, "live.bin"), bytes);
});

test("a file waits in the other server's queue while the device is away", async () => {
  bob.ws.close();
  clearInterval(bob.retryTimer);
  await new Promise((r) => setTimeout(r, 300));
  const bytes = noise(200_000);
  const r = await alice.sendFile(bob.me.account, new File([bytes], "queued.bin", { type: "application/octet-stream" }));
  assert.equal(r.queued, 1);
  // The chunks are on B now, not on A.
  const count = (name) => {
    const db = new DatabaseSync(join(dir, `${name}.sqlite`), { readOnly: true });
    const n = db.prepare("SELECT COUNT(*) AS n FROM relay_queue").get().n;
    db.close();
    return n;
  };
  assert.ok(count("b") > 0);
  assert.equal(count("a"), 0);
  const online = waitFor(bob, "status", (s) => s === "online");
  await bob.start();
  await online;
  assert.deepEqual(await received(bob, alice.me.account, "queued.bin"), bytes);
  await until(() => count("b") === 0);
});

test("the smaller of both servers' limits decides: B queues at most 1 MiB per device", async () => {
  bob.ws.close();
  clearInterval(bob.retryTimer);
  await new Promise((r) => setTimeout(r, 300));
  // A would take it (150 MiB), B does not: the file waits until Bob's device is connected.
  const r = await alice.sendFile(bob.me.account, new File([noise(2_000_000)], "big.bin", { type: "application/octet-stream" }));
  assert.equal(r.queued, 0);
  assert.equal(r.waiting, 1);
  assert.equal(r.tooBig, true);
  const online = waitFor(bob, "status", (s) => s === "online");
  await bob.start();
  await online;
  // Offered again once the device is there, live this time.
  await alice.flushFiles();
  await until(async () => (await bob.messages(alice.me.account)).some((x) => x.file?.name === "big.bin" && x.file.have), 30000);
});

test("each server announces what it takes from other servers", async () => {
  const ib = await apiB.info();
  assert.ok(ib.relay.peer > 0 && ib.relay.store > 0);
  assert.ok(ib.file_queue_limits.file < (await apiA.info()).file_queue_limits.file);
});

test("servers outside the policy are refused", async () => {
  // A blocks C even though C is on its list; B does not federate with C at all.
  await assert.rejects(alice.remote.lookup(C, "Nobody#AAAA"), (e) => e.code === "federation_refused");
  await assert.rejects(bob.remote.lookup(C, "Nobody#AAAA"), (e) => e.code === "federation_refused");
  // A server that does not take part (an older one, say) is refused as such, not reported as an unknown account.
  assert.equal((await apiD.info()).federation, undefined);
  await assert.rejects(alice.remote.lookup(D, "Nobody#AAAA"), (e) => e.code === "federation_refused");
  // A delivery that claims to come from A but is not signed by A's key is refused.
  const res = await fetch(`${B}/api/v1/federation/deliver`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      req: { v: 1, kind: "deliver", from: A, to: B, time: Math.floor(Date.now() / 1000), nonce: "AAAAAAAAAAAAAAAAAAAAAA", msgs: [{ device: "x", env: "AA" }] },
      sig: "A".repeat(86),
    }),
  });
  assert.equal(res.status, 401);
});

test("a server is no relay: only its own accounts send, only its own devices receive", async () => {
  // Nobody outside can make a server ask other servers: there is no such HTTP endpoint, only the logged-in socket.
  for (const path of ["/api/v1/remote/lookup?server=x&handle=y", "/api/v1/remote/devices?server=x&account=y"]) {
    const res = await fetch(`${A}${path}`);
    assert.notEqual(res.status, 200);
  }
  // A delivery to B for a device that is not on B (here Alice's own, on A) is refused, never passed on.
  const own = alice.ws;
  const r = await own.call({ t: "send", id: "relay-test", to: [{ device: alice.me.device, env: "AAAA", server: B }] }, "relay-test");
  assert.deepEqual(r.failed, [alice.me.device]);
  const unknown = await own.call({ t: "send", id: "relay-test2", to: [{ device: "Zm9vYmFyYmF6", env: "AAAA", server: B }] }, "relay-test2");
  assert.deepEqual(unknown.failed, ["Zm9vYmFyYmF6"]);
});

test("envelopes for a server that is down wait on the sender's server and go when it is back", async () => {
  // Alice's client knows Bob's devices already (a list fetched a moment ago), so it can write while B is down.
  await alice.list(bob.me.account, true);
  // A request A signed before B stops, taken by B once.
  const before = await signedBy("a", A, B, "presence", { devices: [bob.me.device] });
  const toB = (body) => fetch(`${B}/api/v1/federation/presence`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
  assert.equal((await toB(before)).status, 200);
  await new Promise((r) => setTimeout(r, 1100)); // B starts in a later second than it was signed
  const b = servers[1];
  const gone = new Promise((r) => b.once("exit", r));
  b.kill();
  await gone;
  const r = await alice.sendText(bob.me.account, "medan B var nere", "while-down");
  // Not refused: A keeps it for Bob's device and tries again.
  assert.equal(r.failed?.length ?? 0, 0);
  assert.equal((await alice.store.message("while-down")).failed, undefined);
  const db = new DatabaseSync(join(dir, "a.sqlite"), { readOnly: true });
  try {
    assert.equal(db.prepare("SELECT COUNT(*) AS n FROM fed_outbox WHERE server = ?").get(B).n, 1);
  } finally {
    db.close();
  }
  // B comes back. As soon as it talks to A (Bob writes to Alice), A hands over what waited for it.
  servers[1] = start(B, PORT + 1000, "b", { MURMO_FEDERATION: `${A},${E},${F}`, MURMO_FILE_QUEUE_MB: "1" });
  await up(apiB);
  // B forgot the nonces it saw, but not that it restarted: the old request is not taken again.
  const replayed = await toB(before);
  assert.equal(replayed.status, 401);
  assert.equal((await replayed.json()).error, "stale");
  await until(() => bob.status === "online", 60000);
  await bob.sendText(alice.me.account, "B är tillbaka");
  await until(async () => (await bob.messages(alice.me.account)).some((m) => m.id === "while-down"), 30000);
  await until(async () => (await alice.messages(bob.me.account)).some((m) => m.text === "B är tillbaka"));
});

/** A request from server `name` (its federation key derived from its host key, as the server does), signed. */
async function signedBy(name, from, to, kind, fields) {
  const hostSeed = Uint8Array.from(readFileSync(join(dir, `${name}.key`), "utf8").trim().match(/../g), (x) => parseInt(x, 16));
  const enc = new TextEncoder();
  const seed = await hkdf(hostSeed, enc.encode("murmo"), enc.encode("murmo/federation-key/v1"));
  return signedWith(seed, from, to, kind, fields);
}

/** A request signed with the federation key `seed`. */
async function signedWith(seed, from, to, kind, fields) {
  const nonce = rc.base64urlEncode(crypto.getRandomValues(new Uint8Array(16)));
  const req = { v: 1, kind, from, to, time: Math.floor(Date.now() / 1000), nonce, ...fields };
  const sig = await rc.ed25519Sign(seed, frame("murmo/federation/v1", rc.canonical(req)));
  return JSON.stringify({ req, sig: rc.base64urlEncode(sig) });
}

test("another server cannot speak for an account served here", async () => {
  const relay = (account) =>
    signedBy("b", B, A, "relay", {
      sender: { account, device: bob.me.device }, devices: [alice.me.device], store: true, data: "AAAA", bin: false,
    });
  const post = async (path, body) => fetch(`${A}/api/v1/federation/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
  // B naming Alice (an account of A) as the sender of a chunk, or asking for her file queue room, is refused.
  let res = await post("relay", await relay(alice.me.account));
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, "not_your_account");
  res = await post("space", await signedBy("b", B, A, "space", { account: alice.me.account, bytes: 1, devices: [alice.me.device] }));
  assert.equal(res.status, 403);
  // The same request in the name of B's own account is taken (the signature and everything else were fine).
  res = await post("relay", await relay(bob.me.account));
  assert.equal(res.status, 200);
});

test("another server asks about one device no more often than a local device may", async () => {
  const ask = async (devices) =>
    fetch(`${A}/api/v1/federation/presence`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: await signedBy("b", B, A, "presence", { devices }),
    });
  // 120 a minute for one device (scaled by 10 here); other devices are still answered after that.
  let res;
  let n = 0;
  for (; n < 1300; n++) {
    res = await ask([alice.me.device]);
    if (res.status !== 200) break;
  }
  assert.equal(res.status, 429);
  assert.equal(n, 1200);
  res = await ask(["some-other-device"]);
  assert.equal(res.status, 200);
  assert.deepEqual((await res.json()).online, []);
});

test("signed requests: the wrong kind or recipient, a stale time and a replay are refused", async () => {
  const toA = (path, body) => fetch(`${A}/api/v1/federation/${path}`, { method: "POST", headers: { "Content-Type": "application/json" }, body });
  const presence = (fields = {}) => signedBy("b", B, A, "presence", { devices: ["c2lnLXRlc3Q"], ...fields });
  // Signed for presence, posted to space: the kind is part of what is signed and must match the endpoint.
  let res = await toA("space", await presence());
  assert.equal(res.status, 400);
  // Signed for another server.
  res = await toA("presence", await signedBy("b", B, E, "presence", { devices: ["c2lnLXRlc3Q"] }));
  assert.equal(res.status, 400);
  // More than five minutes off, either way.
  for (const off of [-301, 301]) {
    res = await toA("presence", await presence({ time: Math.floor(Date.now() / 1000) + off }));
    assert.equal(res.status, 401);
    assert.equal((await res.json()).error, "stale");
  }
  // Taken once, then refused as a replay.
  const once = await presence();
  assert.equal((await toA("presence", once)).status, 200);
  res = await toA("presence", once);
  assert.equal(res.status, 409);
  assert.equal((await res.json()).error, "replay");
  // A signature by another key (C's) in B's name.
  res = await toA("presence", await signedBy("c", B, A, "presence", { devices: ["c2lnLXRlc3Q"] }));
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, "bad_signature");
});

/** A new federation key for the stand-in G, published from now on. */
async function newKeyG() {
  let seed;
  do seed = crypto.getRandomValues(new Uint8Array(32));
  while (!rc.usableSeed(seed));
  peerG.seed = seed;
  peerG.key = rc.base64urlEncode(await rc.ed25519Public(seed));
}

/** A presence question to A from the stand-in G, signed with `seed`. */
async function fromG(seed) {
  return fetch(`${A}/api/v1/federation/presence`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: await signedWith(seed, G, A, "presence", { devices: ["c2lnLXRlc3Q"] }),
  });
}

test("a slow peer is given up after 10 seconds and does not hold up the server", async () => {
  const toA = async () =>
    fetch(`${A}/api/v1/federation/presence`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: await signedWith(new Uint8Array(32).fill(7), S, A, "presence", { devices: ["c2lnLXRlc3Q"] }),
    });
  const t0 = Date.now();
  const waiting = toA();
  // While A waits for S, it answers others at once.
  await new Promise((r) => setTimeout(r, 500));
  const t1 = Date.now();
  assert.equal((await fetch(`${A}/api/v1/info`)).status, 200);
  assert.ok(Date.now() - t1 < 2000, "A answers while it waits for S");
  const res = await waiting;
  const took = Date.now() - t0;
  assert.equal(res.status, 502);
  assert.equal((await res.json()).error, "server_unreachable");
  assert.ok(took >= 9000 && took < 20000, `gave up after ${took} ms`);
  assert.equal(asked.S, 1);
  // Remembered as unreachable: the next request is answered at once, without asking S again.
  const t2 = Date.now();
  assert.equal((await toA()).status, 502);
  assert.ok(Date.now() - t2 < 2000);
  assert.equal(asked.S, 1);
});

test("an open server publishes its key but takes no peer on a private address", async () => {
  const info = await apiO.info();
  assert.ok(info.federation?.key);
  // B is on loopback: an open server neither believes a request from it nor fetches anything from it.
  const res = await fetch(`${O}/api/v1/federation/presence`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: await signedBy("b", B, O, "presence", { devices: ["c2lnLXRlc3Q"] }),
  });
  assert.equal(res.status, 403);
  assert.equal((await res.json()).error, "federation_refused");
  // Its users cannot reach one either: the server is refused before it is asked (DESIGN.md §14.4).
  const carol = await user(apiO, "Carol");
  await assert.rejects(carol.m.request(`${bobHandle}@127.0.0.1:${PORT + 1000}`), (e) => e.code === "federation_refused");
});

test("a peer that changes its key is believed after one fresh look, at most once a minute", async () => {
  assert.equal((await fromG(peerG.first)).status, 200);
  assert.equal(asked.G, 1, "the key is cached");
  const wait = peerG.at + 61000 - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  // G gets a new key (a new host key, or a restore). A still has the old one, so the first signature by the new key
  // fails there and A looks again, once.
  await newKeyG();
  const second = peerG.seed;
  assert.equal((await fromG(second)).status, 200);
  assert.equal(asked.G, 2);
  // The old key is not kept beside the new one (there are no retired keys yet).
  let res = await fromG(peerG.first);
  assert.equal(res.status, 401);
  assert.equal((await res.json()).error, "bad_signature");
  // Another new key at once is not looked up: A asked G a moment ago, so it is refused until a minute has passed (a
  // delivery waits in G's outbox meanwhile). Bad signatures cannot make A ask more often.
  await newKeyG();
  res = await fromG(peerG.seed);
  assert.equal(res.status, 401);
  assert.equal(asked.G, 2);
});

test("internationalised server names are used in their ASCII form", () => {
  assert.equal(id.serverOrigin("bücher.example"), "https://xn--bcher-kva.example");
  assert.equal(id.serverOrigin("BÜCHER.example:8443"), "https://xn--bcher-kva.example:8443");
  assert.ok(id.isServerOrigin(id.serverOrigin("bücher.example")));
  assert.throws(() => id.serverOrigin("bücher.example/path"), (e) => e.code === "bad_server");
});

test("nothing stays on either server once delivered", async () => {
  await until(() => {
    for (const name of ["a", "b"]) {
      const db = new DatabaseSync(join(dir, `${name}.sqlite`), { readOnly: true });
      const n = db.prepare("SELECT COUNT(*) AS n FROM mailbox").get().n + db.prepare("SELECT COUNT(*) AS n FROM fed_outbox").get().n;
      db.close();
      if (n !== 0) return false;
    }
    return true;
  });
});

/** A delivery to B that claims to come from `from`, with a signature that verifies against no key. */
function forged(from) {
  return fetch(`${B}/api/v1/federation/deliver`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      req: { v: 1, kind: "deliver", from, to: B, time: Math.floor(Date.now() / 1000), nonce: p.b64(p.random(16)), msgs: [{ device: "x", env: "AA" }] },
      sig: "A".repeat(86),
    }),
  });
}

// Last: it uses up the budget of failed verifications of 127.0.0.1 at B, which every server here shares.
test("bad signatures cannot make a server fetch keys over and over", async () => {
  // A bad signature forces a fresh fetch of the sender's key at most once a minute per origin.
  for (let i = 0; i < 5; i++) assert.equal((await forged(E)).status, 401);
  assert.equal(asked.E, 1);
  // A sender that cannot be reached is remembered as such: not tried again for a minute.
  for (let i = 0; i < 5; i++) assert.equal((await forged(F)).status, 502);
  assert.equal(asked.F, 1);
  // An address whose requests keep failing is soon refused before anything is fetched (10 a minute, here scaled by 10).
  let status;
  for (let i = 0; i < 100 && status !== 429; i++) status = (await forged(E)).status;
  assert.equal(status, 429);
  assert.equal((await forged(F)).status, 429);
  assert.equal(asked.E + asked.F, 2);
});
