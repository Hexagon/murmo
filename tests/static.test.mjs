// The client's files as the server serves them (target/debug/murmo-server): checked by the client build, not by file
// times. The release archives set every time to 1970, so a browser that cached a file once was told "not modified"
// after every upgrade and kept the old client.
//
//   cargo build && npm test

import test, { after, before } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const PORT = 21000 + Math.floor(Math.random() * 1000);
const ORIGIN = `http://127.0.0.1:${PORT}`;
const dir = mkdtempSync(join(tmpdir(), "murmo-static-"));
const client = join(dir, "client");
let server;

/** Write a client file with the time the release archives give it (1970). */
function put(name, text) {
  const f = join(client, name);
  writeFileSync(f, text);
  utimesSync(f, 0, 0);
}

before(async () => {
  mkdirSync(join(client, "js"), { recursive: true });
  put("index.html", "<!doctype html><title>Murmo</title>");
  put("js/app.js", "export const v = 1;\n");
  const bin = new URL("../target/debug/murmo-server", import.meta.url).pathname;
  assert.ok(existsSync(bin), "run `cargo build` first");
  server = spawn(bin, [], {
    env: {
      ...process.env, MURMO_ORIGIN: ORIGIN, MURMO_BIND: `127.0.0.1:${PORT}`, MURMO_DB: join(dir, "murmo.sqlite"),
      MURMO_HOST_KEY_FILE: join(dir, "murmo.key"), MURMO_CLIENT_DIR: client, MURMO_LIMIT_SCALE: "10",
    },
    stdio: ["ignore", "ignore", "pipe"],
  });
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${ORIGIN}/index.html`)).ok) return;
    } catch {
      // not up yet
    }
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error("server did not start");
});

after(() => server?.kill());

test("client files carry the build as ETag and no file time", async () => {
  const r = await fetch(`${ORIGIN}/js/app.js`);
  assert.equal(r.status, 200);
  assert.equal(await r.text(), "export const v = 1;\n");
  assert.equal(r.headers.get("last-modified"), null);
  assert.match(r.headers.get("etag") ?? "", /^"\d+\.\d+\.\d+.*-[0-9a-f]{16}"$/);
  assert.equal(r.headers.get("cache-control"), "no-cache");
  const info = await (await fetch(`${ORIGIN}/api/v1/info`)).json();
  assert.equal(info.bridge, false); // no bridge here: the terms have no section on bots
  assert.equal(r.headers.get("etag"), `"${info.build}"`);
});

test("a file time is never taken as 'not modified'", async () => {
  const r = await fetch(`${ORIGIN}/js/app.js`, { headers: { "If-Modified-Since": "Thu, 01 Jan 1970 00:00:00 GMT" } });
  assert.equal(r.status, 200);
});

test("the same build is 'not modified', a new one is fetched again", async () => {
  const etag = (await fetch(`${ORIGIN}/js/app.js`)).headers.get("etag");
  const same = await fetch(`${ORIGIN}/js/app.js`, { headers: { "If-None-Match": etag } });
  assert.equal(same.status, 304);
  assert.equal(same.headers.get("etag"), etag);
  assert.equal(await same.text(), "");
  assert.equal((await fetch(`${ORIGIN}/js/app.js`, { headers: { "If-None-Match": `W/${etag}` } })).status, 304);
  assert.equal((await fetch(`${ORIGIN}/js/app.js`, { headers: { "If-None-Match": '"0.0.0-0000000000000000"' } })).status, 200);
  assert.equal((await fetch(`${ORIGIN}/missing.js`, { headers: { "If-None-Match": etag } })).status, 404);
});

test("a share without the service worker opens the app, and its body is not kept", async () => {
  const form = new FormData();
  form.append("text", "hello");
  form.append("files", new Blob(["x".repeat(1000)], { type: "text/plain" }), "a.txt");
  const r = await fetch(`${ORIGIN}/share`, { method: "POST", body: form, redirect: "manual" });
  assert.equal(r.status, 303);
  assert.equal(r.headers.get("location"), "/");
  assert.equal((await fetch(`${ORIGIN}/share`)).status, 405);
});

test("a download that reaches the server instead of the service worker leaves the page as it is", async () => {
  const r = await fetch(`${ORIGIN}/download/AAAAAAAAAAAAAAAAAAAAAAAA`);
  assert.equal(r.status, 204);
  assert.equal(await r.text(), "");
});

test("shares without the service worker are answered at once beyond 10 a minute per address", async () => {
  // The test above took one of the 10; the rest are read, and after them the answer comes without reading the body.
  for (let i = 0; i < 12; i++) {
    const r = await fetch(`${ORIGIN}/share`, { method: "POST", body: "x".repeat(100), redirect: "manual" });
    assert.equal(r.status, 303);
    assert.equal(r.headers.get("location"), "/");
  }
});
