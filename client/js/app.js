// The user interface. Everything is built with DOM nodes and textContent: no HTML strings, no innerHTML.

import * as p from "./protocol.js";
import { Api, ApiError } from "./api.js";
import * as id from "./identity.js";
import { displayName, EPHEMERAL_TTLS, GIF_MAX_BYTES, GIF_MAX_COUNT, isStorageFull, Messenger, NAME_MAX, Store, setupDevice, validRetention } from "./core.js";
import * as emoji from "./emoji.js";
import * as code from "./code.js";
import * as qr from "./qr.js";
import * as giphy from "./giphy.js";
import { accounts } from "./store.js";
import * as notify from "./notify.js";
import { downloadWorker, streamedDownload } from "./download.js";
import "./install.js";
import * as i18n from "./i18n.js";
import { has, t as tr, tn } from "./i18n.js";
import * as rc from "../vendor/rootcard/src/index.js";

const api = new Api(location.origin);
const root = document.getElementById("app");
let messenger = null;
let session = null; // { token, home } while a rootcard session exists
let info = null; // what this server accepts (GET /api/v1/info)
let current = null; // open conversation (account id)
// Search (DESIGN.md §6.9): the query in the sidebar, and a message to show when its conversation opens.
let search = "";
let jumpTo = null;
const objectUrls = new Map();
/**
 * The open conversation's rendered messages, by id: `{ sig, node }`. A message whose `sig` is unchanged keeps its node
 * on the next render, so pictures and GIFs are not loaded again (and do not blink) each time something changes.
 */
const msgNodes = new Map();
/**
 * The open conversation's pictures and the videos being played, by file id: the node is moved into a rebuilt message
 * rather than made again (so a video goes on playing when a reaction comes).
 */
const imgNodes = new Map();
/** The size of pictures seen (file id → { width, height }), to give an <img> its place before it has loaded. */
const imgSizes = new Map();
/**
 * Pictures put together this session (file id → { url, bytes, conv }), oldest first, kept when another conversation is
 * opened: going back to a conversation shows its pictures at once instead of reading and decrypting them again.
 * At most PICTURES_BYTES; disappearing pictures are not kept. Emptied at logout.
 */
const pictures = new Map();
const PICTURES_BYTES = 96 * 1024 * 1024;
let picturesBytes = 0;

function keepPicture(f, url, bytes, conv) {
  const old = pictures.get(f);
  if (old) {
    pictures.delete(f);
    picturesBytes -= old.bytes;
    if (old.url !== url) URL.revokeObjectURL(old.url);
  }
  pictures.set(f, { url, bytes, conv });
  picturesBytes += bytes;
  for (const [g, e] of pictures) {
    if (picturesBytes <= PICTURES_BYTES) break;
    if (imgNodes.has(g)) continue; // on the screen (or the viewer may open it): kept
    dropPicture(g);
  }
}

function dropPicture(f) {
  const e = pictures.get(f);
  if (!e) return;
  pictures.delete(f);
  picturesBytes -= e.bytes;
  URL.revokeObjectURL(e.url);
}

/** Revoke the object URLs of the view, but not those of the kept pictures. */
function revokeViewUrls() {
  for (const [f, u] of objectUrls) if (pictures.get(f)?.url !== u) URL.revokeObjectURL(u);
  objectUrls.clear();
}
/** Outgoing files on their way: message id → share sent (0…1). */
const sending = new Map();
// Texts waiting for "Ångra" (DESIGN.md §6.6), by the message id they will be sent with: `{ m, fire, undo }`. They
// are shown in the thread like sent messages. When the page is hidden (another app on a phone, a closed tab) they
// are sent at once rather than lost.
const heldMsgs = new Map();
document.addEventListener("visibilitychange", () => {
  if (document.visibilityState !== "hidden") return;
  for (const e of [...heldMsgs.values()]) e.fire();
  messenger?.flushReads().catch(() => {}); // a phone may freeze the page before the reads would have gone
});

// ── tiny DOM helpers ────────────────────────────────────────────────────────────────────────────────────────────

/** `el.replaceChildren` without null, undefined or false children. */
function put(el, ...children) {
  el.replaceChildren(...children.flat().filter((c) => c !== null && c !== undefined && c !== false));
}

/**
 * Make `el`'s children `nodes`, touching only what differs: nodes kept in their order are not moved, so a picture or
 * GIF already shown is not taken out of the page and put back (which can make it blink or start over).
 */
function reconcile(el, nodes) {
  const keep = new Set(nodes);
  let at = el.firstChild;
  for (const n of nodes) {
    while (at && !keep.has(at)) {
      const next = at.nextSibling;
      at.remove();
      at = next;
    }
    if (n === at) at = at.nextSibling;
    else el.insertBefore(n, at);
  }
  while (at) {
    const next = at.nextSibling;
    at.remove();
    at = next;
  }
}

/** Properties `h` never sets: they take markup, or run what they are given. */
const NO_PROPS = new Set(["innerhtml", "outerhtml", "srcdoc", "insertadjacenthtml"]);
/** Attributes that load or open a URL; `h` lets them name only this origin, a blob of it or an https page. */
const URL_PROPS = new Set(["href", "src", "action", "formaction", "poster", "data", "xlink:href", "ping", "background", "cite"]);

/** `v` if it is a URL `h` may put in an attribute (see URL_PROPS); throws otherwise (`javascript:`, `data:`, …). */
function safeUrl(k, v) {
  const s = String(v);
  let u;
  try {
    u = new URL(s, location.href);
  } catch {
    throw new TypeError(`h: ${k} is not a URL`);
  }
  const ok =
    u.origin === location.origin && (u.protocol === "https:" || u.protocol === "http:" || u.protocol === "blob:")
      ? true
      : u.protocol === "https:" && k === "href"; // a link to another site (opened with rel=noopener), never a resource
  if (!ok) throw new TypeError(`h: ${k} may not be ${u.protocol} here`);
  return s;
}

/**
 * Make an element. `props` must be written in the code, never taken from data: `on…` keys add listeners, and
 * the rest become attributes or properties. As a second line of defence it refuses markup properties (innerHTML,
 * srcdoc, …), non-function `on…` values, and URL attributes outside this origin's own pages and blobs (only an
 * https `href` may lead elsewhere). Text from others goes in as `text` or as children, which are always text nodes.
 */
function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props ?? {})) {
    if (v === undefined || v === null || v === false) continue;
    const lk = k.toLowerCase();
    if (NO_PROPS.has(lk)) throw new TypeError(`h: ${k} is not allowed`);
    if (k === "class") el.className = v;
    else if (k === "text") el.textContent = v;
    else if (k === "style") el.style.cssText = v; // CSSOM, allowed by the CSP (no style attributes)
    else if (lk.startsWith("on")) {
      if (typeof v !== "function") throw new TypeError(`h: ${k} must be a function`);
      el.addEventListener(lk.slice(2), v);
    } else if (URL_PROPS.has(lk)) el.setAttribute(k, safeUrl(lk, v));
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  }
  for (const c of children.flat()) if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : String(c));
  return el;
}

const ICONS = {
  send: "M4 12l16-8-6 16-2-7-8-1z",
  play: "M8 5v14l11-7z",
  clip: "M16 7l-7.5 7.5a2.5 2.5 0 0 0 3.5 3.5L19.5 10.5a4.5 4.5 0 0 0-6.4-6.4L5.6 11.6a6.5 6.5 0 0 0 9.2 9.2L20 15.6",
  menu: "M4 6h16M4 12h16M4 18h16",
  shield: "M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z",
  more: "M5 12h.01M12 12h.01M19 12h.01",
  back: "M15 5l-7 7 7 7",
  plus: "M12 5v14M5 12h14",
  ring: "M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 0 0 0-17z",
  ringCheck: "M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 0 0 0-17zM8 12.4l2.7 2.7L16 9.6",
  close: "M6 6l12 12M18 6L6 18",
  smile: "M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 0 0 0-17zM8.5 14a4.5 4.5 0 0 0 7 0M9 9.5h.01M15 9.5h.01",
  clock: "M12 3.5a8.5 8.5 0 1 0 0 17a8.5 8.5 0 0 0 0-17zM12 7.5V12l3 2",
  undo: "M9 14L4 9l5-5M4 9h10.5a5.5 5.5 0 0 1 0 11H11",
  bellOff: "M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9M10.3 21a1.94 1.94 0 0 0 3.4 0M3 3l18 18",
  search: "M10.5 4a6.5 6.5 0 1 0 0 13a6.5 6.5 0 0 0 0-13zM15.5 15.5L20 20",
  folder: "M3.5 7.5a2 2 0 0 1 2-2h4l2 2h7a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2h-13a2 2 0 0 1-2-2z",
  check: "M5 12.5l4.5 4.5L19 7.5",
  pen: "M4 20h4L19 9l-4-4L4 16zM13.5 6.5l4 4",
  timer: "M12 6a7.5 7.5 0 1 0 0 15a7.5 7.5 0 0 0 0-15zM12 9.5v4l2.5 1.5M10 2.5h4M18.5 6.5l1.5-1.5",
};

/** An icon of ICONS; one given a `size` other than the default is decoration (aria-hidden). */
function icon(name, size = 18) {
  const ns = "http://www.w3.org/2000/svg";
  const s = document.createElementNS(ns, "svg");
  s.setAttribute("viewBox", "0 0 24 24");
  s.setAttribute("width", String(size));
  s.setAttribute("height", String(size));
  if (size !== 18) s.setAttribute("aria-hidden", "true");
  s.setAttribute("fill", "none");
  s.setAttribute("stroke", "currentColor");
  s.setAttribute("stroke-width", "1.8");
  s.setAttribute("stroke-linecap", "round");
  s.setAttribute("stroke-linejoin", "round");
  const path = document.createElementNS(ns, "path");
  path.setAttribute("d", ICONS[name]);
  s.append(path);
  return s;
}

/** Whether the device has a pointer that hovers: focusing a field there does not open an on-screen keyboard. */
function canHover() {
  return matchMedia("(hover: hover)").matches;
}

/** Disable `btn` and show a spinner with `text` in it; returns a function that puts the button back. */
function busy(btn, text) {
  const label = [...btn.childNodes];
  btn.disabled = true;
  btn.replaceChildren(h("span", { class: "spinner" }), text);
  return () => {
    btn.disabled = false;
    btn.replaceChildren(...label);
  };
}

/**
 * The identifier others use to reach this account from another Murmo server: `Name#TAG@this.server` (federation).
 * Null when this server does not exchange messages with others.
 */
function fullAddress() {
  return info?.federation ? `${messenger.handle.split("@")[0]}@${location.host}` : null;
}

/** Copy the identifier: the full address when there is federation (it works on this server too). */
function copyHandle() {
  return navigator.clipboard?.writeText(fullAddress() ?? messenger.handle).then(() => toast(tr("common.handleCopied")));
}

/** "From another Murmo server: Name#TAG@host", or null. */
function addressHint() {
  const a = fullAddress();
  return a ? h("div", { class: "hint", text: tr("fed.address", { address: a }) }) : null;
}

// ── invite links (DESIGN.md §6.1) ───────────────────────────────────────────────────────────────────────────────
// `https://<server>/#add=<Name#TAG@host>`: an address in the fragment, so the server never sees whom a link points to,
// and nothing is stored for it. The link is not signed and conveys no trust: anyone can make one. Opening it fills in
// the new-conversation form; nothing is sent without a tap.

const INVITE_KEY = "murmo-invite";

/** This account's invite link. */
function inviteLink() {
  return `${location.origin}/#add=${encodeURIComponent(fullAddress() ?? messenger.handle)}`;
}

/**
 * Take an `#add=` link out of the address bar and keep its address for this tab (`sessionStorage`), so it survives
 * login and registration. Returns false for a link that holds no valid address (it is dropped).
 */
function takeInvite() {
  const m = /^#add=(.*)$/s.exec(location.hash);
  if (!m) return true;
  history.replaceState(history.state, "", location.pathname + location.search);
  let addr;
  try {
    addr = id.checkHandle(decodeURIComponent(m[1]));
    const at = addr.indexOf("@");
    if (at >= 0) id.serverOrigin(addr.slice(at + 1));
    rc.parseHandle(addr.split("@")[0]);
  } catch {
    sessionStorage.removeItem(INVITE_KEY);
    return false;
  }
  sessionStorage.setItem(INVITE_KEY, addr);
  return true;
}

function pendingInvite() {
  return sessionStorage.getItem(INVITE_KEY);
}

function forgetInvite() {
  sessionStorage.removeItem(INVITE_KEY);
}

/**
 * Whom an address names, compared with an account known here (`handle` as shown, `server` the other Murmo server or
 * null). The tag may be given longer or shorter than it is shown, so the account id decides, as in a lookup.
 */
function addressMatches(addr, account, handle, server) {
  if (addr.toLowerCase() === handle.toLowerCase()) return true;
  const at = addr.indexOf("@");
  let wantedServer = null;
  if (at >= 0) {
    try {
      wantedServer = id.serverOrigin(addr.slice(at + 1));
    } catch {
      return false;
    }
    if (wantedServer === location.origin) wantedServer = null;
  }
  if (wantedServer !== (server ?? null)) return false;
  try {
    const username = splitHandle(handle.split("@")[0])[0];
    return rc.handleMatches(rc.parseHandle(addr.split("@")[0]), username, account);
  } catch {
    return false;
  }
}

/** Logged in with an invite waiting: open the contact's conversation, or fill in the form for a new one. */
function applyInvite() {
  const addr = pendingInvite();
  if (!addr || !messenger || !ui.shell) return;
  forgetInvite();
  if (addressMatches(addr, messenger.me.account, messenger.handle, null)) return toast(tr("invite.self"));
  const known = messenger.contactList().find((c) => c.state !== "blocked" && addressMatches(addr, c.account, c.handle, c.server));
  if (known) return openConversation(known.account);
  openConversation(null, true);
  const input = ui.main.querySelector("#new-handle");
  const note = ui.main.querySelector("#new-note");
  if (!input || !note) return;
  input.value = addr;
  note.value = tr("invite.greeting", { name: splitHandle(messenger.handle.split("@")[0])[0] });
  note.focus({ preventScroll: true });
}

/** Logged out with an invite waiting: say whom the link is to (never "X invited you": anyone can make a link). */
function inviteNote() {
  const addr = pendingInvite();
  if (!addr) return null;
  const note = h(
    "div",
    { class: "invite-note", role: "status" },
    h("p", { text: tr("invite.opened") }),
    h("strong", { class: "addr", dir: "ltr", text: addr }),
    h("p", { class: "hint", text: tr("invite.openedHint") }),
    h("p", { class: "hint", text: tr("invite.elsewhere") }),
    h(
      "div",
      { class: "btns" },
      h("button", { type: "button", class: "btn small", text: tr("invite.copyAddress"), onclick: () => navigator.clipboard?.writeText(addr).then(() => toast(tr("invite.addressCopied"))) }),
      h("button", { type: "button", class: "link", text: tr("invite.forget"), onclick: () => { forgetInvite(); note.remove(); } }),
    ),
  );
  return note;
}

/** A link opened while the page is already open (the same tab): taken at once. */
addEventListener("hashchange", () => {
  if (!location.hash.startsWith("#add=")) return;
  if (!takeInvite()) return toast(tr("invite.bad"));
  if (messenger && ui.shell) applyInvite();
  else if (root.querySelector(".auth .tabs")) showAuth(root.querySelector(".auth .tabs .on")?.dataset.tab ?? "login");
});

/** "Invite someone": the link, to copy or share, and as a QR code to scan or print. */
function showInvite() {
  const link = inviteLink();
  const message = tr("invite.message", { link });
  const field_ = h("input", { class: "input", readonly: true, value: link, spellcheck: "false", onfocus: (e) => e.target.select() });
  const copy = (text, done) => navigator.clipboard?.writeText(text).then(() => toast(tr(done)), () => toast(tr("err.unknown", { code: "clipboard" })));
  const share = typeof navigator.share === "function"
    ? h("button", {
        class: "btn primary",
        text: tr("invite.share"),
        onclick: async () => {
          try {
            await navigator.share({ title: "Murmo", text: message });
            d.close();
          } catch (x) {
            if (x?.name !== "AbortError") toast(say(x));
          }
        },
      })
    : null;
  const d = dialog(
    h("h2", { text: tr("invite.title") }),
    h("p", { class: "hint screen-only", text: tr("invite.text") }),
    h("div", { class: "qr-box" }, qr.svg(link, tr("invite.qrLabel"))),
    h("p", { class: "hint screen-only qr-hint", text: tr("invite.scan") }),
    h("p", { class: "print-only", text: tr("invite.printLine") }),
    h("p", { class: "print-only addr", dir: "ltr", text: fullAddress() ?? messenger.handle }),
    h("div", { class: "screen-only" }, field(tr("invite.linkLabel"), field_)),
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() }),
      h("button", { class: "btn", text: tr("common.print"), onclick: () => print() }),
      h("button", { class: "btn", text: tr("invite.copyMessage"), onclick: () => copy(message, "invite.messageCopied") }),
      h("button", { class: `btn${share ? "" : " primary"}`, text: tr("invite.copyLink"), onclick: () => copy(link, "invite.copied") }),
      share,
    ),
  );
  d.classList.add("invite", "printable");
}

/** Your identifier, to copy, and "Invite someone": on the start, and in the empty list on a narrow screen. */
function mineCard() {
  return h(
    "div",
    { class: "card mine" },
    h("div", {}, h("div", { class: "hint", text: tr("new.mine") }), h("strong", { text: messenger.handle }), addressHint()),
    h(
      "div",
      { class: "btns" },
      h("button", { class: "btn small", text: tr("common.copy"), onclick: copyHandle }),
      h("button", { class: "btn small primary invite-btn", text: tr("invite.button"), onclick: showInvite }),
    ),
  );
}

function say(err) {
  const code = err instanceof ApiError ? err.code : (err?.code ?? err?.message ?? String(err));
  return has(`err.${code}`) ? tr(`err.${code}`, { max: GIF_MAX_COUNT }) : tr("err.unknown", { code });
}

// Failures in the background (an incoming message that could not be stored, a timer, a file part) have no button to
// answer: a full disk is a lasting alert with a way to free space, anything else a toast, the same one at most once a
// minute. A lost connection is not repeated here; the sidebar (and the connection's own signs) say it.
const BG_REPEAT = 60_000;
const bgShown = new Map(); // text → when it was last shown
let fullShown = 0;
function backgroundError(detail) {
  if (isStorageFull(detail)) return showStorageFull();
  if (["offline", "disconnected", "timeout"].includes(detail.code ?? detail.message)) return;
  const text = tr("err.background", { error: say(detail) });
  if (Date.now() - (bgShown.get(text) ?? 0) < BG_REPEAT) return;
  bgShown.set(text, Date.now());
  toast(text);
}

function showStorageFull() {
  if (document.querySelector(".storage-alert") || Date.now() - fullShown < 10 * BG_REPEAT) return;
  fullShown = Date.now();
  const bar = h(
    "div",
    { class: "storage-alert", role: "alert" },
    h("span", { text: tr("err.storageFullBg") }),
    messenger ? h("button", { type: "button", class: "btn small", text: tr("files.title"), onclick: () => { bar.remove(); openFiles(); } }) : null,
    h("button", { type: "button", class: "icon-btn", "aria-label": tr("common.close"), title: tr("common.close"), onclick: () => bar.remove() }, icon("close")),
  );
  document.body.append(bar);
}

/**
 * Toasts are one live region (`role="status"`), there before anything is said in it. While a modal dialog is open the
 * rest of the page is inert, hidden from screen readers and drawn under the dialog's backdrop, so the region moves
 * into the topmost open dialog and back when it closes (`dialog`).
 */
function toastBox() {
  let box = document.querySelector(".toasts");
  if (!box) box = h("div", { class: "toasts", role: "status", "aria-live": "polite" });
  const top = [...document.querySelectorAll("dialog[open]")].at(-1) ?? document.body;
  if (box.parentNode !== top) top.append(box);
  return box;
}

function toast(text) {
  const t = h("div", { class: "toast", text });
  toastBox().append(t);
  setTimeout(() => t.remove(), 4500);
}

/**
 * Ask before something that cannot be taken back (deleting a conversation, blocking, removing a device, sending). Resolves
 * `true` only when `ok` was chosen; Cancel, Esc and the backdrop leave everything as it was. Cancel has the focus.
 */
function confirmDialog(title, text, ok, kind = "danger") {
  return new Promise((resolve) => {
    let yes = false;
    const d = dialog(
      h("h2", { text: title }),
      h("p", { class: "hint", text }),
      h(
        "div",
        { class: "actions" },
        h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() }),
        h("button", { class: `btn ${kind} confirm-ok`, text: ok, onclick: () => { yes = true; d.close(); } }),
      ),
    );
    d.classList.add("confirm");
    d.addEventListener("close", () => resolve(yes));
  });
}

let dialogIds = 0;
/**
 * A modal dialog, named by its first heading (`aria-labelledby`) unless it is given a name of its own. Toasts move
 * into it while it is the topmost one, and back out when it closes, so they are seen and heard over it.
 */
function dialog(...children) {
  const d = h("dialog", {}, ...children);
  const title = d.querySelector("h1, h2, h3");
  if (title && !d.hasAttribute("aria-label")) {
    title.id ||= `dialog-${++dialogIds}`;
    d.setAttribute("aria-labelledby", title.id);
  }
  d.addEventListener("close", () => {
    // (No longer `[open]` here: the box goes to the dialog below, or to the page.)
    const box = d.querySelector(":scope > .toasts");
    if (box) ([...document.querySelectorAll("dialog[open]")].at(-1) ?? document.body).append(box);
    d.remove();
  });
  document.body.append(d);
  d.showModal();
  if (document.querySelector(".toasts")) toastBox();
  return d;
}

let fieldIds = 0;
/**
 * A form field: the label above the control is tied to it, so screen readers and voice control know the control by
 * its name and a click on the label focuses it (`for` and an id; a group of buttons gets `aria-labelledby`).
 */
function field(label, control, ...rest) {
  const lab = h("label", { text: label });
  if (control.labels) {
    control.id ||= `field-${++fieldIds}`;
    lab.htmlFor = control.id;
  } else {
    lab.id = `field-${++fieldIds}`;
    if (!control.getAttribute("role")) control.setAttribute("role", "group");
    control.setAttribute("aria-labelledby", lab.id);
  }
  return h("div", { class: "field" }, lab, control, ...rest);
}

/** Choices for how long a conversation's messages are kept (seconds; 0: until the conversation is deleted). */
const RETENTIONS = [
  [0, "ret.forever"],
  [3600, "ret.hour"],
  [86400, "ret.day"],
  [7 * 86400, "ret.week"],
  [30 * 86400, "ret.30days"],
  [365 * 86400, "ret.year"],
];

function retentionLabel(r) {
  const key = RETENTIONS.find(([s]) => s === r)?.[1];
  return key ? tr(key) : tn("ret.days", Math.round(r / 86400));
}

function splitHandle(handle) {
  const i = handle.lastIndexOf("#");
  return i < 0 ? [handle, ""] : [handle.slice(0, i), handle.slice(i)];
}

function deviceLabel() {
  const ua = navigator.userAgent;
  const b = /Firefox\//.test(ua) ? "Firefox" : /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Safari\//.test(ua) ? "Safari" : tr("common.browser");
  const os = /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS" : /Mac OS X/.test(ua) ? "macOS" : /Windows/.test(ua) ? "Windows" : /Linux/.test(ua) ? "Linux" : "";
  return os ? tr("common.deviceOn", { browser: b, os }) : b;
}

/** The server's limit on one queued file, in queued bytes (`/api/v1/info`), or null when it gives none. */
function queueLimit() {
  const l = info?.file_queue_limits?.file;
  return info?.file_queue && Number.isSafeInteger(l) && l >= 0 ? l : null;
}

/** The largest file the server's queue takes (null: no known limit), and -1 if none. */
function queueMaxFile() {
  const l = queueLimit();
  return l === null ? null : p.largestQueued(l, !!messenger?.ws?.relayLimits?.binary);
}

function bytes(n) {
  if (n < 1024) return `${i18n.num(n)} B`;
  if (n < 1024 * 1024) return `${i18n.num(n / 1024, { maximumFractionDigits: 0 })} kB`;
  return `${i18n.num(n / 1024 / 1024, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} MB`;
}

// Times are Unix seconds (UTC) everywhere; they become local time only when shown (i18n.js).
const clock = i18n.clock;
const dayLabel = i18n.dayLabel;

/** A message's time: local text, with the UTC time for machines and the full local date and time on hover. */
function timeView(t) {
  return h("time", { datetime: i18n.iso(t), title: i18n.dateTime(t), text: clock(t) });
}

/** When a device was last connected, for the device list (`undefined`: not known). */
function lastSeen(t) {
  if (t === undefined) return tr("seen.unknown");
  if (t === 0) return tr("seen.now");
  const ago = i18n.daysAgo(t);
  const s = ago === 0 ? tr("seen.today", { time: clock(t) }) : ago === 1 ? tr("seen.yesterday", { time: clock(t) }) : tr("seen.date", { date: dayLabel(t) });
  const days = Math.floor((Date.now() / 1000 - t) / 86400);
  return days >= 2 ? `${s} (${tn("seen.ago", days)})` : s;
}

// ── settings of this browser, per account ───────────────────────────────────────────────────────────────────────

// notify: on unless the user turns it off (the browser still asks for its permission, see askNotifications).
// undoSend: a text waits UNDO_SEND ms before it is encrypted and sent, and can be taken back in that time.
const DEFAULTS = { notify: true, fileQueue: true, notifyPrompted: false, undoSend: true };
const UNDO_SEND = 5000;

// Kept encrypted in the account's store, like everything else of the account (T12), and in memory while it is open.
// Read once when the account opens (`loadSettings`); before that, and after logging out, the defaults.
let prefs = {};
let prefsSaved = Promise.resolve(); // one write after the other, so the last setting is the one stored

function settings() {
  return { ...DEFAULTS, ...prefs };
}

function setSetting(k, v) {
  prefs = { ...prefs, [k]: v };
  const store = messenger?.store;
  const now = prefs;
  // Not saved (a full disk): the setting lasts for this session.
  if (store) prefsSaved = prefsSaved.then(() => store.setSecret("settings", now)).catch(() => {});
}

/**
 * The account's settings from its store. Earlier versions kept them in plain `localStorage` (`murmo-settings:<account>`,
 * or `mesg-…` under the project's old name): taken over once and removed from there.
 */
async function loadSettings(store, account) {
  prefs = (await store.secret("settings").catch(() => null)) ?? {};
  try {
    const keys = [`murmo-settings:${account}`, `mesg-settings:${account}`];
    const old = keys.map((k) => localStorage.getItem(k)).find((v) => v != null);
    if (old == null) return;
    prefs = { ...JSON.parse(old), ...prefs };
    await store.setSecret("settings", prefs);
    for (const k of keys) localStorage.removeItem(k);
  } catch {
    // unreadable or unavailable: the defaults, and nothing is removed
  }
}

// ── theme: auto (system), light or dark ─────────────────────────────────────────────────────────────────────────

const THEMES = [["auto", "theme.auto"], ["light", "theme.light"], ["dark", "theme.dark"]];

function theme() {
  try {
    // `mesg-theme`: the key under the project's old name.
    return localStorage.getItem("murmo-theme") || localStorage.getItem("mesg-theme") || "auto";
  } catch {
    return "auto";
  }
}

function setTheme(t) {
  if (t === "auto") document.documentElement.removeAttribute("data-theme");
  else document.documentElement.setAttribute("data-theme", t);
  try {
    localStorage.setItem("murmo-theme", t);
  } catch {
    // storage may be unavailable; the choice then lasts for this page only
  }
}

function themePicker() {
  const box = h("div", { class: "theme", role: "radiogroup", "aria-label": tr("theme.label") });
  const render = () =>
    put(
      box,
      THEMES.map(([v, label]) =>
        h("button", { class: theme() === v ? "on" : "", role: "radio", "aria-checked": String(theme() === v), text: tr(label), onclick: () => { setTheme(v); render(); } }),
      ),
    );
  render();
  return box;
}

setTheme(theme());

// ── language ────────────────────────────────────────────────────────────────────────────────────────────────────

/** A share (0…1) as a local percentage. */
function percent(share) {
  return i18n.num(share, { style: "percent", maximumFractionDigits: 0 });
}

/** The language of the interface ("Auto": the browser's); `redraw` shows the current screen again in the new one. */
function languagePicker(redraw) {
  const chosen = i18n.chosenLanguage() ?? "";
  const select = h(
    "select",
    {
      class: "input lang",
      "aria-label": tr("common.language"),
      onchange: () => {
        i18n.setLanguage(select.value || null);
        i18n.translatePage();
        updateTitle(); // translatePage resets the title; put the count back
        redraw();
      },
    },
    h("option", { value: "", text: "Auto", selected: !chosen }),
    i18n.LANGUAGES.map(([code, name]) => h("option", { value: code, lang: code, text: name, selected: chosen === code })),
  );
  return select;
}

/** The host of a rootcard home, for showing; "" for this server's own home. */
function homeLabel(home) {
  return !home || home === api.base ? "" : hostOf(home);
}

// ── how it works ────────────────────────────────────────────────────────────────────────────────────────────────

const FACTS = ["about.1", "about.2", "about.3", "about.4", "about.5"];

/** The short version, for the empty conversation list and the settings. */
function about() {
  return h(
    "div",
    { class: "about" },
    h("ul", {}, FACTS.map((k) => h("li", { text: tr(k) }))),
    h("button", { class: "link", type: "button", text: tr("about.more"), onclick: showHelp }),
  );
}

/** The sections of the help: a title key and how many points it has (`help.crypto.1`, `help.crypto.2`, …). */
const HELP = [
  ["help.crypto", 3],
  ["help.identity", 6],
  ["help.invite", 3],
  ["help.server", 4],
  ["help.undo", 4],
  ["help.files", 4],
  ["help.timer", 3],
  ["help.federation", 3],
  ["help.notify", 3],
  ["help.device", 6],
  ["help.limits", 3],
];

/**
 * "Version 0.2.0 · commit 1a2b3c4d5e6f · release and checksums", linking to the source of that commit and, for a
 * release build, to its release page (the archives and their SHA-256 sums); null if the server does not say.
 */
function versionLine() {
  if (typeof info?.version !== "string") return null;
  const commit = /^[0-9a-f]{7,40}$/.test(info.commit ?? "") ? info.commit : null;
  const source = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+$/.test(info.source ?? "") ? info.source : null;
  const release = info.release === true && source && /^\d+\.\d+\.\d+$/.test(info.version);
  const short = commit?.slice(0, 12);
  return h(
    "p",
    { class: "hint version" },
    tr("help.version", { version: info.version }),
    commit ? " · commit " : null,
    commit && source ? h("a", { href: `${source}/commit/${commit}`, target: "_blank", rel: "noopener noreferrer", text: short }) : short,
    release ? " · " : null,
    release ? h("a", { href: `${source}/releases/tag/v${info.version}`, target: "_blank", rel: "noopener noreferrer", text: tr("help.release") }) : null,
  );
}

function showHelp() {
  const d = dialog(
    h("h2", { text: tr("help.title") }),
    h(
      "div",
      { class: "help" },
      HELP.map(([title, n]) => h("section", {}, h("h3", { text: tr(title) }), h("ul", {}, Array.from({ length: n }, (_, i) => h("li", { text: tr(`${title}.${i + 1}`) }))))),
    ),
    versionLine(),
    h("div", { class: "actions" },
      h("button", { class: "btn", text: tr("terms.title"), onclick: () => { d.close(); showTerms(); } }),
      h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() }),
    ),
  );
  d.classList.add("wide");
  d.scrollTop = 0;
}

// ── terms, privacy and the open beta ────────────────────────────────────────────────────────────────────────────

/** The day the terms below last changed (Unix seconds), shown with them. */
const TERMS_DATE = Date.UTC(2026, 11, 17) / 1000;

/**
 * The sections of the terms, as HELP; the demo section only on a demo server (`MURMO_DEMO`), the bots section only on
 * a server that runs the bridge (`MURMO_BRIDGE`, DESIGN.md §16).
 */
const termSections = () => [
  ...(isDemo() ? [["terms.demo", 2]] : []),
  ["terms.fed", 3],
  ["terms.data", 3],
  ["terms.beta", 3],
  ["terms.warranty", 3],
  ["terms.use", 4],
  ["terms.privacy", 5],
  ...(info?.bridge === true ? [["terms.bridge", 1]] : []),
  ["terms.other", 2],
];

/** Whether this server calls itself an open beta (`MURMO_BETA`, on unless turned off). */
function isBeta() {
  return info?.beta !== false;
}

/** Whether this server calls itself a demo (`MURMO_DEMO`): its data may be wiped at any time. */
function isDemo() {
  return info?.demo === true;
}

/** Where to read about running one's own server. */
const HOSTING_URL = "https://github.com/Hexagon/murmo/blob/main/docs/HOSTING.md";

/** The "Demo" and "Open beta" marks, as this server says (none, one or both). */
function betaMark() {
  return [
    isDemo() ? h("span", { class: "beta demo", title: tr("demo.note"), text: tr("demo.mark") }) : null,
    isBeta() ? h("span", { class: "beta", title: tr("beta.note"), text: tr("beta.mark") }) : null,
  ];
}

/** The notices under the login card: a demo server's, then the open beta's. */
function serverNotes() {
  return [
    isDemo()
      ? h("p", { class: "hint beta-note" }, tr("demo.note"), " ", h("a", { href: HOSTING_URL, target: "_blank", rel: "noopener noreferrer", text: tr("demo.own") }))
      : null,
    isBeta() ? h("p", { class: "hint beta-note" }, tr("beta.note")) : null,
  ];
}

function showTerms() {
  const section = ([title, n]) => h("section", {}, h("h3", { text: tr(title) }), h("ul", {}, Array.from({ length: n }, (_, i) => h("li", { text: tr(`${title}.${i + 1}`) }))));
  const date = new Date(TERMS_DATE * 1000).toLocaleDateString(i18n.locale(), { dateStyle: "long", timeZone: "UTC" });
  const d = dialog(
    h("h2", {}, tr("terms.title"), " ", betaMark()),
    h("p", { class: "hint", text: tr("terms.updated", { date }) }),
    h("p", { text: tr("terms.intro") }),
    h(
      "div",
      { class: "help" },
      termSections().map(section),
    ),
    versionLine(),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
  d.classList.add("wide");
  d.scrollTop = 0;
}

/** The static page's beta mark and its link to the terms (index.html), and `#villkor` opening the terms. */
function wirePage() {
  const mark = document.getElementById("beta-mark");
  if (mark) mark.hidden = !isBeta();
  const demo = document.getElementById("demo-mark");
  if (demo) demo.hidden = !isDemo();
  const link = document.getElementById("terms-link");
  link?.addEventListener("click", (e) => {
    e.preventDefault();
    showTerms();
  });
  if (location.hash === "#villkor") showTerms();
}

/**
 * The page is a product page with the login card in it (index.html); once the user is past the login, the app takes
 * the whole window and the page around it is hidden.
 */
function inApp(on) {
  if (document.body.classList.contains("in-app") === on) return;
  document.body.classList.toggle("in-app", on);
  document.body.classList.toggle("landing", !on);
  window.scrollTo(0, 0);
}

// ── start ───────────────────────────────────────────────────────────────────────────────────────────────────────

async function boot() {
  i18n.translatePage();
  const goodInvite = takeInvite();
  dropOldShare().catch(() => {}); // logged in or not: an old share does not wait for the next login (§6.12)
  try {
    await rc.checkSupport(); // throws unsupported_browser
  } catch {
    root.replaceChildren(h("div", { class: "center" }, h("div", { class: "auth card", text: tr("err.unsupported_browser") })));
    return;
  }
  info = await api.info();
  wirePage();
  if (!goodInvite) toast(tr("invite.bad"));
  const origins = info.origins ?? (info.origin ? [info.origin] : []);
  if (origins.length && !origins.includes(location.origin)) {
    // The server signs and checks everything for its configured origin (MURMO_ORIGIN): proofs to it and the
    // WebSocket would fail here in confusing ways, so say what is wrong instead.
    root.replaceChildren(h("div", { class: "center" }, h("div", { class: "auth card" },
      h("p", { text: tr("boot.wrongOrigin", { origin: info.origin, here: location.origin }) }),
      h("p", { class: "hint", text: tr("boot.wrongOriginHint") }),
    )));
    return;
  }
  // A device remembered by the user's choice opens without the password.
  for (const a of await accounts.all()) {
    if (!a.remembered) continue;
    try {
      const store = await Store.open(a.account);
      if (await store.unlockRemembered()) {
        await enter({ store, account: a.account, handle: a.handle, home: a.home ?? api.base });
        return;
      }
      store.close();
    } catch {
      // fall through to the login screen
    }
  }
  showAuth();
}

// ── authentication screens ──────────────────────────────────────────────────────────────────────────────────────

/** `prefill`: the handle for logging in, or for registering what was chosen before (`registerForm`). */
function showAuth(tab = "login", prefill = "") {
  const err = h("div", { class: "error", role: "alert" });
  const body = h("div", { role: "tabpanel", id: "auth-panel", "aria-labelledby": `auth-tab-${tab}` });
  const tabBtn = (k, label) =>
    h("button", {
      type: "button", role: "tab", id: `auth-tab-${k}`, class: tab === k ? "on" : "", "data-tab": k, text: tr(label),
      "aria-selected": String(tab === k), "aria-controls": "auth-panel", tabindex: tab === k ? "0" : "-1",
      onclick: () => showAuth(k),
      // Arrow keys move between the tabs (and show the other one), as in any tab list.
      onkeydown: (e) => {
        if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
        e.preventDefault();
        const to = e.key === "Home" ? "login" : e.key === "End" ? "register" : tab === "login" ? "register" : "login";
        if (to !== tab) showAuth(to);
        root.querySelector(`#auth-tab-${to}`)?.focus();
      },
    });
  const tabs = h("div", { class: "tabs", role: "tablist" }, tabBtn("login", "auth.login"), tabBtn("register", "auth.register"));
  inApp(false);
  root.replaceChildren(
    h(
      "div",
      { class: "auth" },
      inviteNote(),
      h("div", { class: "card" }, tabs, body, err),
      h(
        "div",
        { class: "auth-foot" },
        h("div", { class: "marks" }, betaMark()),
        serverNotes(),
        h("button", { class: "link", type: "button", text: tr("about.more"), onclick: showHelp }),
        h("button", { class: "link", type: "button", text: tr("terms.title"), onclick: showTerms }),
        themePicker(),
        languagePicker(() => showAuth(tab)),
      ),
    ),
  );
  if (tab === "login") loginForm(body, err, prefill);
  else registerForm(body, err, prefill || null);
}

function allowedHomes() {
  const homes = info?.homes ?? [];
  if (homes.includes("*")) return tr("auth.anyHome");
  return homes.map((h) => homeLabel(h) || h).join(", ");
}

async function loginForm(body, err, prefill) {
  const known = await accounts.all();
  const remote = h("input", { class: "input", placeholder: "rootcard.org", spellcheck: "false", autocomplete: "off" });
  let where = "local";
  const remoteField = field(tr("auth.remoteLabel"), remote, h("div", { class: "hint", text: tr("auth.remoteHint", { homes: allowedHomes() || tr("auth.noOtherHome") }) }));
  remoteField.classList.add("hidden");
  const seg = h("div", { class: "seg" });
  const setWhere = (w) => {
    where = w;
    remoteField.classList.toggle("hidden", w !== "remote");
    put(
      seg,
      h("button", { type: "button", class: w === "local" ? "on" : "", text: tr("auth.thisServer"), onclick: () => setWhere("local") }),
      (info?.homes ?? []).length ? h("button", { type: "button", class: w === "remote" ? "on" : "", text: tr("auth.otherServer"), onclick: () => { setWhere("remote"); remote.focus(); } }) : null,
    );
  };
  setWhere("local");
  const handle = h("input", { class: "input", autocomplete: "username", placeholder: tr("common.handlePlaceholder"), value: prefill, spellcheck: "false" });
  const pw = h("input", { class: "input", type: "password", autocomplete: "current-password" });
  const remember = h("input", { type: "checkbox" });
  const btn = h("button", { class: "btn primary", type: "submit", text: tr("auth.login") });
  const chips = known.length
    ? h(
        "div",
        { class: "accounts" },
        known.map((a) =>
          h("button", {
            class: "chip",
            type: "button",
            text: a.handle + (homeLabel(a.home) ? ` · ${homeLabel(a.home)}` : ""),
            onclick: () => {
              handle.value = a.handle;
              if (homeLabel(a.home)) {
                remote.value = a.home;
                setWhere("remote");
              } else setWhere("local");
              pw.focus();
            },
          }),
        ),
      )
    : null;
  const form = h(
    "form",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = "";
        const restore = busy(btn, tr("common.unlocking"));
        try {
          await loginAndEnter(where === "remote" ? remote.value : "", handle.value.trim(), pw.value, remember.checked);
        } catch (x) {
          err.textContent = say(x);
          restore();
        }
      },
    },
    chips,
    field(tr("auth.where"), seg),
    remoteField,
    field(tr("common.handle"), handle),
    field(tr("common.password"), pw),
    rememberField(remember),
    btn,
  );
  body.replaceChildren(form);
  // Not on touch (it would open the keyboard), and without scrolling the start page down to the form.
  if (canHover()) (prefill ? pw : handle).focus({ preventScroll: true });
}

/** "Remember this device", with what it means. */
function rememberField(box) {
  return h(
    "label",
    { class: "check" },
    box,
    h("span", {}, tr("auth.remember"), h("span", { class: "hint", style: "display:block", text: tr("auth.rememberHint") })),
  );
}

/** `back`: what was chosen before going back from the recovery card (`{ user, remember }`). */
function registerForm(body, err, back = null) {
  const user = h("input", { class: "input", autocomplete: "username", placeholder: tr("auth.userPlaceholder"), spellcheck: "false", value: back?.user ?? "" });
  const remember = h("input", { type: "checkbox", checked: !!back?.remember });
  const pw = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const pw2 = h("input", { class: "input", type: "password", autocomplete: "new-password" });
  const btn = h("button", { class: "btn primary", type: "submit", text: tr("common.continue") });
  body.replaceChildren(
    h(
      "form",
      {
        onsubmit: async (e) => {
          e.preventDefault();
          err.textContent = "";
          if (pw.value !== pw2.value) return (err.textContent = tr("auth.mismatch"));
          const restore = busy(btn, tr("auth.makingKeys"));
          try {
            const reg = await id.prepareRegistration(api, user.value.trim(), pw.value);
            showCard(reg, pw.value, remember.checked);
          } catch (x) {
            err.textContent = say(x);
            restore();
          }
        },
      },
      field(tr("auth.username"), user),
      field(tr("auth.passwordMin"), pw),
      field(tr("auth.repeat"), pw2),
      rememberField(remember),
      h("p", { class: "hint", text: tr("auth.handleHint") }),
      (info?.homes ?? []).length ? h("p", { class: "hint", text: tr("auth.haveIdentity", { homes: allowedHomes() }) }) : null,
      h("p", { class: "hint" }, tr("terms.accept"), " ", h("button", { class: "link", type: "button", text: tr("terms.read"), onclick: showTerms })),
      btn,
    ),
  );
  if (canHover()) (back ? pw : user).focus({ preventScroll: true });
}

/**
 * Save a received or sent file. One larger than MAX_INLINE is written part by part, so it is never in memory whole: to
 * a file the user picks where the browser can (`showSaveFilePicker`), else as a download the service worker streams
 * (DESIGN.md §9.5). Without either, and for smaller files, it is put together as a Blob and downloaded.
 */
async function saveFile(f, btn) {
  if (btn.disabled) return;
  btn.disabled = true;
  const label = btn.textContent;
  const progress = (done, total) => {
    btn.textContent = `${Math.floor((done / total) * 100)} %`;
  };
  try {
    if (f.size > p.MAX_INLINE && typeof window.showSaveFilePicker === "function") {
      let handle;
      try {
        handle = await window.showSaveFilePicker({ suggestedName: f.name });
      } catch (x) {
        if (x?.name === "AbortError") return; // the user closed the dialog
        throw x;
      }
      await messenger.writeFile(f.f, await handle.createWritable(), progress);
      toast(tr("msg.saved", { name: f.name }));
    } else if (f.size > p.MAX_INLINE && (await downloadWorker()) && (await streamed(f, progress))) {
      // saved through the service worker
    } else {
      const b = await messenger.fileBlob(f.f, "application/octet-stream");
      if (!b) throw new ApiError(404, "no_file");
      download(f.name, b);
    }
  } catch (x) {
    toast(say(x));
  } finally {
    btn.textContent = label;
    btn.disabled = false;
  }
}

/**
 * Save `f` through the service worker (DESIGN.md §9.5). True when it was saved or the user cancelled it in the
 * browser's downloads; false when the worker never asked for a part, so that the caller saves it as a Blob instead.
 */
async function streamed(f, progress) {
  try {
    await messenger.writeFile(f.f, streamedDownload(f), progress);
  } catch (x) {
    if (x?.name === "AbortError") return true; // cancelled in the browser's downloads
    if (x?.code === "download_failed") return false;
    throw x;
  }
  return true;
}

function download(name, blob) {
  const url = URL.createObjectURL(blob);
  const a = h("a", { href: url, download: name });
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10_000);
}

/**
 * The recovery card, before the account is made. Nothing has been sent yet: "Back" leaves this card unused, and
 * continuing again makes a new one.
 */
function showCard(reg, password, remember) {
  const err = h("div", { class: "error", role: "alert" });
  const saved = h("input", { type: "checkbox" });
  const go = h("button", { class: "btn primary", text: tr("auth.register"), disabled: true });
  saved.addEventListener("change", () => (go.disabled = !saved.checked));
  const base = `${reg.card.username}-${reg.account.slice(0, 4)}`;
  go.addEventListener("click", async () => {
    const restore = busy(go, tr("card.creating"));
    try {
      const done = await reg.finish();
      await loginAndEnter("", done.handle, password, remember);
    } catch (x) {
      err.textContent = say(x);
      restore();
    }
  });
  inApp(true);
  root.replaceChildren(
    h(
      "div",
      { class: "center" },
      h(
        "div",
        { class: "auth", style: "width:min(560px,100%)" },
        h("h1", { class: "brand", text: tr("card.title") }),
        h(
          "div",
          { class: "card" },
          h("p", { text: tr("card.intro") }),
          h("pre", { class: "cardtext", text: reg.cardText }),
          h(
            "div",
            { style: "display:flex;gap:8px;flex-wrap:wrap" },
            h("button", { class: "btn", text: tr("card.downloadFile"), onclick: () => download(`${base}.rootcard-card.json`, new Blob([rc.canonicalString(reg.card)], { type: "application/json" })) }),
            h("button", { class: "btn", text: tr("common.downloadText"), onclick: () => download(`${base}.rootcard-card.txt`, new Blob([reg.cardText], { type: "text/plain" })) }),
            h("button", { class: "btn ghost", text: tr("common.print"), onclick: () => print() }),
          ),
          h("label", { class: "check" }, saved, h("span", { text: tr("card.saved") })),
          h(
            "div",
            { class: "card-go" },
            h("button", { class: "btn ghost", text: tr("common.back"), onclick: () => showAuth("register", { user: reg.card.username, remember }) }),
            go,
          ),
          h("p", { class: "hint", text: tr("card.backHint") }),
          err,
        ),
      ),
    ),
  );
}

async function loginAndEnter(homeInput, handle, password, remember) {
  let home = await id.resolveHome(api, homeInput);
  let login;
  try {
    login = await id.login(api, home, handle, password);
  } catch (x) {
    // An identity made on this server before it moved to a new domain has its home at the old address.
    const old = (info.origins ?? []).filter((o) => o !== location.origin).map((o) => `${o}/id`);
    if (homeInput.trim() || x?.code !== "not_home" || !old.length) throw x;
    login = await loginAtOldHome(old, handle, password, x);
    home = login.home;
  }
  let secret;
  try {
    const account = login.state.account;
    if (home !== api.base) await api.connect(account, home); // the server fetches and verifies the log at that home
    secret = await id.localSecret(api, login);
    const store = await Store.open(account);
    await store.unlock(secret);
    let setup;
    try {
      // The secret stays until the device is set up: a paper key needs it (docs/DESIGN.md §4.5).
      setup = await setupDevice({ api, store, state: login.state, login, label: deviceLabel(), secret });
    } catch (x) {
      store.close();
      throw x;
    }
    session = { token: login.token, home };
    let how = "linked";
    if (!setup.ready) {
      how = await showLinkWait(setup, login.state.handle, home);
      if (!how) {
        store.close();
        showAuth("login", login.state.handle);
        return;
      }
    }
    // Only a device that is part of the account is remembered: a failed or cancelled link must not leave a device
    // that opens without the password but can never connect.
    await store.remember(remember);
    await accounts.put({ account, handle: login.state.handle, home, remembered: remember });
    await enter({ store, account, handle: login.state.handle, home });
    if (how === "paper") showAfterPaperKey();
  } finally {
    secret?.fill(0);
    login.unlocked.contents.accountSeed.fill(0);
    login.unlocked.vaultKey?.fill?.(0);
  }
}

async function loginAtOldHome(homes, handle, password, first) {
  for (const h of homes) {
    try {
      return await id.login(api, h, handle, password);
    } catch (x) {
      if (x?.code !== "not_home" && x?.code !== "unknown_account") throw x;
    }
  }
  throw first;
}

/**
 * The link screen. Resolves to "linked" once another device approved, "paper" when the user's paper key added the
 * device, or false when cancelled.
 */
function showLinkWait(setup, handle, home) {
  return new Promise((resolve) => {
    const ctl = new AbortController();
    const done = (how) => {
      ctl.abort();
      resolve(how);
    };
    const help = h("div", { class: "recover", hidden: true }, paperKeyForm(setup, done), ...recoveryHelp(home, handle));
    const toggle = h("button", {
      class: "link",
      type: "button",
      text: tr("link.noOther"),
      onclick: () => { help.hidden = !help.hidden; },
    });
    const card = h(
      "div",
      { class: "card" },
      h("p", { text: tr("link.inUse", { handle }) }),
      h("div", { class: "code", text: setup.code }),
      h("p", { class: "hint" }, h("span", { class: "spinner" }), tr("link.waiting")),
      h("button", { class: "btn ghost", text: tr("common.cancel"), onclick: () => done(false) }),
      toggle,
      help,
    );
    inApp(true);
    root.replaceChildren(h("div", { class: "center" }, h("div", { class: "auth" }, h("h1", { class: "brand", text: tr("link.title") }), card)));
    setup.waitForApproval(ctl.signal).then(
      (ok) => {
        if (ctl.signal.aborted) return;
        if (ok) return resolve("linked");
        // Nobody approved in time: most likely no other device is left. Say what can be done instead.
        card.replaceChildren(
          h("p", { text: tr("link.expired") }),
          h("p", { class: "hint", text: tr("link.expiredHint") }),
          h("div", { class: "recover" }, paperKeyForm(setup, done), ...recoveryHelp(home, handle)),
          h("button", { class: "btn primary", text: tr("link.back"), onclick: () => done(false) }),
        );
      },
      () => resolve(false),
    );
  });
}

/** A field for the account's paper key on the link screen: it adds this device instead of another device (§4.5). */
function paperKeyForm(setup, done) {
  const input = h("input", { type: "text", autocomplete: "off", autocapitalize: "characters", spellcheck: false, placeholder: "MPK-XXXX-XXXX-…" });
  const err = h("div", { class: "error", role: "alert" });
  const go = h("button", { class: "btn primary", type: "submit", text: tr("paper.use") });
  const form = h(
    "form",
    {
      class: "paper",
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = "";
        const restore = busy(go, tr("paper.checking"));
        try {
          await setup.approveWithPaperKey(input.value);
          input.value = "";
          done("paper");
        } catch (x) {
          err.textContent = say(x);
          restore();
        }
      },
    },
    h("p", {}, h("strong", { text: tr("paper.have") }), tr("paper.haveText")),
    field(tr("paper.label"), input),
    go,
    err,
    h("p", { class: "hint", text: tr("paper.none") }),
  );
  return form;
}

/** After a paper key brought the account back: what is (and is not) on this device now. */
function showAfterPaperKey() {
  const d = dialog(
    h("h2", { text: tr("welcomeBack.title") }),
    h("p", { text: tr("welcomeBack.1") }),
    h("p", { class: "hint", text: tr("welcomeBack.2") }),
    h("p", { class: "hint", text: tr("welcomeBack.3") }),
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() }),
      h("button", { class: "btn primary", text: tr("welcomeBack.devices"), onclick: () => { d.close(); showDevices(); } }),
    ),
  );
}

/** Whether an identity's home is this server, also under a domain the server had before a move. */
function homeIsHere(home) {
  return home === api.base || (info.origins ?? []).some((o) => home === `${o}/id`);
}

function hostOf(home) {
  try {
    return new URL(home).host;
  } catch {
    return home;
  }
}

/**
 * What to do when no device of the account is left (docs/DESIGN.md §4.1): only the recovery card can start a new
 * device list, by making a new rootcard instance. That is done outside Murmo, in rootcard's key tool or at the home.
 */
function recoveryHelp(home, handle) {
  const host = hostOf(home);
  const [user] = splitHandle(handle);
  const intro = [
    h("p", { text: tr("recover.intro") }),
    h("p", { class: "hint", text: tr("recover.hint") }),
  ];
  if (!homeIsHere(home)) {
    return [
      ...intro,
      h("p", { text: tr("recover.elsewhere", { host }) }),
    ];
  }
  return [
    ...intro,
    h(
      "ol",
      {},
      h("li", {}, tr("recover.step1"), h("a", { href: "vendor/rootcard/keytool.html", download: "rootcard-keytool.html", text: tr("recover.step1Link") })),
      h("li", { text: tr("recover.step2", { user, host }) }),
      h("li", { text: tr("recover.step3") }),
      h("li", { text: tr("recover.step4") }),
    ),
  ];
}

// ── the main view ───────────────────────────────────────────────────────────────────────────────────────────────

async function enter({ store, account, handle, home }) {
  await loadSettings(store, account);
  messenger = new Messenger({ api, store, account, handle, home, realms: info.realms, fileQueue: () => settings().fileQueue, queueLimit: () => queueLimit() ?? Infinity });
  messenger.addEventListener("contacts", () => { renderSidebar(); refreshConversation(); if (filesView) scheduleFiles(); });
  messenger.addEventListener("messages", (e) => {
    searchCache.delete(e.detail.conv);
    refreshPreview(e.detail.conv);
    if (e.detail.conv === current) renderThread();
    if (filesView) scheduleFiles();
    renderSidebar();
  });
  messenger.addEventListener("gifs", () => refreshGifHashes().then(renderThread).catch(() => {}));
  // A file on its way here: its card says how far it has come.
  messenger.addEventListener("fileProgress", (e) => {
    const { f, done, total } = e.detail;
    for (const el of document.querySelectorAll(`[data-coming="${CSS.escape(f)}"]`)) {
      el.textContent = `${bytes(Number(el.dataset.size))} · ${tr("msg.receiving", { pct: percent(done / total) })}`;
    }
    if (done < total) trackTransfer(`in:${f}`, done / total);
    else transfers.delete(`in:${f}`);
    updateTransfers();
  });
  messenger.addEventListener("file", (e) => transfers.delete(`in:${e.detail.f}`));
  messenger.addEventListener("status", (e) => {
    renderSidebar();
    updateNet();
    if (current && heldMsgs.size) renderThread(); // a held text's mark says whether it can go now
    if (e.detail !== "online") return;
    syncPush().catch((x) => console.warn("push", x?.message ?? x));
    checkVersion(); // the server may have been restarted with a new client
  });
  messenger.addEventListener("incoming", (e) => onIncoming(e.detail));
  // Read here or on an own device: once nothing waits, a notification shown for it has nothing left to say.
  messenger.addEventListener("read", () => {
    renderSidebar();
    if (!waiting()) notify.clear().catch(() => {});
  });
  messenger.addEventListener("link", (e) => showLinkRequest(e.detail));
  messenger.addEventListener("error", (e) => {
    console.warn(e.detail.message);
    backgroundError(e.detail);
  });
  // Murmo was opened again in another tab or window on this device, which has the connection now: this page says so
  // and offers to take it back (a reload: what the other page stored is read afresh).
  messenger.addEventListener("replaced", () => showReplaced());
  messenger.addEventListener("removed", async () => {
    toast(tr("main.removed"));
    await logout(true);
  });
  await messenger.start();
  await refreshGifHashes().catch(() => {});
  renderShell();
  askNotifications();
  offerShare().catch(() => {});
}

// ── shared from another app (manifest share_target, DESIGN.md §6.12) ───────────────────────────────────────────
//
// The service worker keeps what was shared in its own cache and opens the app with "?share". Here the user chooses a
// conversation: text goes into the message field, files are sent once the user says so. Kept at most SHARE_TTL.

const SHARE = "murmo-share";
const SHARE_TTL = 60 * 60 * 1000;

async function dropShare() {
  await caches.delete(SHARE).catch(() => {});
}

/** The time a share was made, or null when none waits (or it cannot be read). */
async function shareTime() {
  if (!globalThis.caches || !(await caches.has(SHARE))) return null;
  const meta = await (await (await caches.open(SHARE)).match("share/meta"))?.json().catch(() => null);
  return Number.isFinite(meta?.time) ? meta.time : 0;
}

/** At every start of the page: a share older than SHARE_TTL is deleted, whoever logs in next. */
async function dropOldShare() {
  const t = await shareTime();
  if (t !== null && !(Date.now() - t < SHARE_TTL)) await dropShare();
}

/** Offer what another app shared, if anything waits (also after a login: the cache outlives the page). */
async function offerShare() {
  if (new URLSearchParams(location.search).has("share")) history.replaceState(history.state, "", location.pathname + location.hash);
  if (!globalThis.caches || !(await caches.has(SHARE))) return;
  const cache = await caches.open(SHARE);
  const meta = await (await cache.match("share/meta"))?.json().catch(() => null);
  if (!meta || !(Date.now() - meta.time < SHARE_TTL) || !messenger) return dropShare();
  const text = [meta.title && meta.title !== meta.text && !meta.url ? meta.title : "", meta.text, meta.url && !meta.text?.includes(meta.url) ? meta.url : ""]
    .filter(Boolean).join("\n").trim();
  const files = [];
  for (const f of meta.files ?? []) {
    const blob = await (await cache.match(f.key))?.blob();
    if (blob) files.push(new File([blob], f.name, { type: f.type }));
  }
  if (!text && !files.length) return dropShare();
  const convs = messenger.contactList().filter((c) => c.state === "accepted").sort((a, b) => (b.updated ?? 0) - (a.updated ?? 0));
  const filesLabel = files.length ? tn("share.files", files.length) : "";
  const what = !files.length ? tr("share.text") : text ? tr("share.both", { files: filesLabel }) : filesLabel;
  let chosen = null;
  const d = dialog(
    h("h2", { text: tr("share.title") }),
    h("p", { class: "hint", text: convs.length ? tr("share.hint", { what }) : tr("share.none") }),
    convs.length
      ? h("div", { class: "share-list" }, convs.map((c) => {
          const [name, tag] = splitHandle(c.handle);
          return h("button", { type: "button", class: "conv", onclick: () => { chosen = c; d.close(); } },
            h("span", { class: "avatar small", text: name.slice(0, 1).toUpperCase() }),
            h("span", { class: "name" }, name, h("span", { class: "tag", text: tag })));
        }))
      : null,
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() })),
  );
  d.classList.add("share");
  await new Promise((resolve) => d.addEventListener("close", resolve));
  await dropShare();
  if (!chosen) return;
  openConversation(chosen.account);
  const compose = ui.compose;
  if (!compose || compose.account !== chosen.account) return;
  if (text) compose.setText(text);
  if (files.length && (await confirmDialog(tr("share.sendTitle"), tr("share.send", { what: filesLabel, name: splitHandle(chosen.handle)[0] }), tr("compose.send"), "primary"))) {
    await compose.sendFiles(files);
  }
}

/** "Murmo is open in another tab": not closed, only left by using Murmo here (a reload) or closing the tab. */
function showReplaced() {
  if (document.querySelector("dialog.replaced")) return;
  const d = dialog(
    h("h2", { text: tr("main.replacedTitle") }),
    h("p", { text: tr("main.replaced") }),
    h("div", { class: "actions" }, h("button", { class: "btn primary", text: tr("main.useHere"), onclick: () => location.reload() })),
  );
  d.classList.add("replaced");
  d.addEventListener("cancel", (e) => e.preventDefault());
}

// A page that was in the background comes back with a dead connection: check it at once.
function wake() {
  if (document.visibilityState !== "visible") return;
  messenger?.wake();
  if (current && document.hasFocus()) messenger?.markRead(current).catch(() => {});
  notify.clear().catch(() => {});
  updateBell();
  checkVersion();
}
document.addEventListener("visibilitychange", wake);
addEventListener("pageshow", wake);
addEventListener("focus", wake);
addEventListener("online", wake);

// ── notifications ───────────────────────────────────────────────────────────────────────────────────────────────

/**
 * The tab title: "(N) Murmo" while anything waits — unread conversations and pending requests, counted once each —
 * and the page's own title otherwise. Only the count leaves the tab, never who or what.
 */
function updateTitle() {
  const n = waiting();
  document.title = n ? `(${n}) Murmo` : tr("page.title");
}

/** How many conversations wait for the user: unread on all own devices, and pending requests, counted once each. */
function waiting() {
  let n = 0;
  for (const c of messenger?.contactList() ?? []) {
    if (c.state === "incoming" || (c.state === "accepted" && messenger.isUnread(c.account))) n++;
  }
  return n;
}

function onIncoming({ conv, kind }) {
  const looking = document.visibilityState === "visible" && document.hasFocus();
  const who = messenger.contacts.get(conv)?.handle ?? tr("common.someone");
  const key = { request: "notify.request", file: "notify.file", ephemeral: "notify.ephemeral" }[kind] ?? "notify.message";
  const text = tr(key, { who });
  // Said to a screen reader in the page: the thread itself is not a live region (it is redrawn, older messages come).
  if (document.visibilityState === "visible") announce(text);
  if (looking && conv === current) return void messenger.markRead(conv).catch(() => {});
  if (looking || !settings().notify) return;
  notify.show(text).catch(() => {});
}

/** Say something to screen readers only, politely: a hidden live region that is there before anything is said. */
function announce(text) {
  let box = document.getElementById("announce");
  if (!box) document.body.append((box = h("div", { id: "announce", class: "sr-only", role: "status", "aria-live": "polite" })));
  box.textContent = "";
  // In the next frame, so the same text twice is still a change.
  requestAnimationFrame(() => { box.textContent = text; });
}

/** Keep the server's push endpoint for this device in step with the setting. */
async function syncPush() {
  if (!messenger || !settings().notify || notify.permission() !== "granted") return;
  const endpoint = await notify.pushEndpoint(info.push_key);
  if (endpoint) await messenger.setPushEndpoint(endpoint);
}

/**
 * Notifications are on by default, but the browser's permission must be asked for from a user gesture: ask at the
 * first click after login, once per device. If that question is dismissed, the start page offers it again, and the setting always can.
 */
function askNotifications() {
  const due = () => messenger && settings().notify && !settings().notifyPrompted && notify.support() === "ok" && notify.permission() === "default";
  if (!due()) return;
  document.addEventListener(
    "click",
    async (e) => {
      if (!due() || ui.bell?.contains(e.target)) return; // the bell asks itself
      setSetting("notifyPrompted", true);
      const text = await setNotifications(true).catch(() => null);
      if (text && notify.permission() === "granted") toast(text);
    },
    { once: true, capture: true },
  );
}

// ── a new version ───────────────────────────────────────────────────────────────────────────────────────────────

let versionChecked = Date.now();
let versionOffered = false;

/** Ask the server which client it serves now; offer a reload when it is not the one this page was loaded from. */
async function checkVersion() {
  if (versionOffered || !info?.build || Date.now() - versionChecked < 60_000) return;
  versionChecked = Date.now();
  try {
    const now = await api.info();
    if (!now.build || now.build === info.build || versionOffered) return;
  } catch {
    return; // offline: the next check will tell
  }
  versionOffered = true;
  const bar = h(
    "div",
    { class: "update", role: "status" },
    h("span", { text: tr("update.available") }),
    h("button", { class: "btn small primary", text: tr("update.reload"), onclick: () => location.reload() }),
    h("button", { class: "btn small ghost", text: tr("update.later"), onclick: () => bar.remove() }),
  );
  document.body.append(bar);
}
setInterval(checkVersion, 15 * 60_000);

/**
 * Why this device cannot show notifications although the setting is on (null: it can, or the user turned them off).
 * The header shows a struck-through bell for it.
 */
function notifyProblem() {
  if (!messenger || !settings().notify) return null;
  const s = notify.support();
  if (s === "ios-install") return tr("notify.ios");
  if (s !== "ok") return tr("notify.unsupported");
  const p = notify.permission();
  if (p === "granted") return null;
  return tr(p === "denied" ? "notify.blocked" : "notify.askHint");
}

function updateBell() {
  if (!ui.bell) return;
  const problem = notifyProblem();
  ui.bell.hidden = !problem;
  if (!problem) return;
  const text = `${tr("notify.cannot")} ${problem}`;
  ui.bell.title = text;
  ui.bell.setAttribute("aria-label", text);
}

// The permission can change in the browser's settings while the page is open.
navigator.permissions?.query({ name: "notifications" }).then((s) => s.addEventListener("change", updateBell)).catch(() => {});

/** Turn notifications on (from a click) or off. Returns a text for the user. */
async function setNotifications(on) {
  try {
    return await switchNotifications(on);
  } finally {
    updateBell();
  }
}

async function switchNotifications(on) {
  if (!on) {
    setSetting("notify", false);
    await notify.unsubscribe().catch(() => {});
    await messenger.setPushEndpoint(null).catch(() => {});
    return tr("notify.off");
  }
  const s = notify.support();
  if (s === "ios-install") return tr("notify.ios");
  if (s !== "ok") return tr("notify.unsupported");
  const r = await notify.request();
  if (r !== "granted") return tr(r === "denied" ? "notify.blocked" : "notify.notOn");
  setSetting("notify", true);
  setSetting("notifyPrompted", true);
  try {
    const endpoint = await notify.pushEndpoint(info.push_key);
    if (!endpoint) return tr("notify.noPush");
    await messenger.setPushEndpoint(endpoint);
    return tr("notify.on");
  } catch (x) {
    console.warn("push", x?.message ?? x);
    return tr("notify.pushFailed");
  }
}

const ui = {};

function renderShell() {
  ui.empty = null;
  ui.sideList = h("nav", { class: "side-list", "aria-label": tr("side.conversations") });
  ui.search = h("input", {
    class: "input", type: "search", placeholder: tr("search.placeholder"), "aria-label": tr("search.label"),
    spellcheck: "false", autocomplete: "off", autocapitalize: "off", enterkeyhint: "search",
  });
  ui.search.value = search;
  let wait = 0;
  ui.search.addEventListener("input", () => {
    clearTimeout(wait);
    wait = setTimeout(() => setSearch(ui.search.value), 150);
  });
  // Esc empties the field, and an empty field closes; so does leaving it empty.
  ui.search.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    e.preventDefault();
    if (!ui.search.value) return showSearch(false);
    clearTimeout(wait);
    ui.search.value = "";
    setSearch("");
  });
  ui.search.addEventListener("blur", () => { if (!ui.search.value) showSearch(false); });
  ui.searchRow = h("div", { class: `side-search${search ? "" : " hidden"}`, role: "search" }, ui.search);
  ui.searchBtn = h("button", {
    class: "icon-btn search-btn", "aria-label": tr("search.label"), title: `${tr("search.label")} (${shortcut})`,
    "aria-expanded": String(!!search), onclick: () => showSearch(ui.searchRow.classList.contains("hidden")),
    onmousedown: (e) => e.preventDefault(), // the field keeps the focus, so it is not closed by its blur first
  }, icon("search"));
  ui.filesBtn = h("button", { class: "icon-btn files-btn", "aria-label": tr("files.title"), title: tr("files.title"), "aria-pressed": "false", onclick: () => openFiles() }, icon("folder"));
  ui.foot = h("div", { class: "side-foot" });
  // Not a second `main`: the page's own (index.html) already holds the app.
  ui.main = h("div", { class: "main" });
  ui.net = h("div", { class: "net-banner", role: "status", hidden: true },
    h("span", { class: "dot" }),
    h("span", { class: "net-text", text: tr("net.offline") }),
    h("button", { type: "button", class: "link", text: tr("net.retry"), onclick: () => messenger?.wake(true) }),
  );
  ui.bell = h("button", { class: "icon-btn bell-off", hidden: true, onclick: async () => toast(await setNotifications(true).catch((x) => say(x))) }, icon("bellOff"));
  ui.shell = h(
    "div",
    { class: "shell" },
    h(
      "aside",
      { class: "sidebar" },
      h(
        "div",
        { class: "side-top" },
        h("div", { class: "logo" }, h("span", { class: "logo-name" }, h("img", { src: "icon.svg", alt: "" }), "Murmo"), betaMark()),
        h(
          "div",
          { class: "side-actions" },
          ui.bell,
          ui.searchBtn,
          ui.filesBtn,
          h("button", { class: "icon-btn new-btn", "aria-label": tr("side.newConversation"), title: tr("side.newConversation"), onclick: () => openConversation(null, true) }, icon("plus")),
        ),
      ),
      ui.searchRow,
      ui.sideList,
      ui.foot,
    ),
    ui.main,
    ui.net,
  );
  inApp(true);
  root.replaceChildren(ui.shell);
  updateNet();
  renderSidebar();
  openConversation(current);
  applyInvite();
}

// ── the last message of each conversation, under its name in the list ──────────────────────────────────────────
//
// Read from the encrypted store on this device, once per conversation and again when its messages change.

/** messenger → (conversation → `{ sig, m }`, its last message shown, `m` undefined when there is none). */
const previews = new WeakMap();
const previewWaiting = new Set();
let previewTimer = 0;

function previewsOf() {
  let map = previews.get(messenger);
  if (!map) previews.set(messenger, (map = new Map()));
  return map;
}

/** Read the last message of a conversation again, soon (several changes at once are read once). */
function refreshPreview(conv) {
  previewWaiting.add(conv);
  previewTimer ||= setTimeout(loadPreviews, 50);
}

async function loadPreviews() {
  previewTimer = 0;
  const msgr = messenger;
  if (!msgr) return;
  const map = previewsOf();
  const convs = [...previewWaiting];
  previewWaiting.clear();
  let changed = false;
  for (const conv of convs) {
    const m = (await msgr.messages(conv).catch(() => [])).at(-1);
    if (msgr !== messenger) return;
    const sig = m ? JSON.stringify([m.id, m.kind, m.text ?? null, m.time, m.file?.name ?? null]) : "";
    if (map.get(conv)?.sig === sig) continue;
    map.set(conv, { sig, m });
    changed = true;
  }
  if (changed) renderSidebar();
}

/** What the list says of a message: its text on one line; for a file, picture or disappearing message what it is. */
function previewText(m) {
  if (m.kind === "retracted") return m.dir === "out" ? tr("side.prevYouRemoved") : tr("msg.theyRemoved", { name: personName(m.conv) });
  if (m.kind === "ephemeral") return tr("side.prevEphemeral");
  const f = m.file;
  if (f) {
    if (f.mime === "image/gif") return tr("side.prevGif");
    if (p.IMAGE_TYPES.includes(f.mime)) return tr("side.prevPicture");
    if (p.VIDEO_TYPES.includes(f.mime)) return tr("side.prevVideo");
    return tr("side.prevFile", { name: f.name ?? "" });
  }
  return (m.text ?? "").slice(0, 300).replace(/\s+/g, " ").trim();
}

/** A time in the list: the time of day for today, else the day. */
function listTime(t) {
  return h("time", { datetime: i18n.iso(t), title: i18n.dateTime(t), text: i18n.daysAgo(t) === 0 ? clock(t) : dayLabel(t) });
}

/** A conversation in the sidebar. */
function convItem(c) {
  const [name, tag] = splitHandle(c.handle);
  const map = previewsOf();
  if (!map.has(c.account)) refreshPreview(c.account);
  const last = map.get(c.account)?.m;
  const unread = c.state === "accepted" && messenger.isUnread(c.account);
  const title = h("span", { class: "name" }, name, h("span", { class: "tag", text: tag }));
  return h(
    "button",
    { class: `conv${c.account === current ? " on" : ""}${unread ? " is-unread" : ""}`, onclick: () => openConversation(c.account) },
    h("span", { class: "avatar small", text: name.slice(0, 1).toUpperCase() }),
    last
      ? h(
          "span",
          { class: "hit-body" },
          h("span", { class: "hit-top" }, title, listTime(last.time)),
          h("span", { class: "snippet", dir: "auto" }, last.dir === "out" && last.kind !== "retracted" ? h("span", { class: "you", text: tr("search.you") }) : null, previewText(last)),
        )
      : title,
    c.state === "incoming" ? h("span", { class: "badge", text: tr("side.badgeNew") }) : null,
    c.state === "outgoing" ? h("span", { class: "badge muted", text: tr("side.badgeWaiting") }) : null,
    unread ? h("span", { class: "unread", "aria-label": tr("side.unread") }) : null,
    c.fork ? h("span", { class: "badge", text: "!" }) : null,
  );
}

function renderSidebar() {
  updateTitle();
  if (!ui.sideList || !messenger) return;
  ui.filesBtn?.setAttribute("aria-pressed", String(!!filesView && !filesView.conv));
  updateBell();
  renderFoot();
  if (search) return renderSearch();
  const all = messenger.contactList().sort((a, b) => (b.updated ?? 0) - (a.updated ?? 0));
  const incoming = all.filter((c) => c.state === "incoming");
  const convs = all.filter((c) => c.state === "accepted" || c.state === "outgoing");
  const blocked = all.filter((c) => c.state === "blocked");
  const item = convItem;
  put(ui.sideList,
    incoming.length ? h("div", { class: "side-head", text: tr("side.requests") }) : null,
    ...incoming.map(item),
    h("div", { class: "side-head", text: tr("side.conversations") }),
    ...(convs.length
      ? convs.map(item)
      : [emptyList()]),
    blocked.length ? h("div", { class: "side-head", text: tr("side.blocked") }) : null,
    ...blocked.map(item),
  );
}

/**
 * The list without conversations. On a narrow screen it is the start page, so it also has what the start beside it
 * shows on a wide one: your identifier with "Invite someone", and the reminder while this is the only device. Made
 * once per shell, since the list is drawn again often.
 */
function emptyList() {
  ui.empty ??= h(
    "div",
    { class: "empty" },
    h("p", { class: "hint", text: tr("side.none") }),
    h("button", { class: "btn primary", text: tr("side.newConversation"), onclick: () => openConversation(null, true) }),
    h("div", { class: "narrow-only" }, mineCard(), singleDeviceReminder()),
    about(),
  );
  return ui.empty;
}

// ── search (DESIGN.md §6.9) ──────────────────────────────────────────────────────────────────────────────────────
// Messages are stored encrypted on the device and the server never sees them, so the search runs here: over the
// decrypted texts and file names of every conversation, while a query is typed. Disappearing messages are not
// searched. What has been decrypted for it is kept per conversation while the search is open (dropped when a
// conversation changes) and forgotten when the field is emptied.

const SEARCH_MAX = 100;
/** conversation → its searchable messages, newest first: `{ id, time, dir, text, folded }`. */
const searchCache = new Map();
let searchSeq = 0;

const fold = (s) => s.replace(/\s+/g, " ").toLocaleLowerCase();

const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl+K";

/** Open the search field (and put the cursor in it), or close it and empty it. */
function showSearch(on) {
  if (!ui.searchRow) return;
  ui.searchRow.classList.toggle("hidden", !on);
  ui.searchBtn.setAttribute("aria-expanded", String(on));
  if (on) {
    // On a narrow screen the list is behind an open conversation: back to it.
    if (current && matchMedia("(max-width: 760px)").matches) closeConversation();
    ui.search.focus();
    ui.search.select();
  } else {
    ui.search.value = "";
    setSearch("");
  }
}
addEventListener("keydown", (e) => {
  if (e.key.toLowerCase() !== "k" || !(e.ctrlKey || e.metaKey) || e.shiftKey || e.altKey || !ui.searchRow?.isConnected) return;
  if (document.querySelector("dialog[open]")) return;
  e.preventDefault();
  showSearch(true);
});

function setSearch(q) {
  const next = q.trim().replace(/\s+/g, " ");
  if (next === search) return;
  search = next;
  if (!search) searchCache.clear();
  renderSidebar();
}

/** The messages of a conversation that a search looks in. */
async function searchable(conv) {
  let list = searchCache.get(conv);
  if (list) return list;
  list = [];
  for (const m of await messenger.messages(conv)) {
    const text = m.kind === "text" ? m.text : m.kind === "file" ? m.file?.name : null;
    if (!text) continue;
    const one = text.replace(/\s+/g, " ").trim();
    list.push({ id: m.id, time: m.time, dir: m.dir, text: one, folded: fold(one) });
  }
  list.reverse();
  searchCache.set(conv, list);
  return list;
}

/** A line of a found text: some words before the match, the match marked, what follows (cut off by the list). */
function snippet(text, q) {
  const at = fold(text).indexOf(q);
  // Lower case can change the length of a few letters; then the place is not known and the text is shown unmarked.
  if (at < 0 || fold(text).length !== text.length) return [text];
  let from = Math.max(0, at - 28);
  if (from > 0) {
    const space = text.indexOf(" ", from);
    from = space >= 0 && space < at ? space + 1 : from;
  }
  return [from > 0 ? `…${text.slice(from, at)}` : text.slice(0, at), h("mark", { text: text.slice(at, at + q.length) }), text.slice(at + q.length)];
}

async function renderSearch() {
  const seq = ++searchSeq;
  const q = fold(search);
  const all = messenger.contactList().filter((c) => c.state !== "declined").sort((a, b) => (b.updated ?? 0) - (a.updated ?? 0));
  const people = all.filter((c) => fold(c.handle).includes(q));
  const hits = [];
  for (const c of all) {
    const list = await searchable(c.account);
    if (seq !== searchSeq) return;
    for (const m of list) if (m.folded.includes(q)) hits.push({ c, m });
  }
  if (seq !== searchSeq || !ui.sideList) return;
  hits.sort((a, b) => b.m.time - a.m.time);
  const hit = ({ c, m }) => {
    const [name, tag] = splitHandle(c.handle);
    return h(
      "button",
      { class: "conv hit", onclick: () => { jumpTo = m.id; openConversation(c.account); } },
      h("span", { class: "avatar small", text: name.slice(0, 1).toUpperCase() }),
      h(
        "span",
        { class: "hit-body" },
        h("span", { class: "hit-top" },
          h("span", { class: "name" }, name, h("span", { class: "tag", text: tag })),
          h("time", { datetime: i18n.iso(m.time), title: i18n.dateTime(m.time), text: i18n.daysAgo(m.time) === 0 ? clock(m.time) : dayLabel(m.time) })),
        h("span", { class: "snippet", dir: "auto" }, m.dir === "out" ? h("span", { class: "you", text: tr("search.you") }) : null, ...snippet(m.text, q)),
      ),
    );
  };
  put(ui.sideList,
    people.length ? h("div", { class: "side-head", text: tr("side.conversations") }) : null,
    ...people.map(convItem),
    hits.length ? h("div", { class: "side-head", text: tr("search.messages") }) : null,
    ...hits.slice(0, SEARCH_MAX).map(hit),
    hits.length > SEARCH_MAX ? h("p", { class: "hint search-more", text: tr("search.more", { n: i18n.num(SEARCH_MAX) }) }) : null,
    !people.length && !hits.length ? h("p", { class: "hint search-none", text: tr("search.none") }) : null,
  );
}

// A lost connection is said above everything (on a phone the sidebar's "Connecting…" is hidden inside a
// conversation), after a grace period so a quick reconnect does not flash it.
const NET_GRACE = 2500;
let netTimer = 0;
function updateNet() {
  if (!ui.net) return;
  // Refused for good (the server does not take this device's login): said at once, and not retried on its own soon.
  const refused = messenger?.status === "refused";
  ui.net.querySelector(".net-text").textContent = refused ? tr("net.refused") : tr("net.offline");
  if (refused) {
    clearTimeout(netTimer);
    netTimer = 0;
    ui.net.hidden = false;
    return;
  }
  const down = messenger?.status === "offline";
  if (!down) {
    clearTimeout(netTimer);
    netTimer = 0;
    ui.net.hidden = true;
    return;
  }
  if (!ui.net.hidden || netTimer) return;
  netTimer = setTimeout(() => {
    netTimer = 0;
    if (messenger?.status === "offline") ui.net.hidden = false;
  }, NET_GRACE);
}

function renderFoot() {
  const [name] = splitHandle(messenger.handle);
  put(ui.foot,
    h("div", { class: "avatar", text: name.slice(0, 1).toUpperCase() }),
    h(
      "div",
      { class: "me" },
      h("div", { class: "h", text: messenger.handle, title: tr("side.copyHint"), onclick: copyHandle }),
      h("div", { class: "s" }, h("span", { class: `dot${messenger.status === "online" ? " on" : ""}` }), tr(messenger.status === "online" ? "side.online" : "side.connecting"), homeLabel(messenger.home) ? ` · ${homeLabel(messenger.home)}` : ""),
    ),
    h("button", { class: "icon-btn", "aria-label": tr("side.account"), title: tr("side.account"), onclick: showAccountMenu }, icon("more")),
  );
}

// On a narrow screen the list of conversations is the start page and a conversation covers it; the browser's back
// button (and the arrow) lead back to the list.
let pushed = false;
function closeConversation() {
  if (pushed) history.back();
  else openConversation(null);
}
addEventListener("popstate", () => {
  if (location.hash.startsWith("#add=")) return; // an invite link opened in this tab: "hashchange" takes it
  // Back with a dialog open (a picture, a menu) closes the dialog and stays where it was.
  const open = document.querySelector("dialog[open]");
  if (open) {
    open.close();
    if (ui.shell?.classList.contains("chat")) history.pushState({ murmo: 1 }, "");
    return;
  }
  pushed = false;
  if (messenger && ui.shell) openConversation(null);
});

function topbar(...children) {
  return h(
    "div",
    { class: "topbar" },
    h("button", { class: "icon-btn back-btn", "aria-label": tr("side.back"), onclick: closeConversation }, icon("back")),
    ...children,
  );
}

/** What of a contact decides how its conversation is drawn (besides the messages). */
function shape(c) {
  return c ? `${c.account}|${c.state}|${!!c.fork}|${c.devicesChanged ?? 0}|${c.retention ?? 0}` : "";
}

/** The open contact changed (a request was accepted, a block, new devices): draw the conversation again. */
function refreshConversation() {
  if (!current || !ui.main) return;
  const c = messenger.contacts.get(current);
  if (shape(c) === ui.shape) return;
  const draft = ui.main.querySelector(".composer textarea")?.value ?? "";
  openConversation(c && c.state !== "declined" ? current : null);
  const ta = ui.main.querySelector(".composer textarea");
  if (ta && draft) {
    ta.value = draft;
    ta.dispatchEvent(new Event("input"));
  }
}

/** Open a conversation, or with `null` the start (`form`: the new-conversation form, also on a narrow screen). */
function openConversation(account, form = false) {
  closeFiles();
  current = account && messenger.contacts.has(account) ? account : null;
  revokeViewUrls();
  msgNodes.clear();
  imgNodes.clear();
  const covering = !!current || form;
  ui.shell.classList.toggle("chat", covering);
  if (covering && !pushed) {
    history.pushState({ murmo: 1 }, "");
    pushed = true;
  }
  if (current) messenger.markRead(current).catch(() => {});
  renderSidebar();
  const c = current && messenger.contacts.get(current);
  ui.shape = shape(c);
  if (!c) return renderWelcome();
  const [name, tag] = splitHandle(c.handle);
  ui.thread = h("div", { class: "thread" });
  ui.scroll = h("div", { class: "scroll" }, ui.thread);
  ui.older = null;
  threadFrom = null;
  threadView = { stored: [], start: 0 };
  holdThread();
  const bot = h("span", { class: "badge bot", hidden: true, title: tr("bot.hint"), text: tr("bot.badge") });
  markBot(c, bot);
  const head = topbar(
    h("div", { class: "title" }, name, h("span", { class: "tag", text: tag }), bot, homeLabel(c.home) ? h("span", { class: "home", text: ` · ${homeLabel(c.home)}` }) : null, c.retention ? h("span", { class: "home", title: tr("conv.retentionTitle"), text: tr("conv.retention", { time: retentionLabel(c.retention) }) }) : null),
    c.state === "accepted" ? h("button", { class: "btn ghost small safety-btn", "aria-label": tr("conv.safety"), title: tr("conv.safety"), onclick: () => showSafety(c) }, icon("shield"), h("span", { class: "wide", text: tr("conv.safety") })) : null,
    h("button", { class: "btn ghost small wide files-open", title: tr("files.ofConversation"), onclick: () => openFiles(c.account, c.account) }, icon("folder"), h("span", { text: tr("files.title") })),
    h("button", { class: "icon-btn", "aria-label": tr("conv.more"), onclick: () => showContactMenu(c) }, icon("more")),
  );
  const parts = [head];
  if (c.fork) parts.push(h("div", { class: "banner warn", text: tr("err.fork") }));
  else if (c.devicesChanged && c.state === "accepted") {
    parts.push(
      h(
        "div",
        { class: "banner dismissible" },
        h("span", { text: tr("conv.devicesChanged", { handle: c.handle }) }),
        h("button", { class: "icon-btn", "aria-label": tr("conv.dismiss"), title: tr("conv.dismiss"), onclick: () => messenger.acknowledgeDevices(c.account) }, icon("close")),
      ),
    );
  }
  parts.push(ui.scroll);
  if (c.state === "incoming") parts.push(requestBox(c));
  else if (c.state === "outgoing") parts.push(h("div", { class: "request-box", text: tr("conv.requested", { handle: c.handle }) }));
  else if (c.state === "blocked") parts.push(h("div", { class: "request-box" }, h("span", { text: tr("conv.blocked") }), h("button", { class: "btn small", text: tr("conv.unblock"), onclick: () => messenger.setState(c.account, "accepted").then(() => openConversation(c.account)) })));
  else parts.push(composer(c));
  put(ui.main,...parts);
  renderSeq = 0;
  renderThread();
}

/** Show `el` (a mark or a note) once `c` is known to be a bot (DESIGN.md §16.2). */
function markBot(c, el) {
  messenger.isBot(c.account).then(
    (yes) => {
      if (yes) el.hidden = false;
    },
    () => {},
  );
}

function requestBox(c) {
  const bot = h("p", { class: "hint", hidden: true, text: tr("bot.request") });
  markBot(c, bot);
  return h(
    "div",
    { class: "request-box" },
    h("strong", { text: c.handle }),
    h("span", { text: tr("conv.wantsToWrite") }),
    bot,
    h("p", { class: "hint", text: tr("conv.untilAccepted") }),
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn primary", text: tr("conv.accept"), onclick: () => messenger.accept(c.account).then(() => openConversation(c.account), (x) => toast(say(x))) }),
      h("button", { class: "btn", text: tr("conv.decline"), onclick: () => messenger.setState(c.account, "declined").then(() => openConversation(null)) }),
      h("button", { class: "btn danger", text: tr("conv.block"), onclick: () => confirmBlock(c).then((yes) => yes && openConversation(null)) }),
    ),
  );
}

/** The start of the main pane: add a conversation by exact identifier. */
function renderWelcome() {
  ui.thread = null;
  const input = h("input", { class: "input", id: "new-handle", placeholder: tr("common.handlePlaceholder"), spellcheck: "false", autocomplete: "off", autocapitalize: "off", enterkeyhint: "next" });
  const note = h("input", { class: "input", id: "new-note", placeholder: tr("new.notePlaceholder"), maxlength: 500, enterkeyhint: "send" });
  const err = h("div", { class: "error", role: "alert" });
  const send = h("button", { class: "btn primary", type: "submit", text: tr("new.send") });
  const form = h(
    "form",
    {
      class: "card newconv",
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = "";
        if (!input.value.trim()) return input.focus();
        send.disabled = true;
        try {
          const c = await messenger.request(input.value.trim(), note.value.trim());
          openConversation(c.account);
        } catch (x) {
          err.textContent = say(x);
          send.disabled = false;
        }
      },
    },
    h("p", { class: "hint", text: tr("new.hint") }),
    h("div", { class: "field" }, h("label", { for: "new-handle", text: tr("common.handle") }), input),
    h("div", { class: "field" }, h("label", { for: "new-note", text: tr("new.note") }), note),
    err,
    send,
  );
  // Wanted (the default) but the browser's question was dismissed: offer it again here.
  const offered = settings().notify && settings().notifyPrompted && notify.support() === "ok" && notify.permission() === "default";
  const offer = !offered
    ? null
    : h(
        "div",
        { class: "card offer" },
        h("div", {}, h("strong", { text: tr("new.notifyTitle") }), h("div", { class: "hint", text: tr("new.notifyText") })),
        h("button", { class: "btn small", text: tr("common.notNow"), onclick: () => { setSetting("notify", false); offer.remove(); } }),
        h("button", { class: "btn small primary", text: tr("new.notifyOn"), onclick: async () => { offer.remove(); toast(await setNotifications(true)); } }),
      );
  put(ui.main,
    topbar(h("h1", { class: "title", text: tr("side.newConversation") })),
    h(
      "div",
      { class: "welcome" },
      h(
        "div",
        { class: "welcome-inner" },
        form,
        mineCard(),
        offer,
        singleDeviceReminder(),
        about(),
      ),
    ),
  );
  if (matchMedia("(min-width: 761px)").matches || ui.shell.classList.contains("chat")) input.focus();
}

/**
 * A reminder while the account has only this device: if its browser data is lost, nobody can approve a new device,
 * and only the recovery card (with the history lost) gets the account back. Filled in once the list is known.
 */
function singleDeviceReminder() {
  const slot = h("div", { hidden: true });
  if (settings().singleDeviceSeen) return slot;
  messenger.ownList().then(
    (own) => {
      // A paper key can approve a new device, so the account is not lost with this one (§4.5).
      if (own.present.length !== 1) return;
      slot.hidden = false;
      slot.replaceChildren(
        h(
          "div",
          { class: "card offer" },
          h(
            "div",
            {},
            h("strong", { text: tr("lone.title") }),
            h("div", { class: "hint", text: tr("lone.text") }),
          ),
          h(
            "div",
            { class: "btns" },
            h("button", { class: "btn small primary", text: tr("lone.make"), onclick: () => showPaperKey(() => slot.remove()) }),
            h("button", { class: "btn small", text: tr("common.notNow"), onclick: () => { setSetting("singleDeviceSeen", true); slot.remove(); } }),
          ),
        ),
      );
    },
    () => {},
  );
  return slot;
}

/** How a disappearing message's timer is said: "15 s", "1 min", "1 tim". */
function ttlLabel(t) {
  return t < 60 ? tr("ttl.s", { n: i18n.num(t) }) : t < 3600 ? tr("ttl.min", { n: i18n.num(t / 60) }) : tr("ttl.h", { n: i18n.num(t / 3600) });
}

/** What is left of a countdown, short: "14 s", "4:59", "59 min". */
function remainingLabel(ms) {
  const s = Math.max(0, Math.ceil(ms / 1000));
  if (s < 60) return tr("ttl.s", { n: s });
  if (s < 600) return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, "0")}`;
  return s < 3600 ? tr("ttl.min", { n: Math.ceil(s / 60) }) : tr("ttl.h", { n: Math.ceil(s / 3600) });
}

function composer(c) {
  const name = splitHandle(c.handle)[0];
  // On a touch screen the keyboard shows a return key, not "send": Enter makes a new line there (see keydown below).
  const ta = h("textarea", { rows: 1, enterkeyhint: canHover() ? "send" : "enter" });
  // The timer stays on for this conversation until it is turned off (kept on this device only).
  let ttl = messenger.timer(c.account);
  const file = h("input", { type: "file", class: "hidden", multiple: true });
  const send = h("button", { class: "send", "aria-label": tr("compose.send"), disabled: true }, icon("send"));
  const grow = () => {
    ta.style.height = "auto";
    ta.style.height = `${Math.min(ta.scrollHeight, 240)}px`;
    send.disabled = !ta.value.trim();
  };
  const sendNow = async (text, id, t = ttl) => {
    try {
      if (t) await messenger.sendEphemeral(c.account, text, t, id);
      else await messenger.sendText(c.account, text, id);
    } catch (x) {
      // Some devices got it already: it stays in the thread (marked unsent) instead of coming back to be sent again.
      if (!x?.partial && !ta.value.trim()) {
        ta.value = text;
        grow();
      }
      toast(say(x));
    }
  };
  const submit = async () => {
    const text = ta.value.trim();
    if (!text) return;
    ta.value = "";
    grow();
    if (settings().undoSend) holdForUndo(text);
    else await sendNow(text);
  };
  // "Ångra": the text is shown in the thread like a sent message, with an undo button where the menu would be, and
  // is encrypted and sent only after UNDO_SEND ms. It is sent under the id it is shown with, so the node stays.
  const holdForUndo = (text) => {
    const id = p.b64(p.random(16));
    const t = ttl; // the timer as it was when the message was written
    const e = {
      m: { id, conv: c.account, dir: "out", time: p.now(), kind: t ? "ephemeral" : "text", text, held: true, ...(t ? { ttl: t } : {}) },
      fire: async () => {
        if (e.m.firing) return;
        clearTimeout(timer);
        e.m = { ...e.m, firing: true }; // shown without the undo button from now on
        renderThread();
        await sendNow(text, id, t);
        heldMsgs.delete(id);
        renderThread();
      },
      undo: () => {
        if (e.m.firing) return;
        clearTimeout(timer);
        heldMsgs.delete(id);
        renderThread();
        // Taken back before it was sent: nothing left this device. The text returns to an empty composer.
        if (!ta.value.trim()) {
          ta.value = text;
          grow();
          ta.focus();
        } else toast(tr("compose.notSent"));
      },
    };
    const timer = setTimeout(e.fire, UNDO_SEND);
    heldMsgs.set(id, e);
    renderThread();
  };
  // Files on their way, one row each above the composer: name, how far it has come, then how it went.
  const uploads = h("div", { class: "uploads", role: "status", "aria-live": "polite" });
  // `note`: told before the file is sent (that the server cannot keep it).
  const upload = async (name, run, note = null) => {
    const bar = h("progress", { max: 1, value: 0 });
    const state = h("span", { class: "state", text: tr("compose.preparing") });
    const label = h("span", { class: "name", dir: "auto", text: name });
    const row = h("div", { class: "upload" }, h("span", { class: "spinner" }), label, state, note ? h("span", { class: "note", text: note }) : null, bar);
    uploads.append(row);
    let id = null;
    const finish = (kind, text, ms) => {
      const close = h("button", { type: "button", class: "close-up", "aria-label": tr("common.close"), title: tr("common.close"), onclick: () => row.remove() }, icon("close"));
      row.className = `upload ${kind}`;
      put(row, h("span", { class: "mark", "aria-hidden": "true", text: kind === "fail" ? "!" : kind === "ok" ? "✓" : "…" }), label, h("span", { class: "state", text }), close);
      setTimeout(() => row.remove(), ms);
    };
    try {
      const r = await run(({ phase, done, total, id: mid }) => {
        const share = total ? done / total : 1;
        if (phase === "read") {
          state.textContent = tr("compose.preparing");
          bar.value = 0.15 * share;
          return;
        }
        if (!id) {
          id = mid;
          sending.set(id, share);
          if (current === c.account) renderThread();
        }
        sending.set(id, share);
        state.textContent = tr("compose.sending", { pct: percent(share) });
        bar.value = 0.15 + 0.85 * share;
        showSending(id);
      });
      if (r.ask) finish("ok", tr("compose.asked"), 7000);
      else if (r.live) finish("ok", tr("compose.sent"), 2500);
      else if (r.queued) finish("wait", tr("compose.queued"), 7000);
      else if (r.tooBig) finish("wait", tr("compose.laterTooBig", { size: bytes(Math.max(0, queueMaxFile() ?? 0)) }), 12000);
      else finish("wait", tr("compose.later"), 7000);
    } catch (x) {
      finish("fail", say(x), 12000);
    } finally {
      if (id) {
        sending.delete(id);
        transfers.delete(`out:${id}`);
        if (current === c.account) renderThread();
      }
    }
  };
  const sendFiles = async (files) => {
    // With the timer on, only pictures (shown in the thread) can go, as disappearing pictures.
    const t = ttl;
    const ok = t ? files.filter((f) => p.inlineImage(f.type, f.size)) : files;
    if (ok.length < files.length) toast(tr("err.ephemeral_files"));
    // Whether the server could keep a file for devices that are away is known before it is sent: said in its row.
    const max = settings().fileQueue ? queueMaxFile() : null;
    for (const f of ok) {
      const note = max !== null && f.size > max && f.size <= p.MAX_FILE ? tr("compose.tooBigToQueue", { size: bytes(Math.max(0, max)) }) : null;
      await upload(f.name, (progress) => messenger.sendFile(c.account, f, progress, t), note);
    }
  };
  /** Put text where the cursor is (or over the selection), and keep the cursor after it. */
  const insert = (text) => {
    const start = ta.selectionStart ?? ta.value.length;
    const end = ta.selectionEnd ?? start;
    ta.setRangeText(text, start, end, "end");
    grow();
    if (canHover()) ta.focus();
  };
  ta.addEventListener("input", grow);
  ta.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || e.shiftKey || e.isComposing) return;
    // On a touch screen (no Shift+Enter there) and inside an open code block (```), Enter is a new line and the send
    // button sends; Ctrl+Enter or ⌘+Enter still sends (DESIGN.md §6.10).
    if (!(e.ctrlKey || e.metaKey) && (!canHover() || code.inFence(ta.value.slice(0, ta.selectionStart ?? ta.value.length)))) return;
    e.preventDefault();
    submit();
  });
  ta.addEventListener("paste", (e) => {
    const fs = [...(e.clipboardData?.files ?? [])];
    if (fs.length) { e.preventDefault(); sendFiles(fs); }
  });
  send.addEventListener("click", submit);
  file.addEventListener("change", () => { sendFiles([...file.files]); file.value = ""; });
  // For something shared from another app (offerShare): the text waits in the field, files go when the user says so.
  ui.compose = { account: c.account, sendFiles, setText: (text) => { ta.value = text; grow(); ta.focus(); } };

  // One panel above the composer at a time: the emoji or the user's GIFs.
  const panel = h("div", { class: "picker hidden", role: "region", "aria-label": tr("compose.panel") });
  let open = null;
  let seq = 0;
  let urls = []; // object URLs of the GIFs shown, revoked when the panel closes
  const emojiBtn = h("button", { class: "icon-btn", type: "button", "aria-label": tr("compose.emoji"), title: tr("compose.emoji"), "aria-expanded": "false" }, icon("smile"));
  const gifBtn = h("button", { class: "icon-btn gif-btn", type: "button", "aria-label": "GIF", title: tr("compose.yourGifs"), "aria-expanded": "false", text: "GIF" });
  const closePanel = () => {
    open = null;
    panel.classList.add("hidden");
    panel.replaceChildren();
    emojiBtn.setAttribute("aria-expanded", "false");
    gifBtn.setAttribute("aria-expanded", "false");
    for (const u of urls.splice(0)) URL.revokeObjectURL(u);
  };
  const toggle = (which) => {
    if (open === which) return closePanel();
    closePanel();
    open = which;
    const mine = ++seq;
    const alive = () => open === which && seq === mine && wrap.isConnected;
    panel.classList.remove("hidden");
    (which === "emoji" ? emojiBtn : gifBtn).setAttribute("aria-expanded", "true");
    const fail = (x) => { if (alive()) put(panel, h("p", { class: "hint", text: say(x) })); };
    if (which === "emoji") emojiPanel(panel, (e) => insert(e), alive).catch(fail);
    else gifPanel(panel, c, { upload, close: closePanel, alive, track: (u) => urls.push(u) }).catch(fail);
  };
  // The timer: a small menu of choices; while one is on, the button and the composer say so, and files wait.
  const timerBtn = h("button", { class: "icon-btn timer-btn", type: "button", "aria-haspopup": "menu", "aria-expanded": "false" });
  const clipBtn = h("button", { class: "icon-btn", "aria-label": tr("compose.attach"), title: tr("compose.sendFile"), onclick: () => file.click() }, icon("clip"));
  const showTimer = () => {
    put(timerBtn, icon("timer"), ttl ? h("span", { class: "ttl", text: ttlLabel(ttl) }) : null);
    timerBtn.classList.toggle("on", !!ttl);
    const what = ttl ? tr("timer.on", { time: ttlLabel(ttl) }) : tr("timer.off");
    timerBtn.setAttribute("aria-label", what);
    timerBtn.title = what;
    ta.placeholder = ttl ? tr("compose.placeholderEphemeral", { name, time: ttlLabel(ttl) }) : tr("compose.placeholder", { name });
    box?.classList.toggle("ephemeral", !!ttl);
    // With the timer on: pictures only, and no GIFs from the collection.
    gifBtn.disabled = !!ttl;
    gifBtn.title = ttl ? tr("err.ephemeral_gifs") : tr("compose.yourGifs");
    clipBtn.title = ttl ? tr("compose.sendPicture") : tr("compose.sendFile");
    if (ttl) file.accept = p.IMAGE_TYPES.join(",");
    else file.removeAttribute("accept");
    if (ttl && open === "gif") closePanel();
  };
  const setTtl = (t) => {
    ttl = t;
    showTimer();
    messenger.setTimer(c.account, t).catch(() => {});
  };
  timerBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    timerMenu(timerBtn, ttl, (t) => { setTtl(t); if (canHover()) ta.focus(); });
  });
  emojiBtn.addEventListener("click", () => toggle("emoji"));
  gifBtn.addEventListener("click", () => toggle("gif"));
  panel.addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); closePanel(); ta.focus(); } });
  ta.addEventListener("keydown", (e) => { if (e.key === "Escape" && open) closePanel(); });

  const box = h(
    "div",
    { class: "composer" },
    ta,
    h(
      "div",
      { class: "row" },
      clipBtn,
      emojiBtn,
      gifBtn,
      timerBtn,
      h("span", { class: "grow" }),
      send,
    ),
    file,
  );
  showTimer();
  const wrap = h("div", { class: "composer-wrap" }, panel, uploads, box, h("div", { class: "foot-note", text: tr("compose.foot") }));
  // A click outside the panel and its buttons closes it.
  const outside = (e) => {
    if (!wrap.isConnected) return document.removeEventListener("pointerdown", outside);
    if (!open) return;
    if (!panel.contains(e.target) && !emojiBtn.contains(e.target) && !gifBtn.contains(e.target)) closePanel();
  };
  document.addEventListener("pointerdown", outside);
  wrap.addEventListener("dragover", (e) => { e.preventDefault(); box.classList.add("drop"); });
  wrap.addEventListener("dragleave", () => box.classList.remove("drop"));
  wrap.addEventListener("drop", (e) => { e.preventDefault(); box.classList.remove("drop"); sendFiles([...e.dataTransfer.files]); });
  if (canHover()) setTimeout(() => ta.focus()); // not on touch: it would open the keyboard
  return wrap;
}

/** The timer choices by the composer's timer button: Off and EPHEMERAL_TTLS; `pick(seconds)` (0: off). */
function timerMenu(anchor, now, pick) {
  const open = document.querySelector(".timer-menu");
  open?.remove();
  if (open) return; // the button again closes it
  const close = () => {
    menu.remove();
    anchor.setAttribute("aria-expanded", "false");
    document.removeEventListener("pointerdown", outside, true);
    document.removeEventListener("keydown", esc, true);
  };
  const outside = (e) => { if (!menu.contains(e.target) && !anchor.contains(e.target)) close(); };
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); anchor.focus(); } };
  const item = (t) => h("button", {
    type: "button",
    role: "menuitemradio",
    "aria-checked": String(t === now),
    class: t === now ? "on" : "",
    text: t ? ttlLabel(t) : tr("timer.offShort"),
    onclick: () => { close(); pick(t); },
  });
  const menu = h(
    "div",
    { class: "timer-menu", role: "menu", "aria-label": tr("timer.label") },
    h("div", { class: "picker-title", text: tr("timer.title") }),
    h("div", { class: "choices" }, [0, ...EPHEMERAL_TTLS].map(item)),
  );
  anchor.closest(".composer").append(menu);
  anchor.setAttribute("aria-expanded", "true");
  document.addEventListener("pointerdown", outside, true);
  document.addEventListener("keydown", esc, true);
  (menu.querySelector(".on") ?? menu.querySelector("button"))?.focus({ preventScroll: true });
}

/** The emoji picker: recently used first, then the categories (emoji.js); `pick(e)` inserts one. */
async function emojiPanel(panel, pick, alive) {
  let recent = [];
  try {
    recent = (await messenger.recentEmoji()).filter(emoji.known);
  } catch {
    // the list is a convenience; without it the picker starts at the first category
  }
  if (!alive()) return;
  const cats = [...(recent.length ? [{ label: tr("emoji.recent"), icon: null, emoji: recent }] : []), ...emoji.CATEGORIES.map((c) => ({ ...c, label: tr(`emoji.${c.id}`) }))];
  const grid = h("div", { class: "emoji-grid", role: "listbox", "aria-label": tr("compose.emoji") });
  const tabs = h("div", { class: "picker-tabs", role: "tablist" });
  const show = (i) => {
    put(tabs, cats.map((cat, j) =>
      h("button", { type: "button", role: "tab", class: i === j ? "on" : "", "aria-selected": String(i === j), title: cat.label, "aria-label": cat.label, onclick: () => show(j) },
        cat.icon ?? icon("clock")),
    ));
    put(grid, cats[i].emoji.map((e) =>
      h("button", {
        type: "button",
        class: "emoji",
        text: e,
        onclick: () => {
          pick(e);
          recent = emoji.remember(recent, e);
          messenger.setRecentEmoji(recent).catch(() => {});
        },
      }),
    ));
    grid.scrollTop = 0;
  };
  put(panel, tabs, h("div", { class: "picker-title", text: tr("compose.emoji") }), grid);
  show(0);
}

/**
 * The GIF panel: "Mina" (the user's collection, one tap sends one) and, when the server has a GIPHY key, "Sök" (one
 * tap saves a result in the collection). The collection is encrypted on the device and shared with the account's
 * other devices (docs/DESIGN.md §9.2–9.3).
 */
async function gifPanel(panel, c, { upload, close, alive, track }) {
  const body = h("div", { class: "gif-body" });
  const search = info?.giphy?.key ? info.giphy : null;
  const tabs = h("div", { class: "seg gif-tabs", role: "tablist" });
  const show = (which) => {
    put(tabs,
      h("button", { type: "button", role: "tab", class: which === "mine" ? "on" : "", "aria-selected": String(which === "mine"), text: tr("gif.mine"), onclick: () => show("mine") }),
      search ? h("button", { type: "button", role: "tab", class: which === "search" ? "on" : "", "aria-selected": String(which === "search"), text: tr("gif.searchTab"), onclick: () => show("search") }) : null,
    );
    const still = () => alive() && tabs.dataset.on === which;
    tabs.dataset.on = which;
    (which === "mine" ? gifMine(body, c, { upload, close, alive: still, track }) : gifSearch(body, search, { alive: still, track }))
      .catch((x) => { if (still()) put(body, h("p", { class: "hint", text: say(x) })); });
  };
  put(panel, tabs, body);
  show("mine");
}

/** The user's collection: one tap sends a GIF, the cross removes it (on all own devices). */
async function gifMine(box, c, { upload, close, alive, track }) {
  const pickFile = h("input", { type: "file", class: "hidden", accept: "image/gif" });
  const grid = h("div", { class: "gif-grid" });
  let shown = []; // object URLs of this view, replaced on each render
  const render = async () => {
    const list = await messenger.gifs();
    if (!alive()) return;
    if (!list.length) {
      put(grid, h("p", { class: "hint", text: info?.giphy?.key
        ? tr("gif.emptyGiphy")
        : tr("gif.empty") }));
      return;
    }
    const items = [];
    const made = [];
    for (const g of list) {
      const blob = await messenger.gifBlob(g.id);
      const remove = h("button", {
        type: "button",
        class: "gif-remove",
        "aria-label": tr("gif.remove"),
        title: tr("gif.remove"),
        onclick: () => messenger.removeGif(g.id).catch((x) => toast(say(x))),
      }, icon("close"));
      if (!blob) {
        // Saved on another device; the bytes are on their way (or come when that device is connected).
        items.push(h("div", { class: "gif" }, h("div", { class: "gif-send wait", text: tr("gif.fetching"), title: tr("gif.elsewhere") }), remove));
        continue;
      }
      const url = URL.createObjectURL(blob);
      made.push(url);
      items.push(h(
        "div",
        { class: "gif" },
        h("button", {
          type: "button",
          class: "gif-send",
          title: tr("compose.send"),
          onclick: async () => {
            close();
            await upload("GIF", (progress) => messenger.sendGif(c.account, g.id, progress));
          },
        }, h("img", { src: url, alt: tr("gif.saved"), width: String(g.width), height: String(g.height) })),
        remove,
      ));
    }
    if (!alive()) {
      for (const u of made) URL.revokeObjectURL(u);
      return;
    }
    put(grid, items);
    for (const u of shown) URL.revokeObjectURL(u);
    shown = made;
    made.forEach(track);
  };
  // Saved, removed or arrived on another device while the panel is open.
  const onGifs = () => (alive() ? render().catch(() => {}) : messenger.removeEventListener("gifs", onGifs));
  messenger.addEventListener("gifs", onGifs);
  pickFile.addEventListener("change", async () => {
    const files = [...pickFile.files];
    pickFile.value = "";
    for (const f of files) {
      try {
        await messenger.saveGif(f);
      } catch (x) {
        toast(say(x));
        continue;
      }
      await upload(f.name, (progress) => messenger.sendFile(c.account, f, progress));
    }
  });
  put(
    box,
    h(
      "div",
      { class: "picker-head" },
      h("span", { class: "hint", text: tr("gif.tapToSend") }),
      h("button", { type: "button", class: "btn small", text: tr("gif.fromFile"), title: tr("gif.pickFile"), onclick: () => pickFile.click() }),
    ),
    grid,
    pickFile,
  );
  await render();
}

/**
 * Search at GIPHY, straight from the browser. Nothing is asked before the user types; a tap saves a result in the
 * collection. The warning says what GIPHY gets to see.
 */
async function gifSearch(box, config, { alive, track }) {
  const input = h("input", { class: "input", type: "search", placeholder: tr("gif.searchPlaceholder"), enterkeyhint: "search", spellcheck: "false", autocomplete: "off", "aria-label": tr("gif.searchLabel") });
  const grid = h("div", { class: "gif-grid" });
  const status = h("span", { class: "hint", text: tr("gif.minChars") });
  let ctl = null;
  let timer = 0;
  let shown = [];
  const run = async (q) => {
    ctl?.abort();
    ctl = new AbortController();
    const signal = ctl.signal;
    status.textContent = tr("gif.searching");
    let results;
    try {
      results = await giphy.search(config, q, { maxBytes: GIF_MAX_BYTES, signal, lang: i18n.language() });
    } catch (x) {
      if (x?.name === "AbortError" || !alive()) return;
      status.textContent = say(x);
      return;
    }
    if (!alive() || signal.aborted) return;
    status.textContent = tr(results.length ? "gif.tapToSave" : "gif.noHits");
    for (const u of shown) URL.revokeObjectURL(u);
    shown = [];
    put(grid, results.map((r) => {
      const img = h("img", { alt: r.title || tr("gif.fromGiphy") });
      const tile = h("button", {
        type: "button",
        class: "gif-send",
        title: r.title ? tr("gif.saveNamed", { title: r.title }) : tr("gif.saveMine"),
        onclick: async () => {
          if (tile.classList.contains("busy") || tile.classList.contains("saved")) return;
          tile.classList.add("busy");
          try {
            await saveToCollection(await giphy.fetchGif(r.full, GIF_MAX_BYTES));
            tile.classList.add("saved");
          } catch (x) {
            toast(say(x));
          } finally {
            tile.classList.remove("busy");
          }
        },
      }, img, h("span", { class: "gif-ok", "aria-hidden": "true", text: "✓" }));
      // Previews as blobs (fetch, no cookies or referrer): no <img> points at GIPHY.
      giphy.fetchGif(r.preview, GIF_MAX_BYTES, signal).then((b) => {
        if (!alive() || signal.aborted) return;
        const u = URL.createObjectURL(b);
        shown.push(u);
        track(u);
        img.src = u;
      }, () => {});
      return tile;
    }));
  };
  input.addEventListener("input", () => {
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length < 2) {
      ctl?.abort();
      status.textContent = tr("gif.minChars");
      put(grid);
      return;
    }
    timer = setTimeout(() => run(q), 450); // not a request per keystroke
  });
  input.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    e.preventDefault();
    clearTimeout(timer);
    const q = input.value.trim();
    if (q.length >= 2) run(q);
    if (!canHover()) input.blur(); // on a phone: the keyboard goes, the results get the room
  });
  put(
    box,
    // Always there, but one short line: the details open on a tap (a phone has little room with the keyboard up).
    h(
      "details",
      { class: "warn-note", role: "note" },
      h("summary", {}, h("strong", { text: tr("gif.warnTitle") }), tr("gif.warnShort")),
      h("p", { text: tr("gif.warnLong") }),
    ),
    input,
    h("div", { class: "gif-status" }, status, h("span", { class: "giphy-mark", text: "Powered by GIPHY" })),
    grid,
  );
  if (canHover()) input.focus();
}

// ── the thread: the newest messages first, older ones as the user scrolls up ─────────────────────────────────────

/** How many messages are drawn when a conversation opens (few: the newest come at once, older ones as asked for). */
const FIRST_PAGE = 20;
/** How many more are drawn each time the user nears the top. */
const PAGE = 50;
/** How close to the top (px) the user scrolls before the next older page is drawn. */
const OLDER_MARGIN = 600;

/** The order of a conversation's messages (the same as Store.messages). */
function byOrder(a, b) {
  return a.time - b.time || (a.at ?? 0) - (b.at ?? 0) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);
}

/**
 * The open conversation's drawing window: `from` is the oldest message drawn (its time, at and id), or null for the
 * last FIRST_PAGE; `start` is its place in `stored`, the messages read at the last render.
 */
let threadFrom = null;
let threadView = { stored: [], start: 0 };
let loadingOlder = false;

/**
 * Whether the open thread is held at its bottom (the newest message in view), and otherwise the message the user is
 * reading (`scrollAnchor`): when the thread grows or shrinks — a picture's size read, a picture loaded, the window
 * resized — it stays at the bottom, or the message stays where it was. Without this a conversation opened at the
 * bottom was left a bit above it once the pictures above had come.
 */
let pinned = true;
let pinnedTop = 0;
let readAnchor = null;
let anchorFrame = 0;
let threadSizes = null;

function holdThread() {
  const scroll = ui.scroll;
  const thread = ui.thread;
  pinned = true;
  pinnedTop = 0;
  readAnchor = null;
  scroll.addEventListener("scroll", () => {
    if (scroll !== ui.scroll) return;
    // Let go of the bottom only when the thread was moved up: a scroll event can come after the thread has grown
    // (a picture's size read since), and is then further from the bottom without the user having moved.
    const up = scroll.scrollTop < pinnedTop - 1;
    if (scroll.scrollHeight - scroll.scrollTop - scroll.clientHeight < 80) pinned = true;
    else if (up) pinned = false;
    pinnedTop = scroll.scrollTop;
    if (!anchorFrame) {
      anchorFrame = requestAnimationFrame(() => {
        anchorFrame = 0;
        if (scroll === ui.scroll && ui.thread) readAnchor = pinned ? null : scrollAnchor();
      });
    }
    // Older messages as the user scrolls up toward them (not when the app keeps the thread at its bottom).
    if (up && scroll.scrollTop < OLDER_MARGIN) loadOlder();
  }, { passive: true });
  threadSizes?.disconnect();
  threadSizes = null;
  if (typeof ResizeObserver === "undefined") return;
  threadSizes = new ResizeObserver(() => {
    if (scroll !== ui.scroll) return threadSizes?.disconnect();
    if (pinned) pinnedTop = scroll.scrollTop = scroll.scrollHeight;
    else if (readAnchor?.n.isConnected) {
      const moved = readAnchor.n.getBoundingClientRect().top - readAnchor.y;
      if (Math.abs(moved) >= 1) scroll.scrollTop += moved;
    }
  });
  threadSizes.observe(thread);
  threadSizes.observe(scroll);
}

/** The thread was scrolled by the app: whether it is now at the bottom, and what is read. */
function heldAt() {
  pinned = ui.scroll.scrollHeight - ui.scroll.scrollTop - ui.scroll.clientHeight < 80;
  pinnedTop = ui.scroll.scrollTop;
  readAnchor = pinned ? null : scrollAnchor();
}

/** The first message of the thread that is on the screen, and where: to keep it in place when older ones come above. */
function scrollAnchor() {
  const top = ui.scroll.getBoundingClientRect().top;
  // A message, not a day's heading or the "older" button: those move or go when older messages come.
  for (const n of ui.thread.querySelectorAll(":scope > .msg")) {
    const r = n.getBoundingClientRect();
    if (r.bottom > top) return { n, y: r.top };
  }
  return null;
}

/** Draw the next PAGE older messages above those shown (their pictures' sizes first, so nothing jumps). */
async function loadOlder() {
  const { stored, start } = threadView;
  if (loadingOlder || !start || !ui.thread) return;
  loadingOlder = true;
  const conv = current;
  try {
    const from = Math.max(0, start - PAGE);
    const pics = stored.slice(from, start).map((m) => m.file).filter((f) => f?.have && p.inlineImage(f.mime, f.size) && !imgSizes.has(f.f));
    // Behind the pictures on the screen (the queue), but the newest of them first.
    const msg = new Map(stored.slice(from, start).filter((m) => m.file).map((m) => [m.file.f, m]));
    await Promise.all(pics.map((f) => picJob("size", msg.get(f.f), () => messenger.imageSize(f.f), null, true).then((s) => { if (p.imageFits(s)) imgSizes.set(f.f, { width: s.width, height: s.height }); }, () => {})));
    if (conv !== current) return;
    const m = stored[from];
    threadFrom = { time: m.time, at: m.at, id: m.id };
    await renderThread();
  } finally {
    loadingOlder = false;
  }
  // Still near the top (a fast scroll, a tall screen): one more page.
  if (conv === current && ui.scroll && ui.scroll.scrollTop < OLDER_MARGIN) loadOlder();
}

let renderSeq = 0;
/** Messages from one side form a run (closer together, one time) within RUN_GAP of each other and RUN_SPAN in all (s). */
const RUN_GAP = 2 * 60;
const RUN_SPAN = 5 * 60;
async function renderThread() {
  if (!ui.thread || !current) return;
  const seq = ++renderSeq;
  const conv = current;
  const stored = await messenger.messages(conv);
  if (seq !== renderSeq || conv !== current) return;
  const nearBottom = pinned || ui.scroll.scrollHeight - ui.scroll.scrollTop - ui.scroll.clientHeight < 80;
  // Only the newest messages are drawn at first; the window reaches back to `threadFrom` once the user has scrolled
  // up. At the bottom again, a window grown long goes back to the last FIRST_PAGE (a smaller page to keep up to date).
  // (Only when well more than a screen: a page that does not fill one would be asked for again at once.)
  if (nearBottom && seq > 1 && !jumpTo && threadFrom && stored.length - threadView.start > 2 * PAGE && ui.scroll.scrollHeight > 3 * ui.scroll.clientHeight) threadFrom = null;
  let start = Math.max(0, stored.length - FIRST_PAGE);
  if (threadFrom) {
    const i = stored.findIndex((m) => byOrder(m, threadFrom) >= 0);
    if (i >= 0) start = Math.min(start, i);
  }
  // Opened from a search hit: the window reaches back to it.
  const hit = jumpTo ? stored.findIndex((m) => m.id === jumpTo) : -1;
  if (hit >= 0 && hit < start) start = Math.max(0, hit - 10);
  if (start < stored.length) threadFrom = { time: stored[start].time, at: stored[start].at, id: stored[start].id };
  threadView = { stored, start };
  // Texts waiting for "Ångra" come last, until the sent message (same id) is stored.
  const ids = new Set(stored.map((m) => m.id));
  const held = [...heldMsgs.values()].map((e) => e.m).filter((m) => m.conv === conv && !ids.has(m.id));
  const msgs = [...stored, ...held];
  const shown = [...stored.slice(start), ...held];
  const anchor = nearBottom || seq === 1 ? null : scrollAnchor();
  const out = [];
  if (start > 0) {
    ui.older ??= h("button", { type: "button", class: "link older", text: tr("conv.older"), onclick: () => loadOlder() });
    out.push(ui.older);
  }
  const seen = new Set();
  let lastDay = "";
  // Said once: the time on the last of a run of messages from one side, and the delivered mark on the newest delivered
  // message of our own (a queued or failed one still says so). A run goes on while each message comes within RUN_GAP
  // of the one before, for at most RUN_SPAN from its first, on one day.
  const joined = [];
  let runStart = 0;
  for (const [i, m] of shown.entries()) {
    const prev = shown[i - 1];
    joined[i] = !!prev && prev.dir === m.dir && m.time - prev.time <= RUN_GAP && m.time - runStart <= RUN_SPAN && i18n.dayKey(prev.time) === i18n.dayKey(m.time);
    if (!joined[i]) runStart = m.time;
  }
  const lastOk = shown.findLast((m) => m.dir === "out" && m.delivered && !m.held && m.kind !== "retracted")?.id;
  for (const [i, m] of shown.entries()) {
    // Grouped by the local calendar day; the label is made when the group first shows ("Today" stays so until the
    // conversation is opened again).
    const d = i18n.dayKey(m.time);
    if (d !== lastDay) {
      let day = msgNodes.get(`day:${d}`)?.node;
      if (!day) msgNodes.set(`day:${d}`, { node: (day = h("div", { class: "day", text: dayLabel(m.time) })) });
      seen.add(`day:${d}`);
      out.push(day);
      lastDay = d;
    }
    const sig = messageSig(m);
    let entry = msgNodes.get(m.id);
    if (entry?.sig !== sig) msgNodes.set(m.id, (entry = { sig, node: message(m) }));
    entry.node.classList.toggle("joined", joined[i]);
    entry.node.classList.toggle("same-time", !!joined[i + 1]);
    entry.node.classList.toggle("quiet", m.dir === "out" && m.id !== lastOk);
    seen.add(m.id);
    out.push(entry.node);
  }
  for (const id of msgNodes.keys()) if (!seen.has(id)) msgNodes.delete(id);
  // Pictures whose message is gone (a disappearing picture, a deletion): let go of them, and close a viewer on one.
  const files = new Set(msgs.map((m) => m.file?.f).filter(Boolean));
  for (const f of [...imgNodes.keys()]) {
    if (files.has(f)) continue;
    imgNodes.delete(f);
    const u = objectUrls.get(f);
    if (u && pictures.get(f)?.url !== u) URL.revokeObjectURL(u);
    objectUrls.delete(f);
    dropPicture(f);
  }
  for (const [f, e] of pictures) if (e.conv === conv && !files.has(f)) dropPicture(f);
  for (const d of document.querySelectorAll("dialog.viewer[data-f]")) if (!files.has(d.dataset.f)) d.close();
  if (!msgs.length) out.push(h("div", { class: "day", text: tr("conv.empty") }));
  reconcile(ui.thread, out);
  if (nearBottom || seq === 1) ui.scroll.scrollTop = ui.scroll.scrollHeight;
  // Scrolled up: what the user was reading stays where it was, whatever came above or below it.
  else if (anchor?.n.isConnected) ui.scroll.scrollTop += anchor.n.getBoundingClientRect().top - anchor.y;
  // Opened from a search hit: the message in the middle, marked for a moment.
  if (jumpTo) {
    const node = msgNodes.get(jumpTo)?.node;
    jumpTo = null;
    if (node) {
      node.scrollIntoView({ block: "center" });
      node.classList.add("found");
      setTimeout(() => node.classList.remove("found"), 2500);
    }
  }
  heldAt();
  watchUnseen();
  tickFuses();
  // Too few messages to fill the screen, so no scrolling up to ask for more: the next page now.
  if (start > 0 && seq === renderSeq && !loadingOlder && ui.scroll.scrollHeight <= ui.scroll.clientHeight + 1) loadOlder();
}

// ── disappearing messages: when they are seen, and their countdown ──────────────────────────────────────────────

/** How long before the end a disappearing message fades and folds away (ms; the same as the CSS animation). */
const DISSOLVE = 3000;
let seenObserver = null;
const inView = new Set(); // received disappearing messages on the screen whose countdown has not started

/** Watch the received disappearing messages of the thread that have not been seen yet. */
function watchUnseen() {
  if (seenObserver?.root !== ui.scroll) {
    seenObserver?.disconnect();
    inView.clear();
    seenObserver = new IntersectionObserver((entries) => {
      for (const e of entries) {
        const id = e.target.dataset.unseen;
        if (!e.target.isConnected) seenObserver.unobserve(e.target); // replaced by a newer drawing of the message
        if (e.isIntersecting && e.target.isConnected) inView.add(id);
        else inView.delete(id);
      }
      markSeen();
    }, { root: ui.scroll, threshold: 0.6 });
  }
  for (const el of ui.thread.querySelectorAll(".msg[data-unseen]")) seenObserver.observe(el);
}

/** Start the countdown of what is on the screen, while the page is visible. */
function markSeen() {
  if (!inView.size || !current || document.visibilityState !== "visible") return;
  const ids = [...inView];
  inView.clear();
  messenger.markSeen(current, ids).catch(() => {});
}
document.addEventListener("visibilitychange", markSeen);

/** Update the countdowns in the thread; the last DISSOLVE ms fade the message out and fold its row away. */
function tickFuses() {
  if (!ui.thread) return;
  const now = Date.now();
  for (const el of ui.thread.querySelectorAll(".fuse[data-end]")) {
    const left = Number(el.dataset.end) - now;
    el.textContent = remainingLabel(left);
    const msg = el.closest(".msg");
    if (left <= DISSOLVE && msg && !msg.classList.contains("dissolve")) {
      msg.style.setProperty("--h", `${msg.offsetHeight}px`);
      msg.style.animationDelay = `${Math.min(0, left - DISSOLVE)}ms`; // opened late: join the animation where it is
      msg.classList.add("dissolve");
    }
  }
}
setInterval(tickFuses, 250);

/** The timer under a disappearing message: the countdown once it runs, before that what it will be. */
function fuseView(m) {
  const s = icon("timer", 12);
  if (m.expires) {
    const end = messenger.deadline(m);
    return h("span", { class: "fuse-wrap", title: tr("timer.running") }, s, h("span", { class: "fuse", "data-end": String(end), text: remainingLabel(end - Date.now()) }));
  }
  const waiting = tr(m.dir === "out" ? "timer.afterDelivery" : "timer.afterReading", { time: ttlLabel(m.ttl) });
  return h("span", { class: "fuse-wrap waiting", title: waiting }, s, h("span", { text: ttlLabel(m.ttl) }));
}

/** Everything `message(m)` shows: when it is the same, the node made before is still right. */
function messageSig(m) {
  const f = m.file;
  return JSON.stringify([
    m.kind, m.text, m.time, m.dir, m.delivered, m.reactions ?? null, m.edited ?? 0, m.held ? (m.firing ? 2 : 1) + (messenger.status === "online" ? 0 : 2) : 0, m.ttl ?? null, m.expires ?? null,
    f ? [f.f, f.have, f.missed ?? null, f.peers ?? null, f.mime === "image/gif" && gifHashes.has(f.sha256)] : null,
    messenger.contacts.get(m.conv)?.state, sending.has(m.id), !!m.outbox, m.failed?.length ?? 0,
  ]);
}

/** "Skickar … %" under an outgoing file on its way, updated in place (no new render for each part). */
function sendingNote(id) {
  const share = sending.get(id);
  return h("span", { class: "pending sending", "data-id": id, text: tr("msg.sending", { pct: percent(share ?? 0) }) });
}

function showSending(id) {
  trackTransfer(`out:${id}`, sending.get(id) ?? 0);
  updateTransfers();
  for (const el of ui.thread?.querySelectorAll(".sending") ?? []) {
    if (el.dataset.id === id) el.textContent = tr("msg.sending", { pct: percent(sending.get(id) ?? 0) });
  }
}

/** The menu under a message: edit (own text, recent), delete for everyone (own, recent) or for me. */
function moreButton(m) {
  const btn = h("button", { type: "button", class: "react-btn more-btn", "aria-label": tr("msg.moreLabel"), title: tr("msg.moreTitle"), "aria-haspopup": "dialog" }, icon("more"));
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    messageMenu(m);
  });
  return btn;
}

/** The undo button of a text waiting to be sent, where the menu of a sent message is. */
function undoButton(m) {
  return h("button", {
    type: "button", class: "undo-btn", "aria-label": tr("compose.undoLabel"), title: tr("compose.undoTitle"),
    onclick: (ev) => { ev.stopPropagation(); heldMsgs.get(m.id)?.undo(); },
  }, icon("undo"));
}

/** Change the text of an own message for everyone. */
function editDialog(m) {
  const ta = h("textarea", { rows: 4, dir: "auto", maxlength: 8000, "aria-label": tr("edit.textLabel") });
  ta.value = m.text ?? "";
  const save = async () => {
    const text = ta.value.trim();
    if (!text) return toast(say({ code: "empty_text" }));
    d.close();
    try {
      await messenger.edit(m.conv, m.id, text);
    } catch (x) {
      toast(say(x));
    }
  };
  ta.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) { e.preventDefault(); save(); }
  });
  const d = dialog(
    h("h2", { text: tr("edit.title") }),
    h("div", { class: "field" }, ta),
    h("p", { class: "hint", text: tr("edit.hint", { name: personName(m.conv) }) }),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() }), h("button", { class: "btn primary", text: tr("common.save"), onclick: save })),
  );
  ta.focus();
  ta.setSelectionRange(ta.value.length, ta.value.length);
}

function messageMenu(m) {
  const forAll = m.kind !== "retracted" && messenger.canRetract(m);
  const canEdit = messenger.canEdit(m);
  const run = async (fn, done) => {
    d.close();
    try {
      await fn();
      toast(done);
    } catch (x) {
      toast(say(x));
    }
  };
  const d = dialog(
    h("h2", { text: tr(m.kind === "retracted" ? "msg.deleteTombstone" : canEdit ? "msg.editOrDelete" : "msg.deleteQuestion") }),
    forAll ? h("p", { class: "hint", text: tr("msg.forAllHint", { name: personName(m.conv) }) }) : null,
    !forAll && m.dir === "out" && m.kind !== "retracted" ? h("p", { class: "hint", text: tr("msg.tooLateHint") }) : null,
    h("p", { class: "hint", text: tr("msg.forMeHint", { name: personName(m.conv) }) }),
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() }),
      canEdit ? h("button", { class: "btn", text: tr("msg.edit"), onclick: () => { d.close(); editDialog(m); } }) : null,
      h("button", { class: "btn danger", text: tr("msg.forMe"), onclick: () => run(() => messenger.deleteForMe(m.conv, m.id), tr("msg.removedForMe")) }),
      forAll ? h("button", { class: "btn danger", text: tr("msg.forAll"), onclick: () => run(() => messenger.retract(m.conv, m.id), tr("msg.removedForAll")) }) : null,
    ),
  );
}

function retractedView(m) {
  const text = m.dir === "out" ? tr("msg.youRemoved") : tr("msg.theyRemoved", { name: personName(m.conv) });
  const meta = h("div", { class: "meta" }, timeView(m.time), moreButton(m));
  return h("div", { class: `msg ${m.dir} retracted` }, h("div", { class: "body", text }), meta);
}

// ── code in messages (DESIGN.md §6.10) ──────────────────────────────────────────────────────────────────────────

/**
 * A text message's body. Without backticks it is one text node, as always; otherwise `code.parse` cuts it into text,
 * inline code and blocks, and each piece becomes text nodes inside fixed elements: nothing from the text becomes
 * markup, a URL or a class other than code.CLASSES.
 */
function textBody(text) {
  const parts = code.parse(text);
  if (parts.length === 1 && parts[0].type === "text") return h("div", { class: emoji.emojiOnly(text) ? "body jumbo" : "body", dir: "auto", text });
  const rich = parts.some((x) => x.type === "block");
  return h(
    "div",
    { class: rich ? "body rich" : "body", dir: "auto" },
    parts.map((x) => (x.type === "text" ? x.text : x.type === "code" ? h("code", { class: "ic", text: x.text }) : codeBlock(x))),
  );
}

/** A fenced block: its language (if any), a copy button, and the code, coloured when the language is known. */
function codeBlock(b) {
  const name = code.label(b.lang, b.label);
  const tokens = code.highlight(b.lang, b.text).map(([c, s]) => (c && code.CLASSES.has(c) ? h("span", { class: `tk-${c}`, text: s }) : s));
  return h(
    "div",
    { class: "codeblock", role: "group", "aria-label": name ? tr("code.blockNamed", { name }) : tr("code.block") },
    h(
      "div",
      { class: "cb-head" },
      h("span", { class: "cb-lang", text: name }),
      h("button", { class: "link cb-copy", type: "button", text: tr("common.copy"), title: tr("code.copyTitle"), onclick: () => copyCode(b.text) }),
    ),
    // Code reads left to right whatever the text around it; the block scrolls sideways rather than wrapping.
    h("pre", { dir: "ltr", tabindex: "0" }, h("code", {}, tokens)),
  );
}

function copyCode(text) {
  const done = () => toast(tr("code.copied"));
  const failed = () => toast(tr("code.copyFailed"));
  if (!navigator.clipboard) return failed();
  navigator.clipboard.writeText(text).then(done, failed);
}

function message(m) {
  if (m.kind === "retracted") return retractedView(m);
  const body = m.file ? fileView(m) : textBody(m.text ?? "");
  const media = m.file ? " media" : "";
  const meta = h("div", { class: "meta" }, timeView(m.time));
  if (m.kind === "ephemeral") meta.append(fuseView(m));
  if (m.edited) meta.append(h("span", { class: "edited", text: tr("msg.edited"), title: tr("msg.editedAt", { when: i18n.dateTime(m.edited) }) }));
  if (m.held) {
    // Waiting for "Ångra": not on the server yet, so no delivery mark. While it is being sent, or when there is no
    // connection to send it on, a pending mark says so (it must not look sent).
    if (m.firing || messenger.status !== "online") meta.append(h("span", { class: "pending held-note", text: tr(messenger.status === "online" ? "msg.sendingText" : "msg.waitingNet") }));
    if (!m.firing) meta.append(undoButton(m));
    return h("div", { class: `msg out held${m.kind === "ephemeral" ? " ephemeral" : ""}` }, body, meta);
  }
  if (sending.has(m.id)) meta.append(sendingNote(m.id));
  else if (m.dir === "out" && m.kind === "file" && m.file?.ask && !m.delivered) meta.append(h("span", { class: "pending", text: tr("msg.awaitingTake") }));
  else if (Messenger.undelivered(m)) {
    meta.append(
      h("span", { class: "pending", text: tr("msg.notYet") }),
      h("button", {
        class: "link",
        text: tr("msg.tryNow"),
        onclick: async () => {
          try {
            toast(tr((await messenger.flushFiles()) ? "msg.sentToast" : "msg.peerAway"));
          } catch (x) {
            toast(say(x));
          }
        },
      }),
    );
  }
  else if (m.dir === "out" && m.outbox) meta.append(h("span", { class: "pending", text: tr("msg.waitingToSend") }));
  else if (m.dir === "out" && m.failed?.length && !m.delivered) {
    meta.append(
      h("span", { class: "pending", text: tr("msg.notDelivered") }),
      h("button", {
        class: "link",
        text: tr("msg.sendAgain"),
        onclick: async () => {
          try {
            toast(tr((await messenger.resend(m.id)) ? "msg.sentToast" : "msg.stillNotDelivered"));
          } catch (x) {
            toast(say(x));
          }
        },
      }),
    );
  }
  else if (m.dir === "out" && m.delivered !== undefined) meta.append(deliveryMark(m));
  if (m.kind === "file" && m.file?.have && m.file.mime === "image/gif") meta.append(saveGifButton(m));
  const canReact = messenger.canReact(m);
  if (canReact) meta.append(reactButton(m));
  meta.append(moreButton(m));
  // A picture carries its time on itself; text ends with it on the last line, as long as it fits there.
  const shown = media ? h("div", { class: "frame" }, body, meta) : [body, meta];
  const node = h("div", { class: `msg ${m.dir}${media}${m.kind === "ephemeral" ? " ephemeral" : ""}` }, shown, reactionsView(m, canReact));
  // A received disappearing message counts down once it has been on the screen (a picture: once it is here).
  if (m.kind === "ephemeral" && m.dir === "in" && !m.expires && (!m.file || m.file.have)) node.dataset.unseen = m.id;
  return node;
}

// ── saving GIFs from a conversation ─────────────────────────────────────────────────────────────────────────────

/** SHA-256 of the GIFs in the collection, to show which GIFs of a conversation are already saved. */
let gifHashes = new Set();
async function refreshGifHashes() {
  gifHashes = new Set((await messenger.gifs()).map((g) => g.sha256));
}

/** Save a GIF (a Blob) in the collection and say how it went; throws what Messenger.saveGif throws. */
async function saveToCollection(blob) {
  const r = await messenger.saveGif(blob);
  toast(tr(r === "exists" ? "gif.exists" : "gif.savedToast"));
}

/** "Spara GIF" under a GIF in the thread (also in the viewer): into the collection, on all own devices. */
function saveGifButton(m) {
  const saved = gifHashes.has(m.file.sha256);
  return h("button", {
    type: "button",
    class: saved ? "save-gif-inline saved" : "save-gif-inline",
    text: tr(saved ? "gif.savedMark" : "gif.saveButton"),
    title: tr(saved ? "gif.inMine" : "gif.saveMine"),
    disabled: saved,
    onclick: async (e) => {
      const btn = e.currentTarget;
      btn.disabled = true;
      try {
        await saveToCollection(await messenger.fileBlob(m.file.f, "image/gif"));
      } catch (x) {
        btn.disabled = false;
        toast(say(x));
      }
    },
  });
}

// ── reactions ───────────────────────────────────────────────────────────────────────────────────────────────────

/** The reactions offered with one tap; the rest of the emoji are one more tap away. */
const QUICK_REACTIONS = ["👍", "❤️", "😂", "😮", "😢", "🙏"];

async function react(m, e) {
  try {
    await messenger.react(m.conv, m.id, e);
  } catch (x) {
    toast(say(x));
  }
}

function personName(account) {
  if (account === messenger.me.account) return tr("common.you");
  return splitHandle(messenger.contacts.get(account)?.handle ?? "")[0] || tr("common.someoneName");
}

/** The reactions under a message: one chip per emoji; tapping one's own takes it back, another's adds the same. */
function reactionsView(m, canReact) {
  const by = new Map();
  for (const [who, r] of Object.entries(m.reactions ?? {})) {
    if (!r?.e) continue;
    if (!by.has(r.e)) by.set(r.e, []);
    by.get(r.e).push(who);
  }
  if (!by.size) return null;
  return h("div", { class: "reactions" }, [...by].map(([e, who]) => {
    const mine = who.includes(messenger.me.account);
    const names = who.map(personName).join(", ");
    return h("button", {
      type: "button",
      class: mine ? "reaction mine" : "reaction",
      title: mine ? tr("react.tapToRemove", { names }) : names,
      "aria-label": tr("react.from", { e, names }),
      disabled: !canReact,
      onclick: () => react(m, mine ? "" : e),
    }, h("span", { text: e }), who.length > 1 ? h("span", { class: "n", text: String(who.length) }) : null);
  }));
}

function reactButton(m) {
  const btn = h("button", { type: "button", class: "react-btn", "aria-label": tr("react.label"), title: tr("react.label"), "aria-haspopup": "menu" }, icon("smile"));
  btn.addEventListener("click", (e) => {
    e.stopPropagation();
    reactMenu(btn, m);
  });
  return btn;
}

/** A small row of quick reactions by the message, and "more" for the whole emoji picker. */
function reactMenu(anchor, m) {
  const open = document.querySelector(".react-menu");
  open?.remove();
  if (open?.dataset.id === m.id) return; // the same button again closes it
  const mine = m.reactions?.[messenger.me.account]?.e;
  const close = () => {
    menu.remove();
    document.removeEventListener("pointerdown", outside, true);
    document.removeEventListener("keydown", esc, true);
  };
  const outside = (e) => { if (!menu.contains(e.target) && !anchor.contains(e.target)) close(); };
  const esc = (e) => { if (e.key === "Escape") { e.stopPropagation(); close(); anchor.focus(); } };
  const menu = h(
    "div",
    { class: "react-menu", role: "menu", "aria-label": tr("react.label") },
    QUICK_REACTIONS.map((e) => h("button", {
      type: "button",
      role: "menuitem",
      class: e === mine ? "on" : "",
      text: e,
      title: e === mine ? tr("react.removeMine") : tr("react.with", { e }),
      onclick: () => { close(); react(m, e === mine ? "" : e); },
    })),
    h("button", { type: "button", role: "menuitem", class: "more", "aria-label": tr("react.more"), title: tr("react.more"), onclick: () => { close(); reactDialog(m); } }, icon("plus")),
  );
  menu.dataset.id = m.id;
  anchor.closest(".msg").append(menu);
  document.addEventListener("pointerdown", outside, true);
  document.addEventListener("keydown", esc, true);
  menu.querySelector("button")?.focus({ preventScroll: true });
}

function reactDialog(m) {
  const panel = h("div", { class: "picker in-dialog" });
  const d = dialog(
    h("h2", { text: tr("react.label") }),
    panel,
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() })),
  );
  emojiPanel(panel, (e) => { d.close(); react(m, e); }, () => d.open).catch(() => {});
}

/** A ring while the server holds the message for the recipient, a ring with a check once a device of theirs has it. */
function deliveryMark(m) {
  const done = !!m.delivered;
  const label = tr(done ? "msg.delivered" : "msg.queued");
  const s = icon(done ? "ringCheck" : "ring", 14);
  return h("span", { class: `delivery${done ? " ok" : ""}`, role: "img", "aria-label": label, title: label }, s);
}

/** A picture full size: closed by the cross, a tap anywhere, Escape or the back button. */
function showImage(url, name, gif = null, f = null, locked = false) {
  const save = gif
    ? h("button", {
        class: "btn small save-gif",
        text: tr("gif.saveInMine"),
        onclick: async (e) => {
          e.stopPropagation(); // a click anywhere else closes the viewer
          try {
            await saveToCollection(await gif());
            d.close();
          } catch (x) {
            toast(say(x));
          }
        },
      })
    : null;
  const img = h("img", { src: url, alt: name });
  if (locked) {
    img.draggable = false;
    img.addEventListener("contextmenu", (e) => e.preventDefault());
  }
  const d = dialog(
    h("button", { class: "close", "aria-label": tr("common.close"), title: tr("common.close"), onclick: () => d.close() }, icon("close")),
    img,
    save,
  );
  d.classList.add("viewer");
  d.setAttribute("aria-label", name);
  if (f) d.dataset.f = f; // closed when the picture's message is gone (a disappearing picture, deleted)
  d.addEventListener("click", () => d.close());
}

/** Give a picture its shown size before it has loaded, so the thread does not jump when it comes. */
function placeImage(img, { width, height }) {
  if (!(width > 0 && height > 0)) return;
  const scale = Math.min(1, 420 / width, 420 / height);
  img.style.width = `${Math.round(width * scale)}px`;
  img.style.aspectRatio = `${width} / ${height}`;
}

/** Pictures waiting to near the screen: element → the function that lets their loading go on. */
const offScreen = new Map();
let nearObserver = null;

/** Resolves when `el` is on or near the thread's screen (at once where that cannot be watched). */
function nearScreen(el) {
  if (!ui.scroll || typeof IntersectionObserver === "undefined") return Promise.resolve();
  if (nearObserver?.root !== ui.scroll) {
    nearObserver?.disconnect();
    offScreen.clear(); // another conversation: the pictures of the one before are not loaded at all
    nearObserver = new IntersectionObserver((entries) => {
      for (const e of entries) {
        if (!e.isIntersecting) continue;
        nearObserver.unobserve(e.target);
        offScreen.get(e.target)?.();
        offScreen.delete(e.target);
      }
    }, { root: ui.scroll, rootMargin: "800px 0px" });
  }
  return new Promise((resolve) => {
    offScreen.set(el, resolve);
    nearObserver.observe(el);
  });
}

/**
 * Reading the thread's pictures from storage, a few at a time, in this order: the pictures on the screen (their header,
 * then the picture), then those near it, then the headers of the others; the newest first within each. Where a picture
 * is is looked at when its turn comes, not when it was asked for: a picture scrolled to goes ahead of those scrolled
 * past. Jobs of a conversation that was left are dropped: their promise never settles, or settles with undefined
 * (`settle`) for a caller that waits on it.
 */
const picJobs = [];
let picRunning = 0;
const PIC_PARALLEL = 2;

/** `m`: the picture's message; its `time` (seconds) orders the jobs, and where that is the same, `at` (when stored). */
function picJob(kind, m, fn, el = null, settle = false) {
  const conv = current;
  return new Promise((resolve, reject) => {
    picJobs.push({ fill: kind === "fill", time: m?.time ?? 0, at: m?.at ?? 0, el, conv, drop: settle ? () => resolve(undefined) : null, run: () => fn().then(resolve, reject) });
    queueMicrotask(pumpPictures); // after the whole thread is drawn, so the order is decided over all its pictures
  });
}

function pumpPictures() {
  if (picRunning >= PIC_PARALLEL || !picJobs.length) return;
  const view = ui.scroll?.isConnected ? ui.scroll.getBoundingClientRect() : null;
  const rank = (job) => {
    const r = view && job.el?.isConnected ? job.el.getBoundingClientRect() : null;
    const seen = r && r.bottom > view.top && r.top < view.bottom && r.height > 0;
    return seen ? (job.fill ? 3 : 2) : job.fill ? 1 : 0;
  };
  for (const job of picJobs) job.rank = rank(job);
  while (picRunning < PIC_PARALLEL && picJobs.length) {
    let best = 0;
    for (let i = 1; i < picJobs.length; i++) {
      const a = picJobs[i];
      const b = picJobs[best];
      // (Pictures sent together share their second: the one stored last is the newest.)
      if (a.rank > b.rank || (a.rank === b.rank && (a.time > b.time || (a.time === b.time && a.at > b.at)))) best = i;
    }
    const [job] = picJobs.splice(best, 1);
    if (job.conv !== current) {
      job.drop?.();
      continue;
    }
    picRunning++;
    job.run().finally(() => {
      picRunning--;
      pumpPictures();
    });
  }
}

function fileView(m) {
  const f = m.file;
  if (f.have && p.inlineVideo(f.mime, f.size)) return imgNodes.get(f.f) ?? fileCard(m, null, true);
  if (f.have && p.inlineImage(f.mime, f.size)) {
    const made = imgNodes.get(f.f);
    if (made) return made;
    // The dimensions are read from the header first: a small file can decode to gigabytes and freeze the tab.
    // No alt text until it has its picture: an <img> with alt text and no picture is drawn as a broken one.
    const img = h("img", { class: "inline", alt: "" });
    if (m.kind === "ephemeral") {
      // Not offered for saving: no "Spara", no dragging out, no "Save image as". (A screenshot cannot be stopped.)
      img.draggable = false;
      img.addEventListener("contextmenu", (e) => e.preventDefault());
    }
    imgNodes.set(f.f, img);
    const conv = current;
    const show = (url) => {
      // (The thread stays at its bottom, or on what is read, by itself: holdThread.)
      img.addEventListener("load", () => img.classList.add("loaded"), { once: true });
      img.alt = f.name;
      img.src = url;
      const gif = f.mime === "image/gif" && m.kind === "file" ? () => messenger.fileBlob(f.f, "image/gif") : null;
      img.addEventListener("click", () => showImage(url, f.name, gif, f.f, m.kind === "ephemeral"));
    };
    const known = imgSizes.get(f.f);
    if (known) placeImage(img, known);
    const kept = pictures.get(f.f);
    if (known && kept) {
      // Seen before this session: its size was checked then, and the picture is still here.
      keepPicture(f.f, kept.url, kept.bytes, kept.conv); // the newest again
      objectUrls.set(f.f, kept.url);
      show(kept.url);
      return img;
    }
    // A size already read (and checked) this session is not read again.
    const sized = known ? Promise.resolve(known) : picJob("size", m, () => messenger.imageSize(f.f), img);
    sized.then(async (size) => {
      if (!p.imageFits(size)) {
        const why = size ? tr("msg.tooBig", { w: i18n.num(size.width), h: i18n.num(size.height) }) : tr("msg.cannotShow");
        const card = fileCard(m, why);
        imgNodes.set(f.f, card);
        img.replaceWith(card);
        return;
      }
      imgSizes.set(f.f, { width: size.width, height: size.height });
      placeImage(img, size);
      // Put together from its stored parts only when it nears the screen: a long thread does not read all its pictures.
      await nearScreen(img);
      const b = await picJob("fill", m, () => messenger.fileBlob(f.f, f.mime), img);
      if (!b) throw new Error("no_file");
      let url = objectUrls.get(f.f);
      if (!url) {
        url = URL.createObjectURL(b);
        objectUrls.set(f.f, url);
        if (m.kind !== "ephemeral" && conv) keepPicture(f.f, url, b.size, conv);
      }
      show(url);
    }).catch(() => {
      // Not cached: the next drawing tries the picture again (its parts may not all be readable yet).
      const card = fileCard(m);
      imgNodes.delete(f.f);
      img.replaceWith(card);
    });
    return img;
  }
  return fileCard(m);
}

/**
 * Play a video in the conversation in place of its card: the file is put together from its stored parts only now,
 * when asked for. A video the browser cannot decode goes back to a card that says so.
 */
async function playVideo(m, card) {
  const f = m.file;
  const b = await messenger.fileBlob(f.f, f.mime);
  if (!b || !card.isConnected) return;
  const url = objectUrls.get(f.f) ?? URL.createObjectURL(b);
  objectUrls.set(f.f, url);
  const video = h("video", { class: "inline", controls: true, autoplay: true, playsinline: true, preload: "metadata" });
  const box = h("div", { class: "videobox" }, video, fileCard(m));
  video.addEventListener("error", () => {
    const c = fileCard(m, tr("msg.cannotPlay"));
    imgNodes.set(f.f, c);
    box.replaceWith(c);
  });
  // Playing it from the bottom of the thread: the thread stays at the bottom as the video takes its height.
  const atBottom = () => ui.scroll && ui.scroll.scrollHeight - ui.scroll.scrollTop - ui.scroll.clientHeight < box.offsetHeight + 160;
  video.addEventListener("loadedmetadata", () => { if (atBottom()) ui.scroll.scrollTop = ui.scroll.scrollHeight; });
  video.src = url;
  imgNodes.set(f.f, box);
  card.replaceWith(box);
}

/**
 * A file as a card with its name, size and "Spara" (or a way to fetch it); `note` is said after the size. `play`: a
 * video, with a button that plays it here.
 */
function fileCard(m, note, play = false) {
  const f = m.file;
  // A large file waits for this side to take it (`ask`): taken on the device where the button is pressed.
  const take = !f.have && m.dir === "in" && f.ask;
  const action = m.kind === "ephemeral" ? null : f.have
    ? h("button", { class: "btn small", text: tr("common.save"), onclick: (e) => saveFile(f, e.currentTarget) })
    : take
    ? h("button", {
        class: "btn small",
        text: tr("msg.take"),
        title: tr("msg.takeTitle"),
        onclick: async (e) => {
          const btn = e.currentTarget;
          btn.disabled = true;
          try {
            if (await messenger.acceptFile(current, f.f)) toast(tr("msg.taking"));
            else {
              btn.disabled = false;
              toast(tr("msg.senderAway"));
            }
          } catch (x) {
            btn.disabled = false;
            toast(say(x));
          }
        },
      })
    : h("button", {
        class: "btn small",
        text: tr("msg.fetchOwn"),
        title: tr("msg.fetchOwnTitle"),
        onclick: async () => {
          try {
            const n = await messenger.fetchFile(current, f.f);
            toast(tr(n ? "msg.asking" : "msg.noOwn"));
          } catch (x) {
            toast(say(x));
          }
        },
      });
  const onPlay = (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    playVideo(m, btn.closest(".filecard")).catch((x) => {
      btn.disabled = false;
      toast(say(x));
    });
  };
  return h(
    "div",
    { class: "filecard" },
    play
      ? h("button", { type: "button", class: "ico play", "aria-label": tr("msg.play"), title: tr("msg.play"), onclick: onPlay }, icon("play", 20))
      : h("div", { class: "ico", text: (f.name.split(".").pop() || tr("msg.file")).slice(0, 4).toUpperCase() }),
    h("div", { class: "fi" }, h("div", { class: "fn", dir: "auto", text: f.name }), h("div", { class: "fs", "data-coming": f.have ? null : f.f, "data-size": f.size, text: f.have ? (note ? `${bytes(f.size)} · ${note}` : bytes(f.size)) : `${bytes(f.size)} · ${tr(take ? "msg.waitsToBeTaken" : m.dir === "in" ? "msg.notReceived" : "msg.notHere")}` })),
    action,
  );
}

// ── files view (DESIGN.md §13.9) ────────────────────────────────────────────────────────────────────────────────
// Every file of the conversations in one place: the `file` messages this device has, decrypted while the view is
// open and forgotten when it closes. Nothing new is stored or sent, except when the user removes files from this
// device (`freeFiles`), which only changes this device's own records.

const FILES_PAGE = 240; // files drawn at first; more as the end of the list nears the screen
/** The open files view: `{ conv, back, tab, from, sort, q, select, limit, freeing }`, or null. */
let filesView = null;
let filesSeq = 0;
/** The transfer keys the files drawn could have (`in:<file id>`, `out:<message id>`). */
let fvShownKeys = new Set();
let filesWait = 0;
/** Pictures of the files view, by file id: the `<img>` once it has its picture (kept while the view is open). */
const fvImgs = new Map();
/** At most this many pictures are put together at once for tiles. */
let fvLoading = 0;
const fvQueue = [];

function fvSlot(fn) {
  return new Promise((resolve, reject) => {
    const run = () => {
      fvLoading++;
      fn().then(resolve, reject).finally(() => {
        fvLoading--;
        fvQueue.shift()?.();
      });
    };
    if (fvLoading < 4) run();
    else fvQueue.push(run);
  });
}

// Transfers under way, for the files view's progress bars: key (`in:<file id>` or `out:<message id>`) →
// `{ share, size, samples: [{ t, b }], at }`. The thread shows only a percentage; here also bytes, speed and time left.
const transfers = new Map();

function trackTransfer(key, share) {
  const now = Date.now();
  let x = transfers.get(key);
  if (!x) transfers.set(key, (x = { share: 0, size: 0, samples: [] }));
  x.share = Math.max(0, Math.min(1, share));
  x.at = now;
  x.samples.push({ t: now, s: x.share });
  while (x.samples.length > 2 && now - x.samples[0].t > 8000) x.samples.shift();
}

/** `{ share, line }` for a transfer: "12,3 MB av 40,0 MB · 2,1 MB/s · cirka 15 s kvar", or null. */
function transferInfo(key) {
  const x = transfers.get(key);
  if (!x) return null;
  const done = x.share * x.size;
  const parts = [tr("files.progressOf", { done: bytes(Math.round(done)), total: bytes(x.size) })];
  const first = x.samples[0];
  const last = x.samples[x.samples.length - 1];
  if (Date.now() - x.at > 10_000) parts.push(tr("files.stalled"));
  else if (first && last.t - first.t >= 800 && last.s > first.s) {
    const rate = ((last.s - first.s) * x.size * 1000) / (last.t - first.t);
    parts.push(tr("files.rate", { rate: bytes(Math.round(rate)) }));
    parts.push(tr("files.left", { time: durationLabel((x.size - done) / rate) }));
  }
  return { share: x.share, line: parts.join(" · ") };
}

function durationLabel(s) {
  if (!Number.isFinite(s) || s < 1) return tr("files.seconds", { n: i18n.num(1) });
  if (s < 90) return tr("files.seconds", { n: i18n.num(Math.ceil(s)) });
  if (s < 5400) return tr("files.minutes", { n: i18n.num(Math.round(s / 60)) });
  return tr("files.hours", { n: i18n.num(Math.round(s / 360) / 10) });
}

/** The key of a file's transfer under way, or null. */
function transferKey(m) {
  if (m.dir === "out" && sending.has(m.id)) return `out:${m.id}`;
  if (!m.file.have && transfers.has(`in:${m.file.f}`)) return `in:${m.file.f}`;
  return null;
}

function transferLabel(key) {
  return key.startsWith("out:") ? tr("files.sending") : tr("files.receiving");
}

/** A detailed progress bar: the bar, the share in per cent, bytes, speed and time left. Updated in place. */
function progressView(key, label, size) {
  const t = transfers.get(key);
  if (t) t.size = size;
  const bar = h("progress", { max: 1, value: transfers.get(key)?.share ?? 0, "aria-label": label });
  const pct = h("span", { class: "pct" });
  const line = h("span", { class: "line" });
  const box = h("div", { class: "fprogress", "data-transfer": key }, h("div", { class: "fp-top" }, h("span", { class: "what", text: label }), pct), bar, line);
  updateProgress(box);
  return box;
}

function updateProgress(box) {
  const x = transferInfo(box.dataset.transfer);
  if (!x) return;
  box.querySelector("progress").value = x.share;
  box.querySelector(".pct").textContent = percent(x.share);
  box.querySelector(".line").textContent = x.line;
}

function updateTransfers() {
  if (!filesView || !ui.main) return;
  let missing = false;
  for (const box of ui.main.querySelectorAll(".fprogress[data-transfer]")) updateProgress(box);
  // A transfer of a file on the screen that began after the view was drawn: draw it again, with its bar.
  for (const key of transfers.keys()) if (fvShownKeys.has(key) && !ui.main.querySelector(`[data-transfer="${CSS.escape(key)}"]`)) missing = true;
  if (missing) scheduleFiles();
}

function filesSettings() {
  const s = settings().filesView ?? {};
  return { tab: ["all", "media", "docs"].includes(s.tab) ? s.tab : "all" };
}

/** Open the files view: of all conversations, or of one (`conv`), with `back` the conversation to go back to. */
function openFiles(conv = null, back = null) {
  current = null;
  revokeViewUrls();
  msgNodes.clear();
  imgNodes.clear();
  ui.thread = null;
  filesView = { conv, back, tab: filesSettings().tab, from: "all", sort: "new", q: "", select: null, limit: FILES_PAGE, freeing: false };
  ui.shell.classList.add("chat");
  if (!pushed) {
    history.pushState({ murmo: 1 }, "");
    pushed = true;
  }
  renderSidebar();
  renderFilesShell();
}

/** The view is left (another conversation, the start): let go of its pictures. */
function closeFiles() {
  if (!filesView) return;
  filesView = null;
  for (const img of fvImgs.values()) if (img.src.startsWith("blob:")) URL.revokeObjectURL(img.src);
  fvImgs.clear();
  fvQueue.length = 0;
}

function scheduleFiles() {
  clearTimeout(filesWait);
  filesWait = setTimeout(() => renderFiles(), 250);
}

/** Pictures and videos of the types the app shows (never SVG): tiles. Everything else is a row. */
const isMedia = (mime) => p.IMAGE_TYPES.includes(mime) || p.VIDEO_TYPES.includes(mime);

/** How a file stands on this device: `{ key, text }` (key null: here). */
function fileStatus(m) {
  const f = m.file;
  if (f.have) return { key: null, text: "" };
  if (f.freed !== undefined) return { key: "freed", text: tr("files.statusFreed") };
  if (m.dir === "in" && f.ask) return { key: "ask", text: tr("msg.waitsToBeTaken") };
  if (m.dir === "in") return { key: "missing", text: tr("msg.notReceived") };
  return { key: "elsewhere", text: tr("files.statusElsewhere") };
}

/** The other words about a file that the thread shows too (sent but not delivered, waiting to be taken). */
function fileNote(m) {
  if (m.dir !== "out") return "";
  if (m.file.ask && !m.delivered) return tr("files.awaitingTake");
  if (Messenger.undelivered(m)) return tr("files.notSentYet");
  return "";
}

function renderFilesShell() {
  const v = filesView;
  const c = v.conv && messenger.contacts.get(v.conv);
  ui.fvSearch = h("input", {
    class: "input", type: "search", placeholder: tr("files.search"), "aria-label": tr("files.search"),
    spellcheck: "false", autocomplete: "off", autocapitalize: "off", enterkeyhint: "search",
  });
  let wait = 0;
  ui.fvSearch.addEventListener("input", () => {
    clearTimeout(wait);
    wait = setTimeout(() => { v.q = ui.fvSearch.value; v.limit = FILES_PAGE; renderFiles(); }, 150);
  });
  ui.fvSelectBtn = h("button", { class: "btn ghost small", onclick: () => setSelecting(!v.select) });
  const head = h(
    "div",
    { class: "topbar" },
    h("button", { class: "icon-btn back-btn", "aria-label": tr("side.back"), onclick: () => (v.back && messenger.contacts.has(v.back) ? openConversation(v.back) : closeConversation()) }, icon("back")),
    h("h1", { class: "title" }, tr("files.title"), c ? h("span", { class: "home", text: ` · ${c.handle}` }) : null),
    ui.fvSelectBtn,
  );
  ui.fvControls = h("div", { class: "fv-controls" });
  ui.fvBody = h("div", { class: "fv-body" });
  ui.scroll = h("div", { class: "scroll fv-scroll" }, ui.fvBody);
  ui.fvFoot = h("div", { class: "fv-foot" });
  put(ui.main, head, ui.fvControls, ui.scroll, ui.fvFoot);
  renderFiles();
}

function setSelecting(on) {
  filesView.select = on ? new Set() : null;
  if (!on) filesView.freeing = false;
  renderFiles();
}

/** The files shown: the list filtered by the view's choices, and the contacts there is a choice of. */
function filterFiles(all) {
  const v = filesView;
  const q = fold(v.q.trim());
  const blockedOnly = v.from === "blocked";
  let list = all.filter((x) => (blockedOnly ? x.state === "blocked" : x.state !== "blocked"));
  const people = [...new Set(list.map((x) => x.conv))];
  if (v.conv) list = list.filter((x) => x.conv === v.conv);
  if (v.from === "me") list = list.filter((x) => x.m.dir === "out");
  if (v.from === "others") list = list.filter((x) => x.m.dir === "in");
  if (v.tab === "media") list = list.filter((x) => isMedia(x.m.file.mime));
  if (v.tab === "docs") list = list.filter((x) => !isMedia(x.m.file.mime));
  if (q) list = list.filter((x) => fold(x.m.file.name).includes(q));
  if (v.freeing) list = list.filter((x) => x.m.file.have);
  if (v.sort === "old") list = [...list].reverse();
  if (v.sort === "big") list = [...list].sort((a, b) => (b.m.file.size ?? 0) - (a.m.file.size ?? 0));
  return { list, people };
}

function monthLabel(t) {
  const s = new Intl.DateTimeFormat(i18n.locale(), { month: "long", year: "numeric" }).format(new Date(t * 1000));
  return s.charAt(0).toLocaleUpperCase(i18n.locale()) + s.slice(1);
}

async function renderFiles() {
  if (!filesView || !ui.fvBody) return;
  const seq = ++filesSeq;
  const v = filesView;
  const all = await messenger.fileList();
  if (seq !== filesSeq || v !== filesView) return;
  const { list, people } = filterFiles(all);
  if (v.select) for (const id of [...v.select]) if (!list.some((x) => x.m.id === id)) v.select.delete(id);

  // Controls: tabs, from, conversation, sort.
  const tab = (k, label) => h("button", { role: "tab", class: v.tab === k ? "on" : "", "aria-selected": String(v.tab === k), text: label, onclick: () => {
    v.tab = k;
    v.limit = FILES_PAGE;
    setSetting("filesView", { tab: k });
    renderFiles();
  } });
  const select = (label, value, options, change) => {
    const s = h("select", { class: "input small", "aria-label": label }, ...options.map(([k, text]) => h("option", { value: k, text })));
    s.value = value;
    s.addEventListener("change", () => { change(s.value); v.limit = FILES_PAGE; renderFiles(); });
    return s;
  };
  const contacts = people.map((a) => messenger.contacts.get(a)).filter(Boolean).sort((a, b) => a.handle.localeCompare(b.handle));
  if (v.conv && !contacts.some((c) => c.account === v.conv) && messenger.contacts.get(v.conv)) contacts.unshift(messenger.contacts.get(v.conv));
  put(ui.fvControls,
    h("div", { class: "seg fv-tabs", role: "tablist", "aria-label": tr("files.kind") }, tab("all", tr("files.tabAll")), tab("media", tr("files.tabMedia")), tab("docs", tr("files.tabDocs"))),
    h("div", { class: "fv-filters" },
      select(tr("files.from"), v.from, [["all", tr("files.fromAll")], ["me", tr("files.fromMe")], ["others", tr("files.fromOthers")], ["blocked", tr("files.fromBlocked")]], (x) => { v.from = x; }),
      select(tr("files.conversation"), v.conv ?? "", [["", tr("files.allConversations")], ...contacts.map((c) => [c.account, c.handle])], (x) => { v.conv = x || null; }),
      select(tr("files.sort"), v.sort, [["new", tr("files.sortNew")], ["old", tr("files.sortOld")], ["big", tr("files.sortBig")]], (x) => { v.sort = x; }),
    ),
    h("div", { class: "fv-search" }, ui.fvSearch),
  );
  ui.fvSelectBtn.textContent = tr(v.select ? "common.cancel" : "files.select");

  // The files, by month (not when sorted by size): pictures and videos as tiles, then the other files as rows.
  const shown = list.slice(0, v.limit);
  fvShownKeys = new Set(shown.flatMap((x) => [`in:${x.m.file.f}`, `out:${x.m.id}`]));
  const out = [];
  const groups = [];
  for (const x of shown) {
    const key = v.sort === "big" ? "" : i18n.dayKey(x.m.time).slice(0, 7);
    let g = groups[groups.length - 1];
    if (!g || g.key !== key) groups.push((g = { key, time: x.m.time, items: [] }));
    g.items.push(x);
  }
  const media = list.filter((x) => x.m.file.have && (fvViewable(x.m)));
  for (const g of groups) {
    const tiles = g.items.filter((x) => isMedia(x.m.file.mime));
    const rows = g.items.filter((x) => !isMedia(x.m.file.mime));
    if (g.key) {
      const pickable = g.items.filter((x) => !v.freeing || x.m.file.have);
      const allIn = v.select && pickable.length && pickable.every((x) => v.select.has(x.m.id));
      out.push(h("div", { class: "fv-month" },
        h("h2", { text: monthLabel(g.time) }),
        v.select ? h("button", { class: "link", text: tr(allIn ? "files.unselectMonth" : "files.selectMonth"), onclick: () => {
          for (const x of pickable) allIn ? v.select.delete(x.m.id) : v.select.add(x.m.id);
          renderFiles();
        } }) : null));
    }
    if (tiles.length) out.push(h("ul", { class: "fv-grid", role: "list", onkeydown: gridKeys }, ...tiles.map((x) => h("li", {}, fileTile(x, media)))));
    if (rows.length) out.push(h("ul", { class: "fv-rows", role: "list" }, ...rows.map((x) => h("li", {}, fileRow(x)))));
  }
  if (list.length > shown.length) {
    const more = h("button", { class: "link fv-more", text: tr("files.more"), onclick: () => { v.limit += FILES_PAGE; renderFiles(); } });
    out.push(more);
    nearScreen(more).then(() => { if (more.isConnected) more.click(); });
  }
  if (!list.length) out.push(h("p", { class: "hint fv-empty", text: tr(all.length ? "files.noneMatch" : "files.none") }));
  put(ui.fvBody, ...out);
  renderFilesFoot(list);
}

/** Whether a file can be opened in the viewer here (a picture within the limits is checked when it loads). */
function fvViewable(m) {
  return p.inlineImage(m.file.mime, m.file.size) || p.inlineVideo(m.file.mime, m.file.size);
}

function renderFilesFoot(list) {
  const v = filesView;
  if (v.select) {
    const chosen = list.filter((x) => v.select.has(x.m.id));
    const here = chosen.filter((x) => x.m.file.have);
    const size = here.reduce((n, x) => n + (x.m.file.size ?? 0), 0);
    put(ui.fvFoot,
      h("div", { class: "fv-sum" },
        h("strong", { text: tn("files.chosen", chosen.length) }),
        here.length ? h("span", { text: ` · ${tr("files.onDevice", { size: bytes(size) })}` }) : null,
        v.freeing ? h("span", { class: "hint fv-estimate" }) : null),
      h("div", { class: "fv-acts" },
        h("button", { class: "btn small", text: tr("common.cancel"), onclick: () => setSelecting(false) }),
        h("button", { class: "btn small primary", disabled: !here.length, text: tr("files.free"), onclick: () => freeDialog(here.map((x) => x.m)) }),
      ),
    );
    if (v.freeing) showEstimate(ui.fvFoot.querySelector(".fv-estimate"));
    return;
  }
  const here = list.filter((x) => x.m.file.have);
  const size = here.reduce((n, x) => n + (x.m.file.size ?? 0), 0);
  put(ui.fvFoot,
    h("div", { class: "fv-sum" }, h("span", { text: tn("files.count", list.length) }), h("span", { text: ` · ${tr("files.onDevice", { size: bytes(size) })}` })),
    h("div", { class: "fv-acts" }, h("button", { class: "btn small", text: tr("files.freeSpace"), onclick: () => {
      v.sort = "big";
      v.freeing = true;
      v.select = new Set();
      v.limit = FILES_PAGE;
      renderFiles();
    } })),
  );
}

async function showEstimate(el) {
  if (!el || !navigator.storage?.estimate) return;
  try {
    const { usage, quota } = await navigator.storage.estimate();
    if (Number.isFinite(usage) && Number.isFinite(quota) && el.isConnected) el.textContent = ` · ${tr("files.siteUses", { used: bytes(usage), quota: bytes(quota) })}`;
  } catch {
    // not known here
  }
}

/** Who and where, for a file's second line: "Alice", "Du → Alice" (without the name when the view is one conversation's). */
function fileWho(x) {
  const name = splitHandle(messenger.contacts.get(x.conv)?.handle ?? "")[0] || tr("common.someoneName");
  if (x.m.dir === "out") return filesView?.conv ? tr("common.you") : `${tr("common.you")} → ${name}`;
  return name;
}

function fileDay(t) {
  return i18n.daysAgo(t) === 0 ? clock(t) : dayLabel(t);
}

/** Toggle a file in the selection (only files here can be removed from the device). */
function toggleChosen(x) {
  const v = filesView;
  if (v.freeing && !x.m.file.have) return;
  v.select.has(x.m.id) ? v.select.delete(x.m.id) : v.select.add(x.m.id);
  renderFiles();
}

/** Long press (touch) starts selecting with this file. */
function longPress(el, x) {
  let timer = 0;
  let fired = false;
  el.addEventListener("pointerdown", (e) => {
    if (e.pointerType !== "touch" || filesView.select) return;
    fired = false;
    timer = setTimeout(() => {
      fired = true;
      filesView.select = new Set([x.m.id]);
      renderFiles();
    }, 500);
  });
  for (const t of ["pointerup", "pointercancel", "pointerleave", "pointermove"]) el.addEventListener(t, (e) => {
    if (t === "pointermove" && Math.abs(e.movementX) + Math.abs(e.movementY) < 4) return;
    clearTimeout(timer);
  });
  el.addEventListener("click", (e) => {
    if (fired) {
      e.stopImmediatePropagation();
      fired = false;
    }
  }, true);
  el.addEventListener("contextmenu", (e) => { if (e.pointerType === "touch" || fired) e.preventDefault(); });
}

function fileTile(x, media) {
  const { m } = x;
  const f = m.file;
  const v = filesView;
  const st = fileStatus(m);
  const chosen = v.select?.has(m.id);
  const ext = (f.name.split(".").pop() || tr("msg.file")).slice(0, 4).toUpperCase();
  const video = p.VIDEO_TYPES.includes(f.mime);
  // The type is under the picture until it has loaded (and stays for a file that is not here); a video says it in a corner.
  const inner = [h("span", { class: `fv-ext${video ? " corner" : ""}`, text: ext })];
  if (f.have && p.inlineImage(f.mime, f.size)) inner.push(tileImage(f));
  if (video) inner.push(h("span", { class: "fv-play" }, icon("play", 22)));
  if (st.key) inner.push(h("span", { class: "fv-state", text: st.key === "freed" ? tr("files.tileFreed") : tr("files.tileMissing") }));
  const key = transferKey(m);
  const label = `${f.name}, ${bytes(f.size)}, ${fileWho(x)}, ${fileDay(m.time)}${st.text ? `, ${st.text}` : ""}`;
  const btn = h("button", {
    type: "button", class: `fv-tile${st.key ? " absent" : ""}${chosen ? " chosen" : ""}`, title: f.name, "aria-label": label,
    "aria-pressed": v.select ? String(!!chosen) : null,
    onclick: () => {
      if (v.select) return toggleChosen(x);
      if (f.have && fvViewable(m)) return showGallery(media, media.findIndex((y) => y.m.id === m.id));
      fileActions(x);
    },
  }, ...inner, v.select ? h("span", { class: `fv-check${chosen ? " on" : ""}` }, chosen ? icon("check", 14) : null) : null);
  longPress(btn, x);
  return h("div", { class: "fv-tile-wrap" }, btn, key ? progressView(key, transferLabel(key), f.size) : null);
}

/** A tile's picture: put together from the stored parts when it nears the screen, at most a few at a time. */
function tileImage(f) {
  let img = fvImgs.get(f.f);
  if (img) return img;
  img = h("img", { alt: "", decoding: "async", draggable: "false" });
  fvImgs.set(f.f, img);
  (async () => {
    const size = await messenger.imageSize(f.f);
    if (!p.imageFits(size)) throw new Error("too big");
    await nearScreen(img);
    if (filesView === null) return;
    const b = await fvSlot(() => messenger.fileBlob(f.f, f.mime));
    if (!b || filesView === null) return;
    img.src = URL.createObjectURL(b);
  })().catch(() => {
    img.remove(); // too large or unreadable: the type under it shows
    fvImgs.delete(f.f);
  });
  return img;
}

/** Arrow keys move between the tiles of a grid. */
function gridKeys(e) {
  if (!["ArrowLeft", "ArrowRight", "ArrowUp", "ArrowDown"].includes(e.key)) return;
  const tiles = [...ui.fvBody.querySelectorAll(".fv-tile")];
  const i = tiles.indexOf(document.activeElement);
  if (i < 0) return;
  e.preventDefault();
  const r = tiles[i].getBoundingClientRect();
  let next = null;
  if (e.key === "ArrowLeft") next = tiles[i - 1];
  else if (e.key === "ArrowRight") next = tiles[i + 1];
  else {
    const down = e.key === "ArrowDown";
    let best = Infinity;
    for (const t of tiles) {
      const q = t.getBoundingClientRect();
      if (down ? q.top <= r.top + 4 : q.top >= r.top - 4) continue;
      const d = Math.abs(q.top - r.top) * 4 + Math.abs(q.left - r.left);
      if (d < best) [best, next] = [d, t];
    }
  }
  next?.focus();
}

function fileRow(x) {
  const { m } = x;
  const f = m.file;
  const v = filesView;
  const st = fileStatus(m);
  const chosen = v.select?.has(m.id);
  const key = transferKey(m);
  const note = fileNote(m);
  const sub = [bytes(f.size), fileWho(x), fileDay(m.time)].join(" · ");
  const ext = (f.name.split(".").pop() || tr("msg.file")).slice(0, 4).toUpperCase();
  const row = h(
    "div",
    { class: `fv-row${st.key ? " absent" : ""}${chosen ? " chosen" : ""}` },
    v.select
      ? h("button", { type: "button", class: `fv-check row${chosen ? " on" : ""}`, role: "checkbox", "aria-checked": String(!!chosen), "aria-label": f.name, disabled: v.freeing && !f.have, onclick: () => toggleChosen(x) }, chosen ? icon("check", 14) : null)
      : null,
    h("div", { class: "ico", text: ext }),
    h(
      "div",
      { class: "fi" },
      h("div", { class: "fn", dir: "auto", text: f.name }),
      h("div", { class: "fs" }, h("span", { text: sub }), st.text ? h("span", { class: `fv-status ${st.key}`, text: ` · ${st.text}` }) : null, note ? h("span", { class: "fv-status pending", text: ` · ${note}` }) : null),
      key ? progressView(key, transferLabel(key), f.size) : null,
    ),
    v.select ? null : rowAction(x),
    v.select ? null : h("button", { class: "icon-btn fv-more-btn", "aria-label": tr("files.actions", { name: f.name }), title: tr("conv.more"), onclick: () => fileActions(x) }, icon("more")),
  );
  if (v.select) row.addEventListener("click", (e) => { if (!e.target.closest("button")) toggleChosen(x); });
  longPress(row, x);
  return row;
}

/** The one action a row shows: save, take, fetch again. */
function rowAction(x) {
  const { m } = x;
  const f = m.file;
  if (f.have) return h("button", { class: "btn small", text: tr("common.save"), onclick: (e) => saveFile(f, e.currentTarget) });
  if (transferKey(m)) return null;
  return h("button", { class: "btn small", text: fetchLabel(m), onclick: (e) => fetchAgain(x, e.currentTarget) });
}

function fetchLabel(m) {
  if (m.dir === "in" && m.file.ask) return tr("msg.take");
  if (m.file.freed !== undefined) return tr("files.fetchAgain");
  return tr("msg.fetchOwn");
}

/** Fetch a file that is not here: from the sending device (`ask`), or from the own devices. */
async function fetchAgain(x, btn) {
  const { m, conv } = x;
  if (btn) btn.disabled = true;
  try {
    if (m.dir === "in" && m.file.ask && messenger.contacts.get(conv)?.state === "accepted") {
      if (await messenger.acceptFile(conv, m.file.f)) toast(tr("msg.taking"));
      else toast(tr("msg.senderAway"));
    } else {
      const n = await messenger.fetchFile(conv, m.file.f);
      toast(tr(n ? "msg.asking" : "msg.noOwn"));
    }
  } catch (x2) {
    toast(say(x2));
  } finally {
    if (btn) btn.disabled = false;
  }
}

/** What can be done with one file. */
function fileActions(x) {
  const { m, conv } = x;
  const f = m.file;
  const st = fileStatus(m);
  const note = fileNote(m);
  const go = (fn) => () => { d.close(); fn(); };
  const media = f.have && fvViewable(m);
  const d = dialog(
    h("h2", { class: "fv-dname", dir: "auto", text: f.name }),
    h("p", { class: "hint" }, [bytes(f.size), fileWho({ m, conv }), i18n.dateTime(m.time)].join(" · "), st.text ? ` · ${st.text}` : "", note ? ` · ${note}` : ""),
    h(
      "div",
      { class: "fv-menu" },
      media ? h("button", { class: "btn", text: tr("files.open"), onclick: go(() => showGallery([x], 0)) }) : null,
      f.have ? h("button", { class: "btn", text: tr("common.save"), onclick: (e) => saveFile(f, e.currentTarget) }) : null,
      !f.have ? h("button", { class: "btn", text: fetchLabel(m), onclick: go(() => fetchAgain(x)) }) : null,
      h("button", { class: "btn", text: tr("files.showInConversation"), onclick: go(() => { jumpTo = m.id; openConversation(conv); }) }),
      f.have ? h("button", { class: "btn", text: tr("files.free"), onclick: go(() => freeDialog([m])) }) : null,
      h("button", { class: "btn danger", text: tr("files.delete"), onclick: go(() => messageMenu(m)) }),
    ),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
}

/** Confirm removing files from this device only, with a stronger word for files this device still has to serve. */
function freeDialog(ms) {
  const size = ms.reduce((n, m) => n + (m.file.size ?? 0), 0);
  const serving = ms.filter((m) => Messenger.serves(m));
  const d = dialog(
    h("h2", { text: tr("files.freeTitle") }),
    h("p", { text: tn("files.freeWhat", ms.length, { size: bytes(size) }) }),
    h("p", { class: "hint", text: tr("files.freeHint") }),
    serving.length ? h("p", { class: "warn-note", text: tn("files.freeServing", serving.length) }) : null,
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() }),
      h("button", { class: "btn primary", text: tr("files.free"), onclick: async (e) => {
        const done = busy(e.currentTarget, tr("files.freeing"));
        try {
          const n = await messenger.freeFiles(ms.map((m) => ({ conv: m.conv, id: m.id })));
          for (const m of ms) {
            const img = fvImgs.get(m.file.f);
            if (img?.src.startsWith("blob:")) URL.revokeObjectURL(img.src);
            fvImgs.delete(m.file.f);
          }
          d.close();
          toast(tr("files.freed", { size: bytes(n) }));
          if (filesView?.select) setSelecting(false);
          else renderFiles();
        } catch (x) {
          done();
          toast(say(x));
        }
      } }),
    ),
  );
}

/**
 * The pictures and videos of the view, one at a time, with previous and next (buttons, arrow keys, a swipe).
 * Pictures are put together from their stored parts only when shown, within the same limits as in the thread.
 */
function showGallery(items, start) {
  if (start < 0 || !items.length) return;
  let i = start;
  let url = null;
  const stage = h("div", { class: "fv-stage" });
  const cap = h("div", { class: "fv-cap", id: `dialog-${++dialogIds}` });
  const prev = h("button", { class: "fv-nav prev", "aria-label": tr("files.prev"), title: tr("files.prev"), onclick: (e) => { e.stopPropagation(); step(-1); } }, icon("back"));
  const next = h("button", { class: "fv-nav next", "aria-label": tr("files.next"), title: tr("files.next"), onclick: (e) => { e.stopPropagation(); step(1); } }, icon("back"));
  const d = dialog(
    h("button", { class: "close", "aria-label": tr("common.close"), title: tr("common.close"), onclick: () => d.close() }, icon("close")),
    prev, stage, next, cap,
  );
  d.classList.add("viewer", "gallery");
  d.setAttribute("aria-labelledby", cap.id); // the shown file's name and where it is from
  d.addEventListener("click", (e) => { if (!e.target.closest("video, .fv-cap button")) d.close(); });
  d.addEventListener("close", () => { if (url) URL.revokeObjectURL(url); });
  d.addEventListener("keydown", (e) => {
    if (e.key === "ArrowLeft") step(-1);
    if (e.key === "ArrowRight") step(1);
  });
  let x0 = null;
  d.addEventListener("pointerdown", (e) => { x0 = e.clientX; });
  d.addEventListener("pointerup", (e) => {
    if (x0 === null) return;
    const dx = e.clientX - x0;
    x0 = null;
    if (Math.abs(dx) > 60) {
      step(dx < 0 ? 1 : -1);
      d.addEventListener("click", (c) => c.stopImmediatePropagation(), { capture: true, once: true });
    }
  });
  const step = (n) => {
    const j = i + n;
    if (j < 0 || j >= items.length) return;
    i = j;
    show();
  };
  let seq = 0;
  const show = async () => {
    const my = ++seq;
    const x = items[i];
    const f = x.m.file;
    prev.disabled = i === 0;
    next.disabled = i === items.length - 1;
    put(cap,
      h("span", { class: "fn", dir: "auto", text: f.name }),
      h("span", { text: ` · ${fileWho(x)} · ${i18n.dateTime(x.m.time)}` }),
      items.length > 1 ? h("span", { class: "fv-pos", text: ` · ${i18n.num(i + 1)}/${i18n.num(items.length)}` }) : null,
      h("button", { class: "btn small", text: tr("common.save"), onclick: (e) => { e.stopPropagation(); saveFile(f, e.currentTarget); } }),
    );
    put(stage, h("span", { class: "spinner" }));
    try {
      if (p.inlineImage(f.mime, f.size) && !p.imageFits(await messenger.imageSize(f.f))) throw new Error("msg.cannotShow");
      const b = await messenger.fileBlob(f.f, f.mime);
      if (my !== seq || !d.open) return;
      if (!b) throw new ApiError(404, "no_file");
      if (url) URL.revokeObjectURL(url);
      url = URL.createObjectURL(b);
      put(stage, f.mime.startsWith("video/")
        ? h("video", { src: url, controls: true, autoplay: true, playsinline: true })
        : h("img", { src: url, alt: f.name }));
    } catch (x2) {
      if (my === seq) put(stage, h("p", { class: "fv-cannot", text: x2?.message === "msg.cannotShow" ? tr("msg.cannotShow") : say(x2) }));
    }
  };
  show();
}

// ── dialogs ─────────────────────────────────────────────────────────────────────────────────────────────────────

async function showSafety(c) {
  const code = h("div", { class: "code", text: "…" });
  const bot = h("p", { class: "hint", hidden: true, text: tr("bot.safety") });
  markBot(c, bot);
  const d = dialog(
    h("h2", { text: tr("conv.safety") }),
    h("p", { text: tr("safety.compare", { handle: c.handle }) }),
    code,
    bot,
    h("p", { class: "hint", text: tr("safety.changes") }),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
  // Looking at the new code is the acknowledgement the banner asks for.
  messenger.acknowledgeDevices(c.account).catch(() => {});
  try {
    code.textContent = await messenger.safetyCode(c.account);
  } catch (x) {
    code.textContent = say(x);
  }
}

function showContactMenu(c) {
  const d = dialog(
    h("h2", { text: c.handle }),
    h(
      "div",
      { style: "display:flex;flex-direction:column;gap:8px" },
      c.state === "accepted" ? h("button", { class: "btn", text: tr("contact.showSafety"), onclick: () => { d.close(); showSafety(c); } }) : null,
      h("button", { class: "btn", text: tr("files.ofConversation"), onclick: () => { d.close(); openFiles(c.account, c.account); } }),
      retentionPicker(c),
      c.state !== "blocked" ? h("button", { class: "btn danger", text: tr("conv.block"), onclick: () => confirmBlock(c).then((yes) => { if (yes) { d.close(); openConversation(null); } }) }) : null,
      h("button", {
        class: "btn danger",
        text: tr("contact.delete"),
        onclick: async () => {
          if (!(await confirmDialog(tr("contact.deleteQuestion", { handle: c.handle }), tr("contact.deleteHint", { name: personName(c.account) }), tr("contact.deleteOk")))) return;
          try {
            await messenger.setState(c.account, "declined");
            d.close();
            openConversation(null);
          } catch (x) {
            toast(say(x));
          }
        },
      }),
    ),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
}

/** Block `c` after asking; resolves whether it was blocked. */
async function confirmBlock(c) {
  if (!(await confirmDialog(tr("contact.blockQuestion", { handle: c.handle }), tr("contact.blockHint", { name: personName(c.account) }), tr("conv.block")))) return false;
  try {
    await messenger.setState(c.account, "blocked");
    return true;
  } catch (x) {
    toast(say(x));
    return false;
  }
}

/** How long the messages of a conversation are kept on this account's devices. */
function retentionPicker(c) {
  const current = validRetention(c.retention) ? c.retention : 0;
  const choices = RETENTIONS.some(([s]) => s === current) ? RETENTIONS : [...RETENTIONS, [current]];
  const select = h(
    "select",
    {
      class: "input",
      id: "retention",
      onchange: () => {
        const r = Number(select.value);
        messenger.setRetention(c.account, r).then(
          () => toast(r ? tr("contact.retentionSet", { time: retentionLabel(r) }) : tr("contact.retentionOff")),
          (x) => toast(say(x)),
        );
      },
    },
    ...choices.map(([s]) => h("option", { value: String(s), text: retentionLabel(s), selected: s === current })),
  );
  return h(
    "label",
    { class: "field" },
    h("span", { text: tr("contact.keep") }),
    select,
    h("span", { class: "hint", text: tr("contact.keepHint") }),
  );
}

function showLinkRequest({ request, code }) {
  const d = dialog(
    h("h2", { text: tr("linkReq.title") }),
    h("p", {}, h("strong", { text: request.device.label || tr("linkReq.unknown") }), tr("linkReq.text")),
    h("p", { class: "hint", text: tr("linkReq.compare") }),
    h("div", { class: "code", text: code }),
    h(
      "div",
      { class: "actions" },
      h("button", { class: "btn", text: tr("conv.decline"), onclick: () => { messenger.declineLink(request); d.close(); } }),
      h("button", {
        class: "btn primary",
        text: tr("linkReq.approve"),
        onclick: async (e) => {
          e.target.disabled = true;
          try {
            await messenger.approveLink(request);
            toast(tr("linkReq.done"));
            d.close();
          } catch (x) {
            toast(say(x));
            e.target.disabled = false;
          }
        },
      }),
    ),
  );
}

function showAccountMenu() {
  const s = settings();
  const notice = h("input", { type: "checkbox", checked: s.notify && notify.permission() === "granted" });
  const noticeHint = h("span", { class: "hint", style: "display:block", text: tr("acct.notifyHint") });
  notice.addEventListener("change", async () => {
    notice.disabled = true;
    const text = await setNotifications(notice.checked).catch((x) => say(x));
    notice.checked = settings().notify;
    notice.disabled = false;
    toast(text);
  });
  const queue = h("input", { type: "checkbox", checked: s.fileQueue, disabled: !info.file_queue });
  queue.addEventListener("change", () => setSetting("fileQueue", queue.checked));
  const undo = h("input", { type: "checkbox", checked: s.undoSend });
  undo.addEventListener("change", () => setSetting("undoSend", undo.checked));
  const d = dialog(
    h("h2", { text: messenger.handle }),
    h("p", { class: "hint", text: homeLabel(messenger.home) ? tr("acct.yourHandleFrom", { home: homeLabel(messenger.home) }) : tr("acct.yourHandle") }),
    addressHint(),
    h(
      "div",
      { style: "display:flex;flex-direction:column;gap:8px" },
      h("button", { class: "btn", text: tr("acct.copy"), onclick: () => copyHandle()?.then(() => d.close()) }),
      h("button", { class: "btn", text: tr("acct.devices"), onclick: () => { d.close(); showDevices(); } }),
      h("button", { class: "btn", text: tr("help.title"), onclick: () => { d.close(); showHelp(); } }),
      h("button", { class: "btn", text: tr("terms.title"), onclick: () => { d.close(); showTerms(); } }),
      h("label", { class: "check" }, notice, h("span", {}, tr("acct.notify"), noticeHint)),
      h(
        "label",
        { class: "check" },
        queue,
        h(
          "span",
          {},
          tr("acct.queue"),
          h("span", { class: "hint", style: "display:block", text: tr(info.file_queue ? "acct.queueHint" : "acct.queueOff") }),
          queueMaxFile() > 0 ? h("span", { class: "hint", style: "display:block", text: tr("acct.queueLimit", { size: bytes(queueMaxFile()) }) }) : null,
        ),
      ),
      h(
        "label",
        { class: "check" },
        undo,
        h("span", {}, tr("acct.undo"), h("span", { class: "hint", style: "display:block", text: tn("acct.undoHint", UNDO_SEND / 1000) })),
      ),
      [field(tr("theme.label"), themePicker()), field(tr("common.language"), languagePicker(() => { d.close(); renderShell(); showAccountMenu(); }))].map((f) => {
        f.style.margin = "6px 0 0";
        return f;
      }),
      h("button", { class: "btn danger", text: tr("acct.logout"), onclick: () => { d.close(); logout(false); } }),
    ),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
}

/** Give one of the account's devices a nickname of its own, or clear it with an empty field (DESIGN.md §4.6). */
function showDeviceName(dev, current) {
  const input = h("input", { class: "input", type: "text", maxlength: String(NAME_MAX), "aria-label": tr("dev.rename"), placeholder: dev.label });
  input.value = current ?? "";
  const save = async () => {
    dlg.close();
    try {
      await messenger.setDeviceName(dev.id, input.value);
    } catch (x) {
      toast(say(x));
    }
  };
  input.addEventListener("keydown", (e) => { if (e.key === "Enter") { e.preventDefault(); save(); } });
  const dlg = dialog(
    h("h2", { text: tr("dev.rename") }),
    h("div", { class: "field" }, input),
    h("p", { class: "hint", text: tr("dev.renameHint", { label: dev.label }) }),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.cancel"), onclick: () => dlg.close() }), h("button", { class: "btn primary", text: tr("common.save"), onclick: save })),
  );
  input.focus();
  input.select();
}

async function showDevices() {
  const list = h("div", {}, h("span", { class: "spinner" }));
  const paper = h("div", { class: "paperbox" });
  const d = dialog(
    h("h2", { text: tr("dev.title") }),
    h("p", { class: "hint", text: tr("dev.hint") }),
    list,
    paper,
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.close"), onclick: () => d.close() })),
  );
  const render = async () => {
    const [own, seen, names] = await Promise.all([messenger.ownList(true), messenger.ownSeen(), messenger.names()]);
    const keys = own.present.filter(p.isPaper);
    const browsers = own.present.filter((x) => !p.isPaper(x));
    put(
      list,
      browsers.length === 1 && !keys.length
        ? h("p", { class: "lone", text: tr("dev.lone") })
        : null,
      ...own.present.map((dev) => {
        const name = names[dev.id]?.name;
        return h(
          "div",
          { class: "dev" },
          h(
            "div",
            { class: "l" },
            h(
              "div",
              { class: "name" },
              h("span", { text: p.isPaper(dev) ? tr("paper.label") : dev.id === messenger.me.device ? tr("dev.this", { label: displayName(dev, names) }) : displayName(dev, names) }),
              p.isPaper(dev) ? null : h("button", { class: "icon-btn pen", title: tr("dev.rename"), "aria-label": tr("dev.rename"), onclick: () => showDeviceName(dev, name) }, icon("pen", 15)),
            ),
            name ? h("div", { class: "hint", text: dev.label }) : null,
            p.isPaper(dev)
              ? h("div", { class: "hint", text: tr("dev.paperHint") })
              : [
                  h("div", { class: "seen", text: lastSeen(dev.id === messenger.me.device ? 0 : seen[dev.id]) }),
                  h("div", { class: "id", text: dev.id }),
                ],
          ),
          dev.id === messenger.me.device
            ? null
            : h("button", {
                class: "btn small danger",
                text: tr("common.remove"),
                onclick: async () => {
                  try {
                    const sure = p.isPaper(dev)
                      ? await confirmDialog(tr("dev.removePaperQuestion"), tr("dev.removePaper"), tr("common.remove"))
                      : await confirmDialog(tr("dev.removeQuestion", { name: displayName(dev, names) }), tr("dev.removeHint"), tr("common.remove"));
                    if (!sure) return;
                    await messenger.removeDevice(dev.id);
                    await render();
                  } catch (x) {
                    toast(say(x));
                  }
                },
              }),
        );
      }),
    );
    put(
      paper,
      h("h3", { text: tr("paper.label") }),
      h("p", { class: "hint", text: tr(keys.length ? "dev.haveKey" : "dev.keyIntro") }),
      h("button", { class: "btn", text: tr(keys.length ? "dev.newKey" : "lone.make"), onclick: () => { d.close(); showPaperKey(); } }),
    );
  };
  // A nickname changed here or on another own device while the dialog is open.
  const onNames = () => (d.isConnected ? render().catch(() => {}) : messenger.removeEventListener("names", onNames));
  messenger.addEventListener("names", onNames);
  render().catch((x) => list.replaceChildren(h("div", { class: "error", text: say(x) })));
}

/**
 * Make a paper key (docs/DESIGN.md §4.5): the password unlocks the vault's local secret again, the key is shown and
 * must be saved, and only then is it added to the device list (replacing an earlier one).
 */
function showPaperKey(onDone = () => {}) {
  const err = h("div", { class: "error", role: "alert" });
  const pw = h("input", { type: "password", autocomplete: "current-password" });
  const go = h("button", { class: "btn primary", type: "submit", text: tr("common.continue") });
  const body = h(
    "form",
    {
      onsubmit: async (e) => {
        e.preventDefault();
        err.textContent = "";
        const restore = busy(go, tr("common.unlocking"));
        let secret;
        try {
          secret = await id.unlockLocalSecret(api, messenger.home, messenger.me.account, pw.value);
          pw.value = "";
          showPaperKeyText(d, await messenger.preparePaperKey(secret), onDone);
        } catch (x) {
          err.textContent = say(x);
          restore();
        } finally {
          secret?.fill(0);
        }
      },
    },
    h("p", { text: tr("pk.intro") }),
    field(tr("pk.yourPassword"), pw),
    h("div", { class: "actions" }, h("button", { class: "btn", type: "button", text: tr("common.cancel"), onclick: () => d.close() }), go),
    err,
  );
  const d = dialog(h("h2", { text: tr("lone.make") }), body);
  pw.focus();
}

function showPaperKeyText(d, prepared, onDone) {
  const err = h("div", { class: "error", role: "alert" });
  const saved = h("input", { type: "checkbox" });
  const go = h("button", { class: "btn primary", text: tr("pk.activate"), disabled: true });
  saved.addEventListener("change", () => (go.disabled = !saved.checked));
  const name = tr("pk.fileName", { name: splitHandle(messenger.handle)[0] });
  const text = tr("pk.fileText", { handle: messenger.handle, key: prepared.text, noOther: tr("link.noOther") });
  go.addEventListener("click", async () => {
    const restore = busy(go, tr("pk.activating"));
    try {
      await prepared.commit();
      toast(tr("pk.activated"));
      setSetting("singleDeviceSeen", true);
      d.close();
      onDone();
    } catch (x) {
      err.textContent = say(x);
      restore();
    }
  });
  d.classList.add("printable");
  d.replaceChildren(
    h("h2", { text: tr("pk.title") }),
    h("p", { text: tr("pk.writeDown") }),
    h("pre", { class: "cardtext paperkey", text: prepared.text }),
    h(
      "div",
      { style: "display:flex;gap:8px;flex-wrap:wrap" },
      h("button", { class: "btn", text: tr("common.downloadText"), onclick: () => download(name, new Blob([text], { type: "text/plain" })) }),
      h("button", { class: "btn ghost", text: tr("common.print"), onclick: () => print() }),
    ),
    h("label", { class: "check" }, saved, h("span", { text: tr("pk.saved") })),
    h("div", { class: "actions" }, h("button", { class: "btn", text: tr("common.cancel"), onclick: () => d.close() }), go),
    err,
  );
}

async function logout(forget) {
  const account = messenger?.me.account;
  if (messenger && settings().notify) {
    // A logged-out device is not woken any more (the setting stays for the next login).
    await notify.unsubscribe().catch(() => {});
    await messenger.setPushEndpoint(null).catch(() => {});
  }
  messenger?.stop();
  messenger = null;
  prefs = {};
  current = null;
  for (const f of [...pictures.keys()]) dropPicture(f);
  imgSizes.clear();
  ui.sideList = null;
  updateTitle();
  if (session) await id.logout(api, session.home, session.token);
  session = null;
  if (account) {
    const store = await Store.open(account);
    await store.remember(false);
    store.close();
    if (forget) {
      // This device was removed: its data is gone, so the login screen does not offer the account any more.
      await Store.destroy(account);
      await accounts.remove(account);
    } else {
      const rec = (await accounts.all()).find((a) => a.account === account);
      if (rec) await accounts.put({ ...rec, remembered: false });
    }
  }
  showAuth("login");
}

boot().catch((x) => {
  root.replaceChildren(h("div", { class: "center" }, h("div", { class: "auth card", text: say(x) })));
});
