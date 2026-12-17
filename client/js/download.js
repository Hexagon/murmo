// Large files saved part by part through the service worker, where the browser has no save dialog for pages
// (`showSaveFilePicker`): the page writes the file's parts into a stream that the worker answers `download/<id>` with
// (client/sw.js, docs/DESIGN.md §9.5). The file is never in memory whole, and nothing is stored on the way.

import * as p from "./protocol.js";
import { ApiError } from "./api.js";

/** How long the service worker may take to start a streamed download before saving it is given up (ms). */
export const DOWNLOAD_START = 30_000;

/**
 * The service worker that controls this page, registered if it is not yet (it also gives the offline screen,
 * DESIGN.md §10.1), or null where there is none: then a large file is saved as a Blob, as before.
 */
export async function downloadWorker() {
  const sw = navigator.serviceWorker;
  if (!globalThis.isSecureContext || !sw || typeof ReadableStream !== "function") return null;
  if (sw.controller) return sw.controller;
  try {
    await sw.register("sw.js", { updateViaCache: "none" });
    await sw.ready;
  } catch {
    return null;
  }
  if (!sw.controller) await Promise.race([new Promise((r) => sw.addEventListener("controllerchange", r, { once: true })), new Promise((r) => setTimeout(r, 3000))]);
  return sw.controller ?? null;
}

/**
 * A `WritableStream` for `messenger.writeFile` that the service worker reads as the download of `f` (`{ name, size }`),
 * one part each time the browser wants more (sw.js `download`). The page opens `download/<id>`: the answer is an
 * attachment, so the page stays where it is.
 */
export function streamedDownload(f) {
  const id = p.b64(p.random(18));
  const { port1, port2 } = new MessageChannel();
  let wanted = 0; // parts the worker asked for and has not had yet
  let cancelled = false;
  let wake = null;
  port1.onmessage = (e) => {
    if (e.data === "pull") wanted++;
    else if (e.data === "cancel") cancelled = true;
    const w = wake;
    wake = null;
    w?.();
  };
  /** Wait until the worker wants a part (at most `wait` ms, when given). */
  const ready = (wait) => {
    let timer = 0;
    return new Promise((resolve, reject) => {
      const check = () => {
        if (cancelled) reject(new DOMException("cancelled", "AbortError"));
        else if (wanted) resolve();
        else wake = check;
      };
      if (wait) timer = setTimeout(() => {
        wake = null;
        reject(new ApiError(0, "download_failed"));
      }, wait);
      check();
    }).finally(() => clearTimeout(timer));
  };
  let first = true;
  navigator.serviceWorker.controller.postMessage({ k: "download", id, name: f.name, size: f.size }, [port2]);
  return new WritableStream({
    start() {
      // A navigation, not a[download]: Chromium does not let the service worker answer a[download].
      location.assign(new URL(`download/${id}`, document.baseURI).href);
    },
    async write(chunk) {
      await ready(first ? DOWNLOAD_START : 0);
      first = false;
      wanted--;
      const part = chunk.slice();
      port1.postMessage({ part }, [part.buffer]);
    },
    async close() {
      await ready(0);
      port1.postMessage({ done: true });
      port1.close();
    },
    abort() {
      port1.postMessage({ error: true });
      port1.close();
    },
  });
}
