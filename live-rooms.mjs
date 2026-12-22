// LIVE rooms: one Chromium tab per watched TikTok LIVE, kept open for the whole
// session. TikTok's own page signs and opens the Webcast WebSocket; we only
// listen to its binary frames over CDP and buffer them (base64) until the
// controller (tiktok-api) pulls and decodes them. No signing of our own, no
// third-party sign server.
//
// Each room gets its own incognito context on one of the pool's live proxies
// (picked by fewest rooms), separate from the signing identities, so a room
// never holds an identity slot. Video, images and fonts are blocked: a room
// then costs ~200 KB/min of frames instead of a video stream.

import { randomUUID } from "crypto";
import { proxyKey, proxyServerArg, maskProxy } from "./proxy-pool.mjs";

const MAX_ROOMS = Number(process.env.LIVE_MAX_ROOMS) || 10;
const WS_WAIT_MS = Number(process.env.LIVE_WS_WAIT_MS) || 30_000;
const MAX_BUFFERED = Number(process.env.LIVE_MAX_BUFFERED_FRAMES) || 20_000;
// No frame for this long while the page is up → reload it once (a socket the
// page gave up on without reconnecting).
const STALL_RELOAD_MS = Number(process.env.LIVE_STALL_RELOAD_MS) || 120_000;
const BLOCK_RE =
  /\.flv|\.m3u8|\.mp4|\.ts(\?|$)|pull-[^/]*\.tiktokcdn|\/stream-/;

export class LiveRoomError extends Error {
  constructor(code, message, http = 400) {
    super(message);
    this.code = code;
    this.http = http;
  }
}

/**
 * @param {{ ensureBrowser: () => Promise<any>, proxyPool: any, requireProxy: () => boolean,
 *           userAgent: () => string }} deps
 */
export function createLiveRooms(deps) {
  /** @type {Map<string, Room>} */
  const rooms = new Map();

  function pickProxy() {
    const now = Date.now();
    const live = deps.proxyPool.entries.filter((e) => !e.dead);
    if (!live.length) return null;
    const load = (e) =>
      [...rooms.values()].filter((r) => r.proxyKey === e.key).length;
    const healthy = live.filter((e) => e.penalizedUntil <= now);
    const pool = healthy.length ? healthy : live;
    return pool.reduce((a, b) => (load(b) < load(a) ? b : a)).proxy;
  }

  async function start({ uniqueId }) {
    const name = String(uniqueId || "")
      .replace(/^@/, "")
      .trim();
    if (!/^[\w.]{1,64}$/.test(name))
      throw new LiveRoomError("INVALID_UNIQUE_ID", "uniqueId required");
    if (rooms.size >= MAX_ROOMS) {
      throw new LiveRoomError(
        "LIVE_CAPACITY",
        `all ${MAX_ROOMS} live slots are busy`,
        503,
      );
    }
    const proxy = pickProxy();
    if (!proxy && (deps.requireProxy() || deps.proxyPool.enabled)) {
      throw new LiveRoomError("PROXY_UNAVAILABLE", "no live proxy", 503);
    }
    const room = new Room(name, proxy);
    rooms.set(room.id, room);
    try {
      await room.open(await deps.ensureBrowser(), deps.userAgent());
    } catch (e) {
      await stop(room.id, "open_failed");
      throw new LiveRoomError("LIVE_OPEN_FAILED", e.message, 502);
    }
    return room.view();
  }

  async function stop(id, reason = "stopped") {
    const room = rooms.get(id);
    if (!room) return false;
    rooms.delete(id);
    await room.close(reason);
    return true;
  }

  /** Frames after `after` (and drop the ones <= after: the caller has stored them). */
  function frames(id, after = 0, limit = 2000) {
    const room = rooms.get(id);
    if (!room) return null;
    room.ack(after);
    return { ...room.view(), frames: room.buffer.slice(0, limit) };
  }

  /** Proxies dropped by PUT /proxies: close their rooms (the controller reopens elsewhere). */
  async function onProxiesRemoved(keys) {
    const gone = new Set(keys);
    for (const r of [...rooms.values()])
      if (r.proxyKey && gone.has(r.proxyKey)) await stop(r.id, "proxy_removed");
  }

  /** Chromium died: every tab is gone. Forget the rooms; the controller sees 404 and reopens. */
  function browserGone() {
    for (const r of rooms.values()) {
      r.closed = "browser_disconnected";
      r.context = null;
      r.page = null;
    }
    if (rooms.size)
      console.warn(`[Live] browser gone — ${rooms.size} room(s) dropped`);
    rooms.clear();
  }

  async function closeAll() {
    for (const id of [...rooms.keys()]) await stop(id, "shutdown");
  }

  // Watchdog: reload a stalled page once per stall.
  setInterval(() => {
    const now = Date.now();
    for (const r of rooms.values()) {
      const last = r.lastFrameAt || r.openedAt;
      if (
        r.page &&
        now - last > STALL_RELOAD_MS &&
        now - r.lastReloadAt > STALL_RELOAD_MS
      ) {
        r.lastReloadAt = now;
        r.reloads++;
        console.warn(
          `[Live ${r.id.slice(0, 8)}] @${r.uniqueId} no frame for ${Math.round((now - last) / 1000)}s — reloading`,
        );
        r.page
          .reload({ waitUntil: "domcontentloaded", timeout: 60_000 })
          .catch(() => {});
      }
    }
  }, 15_000).unref();

  return {
    start,
    stop,
    frames,
    onProxiesRemoved,
    browserGone,
    closeAll,
    list: () => [...rooms.values()].map((r) => r.view()),
    get size() {
      return rooms.size;
    },
    maxRooms: MAX_ROOMS,
  };
}

class Room {
  constructor(uniqueId, proxy) {
    this.id = randomUUID();
    this.uniqueId = uniqueId;
    this.proxy = proxy;
    this.proxyKey = proxy ? proxyKey(proxy) : null;
    this.context = null;
    this.page = null;
    this.seq = 0;
    this.buffer = []; // [{ seq, t, b64 }]
    this.dropped = 0;
    this.sockets = new Map(); // CDP requestId → url
    this.wsOpened = 0;
    this.roomId = null;
    this.openedAt = Date.now();
    this.lastFrameAt = 0;
    this.lastReloadAt = 0;
    this.reloads = 0;
    this.closed = null; // reason once the page/context is gone
  }

  async open(browser, userAgent) {
    const tag = `[Live ${this.id.slice(0, 8)}] @${this.uniqueId}`;
    this.context = await browser.createBrowserContext(
      this.proxy ? { proxyServer: proxyServerArg(this.proxy) } : {},
    );
    const page = (this.page = await this.context.newPage());
    if (this.proxy?.username) {
      await page.authenticate({
        username: this.proxy.username,
        password: this.proxy.password,
      });
    }
    await page.setUserAgent(userAgent);
    await page.setViewport({ width: 1280, height: 800 });
    await page.setRequestInterception(true);
    page.on("request", (r) => {
      const t = r.resourceType();
      if (
        t === "media" ||
        t === "image" ||
        t === "font" ||
        BLOCK_RE.test(r.url())
      )
        return r.abort().catch(() => {});
      r.continue().catch(() => {});
    });
    page.on("close", () => {
      if (!this.closed) this.closed = "page_closed";
    });
    page.on("error", (e) => {
      if (!this.closed) this.closed = `page_crashed: ${e.message}`;
    });

    const cdp = await page.createCDPSession();
    await cdp.send("Network.enable");
    let wsReady;
    const wsSeen = new Promise((r) => (wsReady = r));
    cdp.on("Network.webSocketCreated", (e) => {
      if (!/webcast[^/]*\.tiktok\.com\/webcast\/im\//.test(e.url)) return;
      this.sockets.set(e.requestId, e.url);
      this.wsOpened++;
      const m = e.url.match(/[?&]room_id=(\d+)/);
      if (m) this.roomId = m[1];
      wsReady();
    });
    cdp.on("Network.webSocketClosed", (e) => this.sockets.delete(e.requestId));
    cdp.on("Network.webSocketFrameReceived", (e) => {
      if (!this.sockets.has(e.requestId) || e.response.opcode !== 2) return;
      this.lastFrameAt = Date.now();
      this.buffer.push({
        seq: ++this.seq,
        t: this.lastFrameAt,
        b64: e.response.payloadData,
      });
      if (this.buffer.length > MAX_BUFFERED) {
        this.buffer.shift();
        this.dropped++;
      }
    });

    console.log(
      `${tag} opening${this.proxy ? ` via ${maskProxy(this.proxy)}` : ""}`,
    );
    await page.goto(
      `https://www.tiktok.com/@${encodeURIComponent(this.uniqueId)}/live`,
      {
        waitUntil: "domcontentloaded",
        timeout: 60_000,
      },
    );
    const ok = await Promise.race([
      wsSeen.then(() => true),
      new Promise((r) => setTimeout(() => r(false), WS_WAIT_MS)),
    ]);
    if (!ok)
      throw new Error(
        `no webcast socket within ${WS_WAIT_MS / 1000}s (landed ${page.url().slice(0, 80)})`,
      );
    console.log(`${tag} socket open, room ${this.roomId || "?"}`);
  }

  ack(after) {
    let i = 0;
    while (i < this.buffer.length && this.buffer[i].seq <= after) i++;
    if (i) this.buffer.splice(0, i);
  }

  async close(reason) {
    if (!this.closed) this.closed = reason;
    const ctx = this.context;
    this.context = null;
    this.page = null;
    if (ctx) await ctx.close().catch(() => {});
    console.log(
      `[Live ${this.id.slice(0, 8)}] @${this.uniqueId} closed (${reason})`,
    );
  }

  view() {
    return {
      id: this.id,
      uniqueId: this.uniqueId,
      roomId: this.roomId,
      proxy: this.proxy ? maskProxy(this.proxy) : null,
      openedAt: this.openedAt,
      lastFrameAt: this.lastFrameAt || null,
      lastSeq: this.seq,
      buffered: this.buffer.length,
      dropped: this.dropped,
      socketsOpen: this.sockets.size,
      socketsOpened: this.wsOpened,
      reloads: this.reloads,
      closed: this.closed,
    };
  }
}
