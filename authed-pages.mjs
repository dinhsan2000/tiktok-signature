// Logged-in page reads: open one TikTok page AS a nick (its cookie) and hand
// back what the server rendered into __UNIVERSAL_DATA_FOR_REHYDRATION__.
//
// Why (measured 28/12/2026): some videos (TikTok Shop / "content classified")
// come back logged-out as an itemStruct with only the id and
// isContentClassified:true — no author, no stats. The same page opened with a
// live nick cookie renders the full itemStruct (stats + author) in its SSR
// JSON, so no request signing is needed: one incognito context, cookie in,
// navigate, read, close (~1.2 s). The session is NOT bound to the IP (7 nicks
// worked through one foreign proxy), so the caller may pass the nick's own
// proxy or let us pick one from the pool.
//
// Loopback only; tiktok-api owns the nicks and decides which one to use.

import { proxyKey, proxyServerArg, maskProxy, parseProxy } from "./proxy-pool.mjs";

const PAGE_TIMEOUT_MS = Number(process.env.AUTHED_PAGE_TIMEOUT_MS) || 30_000;
const CONCURRENCY = Number(process.env.AUTHED_PAGE_CONCURRENCY) || 3;
const SSR_WAIT_MS = Number(process.env.AUTHED_SSR_WAIT_MS) || 12_000;
const URL_RE = /^https:\/\/www\.tiktok\.com\//;

export class AuthedPageError extends Error {
  constructor(code, message, http = 502) {
    super(message);
    this.code = code;
    this.http = http;
  }
}

/** "a=b; c=d" → puppeteer cookies on .tiktok.com */
function toCookies(header) {
  return String(header || "")
    .split(/;\s*/)
    .map((kv) => {
      const i = kv.indexOf("=");
      if (i <= 0) return null;
      return { name: kv.slice(0, i).trim(), value: kv.slice(i + 1).trim(), domain: ".tiktok.com", path: "/", secure: true };
    })
    .filter((c) => c && c.name);
}

/** Runs in the page: the parts of the SSR scope we use. */
function readScope() {
  const el = document.getElementById("__UNIVERSAL_DATA_FOR_REHYDRATION__");
  if (!el) return { found: false };
  let scope = {};
  try {
    scope = JSON.parse(el.textContent || "{}").__DEFAULT_SCOPE__ || {};
  } catch (e) {
    return { found: false, error: e.message };
  }
  const user = scope["webapp.app-context"]?.user || null;
  const vd = scope["webapp.video-detail"] || null;
  const it = vd?.itemInfo?.itemStruct || null;
  return {
    found: true,
    user: user?.uid ? { uid: String(user.uid), uniqueId: user.uniqueId || "", region: user.region || "" } : null,
    region: scope["webapp.app-context"]?.region || null,
    video: vd
      ? {
          statusCode: vd.statusCode ?? null,
          statusMsg: vd.statusMsg ?? "",
          item: it
            ? {
                id: it.id,
                desc: it.desc ?? "",
                createTime: it.createTime ?? null,
                author: it.author ? { id: it.author.id, uniqueId: it.author.uniqueId, nickname: it.author.nickname } : null,
                stats: it.stats ?? null,
                statsV2: it.statsV2 ?? null,
                isContentClassified: !!it.isContentClassified,
              }
            : null,
        }
      : null,
  };
}

export function createAuthedPages(deps) {
  let running = 0;
  const queue = [];

  /**
   * @param {{ url: string, cookie: string, proxy?: object|string|null }} p
   *   proxy null/absent → one from the signer pool (or direct when the pool is off).
   */
  async function page({ url, cookie, proxy }) {
    if (!URL_RE.test(String(url || ""))) throw new AuthedPageError("INVALID_URL", "url must be https://www.tiktok.com/…", 400);
    const cookies = toCookies(cookie);
    if (!cookies.some((c) => c.name === "sessionid" || c.name === "sid_tt")) {
      throw new AuthedPageError("INVALID_COOKIE", "cookie has no sessionid / sid_tt", 400);
    }
    let px = proxy ? parseProxy(proxy) : null;
    if (proxy && !px) throw new AuthedPageError("INVALID_PROXY", "proxy not understood", 400);
    if (!px) {
      px = deps.pickProxy();
      if (!px && deps.requireProxy()) throw new AuthedPageError("PROXY_UNAVAILABLE", "no live proxy", 503);
    }

    if (running >= CONCURRENCY) await new Promise((r) => queue.push(r));
    running++;
    const t0 = Date.now();
    let context = null;
    try {
      const browser = await deps.ensureBrowser();
      context = await browser.createBrowserContext(px ? { proxyServer: proxyServerArg(px) } : {});
      const pg = await context.newPage();
      if (px?.username) await pg.authenticate({ username: px.username, password: px.password });
      await pg.setUserAgent(deps.userAgent());
      await pg.setRequestInterception(true);
      pg.on("request", (r) => {
        const t = r.resourceType();
        if (t === "media" || t === "image" || t === "font" || t === "stylesheet") return r.abort().catch(() => {});
        r.continue().catch(() => {});
      });
      await pg.setCookie(...cookies);
      const resp = await pg.goto(url, { waitUntil: "domcontentloaded", timeout: PAGE_TIMEOUT_MS });
      // A WAF challenge answers 200 on the same URL, runs its JS, then reloads
      // into the real page: wait for the SSR blob instead of reading at once.
      await pg
        .waitForSelector("#__UNIVERSAL_DATA_FOR_REHYDRATION__", { timeout: SSR_WAIT_MS })
        .catch(() => {});
      const data = await pg.evaluate(readScope).catch((e) => ({ found: false, error: e.message }));
      if (!data.found) data.title = await pg.title().catch(() => "");
      const ms = Date.now() - t0;
      if (!data.found) {
        throw new AuthedPageError(
          "AUTHED_PAGE_EMPTY",
          `no SSR data (http ${resp?.status() ?? "?"}, title "${String(data.title || "").slice(0, 40)}", landed ${pg.url().slice(0, 80)})`,
          502,
        );
      }
      console.log(
        `[Authed] ${url.replace(/\?.*/, "").slice(22, 90)} login=${!!data.user} ${ms}ms${px ? ` via ${maskProxy(px)}` : ""}`,
      );
      return { ...data, login: !!data.user, http: resp?.status() ?? null, ms, proxyKey: px ? proxyKey(px) : null };
    } catch (e) {
      if (e instanceof AuthedPageError) throw e;
      const timeout = /timeout|timed out/i.test(e.message);
      throw new AuthedPageError(timeout ? "AUTHED_PAGE_TIMEOUT" : "AUTHED_PAGE_FAILED", e.message, timeout ? 504 : 502);
    } finally {
      if (context) await context.close().catch(() => {});
      running--;
      queue.shift()?.();
    }
  }

  /**
   * The farmer's liked list AS a nick — so TikTok Shop / restricted videos
   * (hidden from the logged-out favorite/item_list) are included. Opens the
   * profile page with the nick cookie, then paginates favorite/item_list with
   * in-page XHR (TikTok's own page signs it), newest like first.
   * @param {{ uniqueId, secUid, cookie, proxy?, stopAtVideoId?, maxPages?, count? }} p
   * @returns {Promise<{login, videos, pages, hasMore, foundAt, ms, proxyKey}>}
   */
  async function liked({ uniqueId, secUid, cookie, proxy, stopAtVideoId, maxPages, count }) {
    if (!uniqueId || !secUid) throw new AuthedPageError("INVALID_URL", "uniqueId + secUid required", 400);
    const cookies = toCookies(cookie);
    if (!cookies.some((c) => c.name === "sessionid" || c.name === "sid_tt")) {
      throw new AuthedPageError("INVALID_COOKIE", "cookie has no sessionid / sid_tt", 400);
    }
    let px = proxy ? parseProxy(proxy) : null;
    if (proxy && !px) throw new AuthedPageError("INVALID_PROXY", "proxy not understood", 400);
    if (!px) {
      px = deps.pickProxy();
      if (!px && deps.requireProxy()) throw new AuthedPageError("PROXY_UNAVAILABLE", "no live proxy", 503);
    }

    if (running >= CONCURRENCY) await new Promise((r) => queue.push(r));
    running++;
    const t0 = Date.now();
    let context = null;
    try {
      const browser = await deps.ensureBrowser();
      context = await browser.createBrowserContext(px ? { proxyServer: proxyServerArg(px) } : {});
      const pg = await context.newPage();
      if (px?.username) await pg.authenticate({ username: px.username, password: px.password });
      await pg.setUserAgent(deps.userAgent());
      await pg.setCookie(...cookies);
      const url = `https://www.tiktok.com/@${encodeURIComponent(uniqueId)}`;
      await pg.goto(url, { waitUntil: "domcontentloaded", timeout: PAGE_TIMEOUT_MS });
      await pg.waitForSelector("#__UNIVERSAL_DATA_FOR_REHYDRATION__", { timeout: SSR_WAIT_MS }).catch(() => {});
      const login = await pg.evaluate(() => {
        try {
          return !!JSON.parse(document.getElementById("__UNIVERSAL_DATA_FOR_REHYDRATION__").textContent).__DEFAULT_SCOPE__["webapp.app-context"]?.user?.uid;
        } catch {
          return false;
        }
      });
      if (!login) {
        return { login: false, videos: [], pages: 0, hasMore: false, foundAt: -1, ms: Date.now() - t0, proxyKey: px ? proxyKey(px) : null };
      }

      const out = await pg.evaluate(
        async (secUid, stopAt, maxPages, wantCount) => {
          const xhr = (u) =>
            new Promise((ok) => {
              const x = new XMLHttpRequest();
              x.open("GET", u);
              x.withCredentials = true;
              x.onload = () => ok({ status: x.status, text: x.responseText });
              x.onerror = () => ok({ status: 0, text: "" });
              x.send();
            });
          const base = {
            aid: "1988", app_language: "en", app_name: "tiktok_web", browser_language: "en-US",
            browser_name: "Mozilla", browser_online: "true", browser_platform: "Win32", channel: "tiktok_web",
            cookie_enabled: "true", device_platform: "web_pc", focus_state: "true", history_len: "3",
            is_fullscreen: "false", is_page_visible: "true", language: "en", os: "windows",
            priority_region: "VN", region: "VN", coverFormat: "2", count: "30",
          };
          const videos = [];
          let cursor = 0, pages = 0, hasMore = false, foundAt = -1, emptyStreak = 0;
          for (let p = 0; p < maxPages; p++) {
            const q = new URLSearchParams({ ...base, cursor: String(cursor), secUid });
            const r = await xhr("/api/favorite/item_list/?" + q.toString());
            let j = null;
            try { j = JSON.parse(r.text); } catch {}
            pages++;
            if (!j) { hasMore = true; break; } // transient; caller may retry
            if (j.statusCode && j.statusCode !== 0) return { statusCode: j.statusCode, videos, pages, hasMore: true, foundAt };
            const items = j.itemList || [];
            if (!items.length && j.hasMore) { emptyStreak++; if (emptyStreak > 3) { hasMore = true; break; } }
            else emptyStreak = 0;
            for (const it of items) {
              if (!it?.id) continue;
              videos.push({ video_id: String(it.id), author: it.author?.uniqueId || "", desc: it.desc || "", restricted: !!it.isContentClassified });
              if (stopAt && String(it.id) === stopAt) { foundAt = videos.length - 1; break; }
            }
            hasMore = !!j.hasMore;
            if (foundAt >= 0) break;
            if (wantCount && videos.length >= wantCount) break;
            if (!j.hasMore) break;
            const next = Number(j.cursor);
            if (!next || next === cursor) break;
            cursor = next;
          }
          return { videos, pages, hasMore, foundAt };
        },
        secUid,
        stopAtVideoId || null,
        Math.min(Number(maxPages) || 60, 120),
        stopAtVideoId ? 0 : Number(count) || 0,
      );

      if (out.statusCode) {
        throw new AuthedPageError("AUTHED_LIKED_UPSTREAM", `favorite/item_list statusCode ${out.statusCode}`, 502);
      }
      const ms = Date.now() - t0;
      console.log(
        `[Authed liked] @${uniqueId} ${out.videos.length} vids / ${out.pages}p${out.foundAt >= 0 ? ` found@${out.foundAt}` : ""} ${ms}ms${px ? ` via ${maskProxy(px)}` : ""}`,
      );
      return { login: true, ...out, ms, proxyKey: px ? proxyKey(px) : null };
    } catch (e) {
      if (e instanceof AuthedPageError) throw e;
      const timeout = /timeout|timed out/i.test(e.message);
      throw new AuthedPageError(timeout ? "AUTHED_LIKED_TIMEOUT" : "AUTHED_LIKED_FAILED", e.message, timeout ? 504 : 502);
    } finally {
      if (context) await context.close().catch(() => {});
      running--;
      queue.shift()?.();
    }
  }

  return { page, liked, get running() { return running; }, get queued() { return queue.length; } };
}
