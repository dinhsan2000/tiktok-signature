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

  return { page, get running() { return running; }, get queued() { return queue.length; } };
}
