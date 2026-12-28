// Re-login a TikTok nick with a headless Chrome when its cookie dies.
//
// Flow (researched 28/12/2026):
//   login/phone-or-email/email → fill username + password → submit.
//   TikTok almost always then asks "Verify it's really you" (passport
//   error_code 2135): we click the Email method, poll mail.tm for the fresh
//   6-digit code, type it (trusted keystrokes so React's onChange fires), submit,
//   and read the sessionid cookie. No slider captcha was seen on this path.
//
//   The e-mail code is fetched from mail.tm (the temp-mail provider the bought
//   nicks use); a nick on another mail host returns LOGIN_CODE_UNAVAILABLE and
//   is left for a human. Loopback only — tiktok-api passes the credentials.

import { proxyServerArg, maskProxy, parseProxy } from "./proxy-pool.mjs";

const LOGIN_TIMEOUT_MS = Number(process.env.AUTHED_LOGIN_TIMEOUT_MS) || 150_000;
const MAIL_POLL_MS = Number(process.env.AUTHED_MAIL_POLL_MS) || 5_000;
const MAIL_POLL_TRIES = Number(process.env.AUTHED_MAIL_POLL_TRIES) || 24;
const MAILTM = "https://api.mail.tm";

// Every supported mailbox speaks the SAME mail.tm API — only the base URL
// differs (mail.tm, mail.gw, a vendor's clone). `mail_provider` on the nick
// names it: a short alias, OR a full https base URL. Empty → mail.tm.
const MAIL_ALIASES = { mailtm: "https://api.mail.tm", "mail.tm": "https://api.mail.tm", mailgw: "https://api.mail.gw", "mail.gw": "https://api.mail.gw" };
function mailBase(provider) {
  const p = String(provider || "").trim();
  if (!p) return MAILTM;
  if (/^https?:\/\//i.test(p)) return p.replace(/\/+$/, "");
  return MAIL_ALIASES[p.toLowerCase()] || MAILTM;
}

export class AuthedLoginError extends Error {
  constructor(code, message, http = 502) {
    super(message);
    this.code = code;
    this.http = http;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

/** A captcha-solver extension is configured → use the dedicated login browser. */
function captchaExtEnabled() {
  return !!(process.env.CAPTCHA_EXT_DIR || process.env.OMOCAPTCHA_DIR);
}

// Login via OMOBrowser (anti-detect build) instead of plain Chrome — the only
// path that gets past TikTok's silent block on automated logins.
function loginEngineOmo() {
  return process.env.LOGIN_ENGINE === "omo";
}

/** mail.tm API (base per `mailBase`): newest 6-digit code from a mail created after `after`. */
async function mailtmCode(email, password, after, base = MAILTM) {
  let token;
  try {
    const r = await fetch(`${base}/token`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ address: email, password }),
    });
    if (!r.ok) return { error: `mail token HTTP ${r.status} (${base})` };
    token = (await r.json()).token;
  } catch (e) {
    return { error: `mail token: ${e.message}` };
  }
  if (!token) return { error: "mail token empty" };
  const auth = { Authorization: `Bearer ${token}` };
  const codeIn = (s) => (String(s || "").match(/\b(\d{6})\b/) || [])[1];
  for (let i = 0; i < MAIL_POLL_TRIES; i++) {
    await sleep(MAIL_POLL_MS);
    try {
      const list = ((await (await fetch(`${base}/messages`, { headers: auth })).json())["hydra:member"] || [])
        .filter((m) => Date.parse(m.createdAt) > after)
        .sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
      for (const m of list) {
        // The code is usually in the subject, sometimes only in the body preview
        // (intro) or the full message text — check all three, newest mail first.
        let code = codeIn(m.subject) || codeIn(m.intro);
        if (!code) {
          const full = await (await fetch(`${base}/messages/${m.id}`, { headers: auth })).json().catch(() => null);
          code = codeIn(full?.text) || codeIn((full?.html || []).join ? full.html.join(" ") : full?.html);
        }
        if (code) return { code, subject: m.subject, createdAt: m.createdAt };
      }
    } catch {
      /* transient — keep polling */
    }
  }
  return { error: "no code mail within window" };
}

export function createAuthedLogin(deps) {
  let running = 0;

  /**
   * @param {{ username, password, email?, email_password?, proxy?: object|string }} p
   * @returns {Promise<{ cookie, uid, unique_id, ms }>}
   * @throws {AuthedLoginError} LOGIN_BAD_PASSWORD · LOGIN_CAPTCHA · LOGIN_CODE_UNAVAILABLE ·
   *   LOGIN_NEEDS_CODE · LOGIN_CHECKPOINT · LOGIN_FAILED
   */
  async function login({ username, password, email, email_password, proxy, mail_provider }) {
    if (!username || !password) throw new AuthedLoginError("LOGIN_BAD_INPUT", "username + password required", 400);
    if (running >= 1) throw new AuthedLoginError("LOGIN_BUSY", "a login is already running", 503);
    let px = proxy ? parseProxy(proxy) : null;
    if (proxy && !px) throw new AuthedLoginError("LOGIN_BAD_INPUT", "proxy not understood", 400);
    if (!px) {
      px = deps.pickProxy();
      if (!px && deps.requireProxy()) throw new AuthedLoginError("PROXY_UNAVAILABLE", "no live proxy", 503);
    }

    running++;
    const t0 = Date.now();
    let context = null;
    let loginBrowser = null; // dedicated browser (extension path) — closed in finally
    try {
      let page;
      const omo = loginEngineOmo();
      if (deps.launchLoginBrowser && (captchaExtEnabled() || omo)) {
        // Dedicated browser (default context) with the nick's proxy browser-wide:
        // OMOBrowser (anti-detect) when LOGIN_ENGINE=omo, else Chrome + captcha ext.
        const { browser } = await deps.launchLoginBrowser(px, username);
        loginBrowser = browser;
        page = await browser.newPage();
      } else {
        // No extension configured → the shared signer browser, incognito context.
        const browser = await deps.ensureBrowser();
        context = await browser.createBrowserContext(px ? { proxyServer: proxyServerArg(px) } : {});
        page = await context.newPage();
      }
      if (px?.username) await page.authenticate({ username: px.username, password: px.password });
      // OMO sets its own coherent fingerprint UA at the binary level — don't
      // override it from CDP (that would desync the identity OMO presents).
      if (!omo) await page.setUserAgent(deps.userAgent());
      await page.setViewport({ width: 1366, height: 900 });

      await page.goto("https://www.tiktok.com/login/phone-or-email/email", { waitUntil: "domcontentloaded", timeout: 60_000 });
      await page.waitForSelector('input[name="username"]', { timeout: 20_000 }).catch(() => {});
      const userEl = await page.$('input[name="username"]');
      const passEl = await page.$('input[type="password"]');
      if (!userEl || !passEl) throw new AuthedLoginError("LOGIN_FAILED", "login form not found", 502);

      await userEl.click();
      await page.keyboard.type(username, { delay: 70 + Math.random() * 60 });
      await sleep(600);
      await passEl.click();
      await page.keyboard.type(password, { delay: 70 + Math.random() * 60 });
      await sleep(700);
      const loginBtn = (await page.$('button[data-e2e="login-button"]')) || (await page.$('button[type="submit"]'));
      if (!loginBtn) throw new AuthedLoginError("LOGIN_FAILED", "login button not found", 502);
      await loginBtn.click();

      // Wait for one of: sessionid (rare — no verify), verify dialog, a captcha, or an error.
      const state = await waitOutcome(page, LOGIN_TIMEOUT_MS / 3);
      if (state === "sessionid") return await finish(page, px, t0);
      if (state === "throttled") throw new AuthedLoginError("LOGIN_THROTTLED", "TikTok chặn tạm (thử lại quá nhiều) — chờ rồi thử lại", 429);
      if (state === "captcha") throw new AuthedLoginError("LOGIN_CAPTCHA", "slider/puzzle captcha appeared", 409);
      if (state === "bad_password") throw new AuthedLoginError("LOGIN_BAD_PASSWORD", "wrong password / account not found", 401);
      if (state !== "verify") throw new AuthedLoginError("LOGIN_FAILED", `unexpected state "${state}"`, 502);

      // --- email verification
      if (!email || !email_password) throw new AuthedLoginError("LOGIN_NEEDS_CODE", "verify-by-email asked but no email credential", 409);
      // Log the verify dialog so we can SEE its options (Email / SMS / a "Send
      // code" button) instead of guessing why no code arrives.
      const dlgText = await page.evaluate(() => (document.querySelector("[role=dialog]")?.innerText || document.body.innerText || "").slice(0, 400).replace(/\s+/g, " "));
      console.log(`[Authed login] verify dialog: ${dlgText}`);
      const sentAt = Date.now();
      const clicked = await page.evaluate(() => {
        const el = [...document.querySelectorAll("div,button,li,a")]
          .reverse()
          .find((e) => /^\s*Email\b/.test(e.innerText || "") && e.offsetParent && (e.innerText || "").length < 80);
        if (el) {
          el.click();
          return true;
        }
        return false;
      });
      if (!clicked) throw new AuthedLoginError("LOGIN_FAILED", "email verify option not found", 502);
      await sleep(2000);

      // After choosing Email, TikTok often shows a "Send code" button that must be
      // clicked to actually dispatch the code — click it, else no new mail arrives.
      const sent = await page.evaluate(() => {
        const scope = document.querySelector("[role=dialog]") || document.body;
        const btn = [...scope.querySelectorAll("button, [role=button], div")]
          .find((b) => b.offsetParent && !b.disabled && /^\s*(send( code)?|gửi( mã)?|get code)\s*$/i.test((b.innerText || "").trim()));
        if (btn) { btn.click(); return (btn.innerText || "").trim(); }
        return "";
      });
      // Diagnostics: show the code-entry screen's inputs + buttons once.
      const diag = await page.evaluate(() => {
        const scope = document.querySelector("[role=dialog]") || document.body;
        const inps = [...scope.querySelectorAll("input")].map((i) => ({ t: i.type, ml: i.getAttribute("maxlength"), ph: i.placeholder, al: i.getAttribute("aria-label"), vis: !!i.offsetParent }));
        const btns = [...scope.querySelectorAll("button")].filter((b) => b.offsetParent).map((b) => (b.innerText || "").trim().slice(0, 24));
        return { inps, btns, text: (scope.innerText || "").slice(0, 200).replace(/\s+/g, " ") };
      });
      console.log(`[Authed login] after Email${sent ? ` (bấm "${sent}")` : ""}: ${JSON.stringify(diag)}`);
      if (sent) await sleep(1500);

      const { code, error, subject, createdAt } = await mailtmCode(email, email_password, sentAt, mailBase(mail_provider));
      if (!code) throw new AuthedLoginError("LOGIN_CODE_UNAVAILABLE", error || "no code", 502);
      console.log(`[Authed login] lấy được mã từ mail "${subject}" (${createdAt}); sentAt=${new Date(sentAt).toISOString()}`);

      // Scope the search to the verify dialog so an input injected by the captcha
      // extension can't be picked; prefer a code-labelled input, else the first
      // usable text/number input in the dialog.
      const codeEl = (
        await page.evaluateHandle(() => {
          const scope = document.querySelector("[role=dialog]") || document.body;
          const inps = [...scope.querySelectorAll("input")].filter((i) => i.offsetParent && !i.disabled && !i.readOnly);
          return (
            inps.find((i) => /digit|code|mã|otp/i.test((i.placeholder || "") + (i.getAttribute("aria-label") || ""))) ||
            inps.find((i) => ["text", "tel", "number", ""].includes(i.type)) ||
            null
          );
        })
      ).asElement();
      if (!codeEl) throw new AuthedLoginError("LOGIN_FAILED", "code input not found", 502);
      // Enter the code. First try trusted keystrokes (React-friendly); if they
      // don't land — the captcha extension's content script intercepts keyboard
      // events on tiktok.com — fall back to React's native value setter + an input
      // event, which React's onChange still sees and no key hook can block.
      const clearInput = async () => {
        await codeEl.click({ clickCount: 3 }).catch(() => {});
        await page.keyboard.press("Backspace").catch(() => {});
      };
      // Real keystrokes (keydown→input→keyup) drive React's onChange exactly like a
      // user — this is what actually makes the "Next" submit work. Only if they
      // don't land (a key hook swallowing keydown) fall back to insertText.
      const typeRealKeys = async () => {
        await clearInput();
        await codeEl.type(code, { delay: 150 });
        await sleep(400);
        return page.evaluate((el) => (el.value || "").length, codeEl);
      };
      const typeInsert = async () => {
        await clearInput();
        await codeEl.focus().catch(() => {});
        for (const ch of code) {
          await page.keyboard.sendCharacter(ch);
          await sleep(70);
        }
        await sleep(400);
        return page.evaluate((el) => (el.value || "").length, codeEl);
      };
      const setNative = async () =>
        page.evaluate(
          (el, val) => {
            const setter =
              Object.getOwnPropertyDescriptor(Object.getPrototypeOf(el), "value")?.set ||
              Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set;
            el.focus();
            setter.call(el, "");
            el.dispatchEvent(new Event("input", { bubbles: true }));
            setter.call(el, val);
            el.dispatchEvent(new Event("input", { bubbles: true }));
            el.dispatchEvent(new Event("change", { bubbles: true }));
            el.blur();
            return (el.value || "").length;
          },
          codeEl,
          code,
        );
      let len = await typeRealKeys();
      if (len !== code.length) len = await typeInsert();
      if (len !== code.length) len = await setNative();
      if (len !== code.length) throw new AuthedLoginError("LOGIN_FAILED", `code not entered (len ${len})`, 502);
      console.log(`[Authed login] mã đã nhập (len ${len})`);
      const shot = async (tag) => {
        if (process.env.LOGIN_DEBUG_SHOT !== "1") return;
        await page.screenshot({ path: `/tmp/login-${tag}.png`, type: "png" }).catch((e) => console.warn(`[shot] ${tag}: ${e.message}`));
      };
      await shot("after-code");

      const submit = (
        await page.evaluateHandle(() =>
          [...document.querySelectorAll("[role=dialog] button, button")].find(
            (b) => b.offsetParent && /^\s*(next|verify|submit|continue|confirm)\s*$/i.test(b.innerText || "") && !b.disabled,
          ),
        )
      ).asElement();
      // Submit: press Enter in the field (some React forms only accept a real
      // keyboard submit, not a programmatic button click), then also click Next.
      await codeEl.focus().catch(() => {});
      await page.keyboard.press("Enter").catch(() => {});
      await sleep(1200);
      if (submit) await submit.click().catch(() => {});
      await sleep(5000);
      const postSubmit = await page.evaluate(() => {
        const scope = document.querySelector("[role=dialog]") || document.body;
        const inp = scope.querySelector("input");
        const btn = [...scope.querySelectorAll("button")].find((b) => b.offsetParent && /next|verify|submit|continue|confirm/i.test(b.innerText || ""));
        return { text: (scope.innerText || "").slice(0, 220).replace(/\s+/g, " "), inVal: (inp?.value || "").length, nextDisabled: btn ? btn.disabled : null };
      });
      console.log(`[Authed login] sau Next (found=${!!submit}): ${JSON.stringify(postSubmit)}`);
      await shot("after-next");

      const after = await waitOutcome(page, LOGIN_TIMEOUT_MS / 2);
      if (after === "sessionid") return await finish(page, px, t0);
      if (after === "throttled") throw new AuthedLoginError("LOGIN_THROTTLED", "TikTok chặn tạm sau khi nhập mã", 429);
      if (after === "captcha") throw new AuthedLoginError("LOGIN_CAPTCHA", "captcha after code", 409);
      if (after === "bad_code") throw new AuthedLoginError("LOGIN_BAD_CODE", "TikTok rejected the code", 502);
      throw new AuthedLoginError("LOGIN_CHECKPOINT", `still not in after code (state "${after}")`, 502);
    } catch (e) {
      if (e instanceof AuthedLoginError) throw e;
      const timeout = /timeout|timed out/i.test(e.message);
      throw new AuthedLoginError(timeout ? "LOGIN_TIMEOUT" : "LOGIN_FAILED", e.message, timeout ? 504 : 502);
    } finally {
      if (context) await context.close().catch(() => {});
      if (loginBrowser) await loginBrowser.close().catch(() => {});
      running--;
    }
  }

  async function finish(page, px, t0) {
    const cookies = await page.cookies("https://www.tiktok.com");
    const header = [...new Map(cookies.map((c) => [c.name, `${c.name}=${c.value}`])).values()].join("; ");
    const cuser = cookies.find((c) => c.name === "sessionid");
    console.log(`[Authed login] ok in ${Date.now() - t0}ms${px ? ` via ${maskProxy(px)}` : ""} (${cookies.length} cookies)`);
    // uid_tt in the cookie is a hashed token, not the numeric id — the caller
    // fills the real uid from a later page read, so we don't return one here.
    return { cookie: header, has_sessionid: !!cuser, ms: Date.now() - t0 };
  }

  return { login, get running() { return running; } };
}

/** Poll the page for a terminal login state. */
async function waitOutcome(page, timeoutMs) {
  const t0 = Date.now();
  let lastText = "";
  while (Date.now() - t0 < timeoutMs) {
    await sleep(1500);
    const ck = await page.cookies("https://www.tiktok.com");
    if (ck.some((c) => c.name === "sessionid" && c.value)) return "sessionid";
    const s = await page.evaluate(() => {
      const body = document.body?.innerText || "";
      const dlg = document.querySelector("[role=dialog]")?.innerText || "";
      const t = dlg + " " + body;
      return {
        text: t,
        captcha: !!document.querySelector('[id*="captcha" i], .secsdk-captcha-drag-icon, [class*="captcha_verify"]'),
        // TikTok renders in the proxy's locale — match English AND Vietnamese.
        verify: /Verify it.?s really you|Verify identity|6-digit code|send (a )?(verification )?code|xác minh|xác nhận danh tính|mã (gồm )?6 (chữ )?số|gửi mã/i.test(t),
        throttled: /too many attempts|maximum number of attempts|try again later|Too many login|quá nhiều lần|thử lại sau/i.test(t),
        badpass: /(incorrect|wrong).{0,30}(password|account)|Account not found|account doesn.?t exist|couldn.?t find|sai mật khẩu|mật khẩu.{0,20}không đúng|không tìm thấy tài khoản|tài khoản không tồn tại/i.test(t),
        badcode: /(incorrect|invalid|wrong).{0,20}code|code.{0,20}(incorrect|expired|invalid)|mã.{0,20}(không đúng|không hợp lệ|hết hạn|sai)/i.test(t),
      };
    });
    if (s.captcha) return "captcha";
    if (s.throttled) return "throttled";
    if (s.badcode) return "bad_code";
    if (s.badpass) return "bad_password";
    if (s.verify) return "verify";
    lastText = s.text;
  }
  // Nothing matched — log what the page actually showed so the state can be added.
  console.log(`[Authed login] waitOutcome timeout; màn hình: ${(lastText || "").slice(0, 400).replace(/\s+/g, " ")}`);
  return "timeout";
}
