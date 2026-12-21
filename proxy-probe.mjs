/**
 * Probe one HTTP proxy from Node (no browser): open a CONNECT tunnel to
 * www.tiktok.com:443 and read the status line of GET /. Used to tell a dead
 * proxy (credentials refused → 407, port closed, timeout) apart from TikTok
 * itself blocking the page — Chrome folds all of these into the same vague
 * "page failed to load".
 *
 * Results:
 *   ok             tunnel up and TikTok answered with an HTTP status
 *   auth_407       the proxy refused the credentials (expired / wrong user:pass)
 *   proxy_error    the proxy answered CONNECT with another non-200 status
 *   conn_refused   nothing listening / host unreachable
 *   timeout        no answer within timeoutMs
 *   tiktok_blocked tunnel up but TikTok closed / reset the TLS connection
 *   unsupported    SOCKS proxies are not probed here
 */

import http from "http";
import tls from "tls";

const DEFAULT_TIMEOUT_MS = 15_000;

function authHeader(p) {
  if (!p.username) return {};
  const token = Buffer.from(`${p.username}:${p.password || ""}`).toString(
    "base64",
  );
  return { "Proxy-Authorization": `Basic ${token}` };
}

/**
 * Open a CONNECT tunnel through the proxy and run one HTTPS GET.
 * @returns {Promise<{result: string, status?: number, body?: string, detail?: string, ms: number}>}
 */
export function probeThrough(
  p,
  {
    host = "www.tiktok.com",
    path = "/",
    timeoutMs = DEFAULT_TIMEOUT_MS,
    readBody = false,
  } = {},
) {
  const started = Date.now();
  const done = (r) => ({ ...r, ms: Date.now() - started });
  if (!p || !["http", "https"].includes(p.protocol || "http")) {
    return Promise.resolve(
      done({ result: "unsupported", detail: p?.protocol }),
    );
  }

  return new Promise((resolve) => {
    let settled = false;
    const finish = (r) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      try {
        req.destroy();
      } catch (e) {}
      resolve(done(r));
    };
    const timer = setTimeout(
      () =>
        finish({ result: "timeout", detail: `no answer in ${timeoutMs} ms` }),
      timeoutMs,
    );

    const req = http.request({
      host: p.host,
      port: p.port,
      method: "CONNECT",
      path: `${host}:443`,
      headers: { Host: `${host}:443`, ...authHeader(p) },
      agent: false,
    });

    req.on("connect", (res, socket) => {
      if (res.statusCode === 407) {
        socket.destroy();
        return finish({ result: "auth_407", status: 407 });
      }
      if (res.statusCode !== 200) {
        socket.destroy();
        return finish({ result: "proxy_error", status: res.statusCode });
      }
      const t = tls.connect({ socket, servername: host }, () => {
        t.write(
          `GET ${path} HTTP/1.1\r\nHost: ${host}\r\n` +
            "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.6 Safari/605.1.15\r\n" +
            "Accept: text/html,*/*\r\nConnection: close\r\n\r\n",
        );
      });
      let buf = "";
      t.on("data", (d) => {
        buf += d.toString("latin1");
        const m = buf.match(/^HTTP\/1\.[01] (\d{3})/);
        if (!m) return;
        if (readBody) {
          const i = buf.indexOf("\r\n\r\n");
          if (i < 0) return;
          // Small bodies only (ipify): wait for the end of the stream.
          return;
        }
        t.destroy();
        finish({ result: "ok", status: Number(m[1]) });
      });
      t.on("end", () => {
        const m = buf.match(/^HTTP\/1\.[01] (\d{3})/);
        if (!m)
          return finish({ result: "tiktok_blocked", detail: "empty response" });
        const i = buf.indexOf("\r\n\r\n");
        finish({
          result: "ok",
          status: Number(m[1]),
          body: i >= 0 ? buf.slice(i + 4).trim() : "",
        });
      });
      t.on("error", (e) =>
        finish({ result: "tiktok_blocked", detail: e.code || e.message }),
      );
    });

    req.on("error", (e) => {
      const code = e.code || "";
      if (
        ["ECONNREFUSED", "EHOSTUNREACH", "ENETUNREACH", "ENOTFOUND"].includes(
          code,
        )
      ) {
        return finish({ result: "conn_refused", detail: code });
      }
      if (code === "ECONNRESET")
        return finish({ result: "conn_refused", detail: code });
      finish({ result: "proxy_error", detail: code || e.message });
    });
    req.end();
  });
}

/**
 * Full probe: TikTok reachability + the proxy's exit IP (api.ipify.org),
 * both through the same proxy, in parallel.
 */
export async function probeProxy(p, { timeoutMs = DEFAULT_TIMEOUT_MS } = {}) {
  const [tt, ip] = await Promise.all([
    probeThrough(p, { timeoutMs }),
    probeThrough(p, { host: "api.ipify.org", timeoutMs, readBody: true }),
  ]);
  const exitIp =
    ip.result === "ok"
      ? ((ip.body || "").match(/\b\d{1,3}(?:\.\d{1,3}){3}\b/) || [null])[0]
      : null;
  return { ...tt, exitIp };
}
