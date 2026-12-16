const http = require("http");
const dns = require("dns").promises;
const net = require("net");
const path = require("path");
const fs = require("fs");

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");
const MAX_BODY = 4096;
const MAX_REDIRECTS = 10;
const RATE_WINDOW_MS = 60_000;
const RATE_LIMIT = 20;
const requests = new Map();

function private4(ip) {
  const p = ip.split(".").map(Number);
  return p.length !== 4 || p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) || p[0] >= 224;
}
function private6(ip) {
  const s = ip.toLowerCase();
  return s === "::1" || s === "::" || s.startsWith("fe80:") ||
    s.startsWith("fc") || s.startsWith("fd") || s.startsWith("ff");
}
async function checkHost(host) {
  if (host === "localhost" || host.endsWith(".localhost") || host.endsWith(".local"))
    throw new Error("Không cho phép địa chỉ máy nội bộ.");
  if (net.isIP(host)) {
    if ((net.isIPv4(host) && private4(host)) || (net.isIPv6(host) && private6(host)))
      throw new Error("Không cho phép địa chỉ IP nội bộ.");
    return;
  }
  const records = await dns.lookup(host, { all: true });
  if (!records.length || records.some(x =>
    (net.isIPv4(x.address) && private4(x.address)) ||
    (net.isIPv6(x.address) && private6(x.address))))
    throw new Error("Tên miền trỏ tới địa chỉ không công khai hoặc không an toàn.");
}
function classify(status) {
  if (status === 401) return "Trang đích yêu cầu đăng nhập.";
  if (status === 403) return "Trang đích từ chối truy cập hoặc yêu cầu quyền/xác minh.";
  if (status === 429) return "Trang đích giới hạn yêu cầu. Hãy thử lại sau.";
  if (status >= 500) return "Máy chủ đích đang gặp lỗi.";
  if (status >= 400) return "Trang đích trả về lỗi HTTP.";
  if (status >= 200 && status < 300) return "Máy chủ đã phản hồi thành công.";
  return "Đã nhận được phản hồi HTTP.";
}
async function resolveRedirects(input) {
  let current = new URL(input);
  if (!["http:", "https:"].includes(current.protocol))
    throw new Error("Chỉ hỗ trợ HTTP và HTTPS.");
  const chain = [];
  const seen = new Set();
  const started = Date.now();

  for (let i = 0; i <= MAX_REDIRECTS; i++) {
    if (seen.has(current.href)) throw new Error("Phát hiện vòng lặp chuyển hướng.");
    seen.add(current.href);
    await checkHost(current.hostname);

    const response = await fetch(current, {
      method: "GET", redirect: "manual", signal: AbortSignal.timeout(9000),
      headers: { "User-Agent": "LinkInspector/2.0", "Range": "bytes=0-0" }
    });
    const status = response.status;
    const location = response.headers.get("location");
    const contentType = response.headers.get("content-type") || "Không rõ";
    chain.push({ url: current.href, status, contentType });

    if (![301, 302, 303, 307, 308].includes(status) || !location) {
      if (response.body) await response.body.cancel().catch(() => {});
      return {
        finalUrl: current.href, status, contentType,
        message: classify(status), elapsedMs: Date.now() - started, chain
      };
    }
    if (response.body) await response.body.cancel().catch(() => {});
    current = new URL(location, current);
    if (!["http:", "https:"].includes(current.protocol))
      throw new Error("Đích chuyển hướng không được hỗ trợ.");
  }
  throw new Error(`Vượt quá giới hạn ${MAX_REDIRECTS} lần chuyển hướng.`);
}

const server = http.createServer((req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Cache-Control", "no-store");

  if (req.method === "GET" && req.url === "/health") {
    res.writeHead(200, {"Content-Type":"text/plain"}); return res.end("ok");
  }
  if (req.method === "GET" && req.url === "/") {
    res.writeHead(200, {"Content-Type":"text/html; charset=utf-8"});
    return fs.createReadStream(path.join(PUBLIC_DIR, "index.html")).pipe(res);
  }
  if (req.method === "POST" && req.url === "/api/resolve") {
    const ip = req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const recent = (requests.get(ip) || []).filter(t => now - t < RATE_WINDOW_MS);
    if (recent.length >= RATE_LIMIT) {
      res.writeHead(429, {"Content-Type":"application/json; charset=utf-8"});
      return res.end(JSON.stringify({error:"Bạn thao tác quá nhanh. Vui lòng thử lại sau một phút."}));
    }
    recent.push(now); requests.set(ip, recent);

    let body = "";
    req.on("data", chunk => {
      body += chunk;
      if (body.length > MAX_BODY) {
        res.writeHead(413, {"Content-Type":"application/json; charset=utf-8"});
        res.end(JSON.stringify({error:"Dữ liệu gửi lên quá lớn."}));
        req.destroy();
      }
    });
    req.on("end", async () => {
      if (res.writableEnded) return;
      try {
        const data = JSON.parse(body || "{}");
        if (typeof data.url !== "string" || data.url.length > 2048)
          throw new Error("URL không hợp lệ.");
        const parsed = new URL(data.url);
        if (parsed.username || parsed.password)
          throw new Error("Không nhận URL chứa thông tin đăng nhập.");
        const result = await resolveRedirects(parsed.href);
        res.writeHead(200, {"Content-Type":"application/json; charset=utf-8"});
        res.end(JSON.stringify(result));
      } catch (e) {
        res.writeHead(400, {"Content-Type":"application/json; charset=utf-8"});
        res.end(JSON.stringify({error:e.message || "Không thể kiểm tra link."}));
      }
    });
    return;
  }
  res.writeHead(404); res.end("Not found");
});
server.listen(PORT, "0.0.0.0", () => console.log(`Link Inspector listening on ${PORT}`));
