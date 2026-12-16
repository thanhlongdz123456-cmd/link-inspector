// Link Inspector — ordinary HTTP redirect resolver only.
// Does NOT bypass CAPTCHA, login, human verification, paywalls, or task requirements.
const http = require("http");
const dns = require("dns").promises;
const net = require("net");
const path = require("path");
const fs = require("fs");

const PORT = process.env.PORT || 3000;
const PUBLIC_DIR = path.join(__dirname, "public");

function isPrivateIPv4(ip) {
  const p = ip.split(".").map(Number);
  return p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255) ||
    p[0] === 10 || p[0] === 127 || p[0] === 0 ||
    (p[0] === 169 && p[1] === 254) ||
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
    p[0] >= 224;
}
function isPrivateIPv6(ip) {
  const s = ip.toLowerCase();
  return s === "::1" || s === "::" || s.startsWith("fe80:") ||
    s.startsWith("fc") || s.startsWith("fd") || s.startsWith("ff");
}
async function assertPublicHost(hostname) {
  if (hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local")) {
    throw new Error("Địa chỉ máy nội bộ không được phép.");
  }
  if (net.isIP(hostname)) {
    if ((net.isIPv4(hostname) && isPrivateIPv4(hostname)) ||
        (net.isIPv6(hostname) && isPrivateIPv6(hostname))) {
      throw new Error("Địa chỉ IP nội bộ không được phép.");
    }
    return;
  }
  const records = await dns.lookup(hostname, { all: true });
  if (!records.length || records.some(r =>
    (net.isIPv4(r.address) && isPrivateIPv4(r.address)) ||
    (net.isIPv6(r.address) && isPrivateIPv6(r.address)))) {
    throw new Error("Tên miền trỏ tới địa chỉ không công khai hoặc không an toàn.");
  }
}
async function resolveRedirects(input) {
  let current = new URL(input);
  if (!["http:", "https:"].includes(current.protocol)) throw new Error("Chỉ hỗ trợ http:// và https://.");
  const chain = [];
  for (let i = 0; i < 10; i++) {
    await assertPublicHost(current.hostname);
    const response = await fetch(current, {
      method: "GET",
      redirect: "manual",
      signal: AbortSignal.timeout(9000),
      headers: { "User-Agent": "LinkInspector/1.0", "Range": "bytes=0-0" }
    });
    const status = response.status;
    const location = response.headers.get("location");
    chain.push({ url: current.href, status });
    if (![301, 302, 303, 307, 308].includes(status) || !location) {
      return { finalUrl: current.href, status, chain, note: "Đã dừng tại phản hồi HTTP cuối cùng." };
    }
    const next = new URL(location, current);
    if (!["http:", "https:"].includes(next.protocol)) throw new Error("Đích chuyển hướng không được hỗ trợ.");
    current = next;
  }
  throw new Error("Vượt quá giới hạn 10 lần chuyển hướng.");
}
const server = http.createServer(async (req, res) => {
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  if (req.method === "GET" && req.url === "/") {
    res.writeHead(200, { "Content-Type": "text/html; charset=utf-8" });
    return fs.createReadStream(path.join(PUBLIC_DIR, "index.html")).pipe(res);
  }
  if (req.method === "POST" && req.url === "/api/resolve") {
    let body = "";
    req.on("data", chunk => { body += chunk; if (body.length > 4096) req.destroy(); });
    req.on("end", async () => {
      try {
        const data = JSON.parse(body || "{}");
        if (typeof data.url !== "string" || data.url.length > 2048) throw new Error("URL không hợp lệ.");
        const parsed = new URL(data.url);
        if (parsed.username || parsed.password) throw new Error("Không chấp nhận URL chứa thông tin đăng nhập.");
        const result = await resolveRedirects(parsed.href);
        res.writeHead(200, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify(result));
      } catch (e) {
        res.writeHead(400, { "Content-Type": "application/json; charset=utf-8" });
        res.end(JSON.stringify({ error: e.message || "Không thể kiểm tra link." }));
      }
    });
    return;
  }
  res.writeHead(404); res.end("Not found");
});
server.listen(PORT, () => console.log(`Link Inspector running at http://localhost:${PORT}`));
