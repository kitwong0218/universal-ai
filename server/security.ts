import dns from "node:dns/promises";
import net from "node:net";
import { reportSecurityEvent } from "./securityAlert.ts";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata.google.internal",
  "metadata",
  "instance-data",
]);

const BLOCKED_PORTS = new Set([
  21, 22, 23, 25, 53, 110, 111, 135, 137, 138, 139, 143, 389, 445, 465, 587, 636, 993, 995,
  1433, 1521, 2375, 2376, 3306, 3389, 5432, 5900, 6379, 9200, 9300, 11211, 27017,
]);

export function isPrivateIpv4(ip: string): boolean {
  if (net.isIPv4(ip) === false) return true;
  const parts = ip.split(".").map((segment) => Number(segment));
  if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) {
    return true;
  }
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true; // "This" network, RFC1918, Loopback
  if (a === 169 && b === 254) return true; // Link-local / Cloud metadata (169.254.169.254)
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
  if (a === 192 && b === 168) return true; // RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return true; // Carrier Grade NAT (RFC 6598)
  if (a === 192 && b === 0 && c === 0) return true; // IETF Protocol Assignments (192.0.0.0/24)
  if (a === 192 && b === 0 && c === 2) return true; // TEST-NET-1
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking
  if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
  if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
  if (a >= 224) return true; // Multicast (224-239) & reserved class E (240-255)
  return false;
}

/**
 * Parses an IPv6 address (supporting "::" compression and embedded trailing IPv4 dotted-quads)
 * into exactly 8 unsigned 16-bit integer groups. Returns null on malformed input or zone IDs.
 */
export function parseIpv6Groups(ip: string): number[] | null {
  if (typeof ip !== "string" || !ip || ip.includes("%")) {
    return null;
  }
  const clean = ip.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (net.isIPv6(clean) === false) {
    return null;
  }

  let working = clean;

  // Handle embedded trailing IPv4 (e.g. "::ffff:127.0.0.1", "64:ff9b::10.0.0.1")
  const lastColon = working.lastIndexOf(":");
  if (lastColon !== -1 && working.slice(lastColon + 1).includes(".")) {
    const v4Part = working.slice(lastColon + 1);
    if (!net.isIPv4(v4Part)) return null;
    const octets = v4Part.split(".").map(Number);
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    working = `${working.slice(0, lastColon)}:${hi}:${lo}`;
  }

  const doubleColonParts = working.split("::");
  if (doubleColonParts.length > 2) return null;

  let head: string[] = [];
  let tail: string[] = [];

  if (doubleColonParts.length === 2) {
    head = doubleColonParts[0] ? doubleColonParts[0].split(":") : [];
    tail = doubleColonParts[1] ? doubleColonParts[1].split(":") : [];
    const missing = 8 - (head.length + tail.length);
    if (missing < 1) return null;
    const zeros = Array<string>(missing).fill("0");
    working = [...head, ...zeros, ...tail].join(":");
  }

  const hexGroups = working.split(":");
  if (hexGroups.length !== 8) return null;

  const groups: number[] = [];
  for (const g of hexGroups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    groups.push(parseInt(g, 16));
  }
  return groups;
}

function groupsToIpv4(hi: number, lo: number): string {
  return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
}

/**
 * Evaluates full 128-bit IPv6 semantics with fail-closed behavior for private, special,
 * embedded-IPv4, or unsupported transition/non-global ranges.
 */
export function isPrivateIpv6(ip: string): boolean {
  const groups = parseIpv6Groups(ip);
  if (!groups) {
    // Fail-closed on malformed IPv6 or zone identifiers
    return true;
  }

  const [g0, g1, g2, g3, g4, g5, g6, g7] = groups;

  // 1. Unspecified (::/128)
  if (groups.every((g) => g === 0)) {
    return true;
  }

  // 2. Loopback (::1/128)
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0 && g6 === 0 && g7 === 1) {
    return true;
  }

  // 3. IPv4-mapped IPv6 (::ffff:0:0/96) -> extract embedded IPv4 and validate it strictly
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) {
    return isPrivateIpv4(groupsToIpv4(g6, g7));
  }

  // 4. IPv4-translated IPv6 (::ffff:0:0:0/96) -> unsupported transition address; fail-closed
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0xffff && g5 === 0) {
    return true;
  }

  // 5. Deprecated IPv4-compatible IPv6 (::/96, excluding :: and ::1 already checked above)
  // Unsupported legacy transition mechanism -> fail-closed
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) {
    return true;
  }

  // 6. Discard-Only prefix (100::/64)
  if (g0 === 0x0100 && g1 === 0 && g2 === 0 && g3 === 0) {
    return true;
  }

  // 7. NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48) -> reject transition prefix
  if (g0 === 0x0064 && g1 === 0xff9b) {
    if ((g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) || g2 === 0x0001) {
      return true;
    }
  }

  // 8. 6to4 transition addresses (2002::/16) -> reject spoofable/deprecated transition space
  if (g0 === 0x2002) {
    return true;
  }

  // 9. Teredo (2001::/32), Benchmarking (2001:2::/48), ORCHID (2001:10::/28, 2001:20::/28),
  //    Documentation (2001:db8::/32), AS112 (2001:4:112::/48)
  if (g0 === 0x2001) {
    if (g1 === 0x0000) return true; // Teredo
    if (g1 === 0x0002 && g2 === 0x0000) return true; // Benchmarking
    if (g1 === 0x0004 && g2 === 0x0112) return true; // AS112
    if ((g1 & 0xfff0) === 0x0010 || (g1 & 0xfff0) === 0x0020) return true; // ORCHID / ORCHIDv2
    if (g1 === 0x0db8) return true; // Documentation
  }

  // 10. Documentation prefix 3fff::/20
  if (g0 === 0x3fff && (g1 & 0xf000) === 0) {
    return true;
  }

  // 11. Segment Routing / SRv6 local SID (5f00::/16)
  if (g0 === 0x5f00) {
    return true;
  }

  // 12. Unique Local Address ULA (fc00::/7 -> fc00:: to fdff::)
  if ((g0 & 0xfe00) === 0xfc00) {
    return true;
  }

  // 13. Full Link-Local range (fe80::/10 -> fe80:: to febf::)
  if ((g0 & 0xffc0) === 0xfe80) {
    return true;
  }

  // 14. Deprecated Site-Local range (fec0::/10 -> fec0:: to feff::)
  if ((g0 & 0xffc0) === 0xfec0) {
    return true;
  }

  // 15. Multicast (ff00::/8)
  if ((g0 & 0xff00) === 0xff00) {
    return true;
  }

  // 16. Fail-closed: Only permit verified Global Unicast (2000::/3) outside blocked sub-ranges
  if ((g0 & 0xe000) !== 0x2000) {
    return true;
  }

  return false;
}

export function isBlockedIpAddress(ip: string): boolean {
  if (typeof ip !== "string" || !ip || ip.includes("%")) {
    return true;
  }
  const normalized = ip.trim().replace(/^\[|\]$/g, "");
  const version = net.isIP(normalized);
  if (version === 4) return isPrivateIpv4(normalized);
  if (version === 6) return isPrivateIpv6(normalized);
  return true;
}

export async function assertSafeExternalUrl(rawUrl: string): Promise<URL> {
  if (typeof rawUrl !== "string" || rawUrl.trim().length === 0) {
    throw new Error("URL 不能为空。");
  }
  if (rawUrl.length > 2048) {
    throw new Error("URL 长度超过限制（最大 2048 字符）。");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new Error("无效的 URL 格式。");
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    reportSecurityEvent({
      category: "ssrf_probe",
      detail: `拦截非法协议请求：${parsed.protocol}`,
    });
    throw new Error("仅允许 http:// 或 https:// 协议。");
  }
  if (parsed.username || parsed.password) {
    throw new Error("不允许在 URL 中内嵌账号或密码。");
  }
  if (parsed.port) {
    const portNum = Number(parsed.port);
    if (!Number.isInteger(portNum) || portNum < 1 || portNum > 65535 || BLOCKED_PORTS.has(portNum)) {
      reportSecurityEvent({
        category: "ssrf_probe",
        detail: `拦截高危/受限端口探测：${parsed.port}`,
      });
      throw new Error(`出于安全策略，已拦截访问受限端口（${parsed.port}）的请求。`);
    }
  }

  const host = parsed.hostname
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.$/, "");
  if (
    !host ||
    BLOCKED_HOSTNAMES.has(host) ||
    host.endsWith(".local") ||
    host.endsWith(".localhost") ||
    host.endsWith(".internal") ||
    host.endsWith(".onion")
  ) {
    reportSecurityEvent({
      category: "ssrf_probe",
      detail: `拦截内网/本地主机探测：${host}`,
    });
    throw new Error(`出于安全策略，已拦截对本地或内网地址（${host}）的请求。`);
  }

  if (net.isIP(host)) {
    if (isBlockedIpAddress(host)) {
      reportSecurityEvent({
        category: "ssrf_probe",
        detail: `拦截私有/保留 IP 探测：${host}`,
      });
      throw new Error(`出于安全策略，已拦截对私有或保留 IP 地址（${host}）的请求。`);
    }
    return parsed;
  }

  let resolved: Array<{ address: string; family: number }>;
  try {
    resolved = await dns.lookup(host, { all: true });
  } catch {
    throw new Error(`无法解析目标域名：${host}`);
  }

  if (resolved.length === 0) {
    throw new Error(`域名未返回任何有效 IP 地址：${host}`);
  }

  for (const record of resolved) {
    if (isBlockedIpAddress(record.address)) {
      reportSecurityEvent({
        category: "ssrf_probe",
        detail: `拦截 DNS 解析内网地址：${host} -> ${record.address}`,
      });
      throw new Error(`目标域名解析到受保护的内网地址（${record.address}），请求已被拦截。`);
    }
  }

  return parsed;
}

export function sanitizeString(value: unknown, maxLength: number): string {
  if (typeof value !== "string") return "";
  return value.trim().slice(0, maxLength);
}

export function safeJsonParse<T>(raw: string, fallback: T): T {
  try {
    return JSON.parse(raw) as T;
  } catch {
    return fallback;
  }
}

export function clampNumber(value: unknown, min: number, max: number, fallback: number): number {
  const num = Number(value);
  if (Number.isNaN(num) || !Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}
