import type { Env } from "./env";
import { serviceHealth, serviceJSON } from "./service";
import { signToken, verifyToken, type TokenPayload } from "./token";

const COOKIE = "rel_demo_session";
const LEASE_MS = 10 * 60 * 1000;
const START_TIMEOUT_MS = 200 * 1000;
const MAX_RESETS = 3;
const RATE_WINDOW_MS = 10 * 60 * 1000;
const RATE_MAX = 5;

type LeaseState = "starting" | "ready" | "error";

type Lease = {
  id: string;
  cycleId: string;
  releaseId: string;
  state: LeaseState;
  createdAt: number;
  expiresAt: number;
  warmUntil: number;
  attempts: number;
  ipHash: string;
  resets: number;
  error?: string;
};

type StartResult = {
  cycleId: string;
  releaseId: string;
  build?: string;
  entryRev?: number;
};

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const origin = request.headers.get("Origin") ?? "";
    if (request.method === "OPTIONS") {
      return withCors(new Response(null, { status: 204 }), origin, env);
    }
    if (!url.pathname.startsWith("/v1/")) {
      return new Response("Not found", { status: 404 });
    }
    const stub = env.DEMO_LEASE.get(env.DEMO_LEASE.idFromName("demo"));
    const response = await stub.fetch(request);
    return withCors(response, origin, env);
  },
};

export class DemoLease {
  private readonly ctx: DurableObjectState;
  private readonly env: Env;

  constructor(ctx: DurableObjectState, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request: Request): Promise<Response> {
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method;
    try {
      if (method === "GET" && path === "/v1/health") return await this.health();
      if (method === "GET" && path === "/v1/session/status") return await this.status(request);
      if (method === "POST" && path === "/v1/session") return await this.session(request);
      if (method === "GET" && path === "/v1/state") return await this.state(request);
      if (method === "GET" && path.startsWith("/v1/hosts/")) {
        return await this.host(request, decodeURIComponent(path.slice("/v1/hosts/".length)));
      }
      if (method === "POST" && path === "/v1/confirm") return await this.confirm(request);
      if (method === "POST" && path === "/v1/reset") return await this.reset(request);
      if (method === "POST" && path === "/v1/end") return await this.end(request);
    } catch (err) {
      const message = err instanceof Error ? err.message : "demo api error";
      return json({ error: message }, 502);
    }
    return json({ error: "not found" }, 404);
  }

  private async health(): Promise<Response> {
    const health = await serviceHealth(this.env);
    if (!health) return json({ ok: false, ready: false }, 503);
    return json(health, 200);
  }

  private async status(request: Request): Promise<Response> {
    const lease = await this.readLease();
    if (!lease) return json({ state: "free" });
    const token = await this.token(request);
    if (token && token.l === lease.id && lease.state !== "error") {
      return json({
        state: lease.state,
        expiresAt: iso(lease.expiresAt),
        warmUntil: iso(lease.warmUntil),
      });
    }
    return json({
      state: "busy",
      busy: true,
      expiresAt: iso(lease.expiresAt),
    });
  }

  private async session(request: Request): Promise<Response> {
    const ip = request.headers.get("CF-Connecting-IP") ?? request.headers.get("X-Forwarded-For") ?? "local";
    const ipHash = await sha256(ip);
    if (!(await this.rate(ipHash))) {
      return json({ error: "Too many session attempts. Try again shortly." }, 429);
    }
    const now = Date.now();
    let lease = await this.readLease();
    if (lease && lease.state === "ready" && lease.expiresAt <= now) {
      await this.stopLease(lease);
      await this.deleteLease();
      lease = undefined;
    }
    const token = await this.token(request);
    if (lease) {
      if (lease.state === "error") {
        await this.deleteLease();
        lease = undefined;
      } else if (token && token.l === lease.id) {
        const response = json({
          state: lease.state,
          expiresAt: iso(lease.expiresAt),
        });
        return this.setCookie(response, await this.mint(lease, now), isSecure(request));
      } else {
        return json(
          {
            state: "busy",
            busy: true,
            expiresAt: iso(lease.expiresAt),
          },
          409,
        );
      }
    }
    const created = await this.startLease(ipHash);
    const response = json({ state: "starting" }, 202);
    return this.setCookie(response, await this.mint(created, now), isSecure(request));
  }

  private async state(request: Request): Promise<Response> {
    const lease = await this.require(request);
    if (lease instanceof Response) return lease;
    const result = await serviceJSON<Record<string, unknown>>(
      this.env,
      `/cycle/${lease.cycleId}/state`,
      { method: "GET" },
    );
    if (!result.ok || !result.data) {
      return json({ error: result.text || "state unavailable" }, result.status === 404 ? 401 : 502);
    }
    return json(
      {
        ...result.data,
        lease: { expiresAt: iso(lease.expiresAt) },
      },
      200,
    );
  }

  private async host(request: Request, hostId: string): Promise<Response> {
    const lease = await this.require(request);
    if (lease instanceof Response) return lease;
    const result = await serviceJSON<Record<string, unknown>>(
      this.env,
      `/cycle/${lease.cycleId}/hosts/${encodeURIComponent(hostId)}`,
      { method: "GET" },
    );
    if (!result.ok || !result.data) {
      return json({ error: result.text || "host unavailable" }, result.status === 404 ? 404 : 502);
    }
    return json(result.data, 200);
  }

  private async confirm(request: Request): Promise<Response> {
    if (!this.postAllowed(request)) return json({ error: "forbidden" }, 403);
    const lease = await this.require(request);
    if (lease instanceof Response) return lease;
    const body = await request.text();
    const result = await serviceJSON<Record<string, unknown>>(
      this.env,
      `/cycle/${lease.cycleId}/confirm`,
      { method: "POST", body },
    );
    if (!result.ok || !result.data) {
      return json({ error: result.text || "confirm failed" }, result.status === 404 ? 401 : 400);
    }
    return json(result.data, 200);
  }

  private async reset(request: Request): Promise<Response> {
    if (!this.postAllowed(request)) return json({ error: "forbidden" }, 403);
    const lease = await this.require(request);
    if (lease instanceof Response) return lease;
    if (lease.resets >= MAX_RESETS) {
      return json({ error: "Reset limit reached for this session." }, 429);
    }
    const result = await serviceJSON<StartResult>(
      this.env,
      `/cycle/${lease.cycleId}/reset`,
      { method: "POST" },
    );
    if (!result.ok || !result.data?.cycleId) {
      return json({ error: result.text || "reset failed" }, 502);
    }
    const now = Date.now();
    lease.cycleId = result.data.cycleId;
    lease.releaseId = result.data.releaseId;
    lease.resets += 1;
    lease.expiresAt = now + LEASE_MS;
    lease.warmUntil = lease.expiresAt + 15 * 60 * 1000;
    await this.writeLease(lease);
    const response = json(result.data, 200);
    return this.setCookie(response, await this.mint(lease, now), isSecure(request));
  }

  private async end(request: Request): Promise<Response> {
    if (!this.postAllowed(request)) return json({ error: "forbidden" }, 403);
    const lease = await this.require(request);
    if (lease instanceof Response) return lease;
    await this.stopLease(lease);
    await this.deleteLease();
    return this.clearCookie(new Response(null, { status: 204 }), isSecure(request));
  }

  async alarm(): Promise<void> {
    const lease = await this.readLease();
    if (!lease) return;
    const now = Date.now();
    if (lease.state === "starting") {
      const health = await serviceHealth(this.env);
      if (!health?.ready) {
        lease.attempts += 1;
        if (lease.attempts > 40 || now - lease.createdAt > START_TIMEOUT_MS) {
          lease.state = "error";
          lease.error = "The sandbox did not become ready.";
          await this.writeLease(lease);
          await this.ctx.storage.setAlarm(now + 60_000);
          return;
        }
        await this.writeLease(lease);
        await this.ctx.storage.setAlarm(now + 4000);
        return;
      }
      const result = await serviceJSON<StartResult>(this.env, "/cycle/start", {
        method: "POST",
      });
      if (!result.ok || !result.data?.cycleId) {
        lease.attempts += 1;
        if (lease.attempts > 10) {
          lease.state = "error";
          lease.error = result.text || "The sandbox could not start the release.";
          await this.writeLease(lease);
          await this.ctx.storage.setAlarm(now + 60_000);
          return;
        }
        await this.writeLease(lease);
        await this.ctx.storage.setAlarm(now + 5000);
        return;
      }
      lease.cycleId = result.data.cycleId;
      lease.releaseId = result.data.releaseId;
      lease.state = "ready";
      lease.expiresAt = now + LEASE_MS;
      lease.warmUntil = lease.expiresAt + 15 * 60 * 1000;
      lease.attempts = 0;
      await this.writeLease(lease);
      await this.ctx.storage.setAlarm(lease.expiresAt);
      return;
    }
    if (lease.state === "ready" && now >= lease.expiresAt) {
      await this.stopLease(lease);
      await this.deleteLease();
      return;
    }
    if (lease.state === "error" && now - lease.createdAt > 120_000) {
      await this.deleteLease();
    }
  }

  private async startLease(ipHash: string): Promise<Lease> {
    const now = Date.now();
    const lease: Lease = {
      id: crypto.randomUUID().replace(/-/g, ""),
      cycleId: "",
      releaseId: "",
      state: "starting",
      createdAt: now,
      expiresAt: 0,
      warmUntil: 0,
      attempts: 0,
      ipHash,
      resets: 0,
    };
    await this.writeLease(lease);
    await this.ctx.storage.setAlarm(now + 500);
    return lease;
  }

  private async stopLease(lease: Lease): Promise<void> {
    if (!lease.cycleId) return;
    try {
      await serviceJSON(this.env, `/cycle/${lease.cycleId}/stop`, {
        method: "POST",
      });
    } catch {
      // The lease still ends locally; a stale release is closed by the service
      // on its next setup.
    }
  }

  private async require(request: Request): Promise<Lease | Response> {
    const lease = await this.readLease();
    if (!lease) return json({ error: "no active session" }, 401);
    const token = await this.token(request);
    if (!token || token.l !== lease.id) return json({ error: "unauthorized" }, 401);
    if (lease.state !== "ready") return json({ error: "session is not ready" }, 409);
    // A token minted at session start has no cycle yet; the first ready cycle
    // adopts it. After a reset the token carries the old cycle and is stale.
    if (token.c && token.c !== lease.cycleId) return json({ error: "stale session" }, 401);
    if (Date.now() >= lease.expiresAt) return json({ error: "session expired" }, 401);
    return lease;
  }

  private async token(request: Request): Promise<TokenPayload | null> {
    return verifyToken(cookieValue(request, COOKIE), this.env.SESSION_SECRET);
  }

  private async mint(lease: Lease, now: number): Promise<string> {
    const expires = lease.state === "ready" ? lease.expiresAt : now + 3600_000;
    return signToken(
      { l: lease.id, c: lease.cycleId, e: Math.floor(expires / 1000) },
      this.env.SESSION_SECRET,
    );
  }

  private setCookie(response: Response, token: string, secure: boolean): Response {
    response.headers.append(
      "Set-Cookie",
      `${COOKIE}=${token}; HttpOnly; ${secure ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=3600`,
    );
    return response;
  }

  private clearCookie(response: Response, secure: boolean): Response {
    response.headers.append(
      "Set-Cookie",
      `${COOKIE}=; HttpOnly; ${secure ? "Secure; " : ""}SameSite=Lax; Path=/; Max-Age=0`,
    );
    return response;
  }

  private postAllowed(request: Request): boolean {
    const origin = request.headers.get("Origin") ?? "";
    if (origin && !originAllowed(origin, this.env)) return false;
    return request.headers.get("X-Demo-Client") === "web";
  }

  private async rate(ipHash: string): Promise<boolean> {
    const key = `rate:${ipHash}`;
    const now = Date.now();
    const record = await this.ctx.storage.get<{ start: number; count: number }>(key);
    if (!record || now - record.start > RATE_WINDOW_MS) {
      await this.ctx.storage.put(key, { start: now, count: 1 });
      return true;
    }
    if (record.count >= RATE_MAX) return false;
    record.count += 1;
    await this.ctx.storage.put(key, record);
    return true;
  }

  private readLease(): Promise<Lease | undefined> {
    return this.ctx.storage.get<Lease>("lease");
  }

  private writeLease(lease: Lease): Promise<void> {
    return this.ctx.storage.put("lease", lease);
  }

  private async deleteLease(): Promise<void> {
    await this.ctx.storage.delete("lease");
  }
}

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function iso(ms: number): string | undefined {
  if (!ms) return undefined;
  return new Date(ms).toISOString();
}

function isSecure(request: Request): boolean {
  return new URL(request.url).protocol === "https:";
}

function cookieValue(request: Request, name: string): string | null {
  const header = request.headers.get("Cookie") ?? "";
  for (const part of header.split(";")) {
    const [key, ...rest] = part.trim().split("=");
    if (key === name) return rest.join("=");
  }
  return null;
}

function origins(env: Env): string[] {
  return (env.ALLOWED_ORIGINS ?? "")
    .split(",")
    .map((value) => value.trim())
    .filter(Boolean);
}

function originAllowed(origin: string, env: Env): boolean {
  return origins(env).some((allowed) => allowed === origin);
}

function withCors(response: Response, origin: string, env: Env): Response {
  if (!origin || !originAllowed(origin, env)) return response;
  const out = new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers: new Headers(response.headers),
  });
  out.headers.set("Access-Control-Allow-Origin", origin);
  out.headers.set("Access-Control-Allow-Credentials", "true");
  out.headers.set("Vary", "Origin");
  out.headers.set("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  out.headers.set("Access-Control-Allow-Headers", "Content-Type, X-Demo-Client");
  return out;
}

async function sha256(value: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value));
  return Array.from(new Uint8Array(digest))
    .map((byte) => byte.toString(16).padStart(2, "0"))
    .join("");
}
