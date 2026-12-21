import type { Env } from "./env";

export async function serviceFetch(
  env: Env,
  path: string,
  init?: RequestInit,
): Promise<Response> {
  const base = env.DEMO_SERVICE_URL.replace(/\/$/, "");
  const headers = new Headers(init?.headers);
  headers.set("Authorization", `Bearer ${env.DEMO_SERVICE_SECRET}`);
  if (init?.body) headers.set("Content-Type", "application/json");
  return fetch(base + path, { ...init, headers });
}

export type ServiceHealth = {
  ok?: boolean;
  ready?: boolean;
  engine?: boolean;
  setupError?: string;
};

export async function serviceHealth(env: Env): Promise<ServiceHealth | null> {
  try {
    const res = await serviceFetch(env, "/health", { method: "GET" });
    if (!res.ok) return null;
    return (await res.json()) as ServiceHealth;
  } catch {
    return null;
  }
}

export async function serviceJSON<T>(
  env: Env,
  path: string,
  init?: RequestInit,
): Promise<{ ok: boolean; status: number; data: T | null; text: string }> {
  const res = await serviceFetch(env, path, init);
  const text = await res.text();
  let data: T | null = null;
  if (text) {
    try {
      data = JSON.parse(text) as T;
    } catch {
      data = null;
    }
  }
  return { ok: res.ok, status: res.status, data, text };
}
