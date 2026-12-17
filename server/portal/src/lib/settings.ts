export type PortalRole = "fleet" | "publish" | "ops" | "admin";

export type PortalSettings = {
  engineBaseUrl: string;
  preferSse: boolean;
  role: PortalRole;
};

const STORAGE_KEY = "relando.portal.settings";
export const SETTINGS_CHANGED_EVENT = "relando:settings-changed";

const defaults: PortalSettings = {
  engineBaseUrl: "/api/rm/v1",
  preferSse: true,
  role: "admin",
};

function parseRole(value: unknown): PortalRole {
  if (
    value === "fleet" ||
    value === "publish" ||
    value === "ops" ||
    value === "admin"
  ) {
    return value;
  }
  return defaults.role;
}

export function loadSettings(): PortalSettings {
  try {
    const raw = localStorage.getItem(STORAGE_KEY);
    if (!raw) {
      return { ...defaults };
    }
    const parsed = JSON.parse(raw) as Partial<PortalSettings> & {
      apiKey?: unknown;
    };
    if ("apiKey" in parsed) {
      const clean = { ...parsed };
      delete clean.apiKey;
      localStorage.setItem(STORAGE_KEY, JSON.stringify(clean));
    }
    return {
      engineBaseUrl: parsed.engineBaseUrl?.trim() || defaults.engineBaseUrl,
      preferSse: parsed.preferSse ?? defaults.preferSse,
      role: parseRole(parsed.role),
    };
  } catch {
    return { ...defaults };
  }
}

export function saveSettings(next: PortalSettings): void {
  localStorage.setItem(STORAGE_KEY, JSON.stringify(next));
  window.dispatchEvent(new Event(SETTINGS_CHANGED_EVENT));
}

export function fleetUrl(settings: PortalSettings): string {
  return joinPath(settings.engineBaseUrl, "fleet");
}

export function fleetStreamUrl(settings: PortalSettings): string {
  return joinPath(settings.engineBaseUrl, "fleet/stream");
}

function joinPath(base: string, suffix: string): string {
  const trimmed = base.replace(/\/+$/, "");
  return `${trimmed}/${suffix}`;
}
