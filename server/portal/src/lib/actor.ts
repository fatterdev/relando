const STORAGE_KEY = "relando.portal.actor";

export const DEFAULT_ACTOR = "portal";

export function loadActor(): string {
  try {
    return localStorage.getItem(STORAGE_KEY)?.trim() || DEFAULT_ACTOR;
  } catch {
    return DEFAULT_ACTOR;
  }
}

export function saveActor(value: string): void {
  try {
    localStorage.setItem(STORAGE_KEY, value);
  } catch {
    // localStorage unavailable; the in-memory value still applies.
  }
}
