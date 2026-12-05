// Formatare compacta pentru identificatori, hash-uri si timp.

export const shortId = (id: string) => id.slice(0, 8);

/** `df2340…2baf9f`: suficient pentru comparatie vizuala. */
export const shortHash = (h?: string, head = 6, tail = 6) => (h ? `${h.slice(0, head)}…${h.slice(-tail)}` : "—");

export function clock(ms?: number): string {
  if (!ms) return "—";
  return new Date(ms).toLocaleTimeString("en-GB", { hour12: false });
}

/** Ora cu milisecunde, pentru evenimente care se succed rapid. */
export function clockMs(ms?: number): string {
  if (!ms) return "—";
  const d = new Date(ms);
  return `${d.toLocaleTimeString("en-GB", { hour12: false })}.${String(d.getMilliseconds()).padStart(3, "0")}`;
}

export const bytes = (n: number) => (n >= 1024 ? `${(n / 1024).toFixed(1)} KiB` : `${n} B`);

export function ago(ms: number | undefined, now: number): string {
  if (!ms) return "never";
  const s = Math.max(0, Math.round((now - ms) / 1000));
  if (s < 2) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  return `${Math.floor(m / 60)}h ago`;
}

export const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
