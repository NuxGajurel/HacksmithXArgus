const HOUR = 3_600_000, GAP = { daily: 24 * HOUR, weekly: 7 * 24 * HOUR };
export const DEFAULTS = { auto: false, every: "daily", lastAuto: 0, startWithWindows: false };

// Counts from the last run instead of a fixed clock time, so a computer that was off catches up when it's back on.
export function due(s, now = Date.now()) {
  return !!s.auto && (s.lastAuto > now || now - s.lastAuto >= (GAP[s.every] || GAP.daily));
}

export function clean(old, patch) {
  const next = { ...DEFAULTS, ...old };
  for (const k of ["auto", "startWithWindows"]) if (typeof patch?.[k] === "boolean") next[k] = patch[k];
  if (GAP[patch?.every]) next.every = patch.every;
  return next;
}
