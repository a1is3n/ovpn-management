/** Person's display name: full name, else the email's local part. */
export const personName = (fullName?: string | null, email?: string | null): string =>
  fullName?.trim() || email?.split('@')[0] || '';

/**
 * "Deniz Arslan · work_laptop" — person first, so rows for identically named devices
 * (every user's "work_laptop") stay distinguishable at a glance.
 */
export const identityLabel = (
  fullName?: string | null,
  email?: string | null,
  deviceName?: string | null,
): string =>
  [personName(fullName, email), deviceName?.trim()].filter(Boolean).join(' · ') || '—';
