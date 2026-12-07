/** Shared display formatters. One definition — the same number must render
 *  identically on every page (Users, Dashboard, Logs). */

export const formatBytes = (bytes: number, decimals = 1): string => {
  if (!bytes) return '0 B';
  const k = 1024;
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(k)), sizes.length - 1);
  return `${parseFloat((bytes / Math.pow(k, i)).toFixed(decimals))} ${sizes[i]}`;
};

export const formatSpeed = (bytesPerSec: number): string =>
  `${formatBytes(bytesPerSec, 2)}/s`;

/** Absolute local timestamp for tables (tr-TR short date + time). */
export const formatTimestamp = (iso: string): string =>
  new Date(iso).toLocaleString('tr-TR', { dateStyle: 'short', timeStyle: 'medium' });

/** Relative "x önce" for event feeds; input is an ISO UTC timestamp. */
export const formatRelativeTime = (iso: string): string => {
  const t = new Date(iso).getTime();
  if (isNaN(t)) return '—';
  const diff = Math.floor((Date.now() - t) / 1000);
  if (diff < 5) return 'Az önce';
  if (diff < 60) return `${diff} sn önce`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins} dk önce`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours} sa önce`;
  return `${Math.floor(hours / 24)} gün önce`;
};

/** OpenVPN "connected since" → epoch ms (0 = unavailable).
 *
 *  Takes `connected_since_t` (epoch SECONDS from `status 3`), never the human
 *  `connected_since` text: OpenVPN renders that string in the SERVER's local
 *  time with no offset, so parsing it as UTC put every session in the future on
 *  this UTC+3 host — the elapsed time went negative and the table showed
 *  "Az önce" for every client regardless of how long it had been connected.
 */
export const parseConnectedSince = (epochSeconds?: string | number | null): number => {
  const t = Number(epochSeconds);
  return Number.isFinite(t) && t > 0 ? t * 1000 : 0;
};

export const formatConnectedSince = (epochSeconds?: string | number | null): string => {
  const t = parseConnectedSince(epochSeconds);
  if (t === 0) return '—';
  const diff = Math.floor((Date.now() - t) / 1000);
  if (diff < 5) return 'Az önce';
  if (diff < 60) return `${diff} saniye önce`;
  const mins = Math.floor(diff / 60);
  if (mins < 60) return `${mins} dakika önce`;
  const hours = Math.floor(mins / 60);
  const remMin = mins % 60;
  return remMin > 0 ? `${hours} saat ${remMin} dk önce` : `${hours} saat önce`;
};
