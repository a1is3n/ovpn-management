// Display name from BRAND_NAME. The backend writes it into index.html when it
// serves the page; under `vite dev` the placeholder is still there.
const fromPage = document.querySelector<HTMLMetaElement>('meta[name="application-name"]')?.content;

export const BRAND = fromPage && fromPage !== '__BRAND_NAME__' ? fromPage : 'VPN Panel';

/** BRAND as a file-name prefix: 'Acme VPN' → 'acme-vpn'. */
export const BRAND_SLUG = BRAND.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'vpn';
