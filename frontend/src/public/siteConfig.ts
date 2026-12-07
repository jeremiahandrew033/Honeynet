// Public build never assumes an operational backend. Only use reviewed URLs.
function destination(value: string | undefined): string | undefined {
  if (!value) return undefined;
  if (value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')) return value;
  try { const url = new URL(value); if (url.protocol === 'https:') return url.href; } catch { /* Unconfigured. */ }
  return undefined;
}
export const siteConfig = {
  signIn: destination(import.meta.env.VITE_SIGN_IN_URL) ?? (import.meta.env.MODE === 'public-site' ? undefined : '/workspace.html'),
  repository: 'https://github.com/jeremiahandrew033/Honeynet',
  walkthrough: destination(import.meta.env.VITE_WALKTHROUGH_URL),
  screenshot: (() => { const value = destination(import.meta.env.VITE_BLACKGRID_SCREENSHOT); return value && /^\/images\/[a-zA-Z0-9_./-]+\.(webp|png|jpe?g)$/i.test(value) && !value.includes('..') ? value : undefined; })(),
  heroVideo: '/videos/honeynet-hero.mp4',
  poster: '/images/honeynet-hero.svg',
};
