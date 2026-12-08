// Public build never assumes an operational backend. Only use reviewed URLs.
function destination(value: string | undefined): string | undefined {
  if (!value) return undefined;
  if (value.startsWith('/') && !value.startsWith('//') && !value.includes('\\')) return value;
  try { const url = new URL(value); if (url.protocol === 'https:') return url.href; } catch { /* Unconfigured. */ }
  return undefined;
}
// Fixed filenames keep the optional image configuration aligned with the release allowlist.
function screenshot(value:string|undefined, names:string[]):string|undefined {
  if(!value)return undefined;
  return names.some(name=>['webp','png','jpg','jpeg'].some(ext=>value==='/images/'+name+'.'+ext))?value:undefined;
}
export const siteConfig = {
  signIn: destination(import.meta.env.VITE_SIGN_IN_URL) ?? (import.meta.env.MODE === 'public-site' ? undefined : '/workspace.html'),
  repository: 'https://github.com/jeremiahandrew033/Honeynet',
  walkthrough: destination(import.meta.env.VITE_WALKTHROUGH_URL),
  screenshots: {
    monitoring:screenshot(import.meta.env.VITE_BLACKGRID_MONITORING_SCREENSHOT,['blackgrid-monitoring']) ?? screenshot(import.meta.env.VITE_BLACKGRID_SCREENSHOT,['blackgrid']),
    investigations:screenshot(import.meta.env.VITE_BLACKGRID_INVESTIGATIONS_SCREENSHOT,['blackgrid-investigations']),
    classifier:screenshot(import.meta.env.VITE_BLACKGRID_CLASSIFIER_SCREENSHOT,['blackgrid-classifier']),
  },
  heroVideo: '/videos/honeynet-hero.mp4',
  poster: '/images/honeynet-hero.svg',
};
