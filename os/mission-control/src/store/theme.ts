/**
 * theme — dark (the default), light, or what the system asks for. A choice of this browser only, like Pro view.
 *
 * Both themes are the same token names with other values (brand/dist/tokens.css), so choosing one sets a single
 * attribute on <html>. The small script in Shell.astro sets it before the first paint; this module does the rest.
 */
import { createSignal } from 'solid-js';

export type Theme = 'system' | 'light' | 'dark';
export const THEMES: readonly { id: Theme; label: string }[] = [
  { id: 'system', label: 'System' },
  { id: 'light', label: 'Light' },
  { id: 'dark', label: 'Dark' },
];

const KEY = 'hp.theme';

/** The stored choice; anything else, and a browser that keeps nothing, is dark. */
export const readTheme = (v: string | null): Theme => (v === 'system' || v === 'light' ? v : 'dark');
/** Which of the two themes a choice draws. */
export const drawn = (choice: Theme, systemIsLight: boolean): 'light' | 'dark' =>
  (choice === 'system' ? (systemIsLight ? 'light' : 'dark') : choice);

const [theme, setSignal] = createSignal<Theme>('dark');
export { theme };

const system = () => window.matchMedia('(prefers-color-scheme: light)');

function apply(): void {
  const root = document.documentElement;
  const now = drawn(theme(), system().matches);
  root.setAttribute('data-theme', now);
  document.querySelector('meta[name="color-scheme"]')?.setAttribute('content', now);
  // The browser's own bars cannot read a variable, so they get its value.
  document.querySelector('meta[name="theme-color"]')
    ?.setAttribute('content', getComputedStyle(root).getPropertyValue('--hp-color-surface-canvas').trim());
}

/** Read the saved choice and follow the system from now on (once, when the shell is mounted). */
export function loadTheme(): () => void {
  let v: string | null = null;
  try { v = localStorage.getItem(KEY); } catch { /* storage blocked: dark */ }
  setSignal(readTheme(v));
  apply();
  const m = system();
  m.addEventListener('change', apply);
  return () => m.removeEventListener('change', apply);
}

export function setTheme(choice: Theme): void {
  setSignal(choice);
  try { localStorage.setItem(KEY, choice); } catch { /* not kept; it still applies now */ }
  apply();
}
