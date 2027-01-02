// Leads to the field that needs attention, on whichever page it is.
import { useEffect, useRef } from 'preact/hooks';

/** The page with the control of a setting. The first beginning that fits decides. */
const PAGES_OF_SETTINGS: [beginning: string, page: string][] = [
  ['dns.rebind_protection', 'settings'],
  ['dns.rebind_exceptions', 'settings'],
  ['dns', 'dns'],
  ['filter', 'filters'],
  ['server.time_zone', 'filters'],
  ['policy', 'filters'],
  ['device', 'devices'],
  ['proxy', 'proxy'],
  ['enroll', 'proxy'],
  ['transparent', 'proxy'],
];

const isInside = (path: string, beginning: string) => `${path}.`.startsWith(`${beginning}.`);

export const pageOf = (path: string) =>
  PAGES_OF_SETTINGS.find(([beginning]) => isInside(path, beginning))?.[1] ?? 'settings';

/** Ctrl+S, or Cmd+S on a Mac. */
export const isSaveShortcut = (event: KeyboardEvent) =>
  event.key.toLowerCase() === 's' && (event.ctrlKey || event.metaKey) && !event.altKey;

/** Shows an element in the middle of the window, opened, with the focus in its first field. */
export function showField(element: Element) {
  const field = element.matches('input, select, textarea')
    ? (element as HTMLElement)
    : // Not “Use default”, which comes before the field.
      (element.querySelector<HTMLElement>('input, select, textarea') ??
      element.querySelector<HTMLElement>('button'));
  const shown = field ?? element;
  for (let at = shown.closest('details'); at; at = at.parentElement?.closest('details') ?? null)
    at.open = true;
  // The save bar covers the lower edge, and at times much of it.
  shown.scrollIntoView({ block: 'center' });
  field?.focus({ preventScroll: true });
  return field;
}

/** Shows the control of a setting, or of what contains it. Tells whether the page has one. */
export function showSetting(path: string): boolean {
  const controls = [...document.querySelectorAll<HTMLElement>('main [data-path]')];
  const pathOf = (control: HTMLElement) => control.dataset.path ?? '';
  const found =
    controls
      .filter((control) => isInside(path, pathOf(control)))
      .sort((a, b) => pathOf(b).length - pathOf(a).length)[0] ??
    controls.find((control) => isInside(pathOf(control), path));
  if (found) showField(found);
  return found !== undefined;
}

/** The setting to show once its page is there. */
let wanted: string | null = null;

export function leadTo(path: string) {
  if (showSetting(path)) return;
  wanted = path;
  location.hash = `#${pageOf(path)}`;
}

/** Called when a page appears. Tells whether it was opened for a setting. */
export function showWanted(): boolean {
  const path = wanted;
  wanted = null;
  return path !== null && showSetting(path);
}

/**
 * For a list whose entries are added with a button elsewhere. Returns the ref
 * of the list, and what the button calls with the work that adds an entry. The
 * new one is then opened, with the focus in its first field.
 */
export function useAdding<T extends HTMLElement>(count: number) {
  const list = useRef<T>(null);
  const isAdding = useRef(false);
  useEffect(() => {
    const added = list.current?.lastElementChild;
    if (isAdding.current && added) {
      const field = showField(added);
      if (field && 'select' in field) {
        const input = field as HTMLInputElement;
        // A name that stands for a better one is replaced by typing, but not the
        // beginning of an address: without it, the address means plain DNS.
        if (input.value.endsWith('://')) input.setSelectionRange(input.value.length, input.value.length);
        else input.select();
      }
    }
    isAdding.current = false;
  }, [count]);
  const add = (work: () => void) => {
    isAdding.current = true;
    work();
  };
  return [list, add] as const;
}
