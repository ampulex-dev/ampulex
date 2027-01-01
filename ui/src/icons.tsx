// The icons of the pages, drawn with lines in the color of the text.
const PATHS = {
  overview: 'M4 20V11M10 20V4M16 20v-7M22 20H2',
  queries: 'M4 6h16M4 12h16M4 18h10',
  filters: 'M3 5h18l-7 8.5V20l-4-2v-4.5z',
  devices: 'M3 5h12v9H3zM6 18h6M9 14v4M17 9h4v10h-4z',
  dns: 'M3 12a9 9 0 1 0 18 0a9 9 0 1 0-18 0M3 12h18M12 3c5 5.5 5 12.5 0 18M12 3c-5 5.5-5 12.5 0 18',
  proxy: 'M12 3l8 3v6c0 4.5-3.3 7.5-8 9c-4.7-1.5-8-4.5-8-9V6zM8.5 12l2.5 2.5l4.5-5',
  settings: 'M4 7h9M17 7h3M4 17h3M11 17h9M13 7a2 2 0 1 0 4 0a2 2 0 1 0-4 0M7 17a2 2 0 1 0 4 0a2 2 0 1 0-4 0',
};

export type IconName = keyof typeof PATHS;

/** An icon beside or above a text that says the same. */
export function Icon({ name }: { name: IconName }) {
  return (
    <svg class="icon" viewBox="0 0 24 24" width="20" height="20" aria-hidden="true">
      <path d={PATHS[name]} />
    </svg>
  );
}
