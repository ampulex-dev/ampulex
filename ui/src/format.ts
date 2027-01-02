// Formatters are built once: making them costs far more than using them.
const COMPACT = new Intl.NumberFormat('en', { notation: 'compact' });
const TIME = new Intl.DateTimeFormat(undefined, {
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});
const CLOCK = new Intl.DateTimeFormat(undefined, { hour: '2-digit', minute: '2-digit', hour12: false });
const DAY = new Intl.DateTimeFormat('en', { month: 'short', day: 'numeric' });

export const number = (value: number) => value.toLocaleString('en');

export function compact(value: number): string {
  return value < 10_000 ? number(value) : COMPACT.format(value);
}

export const queries = (count: number) => `${compact(count)} ${count === 1 ? 'query' : 'queries'}`;

export function bytes(value: number): string {
  if (value >= 2 ** 30) return `${(value / 2 ** 30).toFixed(1)} GiB`;
  if (value >= 2 ** 20) return `${(value / 2 ** 20).toFixed(value < 10 * 2 ** 20 ? 1 : 0)} MiB`;
  if (value >= 2 ** 10) return `${Math.round(value / 2 ** 10)} KiB`;
  return `${value} B`;
}

/** Reads sizes the way the daemon does; `null` when it would refuse them. */
export function parseBytes(text: string): number | null {
  const match = /^\s*(\d+)\s*([kmg]?)(i?b)?\s*$/i.exec(text);
  if (!match) return null;
  const power = { '': 0, k: 1, m: 2, g: 3 }[(match[2] ?? '').toLowerCase()] ?? 0;
  return Number(match[1]) * 1024 ** power;
}

export const percent = (part: number, whole: number) =>
  whole === 0 ? '0%' : `${((part * 100) / whole).toFixed(part * 10 < whole ? 1 : 0)}%`;

export function milliseconds(us: number): string {
  if (us === 0) return '–';
  return us < 1000 ? `${us} µs` : `${(us / 1000).toFixed(us < 10_000 ? 1 : 0)} ms`;
}

export function duration(seconds: number): string {
  const units: [number, string][] = [
    [86_400, 'd'],
    [3600, 'h'],
    [60, 'min'],
    [1, 's'],
  ];
  const at = units.findIndex(([size]) => seconds >= size);
  const [first, second] = [units[at], units[at + 1]];
  if (!first) return '0 s';
  const rest = second ? Math.floor((seconds % first[0]) / second[0]) : 0;
  return `${Math.floor(seconds / first[0])} ${first[1]}${rest && second ? ` ${rest} ${second[1]}` : ''}`;
}

/** A duration in larger units, when that says the same in fewer digits. */
export function inLargerUnits(value: number, unit: string): string | null {
  const unitSeconds = { ms: 0.001, s: 1, hours: 3600 }[unit];
  const largest = { ms: 1, s: 60, hours: 86_400 }[unit];
  if (!unitSeconds || !largest) return null;
  const seconds = value * unitSeconds;
  // `duration` has two units, so what is below them has to be nothing.
  const precision = seconds < 3600 ? 1 : seconds < 86_400 ? 60 : 3600;
  return seconds >= largest && seconds % precision === 0 ? duration(seconds) : null;
}

export function ago(unixSeconds: number, now = Date.now() / 1000): string {
  if (unixSeconds === 0) return 'never';
  const seconds = Math.max(0, Math.floor(now - unixSeconds));
  return seconds < 5 ? 'now' : `${duration(seconds).split(' ').slice(0, 2).join(' ')} ago`;
}

/** A date without a time. */
export const calendarDate = (unixSeconds: number) => new Date(unixSeconds * 1000).toLocaleDateString();

/** Whether only this machine has the address. */
export const isLoopback = (address: string) =>
  address === 'localhost' || address === '::1' || address.startsWith('127.');

/** Hours and minutes. */
export const clock = (unixSeconds: number) => CLOCK.format(unixSeconds * 1000);

/**
 * Hours and minutes of a time within the next week, with its weekday when it is more than a day away.
 * In the time zone of this browser if `timeZone` is none, as while somebody types it.
 */
export function upcoming(unixSeconds: number, timeZone?: string, now = Date.now() / 1000): string {
  const format = (zone?: string) => {
    const time = new Intl.DateTimeFormat(undefined, {
      hour: '2-digit',
      minute: '2-digit',
      hour12: false,
      timeZone: zone,
    }).format(unixSeconds * 1000);
    if (unixSeconds - now < 86_400) return time;
    const day = new Intl.DateTimeFormat('en', { weekday: 'short', timeZone: zone });
    return `${day.format(unixSeconds * 1000)} ${time}`;
  };
  try {
    return format(timeZone || undefined);
  } catch {
    return format();
  }
}

/** The time of day, with the date when that is not today. */
export function moment(unixMs: number, now = Date.now()): string {
  const date = new Date(unixMs);
  const time = TIME.format(date);
  if (date.toDateString() === new Date(now).toDateString()) return time;
  return `${DAY.format(date)}, ${time}`;
}

/** The name with which a reverse lookup asks about an address, as the daemon writes addresses. */
export function reverseName(address: string): string {
  if (!address.includes(':')) return `${address.split('.').reverse().join('.')}.in-addr.arpa`;
  const [head = [], tail = []] = address.split('::').map((part) => part.split(':').filter(Boolean));
  const zeros = Array(8 - head.length - tail.length).fill('0');
  const digits = [...head, ...zeros, ...tail].map((group) => group.padStart(4, '0')).join('');
  return `${[...digits].reverse().join('.')}.ip6.arpa`;
}
