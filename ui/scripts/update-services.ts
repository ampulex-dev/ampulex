// Updates the catalog of well-known services from AdGuard's HostlistsRegistry.
// `bun run services` takes the latest version, `bun run services <commit>` a
// certain one. The download is untrusted: what has another form than expected
// stops the update, and rules that Ampulex cannot apply are left out and named.
// Read the diff before you commit it.
import { join } from 'node:path';

const REPOSITORY = 'AdguardTeam/HostlistsRegistry';
const FILE = 'assets/services.json';
const CATALOG = join(import.meta.dir, '../../crates/ampulex-policy/src/services.txt');

const MAX_BYTES = 4 << 20;
const MAX_SERVICES = 1000;
const MAX_RULES = 20_000;
/** The daemon accepts ids of this form in `policy.services`. */
const ID = /^[a-z0-9_-]{1,64}$/;
/** In one line, and without characters that turn the direction of a text or show nothing. */
const NAME = /^[\p{L}\p{N}\p{P}\p{S}]+( [\p{L}\p{N}\p{P}\p{S}]+)*$/u;
const DOMAIN = /^([a-z0-9_]([a-z0-9_-]*[a-z0-9_])?\.)+[a-z][a-z0-9-]*[a-z0-9]$/;
/**
 * Top-level domains that belong to one company. In form, `||youtube^` is like
 * `||com^`, so a new one is left out until someone has looked at it.
 */
const COMPANY_DOMAINS = new Set([
  'amazon',
  'aws',
  'imdb',
  'kindle',
  'skype',
  'xn--cckwcxetd', // Amazon in Japanese
  'xn--jlq480n2rg', // Amazon in Chinese
  'yamaxun',
  'youtube',
  'zappos',
]);

interface Service {
  id: string;
  name: string;
  group: string;
  rules: string[];
}

interface Catalog {
  services: Service[];
  /** The services and rules that Ampulex cannot apply. */
  left: string[];
}

function invalid(what: string, value: unknown, expected: string): Error {
  return new Error(`invalid ${what}: ${JSON.stringify(value)} | expected: ${expected}`);
}

/** Whether a rule is for names, and not for so many that it must be a mistake, as `||*.com^` is. */
function isForNames(rule: string): boolean {
  if (COMPANY_DOMAINS.has(rule.match(/^\|\|([a-z0-9-]+)\^$/)?.[1] ?? '')) return true;
  const [, name] = rule.match(/^(?:\|\|?|\*)([a-z0-9_.*-]{4,90}?)\^?$/) ?? [];
  if (!name) return false;
  // Any text can stand for a `*`, so a name without it has the form of a domain.
  if (!DOMAIN.test(name.replaceAll('*', 'x'))) return false;
  const [parent = '', top = ''] = name.split('.').slice(-2);
  return !top.includes('*') && (!parent.includes('*') || parent.replaceAll('*', '').length >= 3);
}

/** A rule as Ampulex applies it, with the exceptions that it names, or `null` if it cannot. */
export function applicable(rule: string): string[] | null {
  const [pattern = '', option, ...more] = rule.toLowerCase().split('$');
  if (more.length > 0 || !isForNames(pattern)) return null;
  // Asks for the answer that says that there is no such name. The policy chooses the answer.
  if (option === undefined || option === 'dnsrewrite=nxdomain;;') return [pattern];
  const exceptions = option.match(/^denyallow=(.+)$/)?.[1]?.split('|');
  if (!exceptions?.every((name) => DOMAIN.test(name))) return null;
  return [pattern, ...exceptions.map((name) => `@@||${name}^`)];
}

function readService(value: unknown, left: string[]): Service {
  const { id, name, group, rules } = (value ?? {}) as Record<string, unknown>;
  if (typeof id !== 'string' || !ID.test(id)) throw invalid('id', id, '1 to 64 of a-z, 0-9, - and _');
  if (typeof name !== 'string' || name.length > 64 || !NAME.test(name))
    throw invalid(`name of ${id}`, name, 'up to 64 visible characters');
  if (typeof group !== 'string' || !ID.test(group)) throw invalid(`group of ${id}`, group, 'an id');
  if (!Array.isArray(rules)) throw invalid(`rules of ${id}`, rules, 'a list');
  const applied = rules.flatMap((rule) => {
    if (typeof rule !== 'string' || rule.length > 1000 || !/^[\x21-\x7e]+$/.test(rule))
      throw invalid(`rule of ${id}`, rule, 'text without spaces');
    const own = applicable(rule);
    if (!own) left.push(`${id} ${rule}`);
    return own ?? [];
  });
  return { id, name, group, rules: [...new Set(applied)].sort() };
}

/** Checks a download and takes from it what Ampulex can apply, in the order of the ids. */
export function readServices(json: string): Catalog {
  const values = JSON.parse(json)?.blocked_services;
  if (!Array.isArray(values) || values.length === 0 || values.length > MAX_SERVICES)
    throw invalid('blocked_services', values?.length, `a list of 1 to ${MAX_SERVICES} services`);
  const left: string[] = [];
  const all = values.map((value) => readService(value, left));
  const ids = new Set<string>();
  for (const { id } of all) {
    if (ids.has(id)) throw invalid('id', id, 'an id that no other service has');
    ids.add(id);
  }
  const count = all.reduce((sum, { rules }) => sum + rules.length, 0);
  if (count > MAX_RULES) throw invalid('number of rules', count, `at most ${MAX_RULES}`);
  for (const { id, rules } of all) if (rules.length === 0) left.push(`${id} (all of it)`);
  const services = all.filter(({ rules }) => rules.length > 0);
  return { services: services.sort((a, b) => (a.id < b.id ? -1 : 1)), left: left.sort() };
}

/** The file that `ampulex-policy` embeds. */
export function catalogText({ services, left }: Catalog, commit: string): string {
  const head = [
    '# Well-known services and the rules for their names, for `services` of a policy.',
    '# Written by `bun run services` in `ui`; do not edit.',
    `# Source: https://github.com/${REPOSITORY}/blob/${commit}/${FILE}`,
    '# License: GPL-3.0, as the LICENSE file there says',
    '# Left out, because Ampulex cannot apply it:',
    ...left.map((rule) => `#   ${rule}`),
  ];
  const entries = services.flatMap(({ id, name, group, rules }) => [`[${id} ${group}] ${name}`, ...rules]);
  return `${[...head, ...entries].join('\n')}\n`;
}

async function download(url: string): Promise<string> {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!response.ok) throw new Error(`cannot download ${url}: HTTP status ${response.status}`);
  const text = await response.text();
  if (text.length > MAX_BYTES) throw invalid('size', text.length, `at most ${MAX_BYTES}`);
  return text;
}

if (import.meta.main) {
  const latest = `https://api.github.com/repos/${REPOSITORY}/commits?path=${FILE}&per_page=1`;
  const commit = process.argv[2] ?? JSON.parse(await download(latest))[0]?.sha;
  if (!/^[0-9a-f]{40}$/.test(commit)) throw invalid('commit', commit, '40 hexadecimal digits');
  const json = await download(`https://raw.githubusercontent.com/${REPOSITORY}/${commit}/${FILE}`);
  const catalog = readServices(json);
  await Bun.write(CATALOG, catalogText(catalog, commit));
  const rules = catalog.services.reduce((sum, service) => sum + service.rules.length, 0);
  console.log(`${catalog.services.length} services with ${rules} rules from ${commit}`);
  for (const rule of catalog.left) console.log(`left out: ${rule}`);
}
