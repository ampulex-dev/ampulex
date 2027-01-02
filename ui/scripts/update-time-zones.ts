// Updates the table of time zones from the package that the developers of Python
// make of the IANA database. `bun run time-zones` takes the latest version,
// `bun run time-zones 2026.6` a certain one. The table has only the rule that
// counts from now on for each name. The download is untrusted: what has another
// form than expected stops the update. Read the diff before you commit it.
import { join } from 'node:path';

const REPOSITORY = 'python/tzdata';
const TABLE = join(import.meta.dir, '../../crates/ampulex-protocol/src/time_zones.txt');

const MAX_BYTES = 8 << 20;
const MAX_UNPACKED = 64 << 20;
const NAME = /^[A-Za-z][A-Za-z0-9_+-]*(\/[A-Za-z0-9_+-]+){0,2}$/;
const RULE =
  /^(<[+-]\d+>|[A-Za-z]{3,6})[0-9:+-]+((<[+-]\d+>|[A-Za-z]{3,6})[0-9:+-]*,M[0-9./:+-]+,M[0-9./:+-]+)?$/;
/** Stands for "not set up yet" and is no zone. */
const NO_ZONE = 'Factory';

function invalid(what: string, value: unknown, expected: string): Error {
  return new Error(`invalid ${what}: ${JSON.stringify(value)} | expected: ${expected}`);
}

/** The regular files of a tar archive, without the directory that contains them all. */
export function filesOf(tar: Uint8Array): Map<string, Uint8Array> {
  const files = new Map<string, Uint8Array>();
  const text = (from: number, length: number) =>
    new TextDecoder().decode(tar.subarray(from, from + length)).replace(/\0.*$/s, '');
  for (let at = 0; at + 512 <= tar.length && tar[at] !== 0; ) {
    const size = Number.parseInt(text(at + 124, 12), 8);
    if (!Number.isSafeInteger(size) || at + 512 + size > tar.length)
      throw invalid('size in the archive', size, 'one that fits');
    const path = [text(at + 345, 155), text(at, 100)].filter(Boolean).join('/');
    if (text(at + 156, 1) === '0')
      files.set(path.replace(/^[^/]*\//, ''), tar.subarray(at + 512, at + 512 + size));
    at += 512 + Math.ceil(size / 512) * 512;
  }
  return files;
}

/**
 * What a compiled zone says (RFC 9636): the rule at its end, and the last change that
 * comes before it, in Unix time.
 */
export function readZone(name: string, file: Uint8Array): { rule: string; last: number } {
  const view = new DataView(file.buffer, file.byteOffset, file.byteLength);
  const isZone = (at: number) => at + 44 <= file.length && view.getUint32(at) === 0x545a6966; // TZif
  const counts = (at: number) => [20, 24, 28, 32, 36, 40].map((offset) => view.getUint32(at + offset));
  const length = (at: number, bytes: number) => {
    const [utc = 0, standard = 0, leaps = 0, times = 0, types = 0, letters = 0] = counts(at);
    return 44 + times * (bytes + 1) + types * 6 + letters + leaps * (bytes + 4) + standard + utc;
  };
  if (!isZone(0) || file[4] === 0) throw invalid(`file of ${name}`, file[4], 'a zone of version 2 or later');
  // After a part for old programs, which has times of 32 bits.
  const second = length(0, 4);
  if (!isZone(second)) throw invalid(`file of ${name}`, second, 'a second part');
  const end = second + length(second, 8);
  const rule = new TextDecoder().decode(file.subarray(end)).replace(/^\n|\n$/g, '');
  if (!RULE.test(rule)) throw invalid(`rule of ${name}`, rule, 'a POSIX rule');
  const times = counts(second)[3] ?? 0;
  const last = times === 0 ? 0 : Number(view.getBigInt64(second + 44 + (times - 1) * 8));
  return { rule, last };
}

function grouped(names: Iterable<string>, groupOf: (name: string) => string): Map<string, string[]> {
  const groups = new Map<string, string[]>();
  for (const name of names) groups.set(groupOf(name), [...(groups.get(groupOf(name)) ?? []), name]);
  return groups;
}

/** The names of each rule, those of one area together: `Europe/Paris,Rome`. */
export function tableText(rules: Map<string, string>, head: string[]): string {
  const names = grouped([...rules.keys()].sort(), (name) => rules.get(name) ?? '');
  const entries = [...names].flatMap(([rule, names]) => {
    const areas = grouped(names, (name) =>
      name.includes('/') ? name.slice(0, name.indexOf('/') + 1) : name,
    );
    const lines = [...areas].map(
      ([area, names]) => area + names.map((name) => name.slice(area.length)).join(','),
    );
    return [`=${rule}`, ...lines];
  });
  return `${[...head.map((line) => `# ${line}`), ...entries].join('\n')}\n`;
}

async function download(url: string): Promise<Uint8Array<ArrayBuffer>> {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000) });
  if (!response.ok) throw new Error(`cannot download ${url}: HTTP status ${response.status}`);
  const bytes = new Uint8Array(await response.arrayBuffer());
  if (bytes.length > MAX_BYTES) throw invalid('size', bytes.length, `at most ${MAX_BYTES}`);
  return bytes;
}

const json = async (url: string) => JSON.parse(new TextDecoder().decode(await download(url)));

if (import.meta.main) {
  const api = `https://api.github.com/repos/${REPOSITORY}`;
  const version = process.argv[2] ?? (await json(`${api}/releases/latest`)).tag_name;
  if (!/^\d{4}\.\d{1,2}$/.test(version)) throw invalid('version', version, 'one such as 2026.6');
  const commit = (await json(`${api}/commits/${version}`)).sha;
  if (!/^[0-9a-f]{40}$/.test(commit)) throw invalid('commit', commit, '40 hexadecimal digits');
  const packed = await download(`https://codeload.github.com/${REPOSITORY}/tar.gz/${commit}`);
  const tar = Bun.gunzipSync(packed);
  if (tar.length > MAX_UNPACKED) throw invalid('unpacked size', tar.length, `at most ${MAX_UNPACKED}`);
  const files = filesOf(tar);
  const read = (path: string) => {
    const file = files.get(path);
    if (!file) throw invalid('archive', path, 'this file');
    return file;
  };
  const text = (path: string) => new TextDecoder().decode(read(path));
  const [, upstream, released = ''] =
    /^# Version \S+\nUpstream version (\d{4}[a-z]+) released (\d{4}-\d{2}-\d{2})T/.exec(text('NEWS.md')) ??
    [];
  if (!upstream) throw invalid('NEWS.md', text('NEWS.md').slice(0, 80), 'the version and its date');
  const rules = new Map<string, string>();
  const later: string[] = [];
  for (const name of text('src/tzdata/zones').split('\n').filter(Boolean)) {
    if (!NAME.test(name)) throw invalid('name', name, 'one such as Europe/Paris');
    if (name === NO_ZONE) continue;
    const { rule, last } = readZone(name, read(`src/tzdata/zoneinfo/${name}`));
    rules.set(name, rule);
    const day = new Date(last * 1000).toISOString().slice(0, 10);
    if (day > released) later.push(`${name} until ${day}`);
  }
  if (rules.size < 400) throw invalid('number of zones', rules.size, 'at least 400');
  const head = [
    'The names of the time zones and the rule of each that counts from now on.',
    'Written by `bun run time-zones` in `ui`; do not edit.',
    `Source: IANA time zone database ${upstream}, in the public domain, from`,
    `  https://github.com/${REPOSITORY}/tree/${commit}`,
    `Released: ${released}`,
    'The clocks of these do not follow their rule yet:',
    ...later.map((name) => `  ${name}`),
  ];
  await Bun.write(TABLE, tableText(rules, head));
  console.log(`${rules.size} zones with ${new Set(rules.values()).size} rules from ${upstream}, ${released}`);
  for (const name of later) console.log(`not yet by its rule: ${name}`);
}
