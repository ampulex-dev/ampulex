import { expect, test } from 'bun:test';
import { filesOf, readZone, tableText } from '../scripts/update-time-zones.ts';

const bytes = (text: string) => new TextEncoder().encode(text);
const joined = (...parts: Uint8Array[]) => new Uint8Array(Buffer.concat(parts));

/** A regular file, or something else, in a tar archive. */
function tarred(path: string, content: string, kind = '0', size = content.length): Uint8Array {
  const block = new Uint8Array(512 + Math.ceil(content.length / 512) * 512);
  block.set(bytes(path), 0);
  block.set(bytes(size.toString(8).padStart(11, '0')), 124);
  block.set(bytes(kind), 156);
  block.set(bytes(content), 512);
  return block;
}

/** One of the two parts of a compiled zone: a type, and `changes` with times of some bytes. */
function zonePart(changes: number[], timeBytes: 4 | 8): Uint8Array {
  const part = new Uint8Array(44 + changes.length * (timeBytes + 1) + 6 + 4);
  const view = new DataView(part.buffer);
  part.set(bytes('TZif2'));
  [0, 0, 0, changes.length, 1, 4].forEach((count, n) => {
    view.setUint32(20 + n * 4, count);
  });
  changes.forEach((time, n) => {
    if (timeBytes === 8) view.setBigInt64(44 + n * 8, BigInt(time));
    else view.setInt32(44 + n * 4, time);
  });
  return part;
}

const zone = (rule: string, ...changes: number[]) =>
  joined(zonePart(changes, 4), zonePart(changes, 8), bytes(`\n${rule}\n`));

test('an archive is read without its outer directory, and only its files', () => {
  const long = 'x'.repeat(600);
  const tar = joined(
    tarred('pax_global_header', 'comment', 'g'),
    tarred('tz-1/', '', '5'),
    tarred('tz-1/a', long),
    tarred('tz-1/b/c', 'two'),
    new Uint8Array(1024),
  );
  const files = [...filesOf(tar)].map(([path, file]) => [path, new TextDecoder().decode(file)]);
  expect(files).toEqual([
    ['a', long],
    ['b/c', 'two'],
  ]);
  expect(() => filesOf(tarred('tz-1/a', 'x', '0', 5000))).toThrow('invalid size in the archive: 5000');
});

test('a zone has the rule at its end and its last change', () => {
  for (const rule of [
    'UTC0',
    'ChST-10',
    '<-03>3',
    'CET-1CEST,M3.5.0,M10.5.0/3',
    '<+1030>-10:30<+11>-11,M10.1.0,M4.1.0',
  ])
    expect(readZone('X', zone(rule, 5, 4_000_000_000 - 2 ** 31))).toEqual({
      rule,
      last: 4_000_000_000 - 2 ** 31,
    });
  expect(readZone('X', zone('UTC0')).last).toBe(0);
});

test('a zone of another form stops the update', () => {
  for (const rule of ['', 'CET-1CEST', 'CET-1CEST,J60,J300', 'UTC0\n=x'])
    expect(() => readZone('X', zone(rule))).toThrow('invalid rule of X');
  expect(() => readZone('X', bytes('no zone'))).toThrow('invalid file of X');
  expect(() => readZone('X', zonePart([], 4))).toThrow('a second part');
});

test('the table has the names of each rule in order, whatever theirs was', () => {
  const rules: [string, string][] = [
    ['Europe/Rome', 'CET-1'],
    ['UTC', 'UTC0'],
    ['Europe/Paris', 'CET-1'],
    ['Africa/Algiers', 'CET-1'],
  ];
  const expected = '# head\n=CET-1\nAfrica/Algiers\nEurope/Paris,Rome\n=UTC0\nUTC\n';
  expect(tableText(new Map(rules), ['head'])).toBe(expected);
  expect(tableText(new Map(rules.reverse()), ['head'])).toBe(expected);
});
