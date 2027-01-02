import { expect, test } from 'bun:test';
import { applicable, catalogText, readServices } from '../scripts/update-services.ts';

const service = (over: object = {}) => ({
  id: 'youtube',
  name: 'YouTube',
  group: 'streaming',
  icon_svg: 'PHN2Zz4=',
  rules: ['||youtube.com^'],
  ...over,
});
const file = (...services: object[]) => JSON.stringify({ blocked_services: services });

test('rules are taken only when Ampulex applies them as they are meant', () => {
  for (const [rule, expected] of [
    ['||YouTube.com^', ['||youtube.com^']],
    ['|a.akamaihd.net^', ['|a.akamaihd.net^']],
    ['||espn.in', ['||espn.in']],
    ['*vod.akamaized.net^', ['*vod.akamaized.net^']],
    ['||awsdns-*.co.uk^', ['||awsdns-*.co.uk^']],
    ['||cdn.*.example.com^', ['||cdn.*.example.com^']],
    ['||youtube^', ['||youtube^']],
    ['||mask.icloud.com^$dnsrewrite=NXDOMAIN;;', ['||mask.icloud.com^']],
    ['||qq.com^$denyallow=wx.qq.com|weixin.qq.com', ['||qq.com^', '@@||wx.qq.com^', '@@||weixin.qq.com^']],
    // Far too much, or nothing that stands for names.
    ['||com^', null],
    ['||*.com^', null],
    ['||a*.com^', null],
    ['||example.*^', null],
    ['*^', null],
    ['@@||youtube.com^', null],
    ['/youtube/', null],
    ['||youtube.com/watch', null],
    ['||amazonaws.com^$dnstype=~CNAME', null],
    ['||a.com^$dnsrewrite=192.0.2.1', null],
    ['||a.com^$denyallow=', null],
    ['||a.com^$denyallow=*', null],
    ['||a.com^$important$important', null],
    ['[x y] z', null],
  ] as const)
    expect([rule, applicable(rule)]).toEqual([rule, expected && [...expected]]);
});

test('the catalog is the same for the same services, whatever their order', () => {
  const first = service({ rules: ['||b.com^', '||a.com^', '||b.com^', '/x/'] });
  const second = service({ id: 'box', name: 'Box', group: 'hosting' });
  const text = catalogText(readServices(file(first, second)), 'c0');
  expect(text).toBe(catalogText(readServices(file(second, first)), 'c0'));
  expect(text.split('\n').filter((line) => !line.startsWith('#'))).toEqual([
    '[box hosting] Box',
    '||youtube.com^',
    '[youtube streaming] YouTube',
    '||a.com^',
    '||b.com^',
    '',
  ]);
  expect(text).toContain('/blob/c0/assets/services.json\n');
  expect(text).toContain('\n#   youtube /x/\n');
});

test('a service without a rule that applies is left out and named', () => {
  const { services, left } = readServices(file(service(), service({ id: 'x', rules: ['/x/'] })));
  expect(services.map(({ id }) => id)).toEqual(['youtube']);
  expect(left).toEqual(['x (all of it)', 'x /x/']);
});

test('a download of another form stops the update', () => {
  for (const [over, message] of [
    [{ id: 'You Tube' }, 'invalid id'],
    [{ id: 'x] y' }, 'invalid id'],
    [{ name: 'You\n[x y] Tube' }, 'invalid name'],
    [{ name: 'You\u202eTube' }, 'invalid name'],
    [{ name: '' }, 'invalid name'],
    [{ name: 'x'.repeat(65) }, 'invalid name'],
    [{ group: 'a b' }, 'invalid group'],
    [{ rules: '||a.com^' }, 'invalid rules'],
    [{ rules: ['||a.com^\n||b.com^'] }, 'invalid rule'],
    [{ rules: [1] }, 'invalid rule'],
  ] as const)
    expect(() => readServices(file(service(over)))).toThrow(message);
  expect(() => readServices(file(service(), service()))).toThrow('an id that no other service has');
  expect(() => readServices(file())).toThrow('invalid blocked_services');
  expect(() => readServices('{}')).toThrow('invalid blocked_services');
});

test('a download has limits', () => {
  const many = (count: number) => Array.from({ length: count }, (_, n) => service({ id: `s${n}` }));
  expect(readServices(file(...many(1000))).services).toHaveLength(1000);
  expect(() => readServices(file(...many(1001)))).toThrow('invalid blocked_services: 1001');
  const rules = (count: number) => Array.from({ length: count }, (_, n) => `||s${n}.com^`);
  expect(readServices(file(service({ rules: rules(20_000) }))).services[0]?.rules).toHaveLength(20_000);
  expect(() => readServices(file(service({ rules: rules(20_001) })))).toThrow('invalid number of rules');
});
