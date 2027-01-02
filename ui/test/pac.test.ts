// The script of the automatic proxy configuration, evaluated as a browser does.
import { describe, expect, test } from 'bun:test';
import { createContext, runInContext } from 'node:vm';

const script = await Bun.file(new URL('../../crates/ampulex-proxy/src/pac.js', import.meta.url)).text();

/** The script behind the names that the proxy puts ahead of it. */
function findProxy(host: string, share = 0): string {
  // The two functions of the PAC environment that the script uses.
  const browser = createContext({
    isPlainHostName: (name: string) => !name.includes('.'),
    shExpMatch: (text: string, pattern: string) =>
      new RegExp(`^${pattern.replaceAll('.', '\\.').replaceAll('*', '.*')}$`).test(text),
  });
  const set = (...names: string[]) => JSON.stringify(Object.fromEntries(names.map((name) => [name, 1])));
  runInContext(
    `var proxy = "PROXY", other = "OTHER", share = ${share}, domains = ${set('home.arpa', 'test')},
     names = ${set('nas.example.com')}, parents = ${set('apps.example.org')};\n${script}`,
    browser,
  );
  return runInContext(`FindProxyForURL('', ${JSON.stringify(host)})`, browser);
}

describe('the automatic proxy configuration', () => {
  for (const [host, expected] of [
    // Names of this network, which the proxy would refuse to connect to.
    ['home.arpa', 'DIRECT'],
    ['printer.office.home.arpa', 'DIRECT'],
    ['nas.example.com', 'DIRECT'],
    ['NAS.Example.com.', 'DIRECT'],
    ['git.apps.example.org', 'DIRECT'],
    ['a.b.apps.example.org', 'DIRECT'],
    ['192.168.1.2', 'DIRECT'],
    ['10.1.2.3', 'DIRECT'],
    ['172.31.0.1', 'DIRECT'],
    ['100.64.0.1', 'DIRECT'],
    ['100.101.102.103', 'DIRECT'],
    ['100.127.255.254', 'DIRECT'],
    ['100.63.0.1', 'PROXY'],
    ['100.128.0.1', 'PROXY'],
    ['router', 'DIRECT'],
    // Only what the records and local names say.
    ['example.com', 'PROXY'],
    ['www.nas.example.com', 'PROXY'],
    ['apps.example.org', 'PROXY'],
    ['nothome.arpa', 'PROXY'],
    ['contest', 'DIRECT'],
    ['a.contest', 'PROXY'],
    ['constructor.example.com', 'PROXY'],
    ['x.constructor', 'PROXY'],
    // Public names that begin like private addresses.
    ['10.ads.example', 'PROXY'],
    ['127.example.com', 'PROXY'],
    ['192.168.ads.example', 'PROXY'],
    ['172.16.0.1.example.com', 'PROXY'],
  ] as const) {
    test(`${host} goes ${expected}`, () => {
      expect(findProxy(host)).toBe(expected);
    });
  }

  test('gives the other proxy its share of the sites, and each site always the same one', () => {
    const sites = Array.from({ length: 1000 }, (_, n) => `site${n}.example`);
    const others = (share: number) => sites.filter((site) => findProxy(site, share) === 'OTHER');
    expect(others(0)).toEqual([]);
    expect(others(20).length).toBeWithin(150, 250);
    expect(others(20)).toEqual(others(20));
    expect(findProxy(others(20)[0]?.toUpperCase() ?? '', 20)).toBe('OTHER');
    expect(findProxy('192.168.1.2', 50)).toBe('DIRECT');
  });
});
