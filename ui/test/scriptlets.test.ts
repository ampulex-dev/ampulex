// The scriptlets that the proxy puts into pages, each run in a page of its own.
import { describe, expect, test } from 'bun:test';
import { createContext, runInContext } from 'node:vm';
import { Window } from 'happy-dom';

const directory = new URL('../../crates/ampulex-rewrite/src/scriptlets/', import.meta.url);

const sourceOf = (name: string) => Bun.file(new URL(`${name}.js`, directory)).text();

/** Stands in for a page: a global object with what the scriptlets use. */
async function fakePage(name: string, ...args: string[]) {
  const source = await sourceOf(name);
  const page = createContext({ addEventListener: () => {} });
  const run = (code: string) => runInContext(code, page);
  run('var window = globalThis; var document = { currentScript: null };');
  return { run, install: () => run(`(${source})(...${JSON.stringify(args)})`) };
}

/** Lets mutation observers report. */
const settled = () => new Promise((resolve) => setTimeout(resolve, 10));

/** A page with elements, for the scriptlets that change them. */
async function elementPage(name: string, body: string, ...args: string[]) {
  const window = new Window();
  window.document.body.innerHTML = body;
  const source = await sourceOf(name);
  const install = new Function('document', 'MutationObserver', `(${source})(...${JSON.stringify(args)})`);
  return { window, install: () => install(window.document, window.MutationObserver) };
}

describe('properties of functions', () => {
  // Libraries often hang their settings on a function, and set it up before or
  // after the scriptlet runs.
  const early = 'window.lib = function () {}; lib.ads = { show: true };';
  const late = `${early} outer.lib = lib;`;

  for (const [name, path, before, after] of [
    ['abort-on-property-read', 'lib.ads.show', early, ''],
    ['abort-on-property-read', 'lib.ads.show', '', early],
    ['abort-on-property-read', 'outer.lib.ads.show', 'window.outer = {};', late],
  ] as const) {
    test(`${name} ${path}, ${after ? 'created later' : 'existing'}`, async () => {
      const page = await fakePage(name, path);
      page.run(before);
      page.install();
      page.run(after);
      expect(() => page.run(path)).toThrow('ampulex-');
    });
  }

  for (const before of ['window.lib = function () {};', '']) {
    test(`set-constant, ${before ? 'existing' : 'created later'}`, async () => {
      const page = await fakePage('set-constant', 'lib.ads', 'false');
      page.run(before);
      page.install();
      if (!before) page.run('window.lib = function () {};');
      expect(page.run('lib.ads')).toBe(false);
    });
  }

  for (const [path, before, after] of [
    ['lib.ads', 'window.lib = function () {};', ''],
    ['lib.ads', '', 'window.lib = function () {};'],
    // The object brings a value along.
    ['lib.ads', '', 'window.lib = { ads: 1 };'],
    ['outer.lib.ads', 'window.outer = {};', 'outer.lib = {};'],
    ['outer.lib.ads', '', 'window.outer = {}; outer.lib = {};'],
  ] as const) {
    test(`abort-on-property-write ${path}, ${before || 'nothing'} before`, async () => {
      const page = await fakePage('abort-on-property-write', path);
      page.run(before);
      page.install();
      page.run(after);
      expect(() => page.run(`${path} = 2`)).toThrow('ampulex-');
    });
  }
});

// Scripts run before the body is there, and `Document.prototype` has `body`.
for (const name of ['set-constant', 'abort-on-property-read', 'abort-on-property-write']) {
  test(`${name} waits below an accessor that the object inherits`, async () => {
    const page = await fakePage(name, 'document.body.ads', ...(name === 'set-constant' ? ['false'] : []));
    page.run(`
      var body = null;
      document = Object.create({ get body() { return body; } });
      document.currentScript = null;
    `);
    page.install();
    page.run('body = {};');
    expect(page.run('document.body === body'), 'document.body is the body').toBe(true);
  });
}

// A rule reads what is above its target, where another rule may abort reads.
for (const [name, ...args] of [
  ['set-constant', 'lib.ads.show', 'false'],
  ['abort-on-property-read', 'lib.ads.show'],
  ['abort-on-property-write', 'lib.ads.show'],
] as const) {
  test(`${name} lets the page assign what is above a property that another rule aborts`, async () => {
    const page = await fakePage('abort-on-property-read', 'lib.ads');
    page.install();
    page.run(`(${await sourceOf(name)})(...${JSON.stringify(args)})`);
    expect(() => page.run('window.lib = {};')).not.toThrow();
    expect(() => page.run('lib.ads')).toThrow('ampulex-');
  });
}

describe('objects that take no accessor', () => {
  // What the page assigns to `window.lib`, which the rules for `lib.ads.show` cannot change.
  const objects = [
    'Object.freeze({})',
    'Object.freeze({ ads: null })',
    'Object.freeze({ ads: Object.freeze({ show: 1 }) })',
    'Object.seal({ ads: 1 })',
    'Object.seal({ ads: Object.seal({ show: 1 }) })',
    'Object.preventExtensions({})',
    '({ ads: Object.preventExtensions({}) })',
    'Object.defineProperty({}, "ads", { value: 0, writable: true })',
    '({ ads: Object.defineProperty({}, "show", { value: 1, writable: true }) })',
  ];
  // Accessors have neither a value nor `writable`, so a replaced property shows.
  const snapshot =
    'JSON.stringify([window.lib, window.lib.ads].map((o) => o && Object.getOwnPropertyDescriptors(o)))';

  for (const [name, ...args] of [
    ['set-constant', 'lib.ads.show', 'false'],
    ['abort-on-property-read', 'lib.ads.show'],
    ['abort-on-property-write', 'lib.ads.show'],
  ] as const) {
    for (const object of objects) {
      for (const isThere of [true, false]) {
        test(`${name}, ${isThere ? 'existing' : 'assigned later'}: ${object}`, async () => {
          const assign = `window.lib = ${object};`;
          const without = await fakePage(name, ...args);
          without.run(assign);
          const page = await fakePage(name, ...args);
          if (isThere) page.run(assign);
          page.install();
          if (!isThere) page.run(assign);
          expect(page.run(snapshot)).toBe(without.run(snapshot));
        });
      }
    }
  }

  // An object that takes no new property still lets one of its own be replaced.
  test('abort-on-property-write keeps a property of an object that is not extensible', async () => {
    const page = await fakePage('abort-on-property-write', 'lib.ads');
    page.run('window.lib = Object.preventExtensions({ ads: 1 });');
    page.install();
    expect(page.run('"ads" in lib'), 'lib.ads is still there').toBe(true);
    expect(() => page.run('lib.ads = 2')).toThrow('ampulex-');
  });
});

test('abort-current-script keeps an accessor that the object inherits', async () => {
  const page = await fakePage('abort-current-script', 'document.cookie', 'advert');
  // Like `document.cookie`, which `Document.prototype` defines.
  page.run(`
    var jar = 'a=1';
    var prototype = { get cookie() { return jar; }, set cookie(value) { jar += '; ' + value; } };
    document = Object.create(prototype);
    document.currentScript = null;
  `);
  page.install();
  page.run("document.cookie = 'b=2'");
  expect(page.run('[jar, document.cookie]')).toEqual(['a=1; b=2', 'a=1; b=2']);
  page.run("jar = 'c=3'");
  expect(page.run('document.cookie')).toBe('c=3');
  page.run("document.currentScript = { textContent: 'advert()' }");
  expect(() => page.run('document.cookie')).toThrow('ampulex-');
});

describe('rules below one object that the page has not created yet', () => {
  const create = 'window.lib = window.lib || {}; window.lib = window.lib || {}; lib.ads = lib.ads || {};';

  for (const [name, first, second] of [
    ['set-constant', ['lib.ads.show', 'false'], ['lib.ads.track', 'false']],
    ['set-constant', ['lib.first', 'false'], ['lib.second', 'false']],
    ['abort-on-property-read', ['lib.ads.show'], ['lib.ads.track']],
    ['abort-on-property-read', ['lib.first'], ['lib.second']],
    ['abort-on-property-write', ['lib.ads.show'], ['lib.ads.track']],
    ['abort-on-property-write', ['lib.first'], ['lib.second']],
  ] as const) {
    test(`${name}: ${first[0]} and ${second[0]}`, async () => {
      const page = await fakePage(name, ...first);
      const other = await sourceOf(name);
      page.install();
      page.run(`(${other})(...${JSON.stringify(second)})`);
      page.run(create);
      for (const path of [first[0], second[0]]) {
        if (name === 'set-constant') expect([path, page.run(path)]).toEqual([path, false]);
        else {
          const use = name === 'abort-on-property-write' ? `${path} = 1` : path;
          expect(() => page.run(use), use).toThrow('ampulex-');
        }
      }
    });
  }
});

describe('changes of attributes', () => {
  for (const [name, args, body, change, isGone] of [
    ['remove-class', ['ad'], '<p>x</p>', "p.classList.add('ad')", "!p.classList.contains('ad')"],
    [
      'remove-attr',
      ['onclick'],
      '<p>x</p>',
      "p.setAttribute('onclick', 'x()')",
      "!p.hasAttribute('onclick')",
    ],
  ] as const) {
    test(`${name} sees an attribute that is added later`, async () => {
      const page = await elementPage(name, body, ...args);
      page.install();
      const p = page.window.document.querySelector('p');
      new Function('p', change)(p);
      await settled();
      expect(new Function('p', `return ${isGone}`)(p), `${args[0]} stays after: ${change}`).toBe(true);
    });
  }

  // Removing what is not there is a change too, which would call for another.
  for (const [name, args] of [
    ['remove-class', ['ad', 'p']],
    ['remove-attr', ['onclick', 'p']],
  ] as const) {
    test(`${name} leaves elements without it alone`, async () => {
      const page = await elementPage(name, '<p class="other">x</p>', ...args);
      const { document, MutationObserver } = page.window;
      const p = document.querySelector('p');
      let changes = 0;
      new MutationObserver((records) => {
        changes += records.length;
        // Ends a loop, so that the test can report it.
        if (changes > 20) p?.remove();
      }).observe(document, { subtree: true, attributes: true });
      page.install();
      p?.setAttribute('class', 'still-other');
      await settled();
      expect(changes, 'changes of attributes after one by the page').toBe(1);
    });
  }
});

/** `generic.js` in a page whose requests and timers the test controls. */
async function genericPage(answer: () => Promise<unknown>) {
  const source = await Bun.file(new URL('../generic.js', directory)).text();
  const requests: { classes: string[]; ids: string[] }[] = [];
  const timers: { id: number; run: () => unknown; delay: number }[] = [];
  let lastTimer = 0;
  const delays: number[] = [];
  let observer: (changes: unknown[]) => void = () => {};
  const element = (id: string, ...classList: string[]) => ({
    nodeType: 1,
    id,
    classList,
    querySelectorAll: () => [],
  });
  const root = element('root', 'dark');
  const page = createContext({
    fetch: async (_: string, init: { body: string }) => {
      requests.push(JSON.parse(init.body));
      return answer();
    },
    setTimeout: (run: () => unknown, delay: number) => {
      timers.push({ id: ++lastTimer, run, delay });
      return lastTimer;
    },
    clearTimeout: (id: number) => {
      const at = timers.findIndex((timer) => timer.id === id);
      if (at >= 0) timers.splice(at, 1);
    },
    location: { href: 'https://site.example/' },
    document: { querySelectorAll: () => [root], adoptedStyleSheets: [] },
    MutationObserver: class {
      constructor(report: (changes: unknown[]) => void) {
        observer = report;
      }
      observe() {}
    },
  });
  runInContext('var window = globalThis;', page);
  runInContext(`(${source})('https://a.example/generic')`, page);
  /** Runs the timers until there are none, and records their delays. */
  const run = async () => {
    for (let timer = timers.shift(); timer; timer = timers.shift()) {
      delays.push(timer.delay);
      await timer.run();
      await settled();
    }
  };
  const add = (name: string) => observer([{ type: 'childList', addedNodes: [element('', name)] }]);
  return { requests, delays, run, add };
}

describe('generic rules', () => {
  const nothing = () => Promise.resolve({ ok: true, json: async () => [] });
  const offline = () => Promise.reject(new TypeError('Failed to fetch'));

  test('are asked for the class and id of the root element', async () => {
    const page = await genericPage(nothing);
    await page.run();
    expect(page.requests).toEqual([expect.objectContaining({ classes: ['dark'], ids: ['root'] })]);
  });

  test('are asked again after a failed request, a few times and later each time', async () => {
    const page = await genericPage(offline);
    await page.run();
    expect(page.requests.map((r) => r.classes)).toEqual(Array(6).fill(['dark']));
    const delays = page.delays.slice(1);
    expect(delays, 'delays before the retries').toEqual([...new Set(delays)].sort((a, b) => a - b));
    // What comes later is tried once.
    page.add('late');
    await page.run();
    expect(page.requests.slice(6).map((r) => r.classes)).toEqual([['late']]);
  });

  test('keep the names of a request that failed once', async () => {
    let failures = 1;
    const page = await genericPage(() => (failures-- > 0 ? offline() : nothing()));
    await page.run();
    page.add('dark');
    await page.run();
    expect(page.requests.map((r) => r.classes)).toEqual([['dark'], ['dark']]);
  });
});
