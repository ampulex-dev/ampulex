import { expect, test } from 'bun:test';
import { act } from 'preact/test-utils';
import type { Config } from '../src/api.gen.ts';
import { Dns } from '../src/pages/dns.tsx';
import { store } from '../src/store.ts';
import { browser, show } from './dom.ts';

const page = browser();

const config = () =>
  ({
    panel: { cert: '' },
    dns: {
      port: 53,
      pool: [],
      route: [],
      record: [],
      block: { mode: 'null', ttl: 10, addresses: [] },
      cache: {},
      encrypted: { tls: false, tls_port: 853, https: false, https_port: 443, cert: '', key: '' },
      bind: ['lan'],
      allow: ['private'],
      rate_limit_exempt: [],
      bootstrap: [],
      local_names: [],
      rebind_exceptions: [],
    },
  }) as unknown as Config;

test('the panel says when encrypted DNS has only a self-signed certificate', async () => {
  Object.assign(store, { saved: config(), draft: config(), defaults: config(), issues: [] });
  page.daemon.on('GET /upstreams', () => []);
  page.daemon.on('GET /interfaces', () => []);
  await show(page, <Dns />);
  const hinted = () => page.root.textContent?.includes('The certificate is self-signed.');
  const set = (path: string, value: unknown) => act(() => store.set(path, value));
  expect(hinted()).toBe(false);
  await set('dns.encrypted.https', true);
  expect(hinted()).toBe(true);
  await set('panel.cert', '/etc/ampulex/panel.pem');
  expect(hinted()).toBe(false);
  await set('panel.cert', '');
  await set('dns.encrypted.cert', '/etc/ampulex/dns.pem');
  expect(hinted()).toBe(false);
});
