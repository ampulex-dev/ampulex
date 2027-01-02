// The card about the other instance. Two of them keep DNS working while one
// restarts or fails.
import type { ComponentChildren } from 'preact';
import { useState } from 'preact/hooks';
import type { PairCode, PairPeer, PairStatus } from './api.gen.ts';
import { call, post } from './api.ts';
import { duration } from './format.ts';
import { store, usePolling, useStore } from './store.ts';
import { Action, Badge, Card, Copy, Shared } from './ui.tsx';

const REPLACED =
  'Filters, policies, devices and DNS settings here are replaced by those of the other instance. Continue?';

/** The address of a list without its port, as people enter it in a router. */
export const hostOf = (address: string) => address.replace(/:\d+$/, '').replace(/^\[|\]$/g, '');

/** `children` are the settings that only count for two instances. */
export function Pairing({ children }: { children?: ComponentChildren }) {
  const { data, reload } = usePolling<PairStatus>('/pair', 5);
  return (
    <Card
      title="Pairing"
      id="settings/pairing"
      help="Two instances keep the network working while one restarts or fails. The second one takes its filters, policies, devices, DNS settings and pauses from the first."
    >
      {data?.role === 'alone' && <Alone reload={reload} />}
      {data?.peer && (
        <>
          <Peer peer={data.peer} isSecond={data.role === 'second'} holds={data.holds ?? []} />
          <Shared>{children}</Shared>
          <End name={data.peer.hello.name} reload={reload} />
        </>
      )}
    </Card>
  );
}

function Alone({ reload }: { reload: () => void }) {
  const dirty = useStore((s) => s.dirty);
  const [made, setMade] = useState<PairCode | null>(null);
  const [code, setCode] = useState('');
  return (
    <div class="halves">
      <div>
        <h3>Settings are made here</h3>
        <p class="help">Show a code and enter it on the other instance.</p>
        <Action run={async () => setMade(await post<PairCode>('/pair/code'))}>Show a code</Action>
        {made && (
          <p role="status">
            <code class="wrap">{made.code}</code> <Copy text={made.code} />
            <span class="help block">It works once, for {Math.round(made.seconds / 60)} minutes.</span>
          </p>
        )}
      </div>
      <div>
        <h3>Settings are made on the other one</h3>
        <p class="help">Enter the code that the other instance shows.</p>
        <form class="filters" onSubmit={(e) => e.preventDefault()}>
          <input
            placeholder="Code"
            aria-label="Code of the other instance"
            autocomplete="off"
            spellcheck={false}
            value={code}
            onInput={(e) => setCode(e.currentTarget.value)}
          />
          <Action
            submit
            disabled={!code.trim()}
            confirm={dirty ? `Unsaved changes are lost. ${REPLACED}` : REPLACED}
            run={async () => {
              await post('/pair', { code });
              reload();
              await store.load();
            }}
          >
            Pair
          </Action>
        </form>
      </div>
    </div>
  );
}

function Peer({ peer, isSecond, holds }: { peer: PairPeer; isSecond: boolean; holds: string[] }) {
  const shared = useStore((s) => (s.value<string[] | undefined>('pair.addresses') ?? []).join(', '));
  const { hello, reachable, problem } = peer;
  const there = reachable ? (hello.holds ?? []).filter((a) => hello.can_hold?.includes(a)) : [];
  const holders = shared.split(', ').map((address) => {
    const name = holds.includes(address)
      ? 'This instance'
      : there.includes(address)
        ? `“${hello.name}”`
        : 'No instance';
    return { address, name };
  });
  const isOne = holders.every(({ name }) => name === holders[0]?.name);
  // It leads on to HTTPS if the panel there has it.
  const panel = hello.panel[0] && `http://${hello.panel[0]}/`;
  const dns = hello.dns.filter((address) => address.endsWith(':53')).map(hostOf);
  return (
    <>
      <p>
        <Badge kind={!reachable ? 'bad' : problem ? 'warning' : 'good'}>
          {reachable ? 'Connected' : 'No answer'}
        </Badge>{' '}
        {panel ? <a href={panel}>{hello.name}</a> : <strong>{hello.name}</strong>}
        {!reachable && peer.seen_seconds != null && (
          <span class="muted"> · last answer {duration(peer.seen_seconds)} ago</span>
        )}
        {hello.version && <span class="muted"> · Ampulex {hello.version}</span>}
      </p>
      {problem && <p class="issue">{problem}</p>}
      <p>
        {isSecond
          ? 'Shared settings are changed there. Ports, limits, the panel and the log belong to this instance.'
          : 'It takes its settings from this instance.'}
      </p>
      {shared && (
        <p class="help">
          Devices need only the shared address as DNS server: <code>{shared}</code>.{' '}
          {isOne
            ? `${holders[0]?.name} answers there now.`
            : holders.map(({ address, name }) => `${name} answers at ${address}.`).join(' ')}
        </p>
      )}
      {!shared && dns.length > 0 && (
        <p class="help">
          Devices need both DNS servers, from the DHCP settings of your router: this one and{' '}
          <code>{dns.join(', ')}</code>.
        </p>
      )}
    </>
  );
}

/** Below the settings, away from what people change often. */
function End({ name, reload }: { name: string; reload: () => void }) {
  return (
    <Action
      kind="danger"
      confirm={`End the pairing with “${name}”? Both keep the settings that they have now.`}
      run={async () => {
        await call('DELETE', '/pair');
        reload();
        await store.load(store.saved);
      }}
    >
      End the pairing
    </Action>
  );
}

/** On the second instance, offers the CA of the first in place of its `own`. */
export function SameCa(props: { first: string; own: string; reload: () => void }) {
  const { data } = usePolling<PairStatus>('/pair', 5);
  const other = data?.peer?.hello.ca;
  if (!other || other === props.own) return null;
  return (
    <p>
      “{props.first}” has another CA. With the same one on both, devices can use either proxy.{' '}
      <Action
        confirm={`Use the CA of “${props.first}”? Devices that only have the certificate of this instance need the other one.`}
        run={async () => {
          await post('/pair/ca');
          props.reload();
        }}
      >
        Use the same CA
      </Action>
    </p>
  );
}
