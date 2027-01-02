import type {
  DeviceConfig,
  Level,
  Pauses,
  PolicyConfig,
  PolicyInEffect,
  RouteConfig,
  SeenDevice,
} from '../api.gen.ts';
import { post } from '../api.ts';
import type { PageProps } from '../app.tsx';
import { Lines, Select, Text } from '../fields.tsx';
import { duration, isLoopback, percent, queries, reverseName, upcoming } from '../format.ts';
import { useAdding } from '../lead.ts';
import { store, usePolling, useStore, useStoreCopy } from '../store.ts';
import { Action, Ago, Badge, Card, Details, Empty, PauseButtons, Shared } from '../ui.tsx';
import { DEFAULT_POLICY, uniqueId } from './filters.tsx';

export const LEVELS: [Level, string][] = [
  ['dns', 'DNS only'],
  ['connection', 'DNS and connections'],
  ['inspect', 'Inspect HTTPS (needs the CA)'],
];

function addDevice(matches: string[], name: string) {
  const taken = store.value<DeviceConfig[]>('device').map((d) => d.id);
  store.append('device', {
    id: uniqueId(name, taken),
    name,
    match: matches,
    policy: DEFAULT_POLICY,
    level: null,
  });
}

export function Devices({ capabilities }: PageProps) {
  const count = useStore((s) => s.value<DeviceConfig[]>('device').length);
  const { data } = usePolling<SeenDevice[]>('/devices', 5);
  // It also has the devices that were not seen yet.
  const { data: pauses, reload } = usePolling<Pauses>('/pause', 5);
  const [list, adding] = useAdding<HTMLUListElement>(count);
  const add = (matches: string[], name: string) => adding(() => addDevice(matches, name));
  return (
    <>
      <Card
        title="Your devices"
        shared="all"
        help={`Match a device by its address${capabilities.mac_matching ? ' or MAC address' : ''}. Phones change their MAC address per network unless you turn that off.`}
        actions={
          <button type="button" onClick={() => add([], 'New device')}>
            Add device
          </button>
        }
      >
        {count === 0 && <Empty>No devices configured. Every client uses the default policy.</Empty>}
        <ul class="items" ref={list}>
          {Array.from({ length: count }, (_, index) => (
            <Device
              key={index}
              index={index}
              seen={data}
              proxy={capabilities.proxy}
              pauses={pauses}
              reloadPauses={reload}
            />
          ))}
        </ul>
      </Card>
      <OtherClients seen={data} add={add} />
    </>
  );
}

/** Seconds until blocking resumes for a device; 0 when it is not paused. */
const pausedFor = (pauses: Pauses | null, id: string) =>
  pauses?.devices.find((pause) => pause.device === id)?.seconds ?? 0;

/** The policy that a device has now, and until when if it has a schedule. */
function CurrentPolicy({ name }: { name: string }) {
  const { data } = usePolling<PolicyInEffect[]>('/schedules', 5);
  const now = data?.find(({ policy }) => policy === name);
  // That of the schedule, which may not be the one of this browser.
  const timeZone = useStore((s) => s.value<string>('server.time_zone'));
  return (
    <>
      Policy {now?.in_effect ?? name}
      {now?.until && ` until ${upcoming(now.until, timeZone)}`}
      {now && now.in_effect !== name && ` (instead of ${name})`}
    </>
  );
}

/** One line about a device, which follows its name as it is typed. */
function DeviceSummary({
  index,
  seen,
  pauses,
}: {
  index: number;
  seen: SeenDevice[] | null;
  pauses: Pauses | null;
}) {
  const device = useStore((s) => s.value<DeviceConfig | undefined>(`device.${index}`));
  if (!device) return null;
  const last = seen?.find((d) => d.device === device.id);
  const paused = pausedFor(pauses, device.id);
  return (
    <summary>
      <span class="grow">
        <strong>{device.name || device.id}</strong>
        {paused > 0 && <Badge kind="warning">Paused for {duration(paused)}</Badge>}
        <span class="help">
          <CurrentPolicy name={device.policy} />
          {device.level &&
            `, ${LEVELS.find(([level]) => level === device.level)?.[1].replace(' (needs the CA)', '')}`}
          {last && (
            <>
              , last seen <Ago at={last.last_seen} /> at {last.address}
            </>
          )}
        </span>
      </span>
    </summary>
  );
}

/** What the level of a device still needs. */
function LevelHelp({ path }: { path: string }) {
  const level = useStore((s) => s.value<Level | null>(path) ?? s.value<Level>('proxy.default_level'));
  const isProxyOn = useStore((s) => s.value<boolean>('proxy.enabled'));
  // Transparent mode brings the connections to the proxy.
  const isRedirected = useStore((s) => s.value<boolean>('transparent.enabled'));
  if (level === 'dns') return <>The proxy only refuses blocked names for this device.</>;
  if (!isProxyOn)
    return (
      <>
        The <a href="#proxy">proxy</a> is off, so only DNS is filtered.
      </>
    );
  if (level === 'inspect')
    return (
      <>
        The device has to {!isRedirected && 'use the proxy and '}trust its certificate. The{' '}
        <a href="#proxy/enrollment">enrollment page</a> shows how.
      </>
    );
  return isRedirected ? null : <>The device has to use the proxy.</>;
}

/** Pauses blocking for a device that the daemon knows, so not for one that is not saved yet. */
function DevicePause({ id, pauses, reload }: { id: string; pauses: Pauses | null; reload: () => void }) {
  const isSaved = useStore((s) => s.saved?.device.some((d) => d.id === id) ?? false);
  if (!isSaved) return null;
  const pause = (seconds: number) => async () => {
    await post('/pause', { seconds, device: id });
    reload();
  };
  return pausedFor(pauses, id) > 0 ? (
    <Action run={pause(0)}>Resume blocking</Action>
  ) : (
    <PauseButtons pause={pause} />
  );
}

function Device({
  index,
  seen,
  proxy,
  pauses,
  reloadPauses,
}: {
  index: number;
  seen: SeenDevice[] | null;
  proxy: boolean;
  pauses: Pauses | null;
  reloadPauses: () => void;
}) {
  const names = useStoreCopy((s) => [
    ...new Set([DEFAULT_POLICY, ...s.value<PolicyConfig[]>('policy').map((p) => p.name)]),
  ]);
  const path = `device.${index}`;
  // The log has the name that was saved.
  const id = useStore((s) => s.value<string>(`${path}.id`));
  const name = useStore((s) => s.saved?.device.find((d) => d.id === id)?.name || id);
  return (
    <li>
      <Details open={store.value<string[] | undefined>(`${path}.match`)?.length === 0}>
        <DeviceSummary index={index} seen={seen} pauses={pauses} />
        <div class="grid">
          <Text path={`${path}.name`} label="Name" />
          <Select path={`${path}.policy`} label="Policy" options={names.map((n) => [n, n])} />
          {proxy && (
            <Select
              path={`${path}.level`}
              label="Filtering level"
              empty="Same as other devices"
              options={LEVELS}
              help={<LevelHelp path={`${path}.level`} />}
            />
          )}
          <Text path={`${path}.id`} label="Id" help="The name of the device for the file and the API." />
        </div>
        <div class="halves">
          <Lines path={`${path}.match`} label="Addresses" placeholder={'192.168.1.20\naa:bb:cc:dd:ee:ff'} />
        </div>
        <div class="actions">
          <DevicePause id={id} pauses={pauses} reload={reloadPauses} />
        </div>
        <div class="actions">
          <a class="button" href={`#queries/client=${encodeURIComponent(name)}`}>
            Show its queries
          </a>
          <button type="button" class="danger" onClick={() => store.removeAt('device', index)}>
            Remove device
          </button>
        </div>
      </Details>
    </li>
  );
}

function OtherClients({
  seen,
  add,
}: {
  seen: SeenDevice[] | null;
  add: (matches: string[], name: string) => void;
}) {
  const matches = new Set(useStoreCopy((s) => s.value<DeviceConfig[]>('device').flatMap((d) => d.match)));
  const unknown = seen?.filter((d) => !d.device && !matches.has(d.mac ?? d.address)) ?? [];
  return (
    <Card
      title="Other clients"
      help="Clients seen since the daemon started that match no device. A name is what the device calls itself, or your own record for its address. Ampulex does not check it and decides nothing by it."
    >
      {unknown.length === 0 ? (
        <Empty>None.</Empty>
      ) : (
        <ul class="items">
          {unknown.map((client) => (
            <li key={client.address} class="row">
              <div class="grow">
                <a href={`#queries/client=${encodeURIComponent(client.address)}`}>{client.address}</a>
                {client.name && <span class="muted"> {client.name}</span>}
                <span class="help block">
                  Last seen <Ago at={client.last_seen} />, {queries(client.queries)},{' '}
                  {percent(client.blocked, client.queries)} blocked{client.mac && `, ${client.mac}`}
                </span>
              </div>
              <Shared>
                <button
                  type="button"
                  onClick={() => add([client.mac ?? client.address], client.name ?? client.address)}
                >
                  Configure
                </button>
              </Shared>
            </li>
          ))}
        </ul>
      )}
      {!unknown.some((client) => client.name) && <NamesHelp clients={unknown} />}
    </Card>
  );
}

/** How to get names, when none was found and nobody is asked for that of a client. */
function NamesHelp({ clients }: { clients: SeenDevice[] }) {
  const routes = useStoreCopy((s) => s.saved?.dns.route.flatMap((route: RouteConfig) => route.domains) ?? []);
  const domains = routes.map((domain) => domain.toLowerCase().replace(/\.$/, ''));
  const unasked = clients
    .filter((client) => !isLoopback(client.address))
    .map((client) => reverseName(client.address))
    .find((name) => !domains.some((domain) => name.endsWith(`.${domain}`) || name === domain));
  if (!unasked) return null;
  // The part for a /16 network, or for a /48 with IPv6.
  const zone = unasked
    .split('.')
    .slice(unasked.endsWith('.ip6.arpa') ? 20 : 2)
    .join('.');
  return (
    <p class="help">
      Your router may know the names of these clients. To ask it, add a pool with its address under{' '}
      <a href="#dns/upstreams">DNS</a>, and a <a href="#dns/routes">route</a> for the domain{' '}
      <code>{zone}</code> to that pool, without a fallback.
    </p>
  );
}
