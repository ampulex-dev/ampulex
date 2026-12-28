import type { DeviceConfig, Level, PolicyConfig, SeenDevice } from '../api.gen.ts';
import type { PageProps } from '../app.tsx';
import { Lines, Select, Text } from '../fields.tsx';
import { number, percent } from '../format.ts';
import { store, usePolling, useStore } from '../store.ts';
import { Ago, Card, Details, Empty } from '../ui.tsx';
import { uniqueId } from './filters.tsx';

export const LEVELS: [Level, string][] = [
  ['dns', 'DNS only'],
  ['connection', 'DNS and connections'],
  ['inspect', 'Inspect HTTPS (needs the CA)'],
];

const currentDevices = () => store.value<DeviceConfig[]>('device');

function addDevice(matches: string[], name: string) {
  const devices = currentDevices();
  store.set('device', [
    ...devices,
    {
      id: uniqueId(
        name,
        devices.map((d) => d.id),
      ),
      name,
      match: matches,
      policy: 'default',
      level: null,
    },
  ]);
}

export function Devices({ capabilities }: PageProps) {
  const count = useStore((s) => s.value<DeviceConfig[]>('device').length);
  const { data } = usePolling<SeenDevice[]>('/devices', 5);
  return (
    <>
      <Card
        title="Your devices"
        help={`Match a device by its address${capabilities.mac_matching ? ' or MAC address' : ''}. Phones change their MAC address per network unless you turn that off.`}
        actions={
          <button type="button" onClick={() => addDevice([], 'New device')}>
            Add device
          </button>
        }
      >
        {count === 0 && <Empty>No devices configured. Every client uses the default policy.</Empty>}
        <ul class="items">
          {Array.from({ length: count }, (_, index) => (
            <Device key={index} index={index} seen={data} proxy={capabilities.proxy} />
          ))}
        </ul>
      </Card>
      <OtherClients seen={data} />
    </>
  );
}

/** One line about a device, which follows its name as it is typed. */
function DeviceSummary({ index, seen }: { index: number; seen: SeenDevice[] | null }) {
  const device = useStore((s) => s.value<DeviceConfig | undefined>(`device.${index}`));
  if (!device) return null;
  const last = seen?.find((d) => d.device === device.id);
  return (
    <summary>
      <strong>{device.name || device.id}</strong>{' '}
      <span class="help">
        Policy {device.policy}
        {device.level && `, ${LEVELS.find(([level]) => level === device.level)?.[1]}`}
        {last && (
          <>
            , last seen <Ago at={last.last_seen} /> at {last.address}
          </>
        )}
      </span>
    </summary>
  );
}

function Device({ index, seen, proxy }: { index: number; seen: SeenDevice[] | null; proxy: boolean }) {
  const names = useStore((s) =>
    JSON.stringify([...new Set(['default', ...s.value<PolicyConfig[]>('policy').map((p) => p.name)])]),
  );
  const path = `device.${index}`;
  return (
    <li>
      <Details open={store.value<string[] | undefined>(`${path}.match`)?.length === 0}>
        <DeviceSummary index={index} seen={seen} />
        <div class="grid">
          <Text path={`${path}.name`} label="Name" />
          <Text path={`${path}.id`} label="Id" />
          <Select
            path={`${path}.policy`}
            label="Policy"
            options={(JSON.parse(names) as string[]).map((n) => [n, n])}
          />
          {proxy && (
            <Select
              path={`${path}.level`}
              label="Filtering level"
              empty="Same as other devices"
              options={LEVELS}
              help="Levels above DNS need the proxy."
            />
          )}
          <Lines path={`${path}.match`} label="Addresses" placeholder={'192.168.1.20\naa:bb:cc:dd:ee:ff'} />
        </div>
        <button
          type="button"
          class="danger"
          onClick={() =>
            store.set(
              'device',
              currentDevices().filter((_, n) => n !== index),
            )
          }
        >
          Remove device
        </button>
      </Details>
    </li>
  );
}

function OtherClients({ seen }: { seen: SeenDevice[] | null }) {
  const matched = useStore((s) => JSON.stringify(s.value<DeviceConfig[]>('device').flatMap((d) => d.match)));
  const matches = new Set(JSON.parse(matched) as string[]);
  const unknown = seen?.filter((d) => !d.device && !matches.has(d.mac ?? d.address)) ?? [];
  return (
    <Card title="Other clients" help="Clients seen since the daemon started that match no device.">
      {unknown.length === 0 ? (
        <Empty>None.</Empty>
      ) : (
        <div class="scroll">
          <table>
            <thead>
              <tr>
                <th>Address</th>
                <th>MAC address</th>
                <th>Last seen</th>
                <th class="num">Queries</th>
                <th class="num">Blocked</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {unknown.map((client) => (
                <tr key={client.address}>
                  <td>
                    <a href={`#queries/client=${encodeURIComponent(client.address)}`}>{client.address}</a>
                  </td>
                  <td>{client.mac ?? '–'}</td>
                  <td>
                    <Ago at={client.last_seen} />
                  </td>
                  <td class="num">{number(client.queries)}</td>
                  <td class="num">{percent(client.blocked, client.queries)}</td>
                  <td class="num">
                    <button
                      type="button"
                      onClick={() => addDevice([client.mac ?? client.address], client.address)}
                    >
                      Configure
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
