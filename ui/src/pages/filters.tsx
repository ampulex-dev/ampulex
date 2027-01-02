import { useEffect, useState } from 'preact/hooks';
import type {
  DeviceConfig,
  ListConfig,
  ListStatus,
  PolicyConfig,
  PoolConfig,
  ScheduleConfig,
  Service,
  Weekday,
} from '../api.gen.ts';
import { get, messageOf, post } from '../api.ts';
import { Lines, Num, Select, Switch, Text, Toggle } from '../fields.tsx';
import { bytes, number } from '../format.ts';
import { useAdding } from '../lead.ts';
import { BLOCK_MODES, LOG_MODES } from '../options.ts';
import { store, usePolling, useStore, useStoreCopy } from '../store.ts';
import { Action, Ago, Badge, Card, Chip, Details, Empty, Sections } from '../ui.tsx';

const ADGUARD = 'https://adguardteam.github.io/HostlistsRegistry/assets';
const HAGEZI = 'https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock';

/** Well-known lists. Nothing here is downloaded until the user adds it. */
const CATALOG: [id: string, name: string, url: string, about: string][] = [
  ['adguard-dns', 'AdGuard DNS filter', `${ADGUARD}/filter_1.txt`, 'Ads and trackers; few false positives'],
  ['hagezi-light', 'HaGeZi Light', `${HAGEZI}/light.txt`, 'Ads and trackers; relaxed'],
  ['hagezi-pro', 'HaGeZi Pro', `${HAGEZI}/pro.txt`, 'Ads, trackers and metrics; stricter'],
  [
    'hagezi-tif-mini',
    'HaGeZi Threat Intelligence mini',
    `${HAGEZI}/tif.mini.txt`,
    'Malware, phishing and scams',
  ],
  ['oisd-small', 'OISD small', 'https://small.oisd.nl', 'Ads; made to break nothing'],
  ['oisd-big', 'OISD big', 'https://big.oisd.nl', 'Ads, trackers, malware'],
  [
    'stevenblack',
    'StevenBlack hosts',
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',
    'Ads and malware',
  ],
  [
    'easylist',
    'EasyList',
    'https://easylist.to/easylist/easylist.txt',
    'URL and cosmetic rules, for inspected devices',
  ],
  [
    'easyprivacy',
    'EasyPrivacy',
    'https://easylist.to/easylist/easyprivacy.txt',
    'Tracker URLs, for inspected devices',
  ],
];

const slug = (text: string) =>
  text
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);

/** An id based on `name` that is not in `taken`. */
export function uniqueId(name: string, taken: string[]): string {
  const base = slug(name) || 'item';
  let id = base;
  // Ids of lists have to differ in more than case.
  const used = new Set(taken.map((t) => t.toLowerCase()));
  for (let n = 2; used.has(id) || id === 'custom'; n++) id = `${base}-${n}`;
  return id;
}

const currentLists = () => store.value<ListConfig[]>('filter.list');
const currentPolicies = () => store.value<PolicyConfig[]>('policy');

/** Whether a list other than the one at `index` has this id, so that it is not clear which is meant. */
const sharedId = (id: string, index: number) => currentLists().some((l, n) => n !== index && l.id === id);

/** Changes the lists of every policy that names `id`: to `next`, or without it. */
function changePolicyLists(id: string, next: string | null) {
  const policies = currentPolicies();
  if (!policies.some((p) => p.lists?.includes(id))) return;
  store.set(
    'policy',
    policies.map((policy) => {
      if (!policy.lists?.includes(id)) return policy;
      const lists = policy.lists.flatMap((l) => (l !== id ? [l] : next === null ? [] : [next]));
      return { ...policy, lists: [...new Set(lists)] };
    }),
  );
}

/**
 * The policy of devices without one of their own. The daemon has it also when
 * the configuration does not, so a reference to it is never broken.
 */
export const DEFAULT_POLICY = 'default';

/** Whether a policy other than the one at `index` has this name. */
const sharedName = (name: string, index: number) =>
  currentPolicies().some((p, n) => n !== index && p.name === name);

/** Gives the devices of the policy `name` the policy `next`. */
function moveDevices(name: string, next: string) {
  const devices = store.value<DeviceConfig[]>('device');
  if (!devices.some((d) => d.policy === name)) return;
  store.set(
    'device',
    devices.map((d) => (d.policy === name ? { ...d, policy: next } : d)),
  );
}

/** Changes the times at which a schedule puts the policy `name` in place: to `next`, or without them. */
function changeSchedules(name: string, next: string | null) {
  const policies = currentPolicies();
  if (!policies.some((p) => p.schedule.some((time) => time.policy === name))) return;
  store.set(
    'policy',
    policies.map((policy) => ({
      ...policy,
      schedule: policy.schedule.flatMap((time) =>
        time.policy !== name ? [time] : next === null ? [] : [{ ...time, policy: next }],
      ),
    })),
  );
}

/**
 * Removes a policy. If devices or schedules use it, asks first, gives the devices
 * the default one and removes those times of the schedules.
 */
function removePolicy(index: number) {
  const name = currentPolicies()[index]?.name ?? '';
  const isShared = sharedName(name, index);
  const devices = isShared ? [] : store.value<DeviceConfig[]>('device').filter((d) => d.policy === name);
  const schedules = isShared
    ? []
    : currentPolicies().filter((p, n) => n !== index && p.schedule.some((time) => time.policy === name));
  if (devices.length + schedules.length > 0) {
    const users = [
      ...devices.map((d) => d.name || d.id),
      ...schedules.map((p) => `the schedule of “${p.name}”`),
    ];
    const effects =
      name === DEFAULT_POLICY
        ? ['Without it, the built-in “default” applies every list to them.']
        : [
            ...(devices.length > 0 ? ['They move to the policy “default”.'] : []),
            ...(schedules.length > 0 ? ['Its times leave the schedule.'] : []),
          ];
    if (!window.confirm(`Used by: ${users.join(', ')}. ${effects.join(' ')} Remove it?`)) return;
    if (name !== DEFAULT_POLICY) {
      moveDevices(name, DEFAULT_POLICY);
      changeSchedules(name, null);
    }
  }
  store.removeAt('policy', index);
}

/** Removes a list, also from the policies that use it, or the daemon would refuse to save. */
function removeList(index: number) {
  const id = currentLists()[index]?.id ?? '';
  if (!sharedId(id, index)) changePolicyLists(id, null);
  store.removeAt('filter.list', index);
}

const SECTIONS: [id: string, label: string][] = [
  ['filters/lists', 'Lists'],
  ['filters/rules', 'Your rules'],
  ['filters/policies', 'Policies'],
];

export function Filters() {
  return (
    <>
      <Sections items={SECTIONS} />
      <Lists />

      <Card
        title="Your rules"
        id="filters/rules"
        shared="all"
        help={
          <>
            One per line. <code>example.com</code> or <code>||example.com^</code> blocks a domain and its
            subdomains, and <code>@@||example.com^</code> allows them. Your rules win over all lists.
          </>
        }
      >
        <Lines
          path="filter.rules"
          label="Rules"
          rows={6}
          placeholder={'ads.example.com\n@@||shop.example.com^'}
        />
      </Card>

      <Policies />
    </>
  );
}

function Lists() {
  const { data, reload } = usePolling<ListStatus[]>('/lists', 5);
  // Their number and addresses, which the catalog below needs.
  const urls = useStoreCopy((s) => s.value<ListConfig[]>('filter.list').map((l) => l.url));
  const [url, setUrl] = useState('');
  const add = (name: string, location: string, id?: string) => {
    store.append('filter.list', {
      id: uniqueId(
        id ?? name,
        currentLists().map((l) => l.id),
      ),
      name,
      url: location,
      enabled: true,
      kind: 'block',
    });
  };
  const addUrl = (event: Event) => {
    event.preventDefault();
    const name = url
      .trim()
      .replace(/^https?:\/\//, '')
      .split(/[?#]/)[0]
      ?.split('/')
      .filter(Boolean)
      .slice(-2)
      .join(' ');
    add(name || 'List', url.trim());
    setUrl('');
  };
  const missing = CATALOG.filter(([, , location]) => !urls.includes(location));
  return (
    <Card
      title="Lists"
      id="filters/lists"
      shared="content"
      help="Lists update in the background. A failed or damaged download never replaces a working version."
      actions={
        <Action
          run={async () => {
            await post('/lists/update', {});
            setTimeout(reload, 1500);
          }}
        >
          Update all now
        </Action>
      }
    >
      <Toggle
        path="filter.enabled"
        label="Filter queries"
        help="Off answers everything and keeps the lists."
      />
      {urls.length === 0 && <Empty>No lists yet. Add one below.</Empty>}
      <ul class="items">
        {urls.map((_, index) => (
          // Not keyed by the id, which is edited inside the item.
          <ListItem key={index} index={index} statuses={data} />
        ))}
      </ul>
      <form class="filters" onSubmit={addUrl}>
        <input
          placeholder="https://… or a file path on the server"
          aria-label="Address of a list"
          required
          value={url}
          onInput={(e) => setUrl(e.currentTarget.value)}
        />
        <button type="submit">Add list</button>
      </form>
      {missing.length > 0 && (
        <Details open={urls.length === 0}>
          <summary>Well-known lists</summary>
          <ul class="items">
            {missing.map(([id, name, location, about]) => (
              <li key={id} class="row">
                <div class="grow">
                  <strong>{name}</strong>
                  <p class="help">{about}</p>
                </div>
                <button
                  type="button"
                  aria-label={`Add ${name}`}
                  onClick={(e) => {
                    // This row goes away. The keyboard goes on with the one beside it.
                    const row = e.currentTarget.closest('li');
                    const beside = row?.nextElementSibling ?? row?.previousElementSibling;
                    add(name, location, id);
                    beside?.querySelector('button')?.focus();
                  }}
                >
                  Add
                </button>
              </li>
            ))}
          </ul>
        </Details>
      )}
      <div class="grid">
        <Num
          path="filter.update_hours"
          label="Update every"
          unit="hours"
          help="0 updates only when you ask."
        />
      </div>
    </Card>
  );
}

function ListItem({ index, statuses }: { index: number; statuses: ListStatus[] | null }) {
  const list = useStore((s) => s.value<ListConfig | undefined>(`filter.list.${index}`));
  // The daemon only knows what is saved.
  const isSaved = useStore((s) =>
    s.saved?.filter.list.some((l) => l.id === list?.id && l.url === list.url && l.enabled === list.enabled),
  );
  // Gone for a moment when the last list is removed.
  if (!list) return null;
  const status = statuses?.find((s) => s.id === list.id && s.url === list.url);
  const path = `filter.list.${index}`;
  // Done when the typing is, or each character would be another id.
  const rename = (before: string, after: string) => {
    // Onto the id of another list, the two could not be told apart again.
    if (!sharedId(before, index) && !sharedId(after, index)) changePolicyLists(before, after);
  };
  const state = () => {
    if (!list.enabled) return <Badge kind="plain">Off</Badge>;
    if (!isSaved) return <Badge kind="plain">Not saved yet</Badge>;
    if (status?.error) return <Badge kind="bad">Not updated</Badge>;
    if (!status?.updated) return <Badge kind="warning">Waiting for download</Badge>;
    return <Badge kind="good">Active</Badge>;
  };
  return (
    <li class={`switched${list.enabled ? '' : ' off'}`}>
      <details>
        <summary>
          <span class="grow">
            <strong>{list.name || list.id}</strong> {state()}
            <span class="help">
              {status && status.updated > 0 ? (
                <>
                  {number(status.domains)} domains
                  {/* They are about URLs or pages, which only the proxy sees, or unsupported. */}
                  {status.skipped > 0 && ` and ${number(status.skipped)} rules that DNS cannot use`},{' '}
                  {bytes(status.bytes)}, changed <Ago at={status.updated} />
                </>
              ) : !list.enabled ? (
                'Not downloaded'
              ) : isSaved ? (
                'Not downloaded yet'
              ) : (
                'Downloaded once you save'
              )}
            </span>
            {status?.error && <span class="issue">{status.error}</span>}
          </span>
        </summary>
        <div class="grid">
          <Text path={`${path}.name`} label="Name" />
          <Select
            path={`${path}.kind`}
            label="Purpose"
            options={[
              ['block', 'Block its domains'],
              ['allow', 'Allow its domains'],
            ]}
          />
          <Text
            path={`${path}.id`}
            label="Id"
            help="The name of the list for the file and the API."
            onCommit={rename}
          />
          <Text path={`${path}.url`} label="Address" wide />
        </div>
        <div class="actions">
          {/* The key drops an error of the list that was here before. */}
          <Action key={list.url} run={() => post('/lists/update', { id: list.id })} disabled={!status}>
            Update now
          </Action>
          <button type="button" class="danger" onClick={() => removeList(index)}>
            Remove
          </button>
        </div>
      </details>
      <Switch path={`${path}.enabled`} label={`Use ${list.name || list.id}`} />
    </li>
  );
}

function Policies() {
  const count = useStore((s) => s.value<PolicyConfig[]>('policy').length);
  const [list, adding] = useAdding<HTMLUListElement>(count);
  const add = () => {
    const policies = currentPolicies();
    store.append('policy', {
      name: uniqueId(
        policies.some((p) => p.name === DEFAULT_POLICY) ? 'policy' : DEFAULT_POLICY,
        policies.map((p) => p.name),
      ),
      blocking: true,
      block: [],
      services: [],
      allow: [],
      refused_certificate: 'pass',
      safe_search: false,
      block_all: false,
      schedule: [],
    });
  };
  return (
    <Card
      title="Policies"
      id="filters/policies"
      shared="all"
      help="A policy decides what a device may reach. Devices without one use “default”, which applies every list until you change it here."
      actions={
        <button type="button" onClick={() => adding(add)}>
          Add policy
        </button>
      }
    >
      {count === 0 && <Empty>Every device uses all lists.</Empty>}
      <ul class="items" ref={list}>
        {Array.from({ length: count }, (_, index) => (
          <Policy key={index} index={index} />
        ))}
      </ul>
      <TimeZone />
    </Card>
  );
}

/** A setting that a policy can have instead of the one of the `network`. */
function Own(props: {
  path: string;
  network: string;
  label: string;
  options: [value: string | boolean, label: string][];
  help?: string;
}) {
  const network = useStore((s) => s.value<string | boolean>(props.network));
  const label = String(props.options.find(([value]) => value === network)?.[1] ?? network);
  // What is recommended for the network is no advice for a policy.
  return <Select {...props} empty={`As the network: ${label.replace(' (recommended)', '')}`} />;
}

const YES_NO: [boolean, string][] = [
  [true, 'Yes'],
  [false, 'No'],
];

const servicesText = (count: number) => `${count} ${count === 1 ? 'service' : 'services'}`;

/** The well-known services that a policy blocks. Asks for the catalog when it is opened. */
function Services({ path }: { path: string }) {
  const [open, setOpen] = useState(false);
  const count = useStore((s) => s.value<string[]>(path).length);
  const issue = useStore((s) => s.issue(path));
  return (
    <details data-path={path} onToggle={(e) => setOpen(e.currentTarget.open)}>
      <summary>
        <span class="grow">
          Blocked services
          <span class="help">{count > 0 ? servicesText(count) : 'None'}</span>
          {issue && <span class="issue">{issue}</span>}
        </span>
      </summary>
      {open && <ServiceChoice path={path} />}
    </details>
  );
}

function ServiceChoice({ path }: { path: string }) {
  const chosen = useStore((s) => s.value<string[]>(path));
  const [catalog, setCatalog] = useState<Service[] | null>(null);
  const [error, setError] = useState('');
  const [search, setSearch] = useState('');
  useEffect(() => {
    get<Service[]>('/services')
      .then((services) => {
        // Those in use come first, and stay where they are when one is pressed.
        const used = store.value<string[]>(path);
        const unknown = used.filter((id) => !services.some((service) => service.id === id));
        setCatalog([
          ...unknown.map((id) => ({ id, name: `${id} (unknown service)`, group: '' })),
          ...services.filter(({ id }) => used.includes(id)),
          ...services.filter(({ id }) => !used.includes(id)),
        ]);
      })
      .catch((failure) => setError(messageOf(failure)));
  }, [path]);
  const wanted = search.trim().toLowerCase();
  const found = catalog?.filter(({ name, group }) =>
    `${name}\n${group.replaceAll('_', ' ')}`.toLowerCase().includes(wanted),
  );
  return (
    <div class="services">
      <input
        type="search"
        aria-label="Search services"
        placeholder="YouTube, gaming, social network"
        value={search}
        onInput={(e) => setSearch(e.currentTarget.value)}
      />
      {error && (
        <p class="issue" role="alert">
          {error}
        </p>
      )}
      <div class="chips">
        {found?.map(({ id, name }) => (
          <Chip key={id} on={chosen.includes(id)} onClick={() => store.toggle(path, id)}>
            {name}
          </Chip>
        ))}
      </div>
      {found?.length === 0 && <Empty>No service matches.</Empty>}
      <p class="help">
        Blocks the known domains of a service, for its website and its apps. A VPN or an app that does not use
        this server for DNS gets past it.
      </p>
    </div>
  );
}

/** Shown once it matters, as most networks have no schedule. */
function TimeZone() {
  const isUsed = useStore(
    (s) =>
      !!s.value<string>('server.time_zone') ||
      s.issue('server.time_zone') !== undefined ||
      s.value<PolicyConfig[]>('policy').some((p) => p.schedule.length > 0),
  );
  if (!isUsed) return null;
  return (
    <div class="halves">
      <Text
        path="server.time_zone"
        label="Time zone of the schedules"
        placeholder="Europe/Paris"
        list="time-zones"
      />
      <datalist id="time-zones">
        {Intl.supportedValuesOf('timeZone').map((name) => (
          <option key={name} value={name} />
        ))}
      </datalist>
    </div>
  );
}

const WEEKDAYS: [Weekday, string][] = [
  ['mon', 'Mon'],
  ['tue', 'Tue'],
  ['wed', 'Wed'],
  ['thu', 'Thu'],
  ['fri', 'Fri'],
  ['sat', 'Sat'],
  ['sun', 'Sun'],
];

const timesText = (schedule: ScheduleConfig[]) => {
  const [first] = schedule;
  if (!first) return 'The same at any time';
  return schedule.length === 1
    ? `${first.policy} from ${first.from} to ${first.to}`
    : `${schedule.length} times of the week`;
};

/** The times at which another policy takes the place of this one. */
function Schedule({ policy }: { policy: number }) {
  const path = `policy.${policy}.schedule`;
  const schedule = useStore((s) => s.value<ScheduleConfig[]>(path));
  const [list, adding] = useAdding<HTMLUListElement>(schedule.length);
  const add = () => {
    if (!store.value<string>('server.time_zone'))
      store.set('server.time_zone', Intl.DateTimeFormat().resolvedOptions().timeZone);
    store.append(path, {
      days: WEEKDAYS.map(([day]) => day),
      from: '21:00',
      to: '07:00',
      policy: currentPolicies().find((_, n) => n !== policy)?.name ?? DEFAULT_POLICY,
    });
  };
  return (
    <details>
      <summary>
        <span class="grow">
          Schedule
          <span class="help">{timesText(schedule)}</span>
        </span>
      </summary>
      <div>
        <p class="help">
          At these times, another policy takes the place of this one. Where two overlap, the first one counts.
        </p>
        <ul class="items" ref={list}>
          {schedule.map((_, index) => (
            <ScheduledTime key={index} policy={policy} index={index} />
          ))}
        </ul>
        <button type="button" onClick={() => adding(add)}>
          Add time
        </button>
      </div>
    </details>
  );
}

function ScheduledTime({ policy, index }: { policy: number; index: number }) {
  const path = `policy.${policy}.schedule.${index}`;
  const days = useStore((s) => s.value<Weekday[] | undefined>(`${path}.days`)) ?? [];
  const issue = useStore((s) => s.issue(`${path}.days`));
  const endsNextDay = useStore((s) => {
    const time = s.value<ScheduleConfig | undefined>(path);
    return !!time?.to && time.to <= time.from;
  });
  const names = useStoreCopy((s) => [
    ...new Set([DEFAULT_POLICY, ...s.value<PolicyConfig[]>('policy').map((p) => p.name)]),
  ]);
  return (
    <li>
      <fieldset class="field" data-path={`${path}.days`}>
        <legend>Begins on</legend>
        <div class="chips">
          {WEEKDAYS.map(([day, label]) => (
            <Chip key={day} on={days.includes(day)} onClick={() => store.toggle(`${path}.days`, day)}>
              {label}
            </Chip>
          ))}
        </div>
        {issue && <p class="issue">{issue}</p>}
      </fieldset>
      <div class="record">
        <Select path={`${path}.policy`} label="Policy" options={names.map((name) => [name, name])} />
        <Text path={`${path}.from`} label="From" type="time" />
        <Text path={`${path}.to`} label="To" type="time" help={endsNextDay && 'On the next day.'} />
        <button
          type="button"
          class="danger"
          onClick={() => store.removeAt(`policy.${policy}.schedule`, index)}
        >
          Remove
        </button>
      </div>
    </li>
  );
}

/** Which pool resolves names for a policy. With a single pool there is no choice. */
function PolicyPool({ path }: { path: string }) {
  const pools = useStoreCopy((s) =>
    s.value<PoolConfig[]>('dns.pool').map(({ name, fallback }) => ({ name, fallback })),
  );
  const chosen = useStore((s) => s.value<string | null | undefined>(path));
  if (pools.length < 2 && !chosen) return null;
  const pool = pools.find(({ name }) => name === chosen);
  const options = pools.map(({ name }): [string, string] => [name, name]);
  // From a file edited by hand; the daemon refuses to save it.
  if (chosen && !pool) options.push([chosen, `${chosen} (no such pool)`]);
  return (
    <Select
      path={path}
      label="Upstream pool"
      empty={`As the network: ${pools[0]?.name}`}
      options={options}
      help={
        pool?.fallback && pool.fallback !== pool.name
          ? `When ${pool.name} fails, pool ${pool.fallback} answers. What only the servers of ${pool.name} block gets through then.`
          : 'Routes for single domains come first.'
      }
    />
  );
}

function Policy({ index }: { index: number }) {
  const policy = useStore((s) => s.value<PolicyConfig | undefined>(`policy.${index}`));
  const lists = useStoreCopy((s) =>
    s.value<ListConfig[]>('filter.list').map(({ id, name }): [string, string] => [id, name || id]),
  );
  const devices = useStore(
    (s) => s.value<DeviceConfig[]>('device').filter((d) => d.policy === policy?.name).length,
  );
  if (!policy) return null;
  const path = `policy.${index}`;
  const hasMore =
    policy.refused_certificate === 'block' ||
    policy.safe_search ||
    [
      policy.youtube,
      policy.pool,
      policy.block_mode,
      policy.log_queries,
      policy.block_ipv6,
      policy.block_private_relay,
    ].some((value) => value !== undefined && value !== null);
  // Devices on “default” have no policy of their own, so they stay there.
  const rename = (before: string, after: string) => {
    if (before !== DEFAULT_POLICY && !sharedName(before, index) && !sharedName(after, index)) {
      moveDevices(before, after);
      changeSchedules(before, after);
    }
  };
  const toggle = (id: string) => store.toggle(`${path}.lists`, id);
  const chosen = policy.lists ?? [];
  return (
    <li>
      <details>
        <summary>
          <span class="grow">
            <strong>{policy.name}</strong>
            <span class="help">
              {!policy.blocking
                ? 'Blocks nothing'
                : policy.block_all
                  ? 'Only allowed names'
                  : policy.lists
                    ? `${chosen.length} of ${lists.length} lists`
                    : 'All lists'}
              {policy.blocking &&
                !policy.block_all &&
                policy.services.length > 0 &&
                `, ${servicesText(policy.services.length)}`}
              {devices > 0 && `, ${devices} ${devices === 1 ? 'device' : 'devices'}`}
              {policy.schedule.length > 0 && ', with a schedule'}
            </span>
          </span>
        </summary>
        <div class="grid">
          <Text path={`${path}.name`} label="Name" onCommit={rename} />
          <Toggle path={`${path}.blocking`} label="Block" help="Off lets everything through." />
          <Toggle
            path={`${path}.block_all`}
            label="Only allowed names"
            help="Blocks every name except those below and those of your own network."
          />
          <fieldset class="field wide" data-path={`${path}.lists`}>
            <legend>Lists</legend>
            <div class="chips">
              <Chip on={!policy.lists} onClick={() => store.set(`${path}.lists`, null)}>
                All
              </Chip>
              {lists.map(([id, name]) => (
                <Chip key={id} on={chosen.includes(id)} onClick={() => toggle(id)}>
                  {name}
                </Chip>
              ))}
              {/* From a file edited by hand; the daemon refuses to save it. */}
              {chosen
                .filter((id) => !lists.some(([known]) => known === id))
                .map((id) => (
                  <Chip
                    key={id}
                    on
                    title="No list has this id. Press to remove it."
                    onClick={() => toggle(id)}
                  >
                    {id} (no such list)
                  </Chip>
                ))}
            </div>
          </fieldset>
          <div class="halves wide">
            <Lines path={`${path}.block`} label="Always block" placeholder="games.example.com" />
            <Lines path={`${path}.allow`} label="Always allow" placeholder="school.example.com" />
          </div>
        </div>
        <Services path={`${path}.services`} />
        <Schedule policy={index} />
        <Details open={hasMore}>
          <summary>More settings</summary>
          <div class="grid">
            <Toggle
              path={`${path}.safe_search`}
              label="Safe search"
              help="Google, Bing, DuckDuckGo and a few others hide adult results. Block other search engines above."
            />
            <Select
              path={`${path}.youtube`}
              label="Restricted mode of YouTube"
              empty="Off"
              options={[
                ['moderate', 'Moderate'],
                ['strict', 'Strict'],
              ]}
            />
            <Select
              path={`${path}.refused_certificate`}
              label="Apps that refuse the inspection certificate"
              options={[
                ['pass', 'Connect without inspection'],
                ['block', 'Get no connection'],
              ]}
              help={
                policy.refused_certificate === 'block'
                  ? 'A device without the certificate loses all inspected HTTPS sites. Install it first.'
                  : 'Only for devices with the level “Inspect HTTPS”.'
              }
            />
            <PolicyPool path={`${path}.pool`} />
            <Own
              path={`${path}.block_mode`}
              network="dns.block.mode"
              label="Answer blocked names with"
              options={BLOCK_MODES}
            />
            <Own
              path={`${path}.log_queries`}
              network="log.queries"
              label="Queries in the log"
              options={LOG_MODES}
              help="Also connections of the proxy. With less than all, the chart starts anew after a restart."
            />
            <Own
              path={`${path}.block_ipv6`}
              network="dns.block_ipv6"
              label="Hide IPv6 addresses"
              options={YES_NO}
            />
            <Own
              path={`${path}.block_private_relay`}
              network="dns.block_private_relay"
              label="Turn off iCloud Private Relay"
              options={YES_NO}
            />
          </div>
        </Details>
        <button type="button" class="danger" onClick={() => removePolicy(index)}>
          Remove policy
        </button>
      </details>
    </li>
  );
}
