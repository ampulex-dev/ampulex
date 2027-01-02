import { Component } from 'preact';
import { useEffect, useRef, useState } from 'preact/hooks';
import type { CheckResult, Outcome, QueryEntry, QueryPage } from '../api.gen.ts';
import { call, get, listen, messageOf, post, whileVisible } from '../api.ts';
import { duration, milliseconds, moment } from '../format.ts';
import { Why } from '../sources.tsx';
import { store, useClientNames, useStore } from '../store.ts';
import { Action, Badge, Card, Chip, Empty } from '../ui.tsx';

const OUTCOMES: Record<
  Outcome,
  [label: string, kind: 'good' | 'warning' | 'bad' | 'plain', meaning: string]
> = {
  forwarded: ['Allowed', 'plain', 'An upstream server answered.'],
  cached: ['Cached', 'plain', 'Allowed, and answered from the cache.'],
  stale: ['Stale', 'plain', 'Allowed, and answered from the cache with an answer that had expired.'],
  local: ['Local', 'plain', 'This server answered by itself, because of a record or a setting.'],
  // Of a name, a whole connection or one request.
  blocked: ['Blocked', 'bad', 'Ampulex did not let it through.'],
  failed: ['Failed', 'warning', 'Nothing was blocked, but there was no usable answer or connection.'],
  refused: ['Refused', 'warning', 'More queries were waiting for an answer than the limit allows.'],
  passed: ['Passed', 'plain', 'The proxy connected the device without looking inside.'],
  inspected: ['Inspected', 'plain', 'The proxy looked inside the connection and filtered it.'],
};
const MAX_ROWS = 500;

/** Reads `#queries/client=tv` from links on other pages. */
function fromHash() {
  const [, key, value] = /^#queries\/(\w+)=(.*)$/.exec(location.hash) ?? [];
  const text = decodeURIComponent(value ?? '');
  return { search: key === 'domain' ? text : '', client: key === 'client' ? text : '' };
}

/** Whether a live entry passes the filters that the server applied to the page. */
export function passes(entry: QueryEntry, search: string, client: string, outcome: string): boolean {
  return (
    (!search || entry.domain.includes(search.toLowerCase())) &&
    (!client || entry.client === client || entry.device === client) &&
    (!outcome || entry.outcome === outcome)
  );
}

/** A page from the server below the live entries that arrived after it was asked for. */
export function withArrivals(page: QueryEntry[], shown: QueryEntry[], newestBefore: number): QueryEntry[] {
  const newest = Math.max(newestBefore, page[0]?.id ?? 0);
  return [...shown.filter((entry) => entry.id > newest), ...page];
}

/** Whether a rule can express the name: one with a space, say, cannot. */
const isRuleName = (name: string) =>
  name.length <= 253 && /^([\w-]{1,63}\.)*[\w-]{1,63}$/.test(name) && /[a-z_-]/i.test(name);

/** Adds a custom rule, replacing the opposite one for the same domain. */
export function withRule(rules: string[], domain: string, allow: boolean): string[] {
  const [block, exception] = [`||${domain}^`, `@@||${domain}^`];
  const [wanted, opposite] = allow ? [exception, block] : [block, exception];
  return [...rules.filter((rule) => rule !== opposite && rule !== wanted), wanted];
}

const setRule = (domain: string, allow: boolean) =>
  store.apply((config) => ({
    ...config,
    filter: { ...config.filter, rules: withRule(config.filter.rules, domain, allow) },
  }));

/**
 * With `log.anonymize`, an entry has no device and only the network of the
 * client: a `/24`, or a `/48` of IPv6. Another device may have that address.
 */
export const isAnonymized = ({ client, device }: QueryEntry) =>
  !device &&
  (client.includes(':')
    ? client.endsWith('::') && client.split(':').filter(Boolean).length <= 3
    : client.endsWith('.0'));

/** Whether the protection against DNS rebinding refused it, which custom rules do not change. */
export const isRebinding = (entry: QueryEntry) =>
  entry.reason?.lists.includes('dns.rebind_protection') ?? false;

/** Whether the device did not accept the certificate, which ends once the host is not inspected. */
const refusedCertificate = (entry: QueryEntry) =>
  entry.reason?.lists.includes('proxy.refused_certificate') ?? false;

/** Many upstream servers block a name with such an address, and then an exception does not help. */
export const isBlockedUpstream = (entry: QueryEntry) =>
  isRebinding(entry) && ['0.0.0.0', '::'].includes(entry.reason?.rule ?? '');

const allowPrivate = (domain: string) =>
  store.apply((config) => ({
    ...config,
    dns: { ...config.dns, rebind_exceptions: [...new Set([...config.dns.rebind_exceptions, domain])] },
  }));

/** Leaves a site alone: no URL rules, hidden elements or scriptlets. */
const stopInspecting = (host: string) =>
  store.apply((config) => ({
    ...config,
    proxy: { ...config.proxy, exclude: [...new Set([...config.proxy.exclude, host])] },
  }));

export function Queries() {
  const [{ search, client }, setText] = useState(fromHash);
  const [outcome, setOutcome] = useState('');
  const [live, setLive] = useState(true);
  const [entries, setEntries] = useState<QueryEntry[]>([]);
  const isFiltered = !!(search || client || outcome);
  // Whether the answer that is shown was filtered. Until the first one, an empty log says nothing.
  const [answered, setAnswered] = useState<{ isFiltered: boolean } | null>(null);
  const [next, setNext] = useState<number | null>(null);
  const [open, setOpen] = useState<number | null>(null);
  // Counts the connections of the live stream. Each may follow a gap.
  const [connections, setConnections] = useState(0);

  const query = (signal?: AbortSignal, before?: number | null) => {
    const parameters = new URLSearchParams({ limit: '100', search, client, outcome });
    if (before) parameters.set('before', String(before));
    return get<QueryPage>(`/queries?${parameters}`, signal);
  };
  const newest = useRef(0);
  newest.current = entries[0]?.id ?? 0;
  // The live stream reads these, so typing does not open a new one.
  const filters = useRef({ search, client, outcome });
  filters.current = { search, client, outcome };
  const matches = (entry: QueryEntry) => {
    const { search, client, outcome } = filters.current;
    return passes(entry, search, client, outcome);
  };
  const reloads = useRef(0);
  const searching = useRef<AbortController>(undefined);
  const reload = async () => {
    const [turn, newestBefore] = [++reloads.current, newest.current];
    // The daemon need not finish a search that nobody waits for.
    searching.current?.abort();
    const controller = new AbortController();
    searching.current = controller;
    let page: QueryPage;
    try {
      page = await query(controller.signal);
    } catch (error) {
      if (controller.signal.aborted) return;
      throw error;
    }
    // A slow answer for earlier filters must not replace a later one.
    if (turn !== reloads.current) return;
    setEntries((shown) => withArrivals(page.entries, shown.filter(matches), newestBefore));
    setNext(page.next ?? null);
    setAnswered({ isFiltered });
  };

  useEffect(() => {
    const navigate = () => location.hash.startsWith('#queries') && setText(fromHash());
    addEventListener('hashchange', navigate);
    return () => {
      removeEventListener('hashchange', navigate);
      searching.current?.abort();
    };
  }, []);
  useEffect(() => {
    // A link to what the address still named would do nothing.
    const linked = fromHash();
    if (linked.search !== search || linked.client !== client) history.replaceState(null, '', '#queries');
  }, [search, client]);
  useEffect(() => {
    // Waits for a pause in typing.
    const timer = setTimeout(() => reload().catch(() => {}), 200);
    return () => clearTimeout(timer);
  }, [search, client, outcome, connections]);
  useEffect(() => {
    if (!live) return;
    return whileVisible(() => {
      // Collects bursts, so a busy network does not redraw the table for each query.
      let waiting: QueryEntry[] = [];
      let timer: ReturnType<typeof setTimeout> | undefined;
      const show = () => {
        // The filters may have changed while they waited.
        const fresh = waiting.filter(matches).reverse();
        waiting = [];
        if (fresh.length === 0) return;
        setEntries((old) => {
          const newest = old[0]?.id ?? 0;
          const all = [...fresh.filter((e) => e.id > newest), ...old];
          // What is cut off here is still in the log, for "Show older".
          if (all.length > MAX_ROWS) setNext(all[MAX_ROWS - 1]?.id ?? null);
          return all.slice(0, MAX_ROWS);
        });
      };
      const stop = listen(
        'query',
        (entry) => {
          if (matches(entry) && waiting.push(entry) === 1) timer = setTimeout(show, 500);
        },
        // Queries from before, or from while there was no connection, are only in the log.
        () => setConnections((n) => n + 1),
      );
      return () => {
        stop();
        clearTimeout(timer);
      };
    });
  }, [live]);

  const names = useClientNames();
  const today = new Date().toDateString();
  const toggle = (id: number) => setOpen((current) => (current === id ? null : id));
  const clearFilters = () => {
    setText({ search: '', client: '' });
    setOutcome('');
  };

  return (
    <>
      <Check />
      <Card
        title="Log"
        actions={
          <>
            <Chip on={live} onClick={() => setLive(!live)}>
              Live
            </Chip>
            <Action
              kind="danger"
              confirm="Delete the whole query log?"
              run={async () => {
                await call('DELETE', '/queries');
                await reload();
              }}
            >
              Clear log
            </Action>
          </>
        }
      >
        <div class="filters">
          <input
            type="search"
            placeholder="Domain"
            aria-label="Domain"
            value={search}
            onInput={(e) => setText({ client, search: e.currentTarget.value })}
          />
          <input
            type="search"
            placeholder="Client address or device"
            aria-label="Client address or device"
            value={client}
            onInput={(e) => setText({ search, client: e.currentTarget.value })}
          />
          <select aria-label="Result" value={outcome} onChange={(e) => setOutcome(e.currentTarget.value)}>
            <option value="">All results</option>
            {Object.entries(OUTCOMES).map(([value, [label]]) => (
              <option key={value} value={value}>
                {label}
              </option>
            ))}
          </select>
          {isFiltered && (
            <button type="button" onClick={clearFilters}>
              Show all
            </button>
          )}
        </div>
        {entries.length === 0 ? (
          answered && <NoEntries isFiltered={answered.isFiltered} />
        ) : (
          <div class="scroll">
            <table class="log">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Client</th>
                  <th>Domain</th>
                  <th>Type</th>
                  <th>Result</th>
                  <th class="num">Took</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((entry) => (
                  <UnchangedRow
                    key={entry.id}
                    entry={entry}
                    name={entry.device || isAnonymized(entry) ? undefined : names.get(entry.client)}
                    open={open === entry.id}
                    day={today}
                    toggle={toggle}
                  />
                ))}
              </tbody>
            </table>
          </div>
        )}
        {next !== null && (
          <Action
            run={async () => {
              const [turn, last] = [reloads.current, entries.at(-1)?.id];
              // Live entries would push rows out of the end while the page loads.
              setLive(false);
              const page = await query(undefined, last);
              setEntries((old) => {
                // Loaded again, or cut meanwhile: the page would not follow on.
                if (turn !== reloads.current || old.at(-1)?.id !== last) return old;
                setNext(page.next ?? null);
                return [...old, ...page.entries];
              });
            }}
          >
            Show older
          </Action>
        )}
      </Card>
    </>
  );
}

function NoEntries({ isFiltered }: { isFiltered: boolean }) {
  const mode = useStore((s) => s.saved?.log.queries);
  if (isFiltered) return <Empty>Nothing in the log matches.</Empty>;
  if (mode === 'off')
    return (
      <Empty>
        The log is off. You can turn it on under <a href="#settings/privacy">Settings</a>.
      </Empty>
    );
  return (
    <Empty>
      Nothing yet. Queries appear here as soon as a device uses this server for DNS
      {mode === 'blocked' && ' and something is blocked'}.
    </Empty>
  );
}

interface RowProps {
  entry: QueryEntry;
  /** What the network calls the address now. An old entry may be of another device. */
  name: string | undefined;
  open: boolean;
  /** Today, which decides whether a time is shown with its date. */
  day: string;
  toggle: (id: number) => void;
}

/** Renders a row again only when it looks different. */
class UnchangedRow extends Component<RowProps> {
  override shouldComponentUpdate(next: RowProps) {
    const { entry, name, open, day } = this.props;
    return next.entry !== entry || next.name !== name || next.open !== open || next.day !== day;
  }

  render() {
    return <Row {...this.props} />;
  }
}

function Row({ entry, name, open, toggle }: RowProps) {
  const [label, kind, meaning] = OUTCOMES[entry.outcome];
  const blocked = entry.outcome === 'blocked';
  // What "Always allow" or "Always block" saved, and what the daemon then says.
  const [saved, setSaved] = useState<{ allow: boolean; check: CheckResult | null } | null>(null);
  const hidden = isAnonymized(entry);
  // Also for the button in the row, which always works. Beside it, the end of
  // selecting text is a click too.
  const press = (event: MouseEvent) => {
    const isButton = (event.target as Element).closest('button') !== null;
    if (isButton || !window.getSelection()?.toString()) toggle(entry.id);
  };
  return (
    <>
      <tr class={`entry${open ? ' open' : ''}`} onClick={press}>
        <td class="time nowrap">{moment(entry.time)}</td>
        <td class="client nowrap" title={name ? `${entry.client}, now called ${name}` : entry.client}>
          {entry.device ?? entry.client}
          {/* A space inside would vanish, as the name is a box of its own. */}
          {name && (
            <>
              {' '}
              <span class="muted">{name}</span>
            </>
          )}
        </td>
        <td class="domain">
          <button type="button" class="link" aria-expanded={open}>
            {entry.domain || '(root)'}
          </button>
        </td>
        <td class="kind">{entry.kind}</td>
        <td class="result">
          <Badge kind={kind}>{label}</Badge>
        </td>
        <td class="took num nowrap">{milliseconds(entry.duration_us)}</td>
      </tr>
      {open && (
        <tr class="details">
          <td colSpan={6}>
            <dl>
              <dt>{label}</dt>
              <dd>{meaning}</dd>
              {entry.reason && (
                <>
                  <dt>Reason</dt>
                  <dd>
                    <Why reason={entry.reason} />
                  </dd>
                </>
              )}
              {entry.upstream && (
                <>
                  <dt>Answered by</dt>
                  <dd>{entry.upstream}</dd>
                </>
              )}
              {entry.url && (
                <>
                  <dt>URL</dt>
                  <dd>{entry.url}</dd>
                </>
              )}
              {entry.code && (
                <>
                  <dt>Response</dt>
                  <dd>{entry.code}</dd>
                </>
              )}
              <dt>Client</dt>
              <dd>
                {entry.device && `${entry.device}, `}
                {entry.client}
                {name && <span class="muted">, now called {name}</span>}{' '}
                <a href={`#queries/client=${encodeURIComponent(entry.device ?? entry.client)}`}>
                  Show only this client
                </a>
              </dd>
            </dl>
            {isBlockedUpstream(entry) ? (
              <p class="help">The upstream server probably blocked this name.</p>
            ) : isRebinding(entry) ? (
              <Action run={() => allowPrivate(entry.domain)}>
                Allow private addresses for {entry.domain}
              </Action>
            ) : (
              isRuleName(entry.domain) && (
                <Action
                  run={async () => {
                    if (!(await setRule(entry.domain, blocked))) return;
                    // A rule need not decide: a policy or a wider exception can come first.
                    const check = hidden
                      ? null
                      : await post<CheckResult>('/check', {
                          domain: entry.domain,
                          client: entry.client,
                        }).catch(() => null);
                    setSaved({ allow: blocked, check });
                  }}
                >
                  {blocked ? 'Always allow' : 'Always block'} {entry.domain}
                </Action>
              )
            )}{' '}
            {(entry.outcome === 'inspected' || entry.url || refusedCertificate(entry)) && (
              <Action run={() => stopInspecting(entry.domain)}>Never inspect {entry.domain}</Action>
            )}
            <p class="help" role="status">
              {saved && <SavedNote domain={entry.domain} hidden={hidden} {...saved} />}
            </p>
          </td>
        </tr>
      )}
    </>
  );
}

/**
 * What still decides when the rule did not change the outcome. Otherwise, that
 * a new rule does not reach devices that remember the old answer.
 */
function SavedNote(props: { domain: string; allow: boolean; check: CheckResult | null; hidden: boolean }) {
  const { domain, allow, check, hidden } = props;
  if (hidden)
    return (
      <>
        Saved. The log hides which device this was, so it cannot tell whether the rule changes anything there.
        “Check a domain” can, with the address of the device.
      </>
    );
  if (check && check.blocked === allow)
    return (
      <>
        Saved, but {domain} is still {check.blocked ? 'blocked' : 'allowed'} for this client:{' '}
        {check.reason ? (
          <>
            <Why reason={check.reason} /> decides.
          </>
        ) : (
          `filtering is off or paused, or policy ${check.policy} blocks nothing.`
        )}
      </>
    );
  const ttl = store.value<number>('dns.block.ttl');
  if (!allow) return <>Saved. Devices may remember the old answer until it expires.</>;
  return <>Saved. Devices may remember the old answer{ttl > 0 ? ` for up to ${duration(ttl)}` : ''}.</>;
}

/** Explains what would happen to a domain, without sending a query. */
function Check() {
  const [domain, setDomain] = useState('');
  const [client, setClient] = useState('');
  const [result, setResult] = useState<CheckResult | null>(null);
  const [error, setError] = useState('');
  const submit = async (event: Event) => {
    event.preventDefault();
    try {
      setResult(await post<CheckResult>('/check', { domain, client: client || null }));
      setError('');
    } catch (failure) {
      setResult(null);
      setError(messageOf(failure));
    }
  };
  return (
    <Card title="Check a domain">
      <form class="filters" onSubmit={submit}>
        <input
          placeholder="example.com"
          aria-label="Domain to check"
          required
          value={domain}
          onInput={(e) => setDomain(e.currentTarget.value)}
        />
        <input
          placeholder="As client (optional IP address)"
          aria-label="Client address"
          value={client}
          onInput={(e) => setClient(e.currentTarget.value)}
        />
        <button type="submit">Check</button>
      </form>
      {error && (
        <p class="issue" role="alert">
          {error}
        </p>
      )}
      {result && (
        <p role="status">
          <Badge kind={result.blocked ? 'bad' : 'good'}>{result.blocked ? 'Blocked' : 'Allowed'}</Badge>{' '}
          {result.reason ? (
            <>
              by <Why reason={result.reason} />
            </>
          ) : (
            'because no rule matches'
          )}
          {result.safe_name && (
            <>
              , with the address of <code>{result.safe_name}</code> for safe search
            </>
          )}{' '}
          {/* A rule of the policy names it already. */}
          {!result.reason?.lists.includes(`policy:${result.policy}`) && (
            <span class="muted">(policy {result.policy})</span>
          )}
        </p>
      )}
    </Card>
  );
}
