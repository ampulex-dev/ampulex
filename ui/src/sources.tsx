// What blocked or allowed something, in words.
import type { Config, ListConfig, Reason } from './api.gen.ts';
import { store } from './store.ts';

const SETTINGS: Record<string, string> = {
  custom: 'your rules',
  'dns.rebind_protection': 'the protection against DNS rebinding',
  'proxy.url_rules': 'the URL rules of your lists',
  'pause:device': 'a pause for the device',
};

/** The name of a list by its id, or words for what is not a list. */
export function sourceName(id: string, lists: ListConfig[]): string {
  if (id.startsWith('policy:')) return `policy “${id.slice('policy:'.length)}”`;
  // A list that is gone is only known by its id.
  return SETTINGS[id] ?? (lists.find((list) => list.id === id)?.name || id);
}

const currentLists = () => store.value<Config['filter']['list'] | undefined>('filter.list') ?? [];

/** {@link sourceName} where it stands alone. The name of a list stays as its user wrote it. */
export function sourceTitle(id: string, lists = currentLists()): string {
  const name = sourceName(id, lists);
  const isList = !(id in SETTINGS || id.startsWith('policy:'));
  return isList ? name : name.charAt(0).toUpperCase() + name.slice(1);
}

/** Sources that say in place of a rule what happened. */
const EVENTS = ['proxy.refused_certificate', 'proxy.client_certificate', 'pause:device'];

/** The rule that decided and where it is from. */
export function Why({ reason: { rule, lists } }: { reason: Reason }) {
  if (lists.some((id) => EVENTS.includes(id))) return <>{rule}</>;
  if (lists.includes('policy.safe_search'))
    return (
      <>
        safe search, with the address of <code>{rule}</code>
      </>
    );
  return (
    <>
      <code>{rule}</code> from {lists.map((id) => sourceName(id, currentLists())).join(', ')}
    </>
  );
}
