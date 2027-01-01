// What blocked or allowed something, in words.
import type { Config, ListConfig, Reason } from './api.gen.ts';
import { store } from './store.ts';

const SETTINGS: Record<string, string> = {
  custom: 'your rules',
  'dns.rebind_protection': 'the protection against DNS rebinding',
  'proxy.url_rules': 'the URL rules of your lists',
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

/** The rule that decided and where it is from. */
export function Why({ reason: { rule, lists } }: { reason: Reason }) {
  // These two say what happened, and no rule did it.
  if (lists.includes('proxy.refused_certificate') || lists.includes('proxy.client_certificate'))
    return <>{rule}</>;
  return (
    <>
      <code>{rule}</code> from {lists.map((id) => sourceName(id, currentLists())).join(', ')}
    </>
  );
}
