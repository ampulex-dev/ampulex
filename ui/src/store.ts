// The configuration being edited. Every page changes one shared draft, and the
// save bar sends all changes together.
import { useEffect, useRef, useState } from 'preact/hooks';
import type { Applied, Config, ConfigDocument, ConfigIssue } from './api.gen.ts';
import { ApiFailure, call, get, post, whileVisible } from './api.ts';

/** `dns.pool[0].name` and `dns.pool.0.name` are the same setting. */
export const normalizePath = (path: string) => path.replace(/\[(\d+)\]/g, '.$1');

export function getPath(value: unknown, path: string): unknown {
  let current = value;
  for (const key of path.split('.')) {
    if (current === null || typeof current !== 'object') return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

/** A copy of `value` with one setting replaced. Unchanged parts are shared. */
export function setPath<T>(value: T, path: string, next: unknown): T {
  const [key = '', ...rest] = path.split('.');
  const copy = (Array.isArray(value) ? [...value] : { ...value }) as Record<string, unknown>;
  copy[key] = rest.length > 0 ? setPath(copy[key], rest.join('.'), next) : next;
  return copy as T;
}

export const same = (a: unknown, b: unknown) => JSON.stringify(a) === JSON.stringify(b);

/** How the save bar words what a save could not do. */
const saidAfterSave = (warnings: string[]) => warnings.map((warning) => `Saved, but: ${warning}`);

/** The new address of the panel, when its port or encryption changed. */
export function panelAddress(before?: Config['panel'], after?: Config['panel']): string | null {
  if (!before || !after?.enabled || (before.port === after.port && before.tls === after.tls)) return null;
  return `${after.tls === 'off' ? 'http' : 'https'}://${location.hostname}:${after.port}/`;
}

class Store {
  saved: Config | null = null;
  draft: Config | null = null;
  defaults: Config | null = null;
  issues: ConfigIssue[] = [];
  error = '';
  /** The daemon refused the draft because the configuration moved on. */
  conflict = false;
  warnings: string[] = [];
  saving = false;
  /** Counts the times the draft was replaced, for inputs that keep their own text. */
  resets = 0;
  /** Where the panel is after a change of its port or encryption. */
  moved: string | null = null;
  private revision = '';
  private listeners = new Set<() => void>();

  subscribe(listener: () => void) {
    this.listeners.add(listener);
    return () => {
      this.listeners.delete(listener);
    };
  }

  private changed() {
    for (const listener of this.listeners) listener();
  }

  get dirty() {
    return this.draft !== this.saved && !same(this.draft, this.saved);
  }

  /** With `sent`, edits made since it was sent stay in the draft. */
  async load(sent?: Config | null) {
    const document = await get<ConfigDocument>('/config');
    this.moved = panelAddress(this.saved?.panel, document.config.panel) ?? this.moved;
    this.saved = document.config;
    if (sent === undefined || this.draft === sent) {
      this.draft = document.config;
      this.resets++;
    }
    this.defaults = document.defaults ?? null;
    this.revision = document.revision;
    this.issues = [];
    this.error = '';
    this.conflict = false;
    this.changed();
  }

  /** Reads the file again, which may have been edited by hand, and drops the draft. */
  async reload() {
    try {
      this.warnings = saidAfterSave((await post<Applied>('/config/reload')).warnings);
      await this.load();
    } catch (error) {
      if (!(error instanceof ApiFailure)) throw error;
      this.error = error.message;
      this.changed();
    }
  }

  value<T>(path: string): T {
    return getPath(this.draft, path) as T;
  }

  set(path: string, next: unknown) {
    this.draft = setPath(this.draft, path, next);
    // An error stays until its setting, or something around it, changes.
    const kept = this.issues.filter((issue) => !normalizePath(issue.path).startsWith(path));
    // The same array while nothing left it, or each character would look like a change.
    if (kept.length !== this.issues.length) this.issues = kept;
    this.changed();
  }

  discard() {
    this.draft = this.saved;
    this.resets++;
    this.issues = [];
    this.error = '';
    this.conflict = false;
    this.changed();
  }

  /** The message for a setting, or for something inside it. */
  issue(path: string): string | undefined {
    return this.issues.find(({ path: p }) => normalizePath(p) === path)?.message;
  }

  /** The message for a line or an entry inside a setting. */
  issueBelow(path: string): string | undefined {
    return this.issues.find(({ path: p }) => normalizePath(p).startsWith(`${path}.`))?.message;
  }

  /** Closes the notes about the last save. */
  dismiss() {
    this.warnings = [];
    this.moved = null;
    this.changed();
  }

  async save(): Promise<boolean> {
    this.saving = true;
    this.changed();
    try {
      const sent = this.draft;
      const applied = await call<Applied>('PUT', '/config', { revision: this.revision, config: sent });
      this.warnings = saidAfterSave(applied.warnings);
      const moved = panelAddress(this.saved?.panel, sent?.panel);
      try {
        await this.load(sent);
      } catch (error) {
        // The panel left this address, so the link is all that helps.
        if (!moved) throw error;
        this.saved = sent;
        this.moved = moved;
      }
      return true;
    } catch (error) {
      if (!(error instanceof ApiFailure)) throw error;
      this.issues = error.body.issues ?? [];
      this.error = error.message;
      this.conflict = error.status === 409;
      return false;
    } finally {
      this.saving = false;
      this.changed();
    }
  }

  /** Changes one setting and saves at once, keeping other unsaved edits. */
  async apply(change: (config: Config) => Config): Promise<boolean> {
    if (!this.saved || !this.draft) return false;
    const pending = this.dirty ? this.draft : null;
    this.draft = change(this.saved);
    const saved = await this.save();
    if (pending) this.draft = change(pending);
    else if (!saved) this.draft = this.saved;
    this.changed();
    return saved;
  }
}

export const store = new Store();

/**
 * A part of the store. The component renders again only when `select` returns
 * something else, compared with `===`.
 */
export function useStore<T>(select: (store: Store) => T): T {
  const [, render] = useState(0);
  const selected = select(store);
  const latest = useRef({ select, selected });
  latest.current = { select, selected };
  useEffect(() => {
    const check = () => {
      if (latest.current.select(store) !== latest.current.selected) render((n) => n + 1);
    };
    const unsubscribe = store.subscribe(check);
    // It may have changed between the first render and now.
    check();
    return unsubscribe;
  }, []);
  return selected;
}

/**
 * Loads a value now, every `seconds`, when `changes` does and when the page
 * becomes visible again. An answer like the last one renders nothing.
 */
export function usePolling<T>(
  path: string,
  seconds: number,
  changes?: unknown,
): { data: T | null; reload: () => void } {
  const [data, setData] = useState<T | null>(null);
  const [turn, setTurn] = useState(0);
  const shown = useRef('');
  useEffect(
    () =>
      whileVisible(() => {
        let stopped = false;
        const load = () => {
          get<T>(path)
            .then((value) => {
              const text = path + JSON.stringify(value);
              if (stopped || text === shown.current) return;
              shown.current = text;
              setData(value);
            })
            .catch(() => {});
        };
        load();
        const timer = setInterval(load, seconds * 1000);
        return () => {
          stopped = true;
          clearInterval(timer);
        };
      }),
    [path, seconds, turn, changes],
  );
  return { data, reload: () => setTurn((n) => n + 1) };
}
