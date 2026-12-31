import type { ApiError, Info, QueryEntry, Session, Status } from './api.gen.ts';

let csrf = '';
let onUnauthorized = () => {};

export class ApiFailure extends Error {
  constructor(
    readonly status: number,
    readonly body: ApiError,
  ) {
    super(body.error);
  }
}

/** What the page says about something that was thrown. */
export const messageOf = (failure: unknown) => (failure instanceof Error ? failure.message : String(failure));

const RETRY_MS = 3000;

/**
 * Tells whether the daemon stopped answering. A short interruption says
 * nothing, so after a failed request it asks again a moment later.
 */
export class Reachability {
  private timer: unknown;
  private down = false;
  private watchers = new Set<(down: boolean) => void>();

  constructor(
    private probe: () => Promise<unknown>,
    private later: (run: () => void, ms: number) => unknown = (run, ms) => setTimeout(run, ms),
    private cancel: (timer: unknown) => void = (timer) => clearTimeout(timer as number),
  ) {}

  watch(watcher: (down: boolean) => void): () => void {
    this.watchers.add(watcher);
    watcher(this.down);
    return () => {
      this.watchers.delete(watcher);
    };
  }

  /** A request got no answer. */
  failed() {
    this.timer ??= this.later(() => this.ask(), RETRY_MS);
  }

  /** The daemon answered. */
  reached() {
    this.cancel(this.timer);
    this.timer = undefined;
    this.report(false);
  }

  private async ask() {
    const timer = this.timer;
    try {
      await this.probe();
      this.reached();
    } catch {
      // Another request may have got an answer meanwhile.
      if (timer !== this.timer) return;
      this.timer = undefined;
      this.report(true);
      this.failed();
    }
  }

  private report(down: boolean) {
    if (down === this.down) return;
    this.down = down;
    for (const watcher of this.watchers) watcher(down);
  }
}

export const reachability = new Reachability(() => fetch('/api/v1/info'));

export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler;
}

export async function call<T>(
  method: string,
  path: string,
  body?: unknown,
  signal?: AbortSignal,
): Promise<T> {
  try {
    return await send<T>(method, path, body, signal);
  } catch (error) {
    if (!(error instanceof ApiFailure && isStaleToken(error))) throw error;
    // A login in another tab started a new session, with a token of its own.
    // The daemon refused before it did anything, so asking again is safe.
    csrf = (await get<Session>('/session')).csrf;
    return send<T>(method, path, body, signal);
  }
}

/** The daemon names the header that was missing or wrong. */
const isStaleToken = (error: ApiFailure) =>
  error.status === 403 && error.body.error.includes('X-Ampulex-CSRF');

async function send<T>(method: string, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = {};
  if (body !== undefined) headers['content-type'] = 'application/json';
  if (method !== 'GET') headers['x-ampulex-csrf'] = csrf;
  let response: Response;
  try {
    response = await fetch(`/api/v1${path}`, {
      method,
      headers,
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
      ...(signal ? { signal } : {}),
    });
  } catch (error) {
    // Given up on purpose, which says nothing about the daemon.
    if (signal?.aborted) throw error;
    reachability.failed();
    throw new ApiFailure(0, { error: 'The server cannot be reached.' });
  }
  reachability.reached();
  const content = await response.json().catch(() => ({ error: `HTTP status ${response.status}` }));
  signal?.throwIfAborted();
  if (!response.ok) {
    if (response.status === 401 && path !== '/login' && path !== '/setup') {
      // A wrong current password is a 401 too. Asking for the session tells
      // the two apart: without one, that answer ends the session.
      if (path === '/password') await get('/session').catch(() => {});
      else onUnauthorized();
    }
    throw new ApiFailure(response.status, content as ApiError);
  }
  return content as T;
}

export const get = <T>(path: string, signal?: AbortSignal) => call<T>('GET', path, undefined, signal);
export const post = <T = unknown>(path: string, body: unknown = {}) => call<T>('POST', path, body);

/**
 * Loads the public facts and, with a valid cookie, the CSRF token. `load`
 * fetches what the logged-in panel needs, at the same time as the token.
 */
export async function connect(load: () => Promise<unknown>): Promise<Info> {
  const info = await get<Info>('/info');
  if (info.authenticated) {
    const [session] = await Promise.all([get<Session>('/session'), load()]);
    csrf = session.csrf;
  }
  return info;
}

/** Returns what the daemon could not do as asked. */
export async function startSession(path: '/login' | '/setup' | '/password', body: unknown) {
  const session = await post<Session>(path, body);
  csrf = session.csrf;
  return session.warning;
}

type Events = { query: QueryEntry; status: Status };

/**
 * Runs `start` while the page is visible. It returns the function that stops
 * its work. Returns the function that ends both.
 */
export function whileVisible(start: () => () => void): () => void {
  let stop: (() => void) | null = null;
  const follow = () => {
    if (!document.hidden) stop ??= start();
    else {
      stop?.();
      stop = null;
    }
  };
  follow();
  document.addEventListener('visibilitychange', follow);
  return () => {
    document.removeEventListener('visibilitychange', follow);
    stop?.();
  };
}

/**
 * Subscribes to one kind of live event. `opened` runs on every connection,
 * also after a lost one. Returns the function that ends it.
 */
export function listen<K extends keyof Events>(
  name: K,
  handler: (event: Events[K]) => void,
  opened?: () => void,
): () => void {
  let source: EventSource;
  let retry: ReturnType<typeof setTimeout> | undefined;
  let stopped = false;
  const open = () => {
    source = new EventSource(`/api/v1/events?only=${name}`);
    source.addEventListener(name, (event) => handler(JSON.parse((event as MessageEvent<string>).data)));
    source.onopen = () => {
      reachability.reached();
      opened?.();
    };
    source.onerror = () => {
      // The browser tries again by itself, unless the answer refused it.
      if (source.readyState !== EventSource.CLOSED) {
        reachability.failed();
        return;
      }
      // Ask why: a 401 opens the login.
      get('/session')
        .catch(() => {})
        .then(() => {
          if (!stopped) retry = setTimeout(open, RETRY_MS);
        });
    };
  };
  open();
  return () => {
    stopped = true;
    clearTimeout(retry);
    source.close();
  };
}
