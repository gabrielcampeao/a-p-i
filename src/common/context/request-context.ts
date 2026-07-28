import { AsyncLocalStorage } from 'node:async_hooks';

export interface RequestContext {
  requestId: string;
  organizationId?: string;
  userId?: string;
  apiKeyId?: string;
  ipAddress?: string;
  userAgent?: string;
  /** Route template, e.g. POST /v1/incidents. Used as a metrics label. */
  route?: string;
}

const storage = new AsyncLocalStorage<RequestContext>();

/**
 * Ambient per-request state. Audit writes, log lines and job payloads all need the
 * request id and actor, and threading those through every signature turns service
 * methods into parameter soup. AsyncLocalStorage keeps the plumbing out of the domain
 * without resorting to a mutable global.
 *
 * Nothing security-critical is read from here: authorization always uses the
 * authenticated principal attached to the request by the guards.
 */
export const RequestContextStore = {
  run<T>(context: RequestContext, fn: () => T): T {
    return storage.run(context, fn);
  },

  get(): RequestContext | undefined {
    return storage.getStore();
  },

  requestId(): string | undefined {
    return storage.getStore()?.requestId;
  },

  /** Merges fields into the active context, if there is one. */
  patch(patch: Partial<RequestContext>): void {
    const current = storage.getStore();
    if (current) Object.assign(current, patch);
  },
};
