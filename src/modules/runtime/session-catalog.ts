import { and, eq } from 'drizzle-orm';
import type { SqliteDb } from '../../db/index.js';
import { spaceSessionCatalog as catalog } from '../../db/schema.js';

type Entry = Omit<typeof catalog.$inferSelect, 'spaceId'>;
export interface CatalogRead extends Disposable {
  readonly spaceId: string;
  readonly changed: Set<string>;
}

function key(spaceId: string, sessionId: string) {
  return and(eq(catalog.spaceId, spaceId), eq(catalog.sessionId, sessionId));
}

// The durable index contains sidebar metadata only. A list is authoritative
// for entries that have not changed since its upstream request was sent.
// Track only in-flight reads. Unsuccessful requests leave no persistent state.
export class SessionCatalog {
  private readonly reads = new Map<string, CatalogRead>();

  constructor(private readonly db: SqliteDb) {}

  beginList(spaceId: string): CatalogRead {
    const read: CatalogRead = {
      spaceId, changed: new Set(),
      [Symbol.dispose]: () => {
        if (this.reads.get(spaceId) === read) this.reads.delete(spaceId);
      },
    };
    this.reads.set(spaceId, read);
    return read;
  }

  list(spaceId: string) {
    return this.db.select().from(catalog).where(eq(catalog.spaceId, spaceId)).all();
  }

  hasContent(spaceId: string, sessionId: string) {
    return this.db.select({ blank: catalog.blank }).from(catalog).where(key(spaceId, sessionId)).get()?.blank === false;
  }

  remember(spaceId: string, entries: readonly Entry[], read?: CatalogRead, complete = false) {
    const pending = this.reads.get(spaceId);
    if (read && pending !== read) return;
    if (!entries.length && !complete) return;
    this.db.transaction(tx => {
      const prior = read
        ? new Map(tx.select().from(catalog).where(eq(catalog.spaceId, spaceId)).all().map(row => [row.sessionId, row]))
        : null;
      for (const entry of entries) {
        const id = entry.sessionId;
        if (read?.changed.has(id)) continue;
        const current = prior?.get(id);
        prior?.delete(id);
        if (current && current.title === entry.title && current.blank === entry.blank &&
          current.updatedAtMs === entry.updatedAtMs && current.isScratch === entry.isScratch &&
          current.workspaceId === entry.workspaceId && current.cwd === entry.cwd) continue;
        tx.insert(catalog).values({ spaceId, ...entry })
          .onConflictDoUpdate({ target: [catalog.spaceId, catalog.sessionId], set: entry }).run();
      }
      if (read && prior && complete) {
        for (const id of prior.keys()) {
          if (!read.changed.has(id)) tx.delete(catalog).where(key(spaceId, id)).run();
        }
      }
    });
    if (pending && !read) for (const entry of entries) pending.changed.add(entry.sessionId);
  }

  prompted(spaceId: string, sessionId: string) {
    this.db.update(catalog).set({ blank: false, updatedAtMs: Date.now() }).where(key(spaceId, sessionId)).run();
    this.reads.get(spaceId)?.changed.add(sessionId);
  }

  removed(spaceId: string, ids: readonly unknown[]) {
    const sessionIds = ids.filter((id): id is string => typeof id === 'string' && !!id);
    if (!sessionIds.length) return;
    this.db.transaction(tx => {
      for (const id of sessionIds) tx.delete(catalog).where(key(spaceId, id)).run();
    });
    const pending = this.reads.get(spaceId);
    if (pending) for (const id of sessionIds) pending.changed.add(id);
  }
}
