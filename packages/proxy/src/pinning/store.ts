import { mkdirSync } from 'node:fs';
import { dirname } from 'node:path';
import Database from 'better-sqlite3';

export interface Pin {
  readonly server: string;
  readonly tool: string;
  readonly sha256: string;
  readonly firstSeen: number;
  readonly approvedBy: string | null;
}

export interface PinStore {
  get(server: string, tool: string): Pin | undefined;
  /** Insert a pin, or replace it. */
  put(pin: Pin): void;
  list(server?: string): Pin[];
  /** Forget the pins of a server (or one tool). Returns how many were removed. */
  remove(server: string, tool?: string): number;
}

/** Shared with the audit schema: by default the pins live in the audit database. */
export const PINS_SCHEMA = `
CREATE TABLE IF NOT EXISTS pins (
  server      TEXT    NOT NULL,
  tool        TEXT    NOT NULL,
  sha256      TEXT    NOT NULL,
  first_seen  INTEGER NOT NULL,
  approved_by TEXT,
  PRIMARY KEY (server, tool)
);
`;

interface PinRow {
  server: string;
  tool: string;
  sha256: string;
  first_seen: number;
  approved_by: string | null;
}

const fromRow = (r: PinRow): Pin => ({
  server: r.server,
  tool: r.tool,
  sha256: r.sha256,
  firstSeen: r.first_seen,
  approvedBy: r.approved_by,
});

export class SqlitePinStore implements PinStore {
  private readonly db: Database.Database;

  constructor(path: string) {
    mkdirSync(dirname(path), { recursive: true });
    this.db = new Database(path);
    this.db.pragma('journal_mode = WAL');
    this.db.pragma('busy_timeout = 2000');
    this.db.exec(PINS_SCHEMA);
  }

  get(server: string, tool: string): Pin | undefined {
    const row = this.db
      .prepare('SELECT * FROM pins WHERE server = ? AND tool = ?')
      .get(server, tool) as PinRow | undefined;
    return row === undefined ? undefined : fromRow(row);
  }

  put(pin: Pin): void {
    this.db
      .prepare(
        `INSERT INTO pins (server, tool, sha256, first_seen, approved_by) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (server, tool) DO UPDATE SET sha256 = excluded.sha256,
           first_seen = excluded.first_seen, approved_by = excluded.approved_by`,
      )
      .run(pin.server, pin.tool, pin.sha256, pin.firstSeen, pin.approvedBy);
  }

  list(server?: string): Pin[] {
    const rows = (
      server === undefined
        ? this.db.prepare('SELECT * FROM pins ORDER BY server, tool').all()
        : this.db.prepare('SELECT * FROM pins WHERE server = ? ORDER BY tool').all(server)
    ) as PinRow[];
    return rows.map(fromRow);
  }

  remove(server: string, tool?: string): number {
    const info =
      tool === undefined
        ? this.db.prepare('DELETE FROM pins WHERE server = ?').run(server)
        : this.db.prepare('DELETE FROM pins WHERE server = ? AND tool = ?').run(server, tool);
    return info.changes;
  }

  close(): void {
    this.db.close();
  }
}

export class MemoryPinStore implements PinStore {
  private readonly pins = new Map<string, Pin>();
  private static key = (server: string, tool: string): string => JSON.stringify([server, tool]);

  get(server: string, tool: string): Pin | undefined {
    return this.pins.get(MemoryPinStore.key(server, tool));
  }
  put(pin: Pin): void {
    this.pins.set(MemoryPinStore.key(pin.server, pin.tool), pin);
  }
  list(server?: string): Pin[] {
    return [...this.pins.values()].filter((p) => server === undefined || p.server === server);
  }
  remove(server: string, tool?: string): number {
    let n = 0;
    for (const p of this.list(server)) {
      if (tool === undefined || p.tool === tool)
        n += Number(this.pins.delete(MemoryPinStore.key(p.server, p.tool)));
    }
    return n;
  }
}
