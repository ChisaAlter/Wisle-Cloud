import { pathToFileURL } from 'node:url';
import {
  createPostgresDatabase,
  PG_CORE_MIGRATIONS,
  runPgMigrations,
  type PgMigrationResult,
  type PgPoolLike,
} from '../src/db/index.js';

export interface DbMigrateCliOptions {
  databaseUrl?: string;
  dryRun: boolean;
}

export function parseDbMigrateArgs(
  argv: string[],
  env: Record<string, string | undefined> = process.env,
): DbMigrateCliOptions {
  let databaseUrl = env.DATABASE_URL;
  let dryRun = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    if (arg === '--dry-run') {
      dryRun = true;
    } else if (arg === '--database-url') {
      const next = argv[i + 1];
      if (!next) {
        throw new Error('--database-url requires a value');
      }
      databaseUrl = next;
      i += 1;
    } else if (arg.startsWith('--database-url=')) {
      databaseUrl = arg.slice('--database-url='.length);
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }

  return { databaseUrl, dryRun };
}

export async function executePgMigrateCli(
  argv: string[],
  options: {
    env?: Record<string, string | undefined>;
    pool?: PgPoolLike;
  } = {},
): Promise<
  | {
      dryRun: true;
      migrations: Array<{ id: string; name: string; statementCount: number }>;
    }
  | ({ dryRun: false } & PgMigrationResult)
> {
  const parsed = parseDbMigrateArgs(argv, options.env);
  if (parsed.dryRun) {
    return {
      dryRun: true,
      migrations: PG_CORE_MIGRATIONS.map((m) => ({
        id: m.id,
        name: m.name,
        statementCount: m.statements.length,
      })),
    };
  }

  if (!parsed.databaseUrl && !options.pool) {
    throw new Error('DATABASE_URL environment variable or --database-url is required');
  }

  const handle = createPostgresDatabase(parsed.databaseUrl ?? '', { pool: options.pool });
  try {
    const result = await runPgMigrations(handle.pool);
    return { dryRun: false, ...result };
  } finally {
    await handle.close();
  }
}

const isEntrypoint =
  typeof process.argv[1] === 'string' &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntrypoint) {
  executePgMigrateCli(process.argv.slice(2))
    .then((summary) => {
      console.log(JSON.stringify(summary, null, 2));
    })
    .catch((err) => {
      console.error(err instanceof Error ? err.message : String(err));
      process.exitCode = 1;
    });
}
