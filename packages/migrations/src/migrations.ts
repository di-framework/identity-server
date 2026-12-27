import { dirname, resolve } from 'node:path';
import {
  discoverManifestMigrations,
  type MigrationDefinition,
  type MigrationExecutionResult,
  MigrationRunner,
  type SqlDatabase,
} from '@di-framework/repo';

/**
 * Flyway SQL reused from the auth server.
 * Discovery matches the repo CLI: `discoverManifestMigrations` over `./migrations`.
 */
export const migrationsDirectory = resolve(import.meta.dir, '../migrations');

export function loadMigrations(directory = migrationsDirectory): Promise<MigrationDefinition[]> {
  return discoverManifestMigrations({
    directory,
    cwd: dirname(directory),
    binding: 'default',
  });
}

export async function applyMigrations(
  db: SqlDatabase,
  directory = migrationsDirectory,
): Promise<MigrationExecutionResult> {
  const migrations = await loadMigrations(directory);
  const runner = new MigrationRunner({ db, migrations });
  return runner.execute();
}

/** Tables the migration runner keeps for itself; the service role may only read them. */
const RUNNER_TABLES = ['_migrations', '_migrations_lock'];

/**
 * Role separation for a Postgres deployment: `owner` (the migration role, which owns every table,
 * trigger and function) grants the service role on `service` exactly what the service needs:
 * USAGE on the schema, SELECT/INSERT/UPDATE/DELETE on the tables (read-only on the runner's own
 * tables), USAGE/SELECT on sequences and EXECUTE on functions. No TRUNCATE, REFERENCES or
 * TRIGGER, and no ownership, so the service role cannot disable, drop or replace the column
 * encryption triggers.
 *
 * Fails closed, before any grant, when:
 * - the two connections do not reach the same database (see `assertSameDatabase`);
 * - the service role is the owner, a superuser, or owns any table;
 * - the service role can CREATE in the schema, directly, through a role it is a member of, or
 *   through PUBLIC (the default for `public` on PostgreSQL 14 and earlier). This function does
 *   not revoke it: a grant to PUBLIC belongs to the whole database, and only the schema owner or
 *   the grantor can remove it.
 *
 * The checks and the grants run in one owner transaction, so a refusal leaves no grant behind.
 * Returns the service role name.
 */
export async function grantServiceRole(
  owner: SqlDatabase,
  service: SqlDatabase,
  schema = 'public',
): Promise<string> {
  return owner.transaction(async (tx) => {
    await assertSameDatabase(tx, service);
    const ownerRole = await tx.first<{ role: string }>('SELECT current_user AS role');
    const role = await service.first<{
      role: string;
      quoted: string;
      superuser: boolean;
      owned: number;
      creates: boolean;
    }>(
      `SELECT current_user AS role, quote_ident(current_user) AS quoted,
              (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS superuser,
              (SELECT count(*)::int FROM pg_tables
                WHERE schemaname = ? AND tableowner = current_user) AS owned,
              has_schema_privilege(
                current_user, (SELECT oid FROM pg_namespace WHERE nspname = ?), 'CREATE'
              ) AS creates`,
      [schema, schema],
    );
    if (!ownerRole || !role) throw new Error('cannot read the database roles');
    if (role.role === ownerRole.role) {
      throw new Error('MIGRATION_DATABASE_URL and DATABASE_URL must use different roles');
    }
    if (role.superuser) {
      throw new Error(
        'the DATABASE_URL role must not be a superuser when MIGRATION_DATABASE_URL is set',
      );
    }
    if (role.owned > 0) {
      throw new Error(
        'the DATABASE_URL role owns identity tables; transfer them to the MIGRATION_DATABASE_URL role',
      );
    }
    const target = role.quoted;
    const quotedSchema = (await tx.first<{ q: string }>('SELECT quote_ident(?) AS q', [schema]))?.q;
    if (typeof role.creates !== 'boolean') {
      throw new Error(`schema ${quotedSchema} does not exist in the DATABASE_URL database`);
    }
    if (role.creates) {
      throw new Error(
        `the DATABASE_URL role has CREATE on schema ${quotedSchema}; as the schema owner or a ` +
          `superuser run REVOKE CREATE ON SCHEMA ${quotedSchema} FROM PUBLIC (PostgreSQL 14 and ` +
          `earlier grant it by default) and REVOKE CREATE ON SCHEMA ${quotedSchema} FROM ` +
          `${target}, and remove the role from any role that has it`,
      );
    }
    const runnerTables = RUNNER_TABLES.map((table) => `${quotedSchema}.${table}`).join(', ');
    await tx.exec(
      [
        `GRANT USAGE ON SCHEMA ${quotedSchema} TO ${target}`,
        `REVOKE ALL ON ALL TABLES IN SCHEMA ${quotedSchema} FROM ${target}`,
        `GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA ${quotedSchema} TO ${target}`,
        `REVOKE INSERT, UPDATE, DELETE ON ${runnerTables} FROM ${target}`,
        `GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA ${quotedSchema} TO ${target}`,
        `GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ${quotedSchema} TO ${target}`,
      ].join(';\n'),
    );
    return role.role;
  });
}

const DATABASE_IDENTITY =
  'SELECT current_database() AS name, (SELECT system_identifier::text FROM pg_control_system()) AS system';

/**
 * Refuses unless `owner` (inside its transaction) and `service` reach the same live database.
 * Otherwise the server would migrate and grant one database and serve from another, whose service
 * role was never checked.
 *
 * Three checks, each of which must pass:
 * 1. the same `current_database()`;
 * 2. the same cluster system identifier (`pg_control_system()`);
 * 3. a witness: the owner takes a transaction-scoped advisory lock on a random key, and the
 *    service must find that key taken. Advisory locks are per database and per running cluster,
 *    so this also tells apart a clone restored from a physical backup or snapshot, and a replica,
 *    which share the name and the system identifier.
 */
async function assertSameDatabase(owner: SqlDatabase, service: SqlDatabase): Promise<void> {
  const mine = await owner.first<{ name: string; system: string }>(DATABASE_IDENTITY);
  const theirs = await service.first<{ name: string; system: string }>(DATABASE_IDENTITY);
  if (!mine?.name || !mine.system || !theirs?.name || !theirs.system) {
    throw new Error('cannot identify the MIGRATION_DATABASE_URL and DATABASE_URL databases');
  }
  if (mine.name !== theirs.name || mine.system !== theirs.system) {
    throw new Error(
      'MIGRATION_DATABASE_URL and DATABASE_URL must point at the same database ' +
        `(database ${JSON.stringify(mine.name)} of cluster ${mine.system}, and database ` +
        `${JSON.stringify(theirs.name)} of cluster ${theirs.system})`,
    );
  }
  const key = new BigInt64Array(1);
  crypto.getRandomValues(key);
  const witness = String(key[0]);
  await owner.first('SELECT pg_advisory_xact_lock(?::bigint)', [witness]);
  const seen = await service.first<{ free: boolean }>(
    'SELECT pg_try_advisory_xact_lock(?::bigint) AS free',
    [witness],
  );
  if (seen?.free !== false) {
    throw new Error(
      'MIGRATION_DATABASE_URL and DATABASE_URL must point at the same database: they name the ' +
        'same database and cluster identifier but are different running databases (a restored ' +
        'copy or a replica?)',
    );
  }
}
