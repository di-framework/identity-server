import { afterAll, beforeAll, expect, test } from 'bun:test';
import { randomBytes } from 'node:crypto';
import { useContainer } from '@di-framework/core/container';
import { applyMigrations, grantServiceRole } from '@di-framework/identity-migrations';
import type { SqlDatabase } from '@di-framework/repo';
import type { AuditRepository } from '../src/audit/domain/audit-entry.ts';
import { IdentityModule } from '../src/composition.ts';
import { AUDIT } from '../src/shared/domain/tokens.ts';
import { ColumnEncryption } from '../src/shared/infrastructure/column-encryption.ts';
import type { IdentitySettings } from '../src/shared/infrastructure/identity-settings.ts';
import { localPostgresUrl, openPostgresDatabase } from '../src/shared/infrastructure/postgres.ts';
import { databaseUrl, useTestDatabase } from './support/database.ts';

/**
 * Role separation on Postgres: migrations as the owner, the service as a role with DML and
 * EXECUTE only, which cannot undo the column encryption latch or its triggers.
 */
const NAME = 'identity_roles_test';
const OTHER = 'identity_roles_other_test';
const suffix = randomBytes(4).toString('hex');
const SERVICE = `identity_svc_${suffix}`;
const SUPER = `identity_su_${suffix}`;
const PASSWORD = randomBytes(12).toString('hex');
let admin: SqlDatabase;
let owner: SqlDatabase;
let service: SqlDatabase;
let original: IdentitySettings;

const urlAs = (role: string, name = NAME) =>
  databaseUrl(name).replace(/\/\/[^@]+@/, `//${role}:${PASSWORD}@`);

/** What the service role may do so far, read as the owner: nothing until a grant succeeds. */
async function granted(): Promise<Record<string, unknown> | null> {
  return owner.first<Record<string, unknown>>(
    `SELECT has_table_privilege(?, 'users', 'SELECT') AS reads,
            has_table_privilege(?, 'users', 'INSERT') AS writes,
            has_function_privilege(?, 'identity_reject_plaintext()', 'EXECUTE') AS executes`,
    [SERVICE, SERVICE, SERVICE],
  );
}
const NOTHING = { reads: false, writes: false, executes: false };

async function failure(statement: string): Promise<string> {
  return service.run(statement).then(
    () => 'succeeded',
    (error: unknown) => String((error as Error).message),
  );
}

beforeAll(async () => {
  original = IdentityModule.settings();
  admin = await openPostgresDatabase(localPostgresUrl, { max: 1 });
  await admin.exec(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  await admin.exec(`CREATE DATABASE ${NAME}`);
  await admin.exec(`DROP DATABASE IF EXISTS ${OTHER} WITH (FORCE)`);
  await admin.exec(`CREATE DATABASE ${OTHER}`);
  await admin.exec(`CREATE ROLE ${SERVICE} LOGIN PASSWORD '${PASSWORD}'`);
  await admin.exec(`CREATE ROLE ${SUPER} LOGIN SUPERUSER PASSWORD '${PASSWORD}'`);
  owner = await openPostgresDatabase(databaseUrl(NAME), { max: 1 });
  await applyMigrations(owner);
  // New functions are executable by PUBLIC by default. Drop that here so `granted()` shows what
  // grantServiceRole itself granted.
  await owner.exec('REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA public FROM PUBLIC');
  service = await openPostgresDatabase(urlAs(SERVICE), { max: 1 });
});

afterAll(async () => {
  IdentityModule.configure(original);
  await useTestDatabase();
  await service?.close?.();
  await owner?.close?.();
  await admin.exec(`DROP DATABASE IF EXISTS ${NAME} WITH (FORCE)`);
  await admin.exec(`DROP DATABASE IF EXISTS ${OTHER} WITH (FORCE)`);
  await admin.exec(`DROP ROLE IF EXISTS ${SERVICE}`);
  await admin.exec(`DROP ROLE IF EXISTS ${SUPER}`);
  await admin.close?.();
});

test('grants refuse a service role that is the owner, a superuser, or owns a table', async () => {
  // A second connection as the owner role, as DATABASE_URL would be when it repeats the owner URL.
  const sameRole = await openPostgresDatabase(databaseUrl(NAME), { max: 1 });
  try {
    await expect(grantServiceRole(owner, sameRole)).rejects.toThrow('must use different roles');
  } finally {
    await sameRole.close?.();
  }
  const superuser = await openPostgresDatabase(urlAs(SUPER), { max: 1 });
  try {
    await expect(grantServiceRole(owner, superuser)).rejects.toThrow('must not be a superuser');
  } finally {
    await superuser.close?.();
  }
  await owner.exec(`GRANT CREATE ON SCHEMA public TO ${SERVICE}`);
  await service.exec('CREATE TABLE stray (id int)');
  await expect(grantServiceRole(owner, service)).rejects.toThrow('owns identity tables');
  await service.exec('DROP TABLE stray');
  // The table is gone, but the role could create the next one: still refused, and nothing granted.
  await expect(grantServiceRole(owner, service)).rejects.toThrow(
    `the DATABASE_URL role has CREATE on schema public; as the schema owner or a superuser run ` +
      `REVOKE CREATE ON SCHEMA public FROM PUBLIC (PostgreSQL 14 and earlier grant it by ` +
      `default) and REVOKE CREATE ON SCHEMA public FROM ${SERVICE}`,
  );
  expect(await granted()).toEqual(NOTHING);
  await owner.exec(`REVOKE CREATE ON SCHEMA public FROM ${SERVICE}`);
});

test('grants refuse a service role that can CREATE in the schema through PUBLIC', async () => {
  // PostgreSQL 14 and earlier grant CREATE on `public` to PUBLIC; PostgreSQL 16 needs it spelled
  // out to reproduce that default.
  await owner.exec('GRANT CREATE ON SCHEMA public TO PUBLIC');
  try {
    expect(
      await service.first<Record<string, unknown>>(
        `SELECT has_schema_privilege(current_user, 'public', 'CREATE') AS creates`,
      ),
    ).toEqual({ creates: true });
    await expect(grantServiceRole(owner, service)).rejects.toThrow(
      'the DATABASE_URL role has CREATE on schema public',
    );
    expect(await granted()).toEqual(NOTHING);
    // It refuses rather than revoking: the PUBLIC grant is still there for the operator to remove.
    expect(
      await owner.first<Record<string, unknown>>(
        `SELECT has_schema_privilege('public', 'public', 'CREATE') AS creates`,
      ),
    ).toEqual({ creates: true });
  } finally {
    await owner.exec('REVOKE CREATE ON SCHEMA public FROM PUBLIC');
  }
  // A schema that is not there cannot be checked, so it is refused as well.
  await expect(grantServiceRole(owner, service, 'no_such_schema')).rejects.toThrow(
    'schema no_such_schema does not exist in the DATABASE_URL database',
  );
  expect(await granted()).toEqual(NOTHING);
});

test('grants refuse a service connection that reaches another database', async () => {
  // DATABASE_URL names another database of the same cluster: the service role there was never
  // checked, and the grants would land on a database the service does not serve from.
  const elsewhere = await openPostgresDatabase(urlAs(SERVICE, OTHER), { max: 1 });
  /** `elsewhere`, or `service`, answering the identity query with the given row. */
  const claiming = (
    database: SqlDatabase,
    identity: (real: { name: string; system: string }) => unknown,
  ): SqlDatabase => ({
    ...database,
    first: (async (sql: string, params?: unknown[]) => {
      const row = await database.first<{ name: string; system: string }>(sql, params);
      return sql.includes('pg_control_system') && row ? identity(row) : row;
    }) as SqlDatabase['first'],
  });
  try {
    await expect(grantServiceRole(owner, elsewhere)).rejects.toThrow(
      `MIGRATION_DATABASE_URL and DATABASE_URL must point at the same database (database ` +
        `"${NAME}" of cluster `,
    );
    // The same database name on another cluster (another system identifier).
    await expect(
      grantServiceRole(
        owner,
        claiming(service, (real) => ({ ...real, system: '1' })),
      ),
    ).rejects.toThrow(`and database "${NAME}" of cluster 1)`);
    // A database that reports the same name and system identifier, as a copy restored from a
    // physical backup does, but is not the one the owner connection is on: the owner's advisory
    // lock is not visible there.
    await expect(
      grantServiceRole(
        owner,
        claiming(elsewhere, (real) => ({ ...real, name: NAME })),
      ),
    ).rejects.toThrow('are different running databases');
    // No identity at all is a refusal, not a pass.
    for (const identity of [null, { name: NAME, system: null }]) {
      await expect(
        grantServiceRole(
          owner,
          claiming(service, () => identity),
        ),
      ).rejects.toThrow('cannot identify the MIGRATION_DATABASE_URL and DATABASE_URL databases');
    }
  } finally {
    await elsewhere.close?.();
  }
  expect(await granted()).toEqual(NOTHING);
  // The owner's transaction and its advisory lock ended with each refusal. `owner` has a single
  // connection, so its backend pid scopes this to the locks it took, not the whole cluster's.
  expect(
    await owner.first<Record<string, unknown>>(
      `SELECT count(*)::int AS held FROM pg_locks
       WHERE locktype = 'advisory' AND pid = pg_backend_pid()`,
    ),
  ).toEqual({ held: 0 });
});

test('the service role works with DML only and cannot undo the latch', async () => {
  expect(await grantServiceRole(owner, service)).toBe(SERVICE);
  // Idempotent: a second start grants the same set again.
  expect(await grantServiceRole(owner, service)).toBe(SERVICE);

  // The service opts in as the non-owner role (pgcrypto already exists) and writes ciphertext.
  IdentityModule.connect(service);
  IdentityModule.configure({
    ...original,
    encryption: {
      columns: true,
      columnKey: randomBytes(32).toString('base64'),
      bidxKey: randomBytes(32).toString('base64'),
    },
  });
  expect((await useContainer().resolve(ColumnEncryption).cipher()).enabled).toBe(true);
  await useContainer()
    .resolve<AuditRepository>(AUDIT)
    .append({ action: 'roles.test', actor: null, target: null, correlationId: null });
  expect(
    await owner.first<Record<string, unknown>>(
      `SELECT after_metadata, after_metadata_enc IS NOT NULL AS enc
       FROM auth_audit_records WHERE action = 'roles.test'`,
    ),
  ).toEqual({ after_metadata: null, enc: true });

  for (const [statement, expected] of [
    [
      'ALTER TABLE identity_column_encryption DISABLE TRIGGER identity_column_encryption_guard_row',
      'must be owner',
    ],
    ['ALTER TABLE users DISABLE TRIGGER users_reject_plaintext', 'must be owner'],
    ['DROP TRIGGER users_reject_plaintext ON users', 'must be owner'],
    [
      `CREATE OR REPLACE FUNCTION identity_reject_plaintext() RETURNS trigger
       LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'`,
      'permission denied for schema public',
    ],
    ['TRUNCATE identity_column_encryption', 'permission denied'],
    ['UPDATE identity_column_encryption SET enabled = false', 'cannot be turned off'],
    ['DELETE FROM identity_column_encryption', 'cannot be removed'],
    [`INSERT INTO _migrations (version) VALUES ('999')`, 'permission denied'],
    ['CREATE TABLE stray (id int)', 'permission denied'],
  ] as const) {
    expect([statement, await failure(statement)]).toEqual([
      statement,
      expect.stringContaining(expected),
    ]);
  }
  expect((await service.query('SELECT version FROM _migrations')).length).toBeGreaterThan(0);
});

test('a temp table cannot shadow the latch for the plaintext-reject trigger', async () => {
  // Runs after the opt-in above: the real latch is enabled. A session holding the service
  // credentials creates `pg_temp.identity_column_encryption` claiming encryption is off; pg_temp
  // comes first in the default search_path, so an unpinned trigger function would read it.
  await service.exec(
    `CREATE TEMP TABLE identity_column_encryption
       (enabled boolean, column_key_check text, bidx_key_check text);
     INSERT INTO identity_column_encryption VALUES (false, NULL, NULL)`,
  );
  try {
    expect(
      await service.first<Record<string, unknown>>(
        'SELECT enabled FROM identity_column_encryption',
      ),
    ).toEqual({ enabled: false });
    const refused = await Promise.all(
      [
        `INSERT INTO auth_audit_records (id, action, before_metadata, after_metadata)
         VALUES (gen_random_uuid(), 'roles.shadow', '{}', '{"leak":1}')`,
        `INSERT INTO users (id, login, normalized_login, email, display_name)
         VALUES (gen_random_uuid(), 'shadow', 'shadow', 'shadow@example.com', 'Shadow')`,
        `INSERT INTO email_challenges (id, email, token_hash, purpose, expires_at)
         VALUES (gen_random_uuid(), 'shadow@example.com', repeat('a', 64), 'sign_in', now())`,
      ].map((statement) =>
        service.run(statement).then(
          () => 'succeeded',
          (error: unknown) => {
            const record = error as { errno?: unknown; code?: unknown };
            return String(record.errno ?? record.code);
          },
        ),
      ),
    );
    expect(refused).toEqual(['IDC01', 'IDC01', 'IDC01']);
  } finally {
    await service.exec('DROP TABLE pg_temp.identity_column_encryption');
  }
  expect(
    await owner.first<Record<string, unknown>>(
      `SELECT (SELECT count(*)::int FROM auth_audit_records WHERE action = 'roles.shadow') AS audit,
              (SELECT count(*)::int FROM users WHERE login = 'shadow') AS users`,
    ),
  ).toEqual({ audit: 0, users: 0 });
  // V20 pins both column encryption trigger functions, so no caller search_path reaches them.
  expect(
    await owner.query(
      `SELECT proname, proconfig FROM pg_proc
       WHERE proname IN ('identity_reject_plaintext', 'identity_column_encryption_guard')
       ORDER BY proname`,
    ),
  ).toEqual([
    {
      proname: 'identity_column_encryption_guard',
      proconfig: ['search_path=pg_catalog, pg_temp'],
    },
    { proname: 'identity_reject_plaintext', proconfig: ['search_path=pg_catalog, pg_temp'] },
  ]);
});
