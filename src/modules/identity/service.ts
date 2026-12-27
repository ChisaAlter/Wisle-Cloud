import { createHash, randomBytes, randomUUID } from 'node:crypto';
import { and, asc, desc, eq, gt, isNull, lt, lte, sql } from 'drizzle-orm';
import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import type { WisleCloudConfig } from '../../config.js';
import type { SqliteDb } from '../../db/index.js';
import {
  externalIdentities,
  spaceInvitations,
  spaceMembers,
  spaces,
  users,
} from '../../db/schema.js';
import { AppError, type ErrorCode } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import {
  isValidMachineSize,
  type SandboxMachineSize,
} from '../billing/plans.js';
import type { SubscriptionService } from '../billing/subscription-service.js';

export type SpaceRole = 'owner' | 'admin' | 'member' | 'viewer';
export type SpaceKind = 'personal' | 'team';

export interface UserSummary {
  id: string;
  tenantId: string;
  username: string;
  email: string;
  displayName: string;
  avatarUrl: string | null;
  authProvider: string;
  hasPassword: boolean;
  authEpoch: number;
  createdAtMs: number;
  updatedAtMs: number;
}

export interface SpaceInvitationView {
  id: string;
  spaceId: string;
  inviterUserId: string;
  role: Exclude<SpaceRole, 'owner'>;
  maxUses: number;
  usedCount: number;
  expiresAtMs: number;
  revokedAtMs: number | null;
  createdAtMs: number;
  status: 'active' | 'expired' | 'revoked' | 'exhausted';
}

export interface CreatedSpaceInvitationView extends SpaceInvitationView {
  code: string;
}

export interface AcceptedSpaceInvitationResult {
  space: SpaceSummary;
  membership: {
    spaceId: string;
    userId: string;
    role: SpaceRole;
    joinedAtMs: number;
  };
  invitationId: string;
  alreadyMember: boolean;
}

export interface SpaceSummary {
  id: string;
  tenantId: string;
  name: string;
  kind: SpaceKind;
  ownerUserId: string;
  maxMembers: number;
  blockServerFallback: boolean;
  sandboxMachineSize: SandboxMachineSize;
  sandboxMachineSizeExplicit: boolean;
  sandboxConfigAllowed: boolean;
  role: SpaceRole;
  createdAtMs: number;
}

export interface ExecutionContext {
  actorUserId: string;
  executionOwnerId: string;
  tenantId: string;
  spaceId: string;
  role: SpaceRole;
  space: typeof spaces.$inferSelect;
}

export function deriveTenantIdForUser(userId: string): string {
  return `tnt_${userId}`;
}

export function newId(prefix: string): string {
  return `${prefix}_${randomUUID().replace(/-/g, '')}`;
}

function hashInvitationCode(rawCode: string): string {
  return createHash('sha256').update(rawCode.trim(), 'utf8').digest('hex');
}

function toSpaceInvitationView(
  row: typeof spaceInvitations.$inferSelect,
  now = Date.now(),
): SpaceInvitationView {
  let status: SpaceInvitationView['status'] = 'active';
  if (row.revokedAtMs !== null) {
    status = 'revoked';
  } else if (row.expiresAtMs <= now) {
    status = 'expired';
  } else if (row.usedCount >= row.maxUses) {
    status = 'exhausted';
  }
  return {
    id: row.id,
    spaceId: row.spaceId,
    inviterUserId: row.inviterUserId,
    role: row.role as Exclude<SpaceRole, 'owner'>,
    maxUses: row.maxUses,
    usedCount: row.usedCount,
    expiresAtMs: row.expiresAtMs,
    revokedAtMs: row.revokedAtMs ?? null,
    createdAtMs: row.createdAtMs,
    status,
  };
}

export function toUserSummary(row: typeof users.$inferSelect): UserSummary {
  return {
    id: row.id,
    tenantId: row.tenantId ?? deriveTenantIdForUser(row.id),
    username: row.username,
    email: row.email,
    displayName: row.displayName,
    avatarUrl: row.avatarUrl ?? null,
    authProvider: row.authProvider,
    hasPassword: Boolean(row.passwordHash),
    authEpoch: row.authEpoch ?? 1,
    createdAtMs: row.createdAtMs,
    updatedAtMs: row.updatedAtMs,
  };
}

export class IdentityService {
  private subscriptionService?: SubscriptionService;
  private config?: WisleCloudConfig;

  constructor(private readonly db: SqliteDb) {}

  setSubscriptionContext(subscriptionService: SubscriptionService, config: WisleCloudConfig): void {
    this.subscriptionService = subscriptionService;
    this.config = config;
  }

  private buildSpaceSummary(
    space: {
      id: string;
      tenantId?: string | null;
      name: string;
      kind: string;
      ownerUserId: string;
      maxMembers: number;
      blockServerFallback: boolean;
      sandboxMachineSize: string | null;
      createdAtMs: number;
    },
    role: SpaceRole,
    options: { isUncommittedNewUser?: boolean; readOnly?: boolean } = {},
  ): SpaceSummary {
    const explicitSize = isValidMachineSize(space.sandboxMachineSize)
      ? space.sandboxMachineSize
      : null;
    const explicit = explicitSize !== null;
    const enforce = this.config?.subscriptionEnforce ?? false;
    const cloudSandboxEnabled = this.config ? this.config.cloudSandboxEnabled : true;
    const freeBetaDefaultSize: SandboxMachineSize =
      this.config && this.config.freeCloudSandboxMinutes > 0
        ? this.config.freeCloudSandboxMachineSize
        : 's_1c2g';
    let effectiveSize: SandboxMachineSize = explicitSize ?? freeBetaDefaultSize;
    let sandboxConfigAllowed = cloudSandboxEnabled && (role === 'owner' || role === 'admin');

    if (enforce && this.subscriptionService) {
      if (options.isUncommittedNewUser) {
        if (!explicit) {
          effectiveSize = freeBetaDefaultSize;
        }
        sandboxConfigAllowed = false;
      } else {
        const ownerSub = options.readOnly
          ? this.subscriptionService.projectSubscriptionSnapshot(space.ownerUserId)
          : this.subscriptionService.getSubscriptionForOwner(space.ownerUserId);
        if (!explicit) {
          effectiveSize = ownerSub.defaultMachineSize ?? freeBetaDefaultSize;
        } else if (
          this.config &&
          !this.config.paidBillingEnabled &&
          ownerSub.allowedMachineSizes.length > 0 &&
          !ownerSub.allowedMachineSizes.includes(explicitSize!)
        ) {
          effectiveSize = ownerSub.defaultMachineSize ?? ownerSub.allowedMachineSizes[0]!;
        }
        sandboxConfigAllowed = sandboxConfigAllowed && ownerSub.allowCloudSandbox;
      }
    }

    return {
      id: space.id,
      tenantId: space.tenantId ?? deriveTenantIdForUser(space.ownerUserId),
      name: space.name,
      kind: space.kind as SpaceKind,
      ownerUserId: space.ownerUserId,
      maxMembers: space.maxMembers,
      blockServerFallback: space.blockServerFallback,
      sandboxMachineSize: effectiveSize,
      sandboxMachineSizeExplicit: explicit,
      sandboxConfigAllowed,
      role,
      createdAtMs: space.createdAtMs,
    };
  }

  resolveTenantIdForUser(userId: string): string {
    const user = this.getUserById(userId);
    return user?.tenantId ?? deriveTenantIdForUser(userId);
  }

  resolveTenantIdForSpace(spaceId: string): string | null {
    const space = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get();
    if (!space) return null;
    return space.tenantId ?? this.resolveTenantIdForUser(space.ownerUserId);
  }

  getUserById(userId: string): typeof users.$inferSelect | undefined {
    return this.db.select().from(users).where(eq(users.id, userId)).get();
  }

  listUserExternalIdentities(userId: string): Array<typeof externalIdentities.$inferSelect> {
    return this.db
      .select()
      .from(externalIdentities)
      .where(eq(externalIdentities.userId, userId))
      .all();
  }

  getUserByEmail(email: string): typeof users.$inferSelect | undefined {
    const normalized = email.trim().toLowerCase();
    if (!normalized) return undefined;
    return this.db.select().from(users).where(eq(users.email, normalized)).get();
  }

  getUserByLogin(usernameOrEmail: string): typeof users.$inferSelect | undefined {
    const normalized = usernameOrEmail.trim().toLowerCase();
    const byName = this.db.select().from(users).where(eq(users.username, normalized)).get();
    if (byName) return byName;
    return this.db.select().from(users).where(eq(users.email, normalized)).get();
  }

  getUserByExternal(provider: string, subject: string): typeof users.$inferSelect | undefined {
    const linked = this.db
      .select()
      .from(externalIdentities)
      .where(
        and(
          eq(externalIdentities.providerId, provider),
          eq(externalIdentities.externalSubject, subject),
        ),
      )
      .get();
    if (linked) {
      const user = this.getUserById(linked.userId);
      if (user) return user;
    }
    return this.db
      .select()
      .from(users)
      .where(and(eq(users.authProvider, provider), eq(users.externalSubject, subject)))
      .get();
  }

  private pickUniqueUsername(hint: string, providerId: string): string {
    const cleaned = hint
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9._-]/g, '_')
      .replace(/^_+|_+$/g, '')
      .slice(0, 48);
    const base = cleaned.length >= 2 ? cleaned : `${providerId}_user`;
    const candidates = [
      base,
      `${providerId}_${base}`.slice(0, 60),
      `${base}_${randomBytes(3).toString('hex')}`.slice(0, 60),
    ];
    for (const candidate of candidates) {
      const exists = this.db
        .select({ id: users.id })
        .from(users)
        .where(eq(users.username, candidate))
        .get();
      if (!exists) return candidate;
    }
    return `${providerId}_${randomBytes(6).toString('hex')}`;
  }

  /**
   * Resolve an external OAuth/OIDC identity to an existing user or create a new user + personal Space.
   * Strictly refuses to link or register an unverified email to prevent account takeover.
   */
  resolveOrCreateExternalUser(input: {
    providerId: string;
    kind: 'github' | 'google' | 'oidc';
    subject: string;
    email?: string | null;
    emailVerified: boolean;
    usernameHint?: string;
    displayName?: string;
  }): {
    user: typeof users.$inferSelect;
    defaultSpace: SpaceSummary;
    linked: boolean;
    created: boolean;
  } {
    const subject = input.subject.trim();
    if (!subject) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 401,
        message: 'External identity missing subject identifier',
      });
    }

    const existingByExternal = this.getUserByExternal(input.providerId, subject);
    if (existingByExternal) {
      let resolvedUser = existingByExternal;
      const incomingDisplayName = input.displayName?.trim();
      if (!resolvedUser.displayName.trim() && incomingDisplayName) {
        const nextUpdatedAtMs = Math.max(Date.now(), resolvedUser.updatedAtMs + 1);
        this.db
          .update(users)
          .set({
            displayName: incomingDisplayName.slice(0, 80),
            updatedAtMs: nextUpdatedAtMs,
          })
          .where(eq(users.id, resolvedUser.id))
          .run();
        resolvedUser = this.getUserById(resolvedUser.id) ?? resolvedUser;
      }
      const defaultSpace = this.getPersonalSpace(resolvedUser.id);
      if (!defaultSpace) {
        throw new AppError({
          code: 'INTERNAL_ERROR',
          status: 500,
          message: 'Personal space missing for external user',
        });
      }
      return {
        user: resolvedUser,
        defaultSpace,
        linked: true,
        created: false,
      };
    }

    const cleanEmail = input.email?.trim().toLowerCase() || null;
    if (cleanEmail && input.emailVerified !== true) {
      throw new AppError({
        code: 'AUTH_FORBIDDEN',
        status: 403,
        message: 'External provider email is not verified; refusing unverified email login or account link',
      });
    }

    const now = Date.now();
    if (cleanEmail && input.emailVerified === true) {
      const existingByEmail = this.getUserByEmail(cleanEmail);
      if (existingByEmail) {
        // Prevent Pre-Account-Takeover: refuse silently merging an external OAuth identity
        // into a pure unverified password account (passwordHash !== null and no verified external identity).
        const existingExternals = this.listUserExternalIdentities(existingByEmail.id);
        const hasVerifiedExternal = existingExternals.some((item) => item.emailVerified === true);
        if (existingByEmail.passwordHash !== null && !hasVerifiedExternal) {
          throw new AppError({
            code: 'CONFLICT',
            status: 409,
            message:
              'An account with this email already exists using password authentication; refusing automatic OAuth account merge',
            details: { reason: 'pre_account_takeover_blocked', email: cleanEmail },
          });
        }

        const defaultSpace = this.getPersonalSpace(existingByEmail.id);
        if (!defaultSpace) {
          throw new AppError({
            code: 'INTERNAL_ERROR',
            status: 500,
            message: 'Personal space missing for existing user',
          });
        }
        this.db
          .insert(externalIdentities)
          .values({
            id: newId('eid'),
            userId: existingByEmail.id,
            providerId: input.providerId,
            externalSubject: subject,
            email: cleanEmail,
            emailVerified: true,
            createdAtMs: now,
            updatedAtMs: now,
          })
          .run();
        let resolvedUser = existingByEmail;
        const incomingDisplayName = input.displayName?.trim();
        if (!resolvedUser.displayName.trim() && incomingDisplayName) {
          const nextUpdatedAtMs = Math.max(now, resolvedUser.updatedAtMs + 1);
          this.db
            .update(users)
            .set({
              displayName: incomingDisplayName.slice(0, 80),
              updatedAtMs: nextUpdatedAtMs,
            })
            .where(eq(users.id, resolvedUser.id))
            .run();
          resolvedUser = this.getUserById(resolvedUser.id) ?? resolvedUser;
        }
        return {
          user: resolvedUser,
          defaultSpace,
          linked: true,
          created: false,
        };
      }
    }

    const fallbackSubjectTag = subject.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32) || 'sub';
    const effectiveEmail =
      cleanEmail ?? `${input.providerId}_${fallbackSubjectTag}_${randomBytes(4).toString('hex')}@users.noreply.wisle.local`;
    const username = this.pickUniqueUsername(
      input.usernameHint || cleanEmail?.split('@')[0] || `${input.providerId}_${fallbackSubjectTag}`,
      input.providerId,
    );
    const displayName = input.displayName?.trim() || username;

    return this.db.transaction((tx) => {
      const userId = newId('usr');
      const tenantId = deriveTenantIdForUser(userId);
      const spaceId = newId('spc');
      const memberId = newId('spm');

      tx.insert(users)
        .values({
          id: userId,
          username,
          email: effectiveEmail,
          displayName,
          passwordHash: null,
          authProvider: input.kind === 'github' && input.providerId === 'github' ? 'github' : 'oauth',
          externalSubject: input.providerId === 'github' ? subject : `${input.providerId}:${subject}`,
          tenantId,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();

      tx.insert(spaces)
        .values({
          id: spaceId,
          name: `${displayName} Personal`,
          kind: 'personal',
          ownerUserId: userId,
          tenantId,
          maxMembers: 1,
          blockServerFallback: false,
          sandboxMachineSize: null,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();

      tx.insert(spaceMembers)
        .values({
          id: memberId,
          spaceId,
          userId,
          role: 'owner',
          createdAtMs: now,
        })
        .run();

      tx.insert(externalIdentities)
        .values({
          id: newId('eid'),
          userId,
          providerId: input.providerId,
          externalSubject: subject,
          email: cleanEmail,
          emailVerified: cleanEmail !== null && input.emailVerified === true,
          createdAtMs: now,
          updatedAtMs: now,
        })
        .run();

      const createdUser = tx.select().from(users).where(eq(users.id, userId)).get()!;
      return {
        user: createdUser,
        defaultSpace: this.buildSpaceSummary(
          {
            id: spaceId,
            name: `${displayName} Personal`,
            kind: 'personal',
            ownerUserId: userId,
            maxMembers: 1,
            blockServerFallback: false,
            sandboxMachineSize: null,
            createdAtMs: now,
          },
          'owner',
          { isUncommittedNewUser: true },
        ),
        linked: false,
        created: true,
      };
    });
  }

  /**
   * Atomically create a user along with their mandatory personal default Space.
   */
  createUserWithPersonalSpace(input: {
    username: string;
    email: string;
    displayName: string;
    passwordHash: string | null;
    authProvider: 'password' | 'github' | 'oauth';
    externalSubject?: string | null;
  }): { user: typeof users.$inferSelect; defaultSpace: SpaceSummary } {
    const now = Date.now();
    const userId = newId('usr');
    const tenantId = deriveTenantIdForUser(userId);
    const spaceId = newId('spc');
    const memberId = newId('spm');

    const username = input.username.trim().toLowerCase();
    const email = input.email.trim().toLowerCase();
    if (!username || /[@\s]/.test(username)) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Username cannot contain @ or whitespace',
      });
    }

    const existingName = this.db.select().from(users).where(eq(users.username, username)).get();
    if (existingName) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 409,
        message: 'Username already registered',
      });
    }
    const existingEmail = this.db.select().from(users).where(eq(users.email, email)).get();
    if (existingEmail) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 409,
        message: 'Email already registered',
      });
    }

    const userRow: typeof users.$inferInsert = {
      id: userId,
      username,
      email,
      displayName: input.displayName.trim() || username,
      passwordHash: input.passwordHash,
      authProvider: input.authProvider,
      externalSubject: input.externalSubject ?? null,
      tenantId,
      createdAtMs: now,
      updatedAtMs: now,
    };

    const spaceRow: typeof spaces.$inferInsert = {
      id: spaceId,
      name: `${userRow.displayName} Personal`,
      kind: 'personal',
      ownerUserId: userId,
      tenantId,
      maxMembers: 1,
      blockServerFallback: false,
      sandboxMachineSize: null,
      createdAtMs: now,
      updatedAtMs: now,
    };

    const memberRow: typeof spaceMembers.$inferInsert = {
      id: memberId,
      spaceId,
      userId,
      role: 'owner',
      createdAtMs: now,
    };

    this.db.insert(users).values(userRow).run();
    this.db.insert(spaces).values(spaceRow).run();
    this.db.insert(spaceMembers).values(memberRow).run();

    const createdUser = this.db.select().from(users).where(eq(users.id, userId)).get()!;
    return {
      user: createdUser,
      defaultSpace: this.buildSpaceSummary(
        {
          id: spaceId,
          name: spaceRow.name,
          kind: 'personal',
          ownerUserId: userId,
          maxMembers: 1,
          blockServerFallback: false,
          sandboxMachineSize: null,
          createdAtMs: now,
        },
        'owner',
      ),
    };
  }

  getPersonalSpace(userId: string): SpaceSummary | undefined {
    const rows = this.db
      .select({ space: spaces, member: spaceMembers })
      .from(spaceMembers)
      .innerJoin(spaces, eq(spaceMembers.spaceId, spaces.id))
      .where(and(eq(spaceMembers.userId, userId), eq(spaces.kind, 'personal')))
      .all();

    const first = rows[0];
    if (!first) return undefined;
    return this.buildSpaceSummary(first.space, first.member.role as SpaceRole);
  }

  /**
   * Strictly resolve the caller's single-owner personal Account Hub space ID.
   * Requires kind === 'personal' && ownerUserId === userId && role === 'owner'.
   * Never falls back to spaces[0] or any team space.
   */
  resolveVerifiedAccountHubSpaceId(userId: string): string | null {
    const row = this.db
      .select({ spaceId: spaces.id })
      .from(spaces)
      .innerJoin(spaceMembers, eq(spaceMembers.spaceId, spaces.id))
      .where(
        and(
          eq(spaceMembers.userId, userId),
          eq(spaces.kind, 'personal'),
          eq(spaces.ownerUserId, userId),
          eq(spaceMembers.role, 'owner'),
        ),
      )
      .orderBy(asc(spaces.createdAtMs), asc(spaces.id))
      .get();

    return row?.spaceId ?? null;
  }

  /**
   * Assert that spaceId matches the caller's verified personal Account Hub space.
   */
  assertVerifiedAccountHubSpace(
    actorUserId: string,
    spaceId: string,
    errorCode: ErrorCode = 'CLOUD_SHARE_SPACE_MISMATCH',
  ): string {
    const hubSpaceId = this.resolveVerifiedAccountHubSpaceId(actorUserId);
    if (!hubSpaceId || !spaceId || spaceId !== hubSpaceId) {
      throw new AppError({
        code: errorCode,
        status: 403,
        message: 'Space does not match caller verified personal Account Hub space',
        details: {
          spaceId,
          accountHubSpaceId: hubSpaceId,
        },
      });
    }
    return hubSpaceId;
  }

  listUserSpaces(userId: string, options: { readOnly?: boolean } = {}): SpaceSummary[] {
    const rows = this.db
      .select({ space: spaces, member: spaceMembers })
      .from(spaceMembers)
      .innerJoin(spaces, eq(spaceMembers.spaceId, spaces.id))
      .where(eq(spaceMembers.userId, userId))
      .all();

    rows.sort((a, b) => {
      const aPersonal = a.space.kind === 'personal' ? 0 : 1;
      const bPersonal = b.space.kind === 'personal' ? 0 : 1;
      if (aPersonal !== bPersonal) return aPersonal - bPersonal;
      if (a.space.createdAtMs !== b.space.createdAtMs) {
        return a.space.createdAtMs - b.space.createdAtMs;
      }
      return a.space.id.localeCompare(b.space.id);
    });

    return rows.map(({ space, member }) =>
      this.buildSpaceSummary(space, member.role as SpaceRole, options),
    );
  }

  createTeamSpace(
    actorUserId: string,
    input: { name: string; maxMembers?: number; blockServerFallback?: boolean },
  ): SpaceSummary {
    const maxMembers = input.maxMembers ?? 10;
    if (maxMembers < 1 || maxMembers > 10) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Team space maxMembers must be between 1 and 10 in Phase 1',
      });
    }
    const now = Date.now();
    const spaceId = newId('spc');
    const memberId = newId('spm');
    const tenantId = this.resolveTenantIdForUser(actorUserId);

    this.db
      .insert(spaces)
      .values({
        id: spaceId,
        name: input.name.trim(),
        kind: 'team',
        ownerUserId: actorUserId,
        tenantId,
        maxMembers,
        blockServerFallback: input.blockServerFallback ?? false,
        sandboxMachineSize: null,
        createdAtMs: now,
        updatedAtMs: now,
      })
      .run();

    this.db
      .insert(spaceMembers)
      .values({
        id: memberId,
        spaceId,
        userId: actorUserId,
        role: 'owner',
        createdAtMs: now,
      })
      .run();

    return this.buildSpaceSummary(
      {
        id: spaceId,
        name: input.name.trim(),
        kind: 'team',
        ownerUserId: actorUserId,
        maxMembers,
        blockServerFallback: input.blockServerFallback ?? false,
        sandboxMachineSize: null,
        createdAtMs: now,
      },
      'owner',
    );
  }

  setSpaceSandboxConfig(
    actorUserId: string,
    spaceId: string,
    input: { machineSize: SandboxMachineSize },
    subscriptionService?: SubscriptionService,
  ): SpaceSummary {
    const execCtx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    if (this.config && !this.config.cloudSandboxEnabled) {
      throw new AppError({
        code: 'CLOUD_SANDBOX_DISABLED',
        status: 503,
        message:
          'Hosted cloud sandboxes are currently paused on this server. Self-host Wisle-Cloud to run cloud sandboxes.',
      });
    }
    const subSvc = subscriptionService ?? this.subscriptionService;
    subSvc?.assertMachineSizeAllowed(execCtx.executionOwnerId, input.machineSize);

    const now = Date.now();
    this.db
      .update(spaces)
      .set({
        sandboxMachineSize: input.machineSize,
        updatedAtMs: now,
      })
      .where(eq(spaces.id, spaceId))
      .run();

    const updated = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get()!;
    return this.buildSpaceSummary(updated, execCtx.role);
  }

  /**
   * Resolve RBAC membership and separate actor_user_id from execution_owner_id.
   * Viewers are blocked on write/execute actions.
   */
  resolveExecutionContext(
    actorUserId: string,
    spaceId: string,
    opts: { requireWrite?: boolean; requireAdmin?: boolean; expectedTenantId?: string } = {},
  ): ExecutionContext {
    const row = this.db
      .select({ space: spaces, member: spaceMembers })
      .from(spaceMembers)
      .innerJoin(spaces, eq(spaceMembers.spaceId, spaces.id))
      .where(and(eq(spaceMembers.spaceId, spaceId), eq(spaceMembers.userId, actorUserId)))
      .get();

    if (!row) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: `User ${actorUserId} is not a member of space ${spaceId}`,
      });
    }

    const spaceTenantId = row.space.tenantId ?? this.resolveTenantIdForUser(row.space.ownerUserId);
    if (opts.expectedTenantId && opts.expectedTenantId !== spaceTenantId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: `Cross-tenant access denied for space ${spaceId}`,
        details: {
          spaceId,
          expectedTenantId: opts.expectedTenantId,
        },
      });
    }

    const role = row.member.role as SpaceRole;
    if (opts.requireWrite && role === 'viewer') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Viewer role cannot perform mutating or execution operations',
      });
    }
    if (opts.requireAdmin && role !== 'owner' && role !== 'admin') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Admin or owner role is required for this operation',
      });
    }

    return {
      actorUserId,
      executionOwnerId: row.space.ownerUserId,
      tenantId: spaceTenantId,
      spaceId,
      role,
      space: row.space,
    };
  }

  listSpaceMembers(actorUserId: string, spaceId: string) {
    this.resolveExecutionContext(actorUserId, spaceId);
    const rows = this.db
      .select({ member: spaceMembers, user: users })
      .from(spaceMembers)
      .innerJoin(users, eq(spaceMembers.userId, users.id))
      .where(eq(spaceMembers.spaceId, spaceId))
      .all();

    return rows.map(({ member, user }) => ({
      userId: user.id,
      username: user.username,
      displayName: user.displayName,
      role: member.role as SpaceRole,
      joinedAtMs: member.createdAtMs,
    }));
  }

  upsertSpaceMember(
    actorUserId: string,
    spaceId: string,
    targetUserId: string,
    role: Exclude<SpaceRole, 'owner'>,
  ) {
    const ctx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    if (ctx.space.kind === 'personal') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Cannot add members to a personal space',
      });
    }
    if (targetUserId === ctx.space.ownerUserId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Cannot demote or reassign space owner through member upsert',
      });
    }

    const targetUser = this.getUserById(targetUserId);
    if (!targetUser) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 404,
        message: `Target user ${targetUserId} does not exist`,
      });
    }

    const existing = this.db
      .select()
      .from(spaceMembers)
      .where(and(eq(spaceMembers.spaceId, spaceId), eq(spaceMembers.userId, targetUserId)))
      .get();

    if (existing) {
      this.db
        .update(spaceMembers)
        .set({ role })
        .where(eq(spaceMembers.id, existing.id))
        .run();
    } else {
      const currentCount = this.db
        .select()
        .from(spaceMembers)
        .where(eq(spaceMembers.spaceId, spaceId))
        .all().length;

      if (currentCount >= ctx.space.maxMembers) {
        throw new AppError({
          code: 'RBAC_SPACE_ACCESS_DENIED',
          status: 403,
          message: `Space member limit (${ctx.space.maxMembers}) reached`,
        });
      }

      this.db
        .insert(spaceMembers)
        .values({
          id: newId('spm'),
          spaceId,
          userId: targetUserId,
          role,
          createdAtMs: Date.now(),
        })
        .run();
    }

    return this.listSpaceMembers(actorUserId, spaceId);
  }

  removeSpaceMember(actorUserId: string, spaceId: string, targetUserId: string): void {
    const ctx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    if (targetUserId === ctx.space.ownerUserId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Cannot remove space owner',
      });
    }
    this.db
      .delete(spaceMembers)
      .where(and(eq(spaceMembers.spaceId, spaceId), eq(spaceMembers.userId, targetUserId)))
      .run();
  }

  updateSpace(
    actorUserId: string,
    spaceId: string,
    input: { name?: string; maxMembers?: number; blockServerFallback?: boolean },
  ): SpaceSummary {
    const existingSpace = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get();
    if (!existingSpace) {
      throw new AppError({
        code: 'SPACE_NOT_FOUND',
        status: 404,
        message: `Space ${spaceId} not found`,
      });
    }
    const ctx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    const patch: Partial<typeof spaces.$inferInsert> = {};

    if (input.name !== undefined) {
      const cleaned = input.name.trim();
      if (!cleaned || cleaned.length > 120) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Space name must be between 1 and 120 characters',
        });
      }
      patch.name = cleaned;
    }

    if (input.maxMembers !== undefined) {
      if (ctx.space.kind === 'personal') {
        if (input.maxMembers !== 1) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: 'Personal space maxMembers must remain 1',
          });
        }
      } else {
        if (input.maxMembers < 1 || input.maxMembers > 10) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: 'Team space maxMembers must be between 1 and 10 in Phase 1',
          });
        }
        const currentCount = this.db
          .select({ id: spaceMembers.id })
          .from(spaceMembers)
          .where(eq(spaceMembers.spaceId, spaceId))
          .all().length;
        if (input.maxMembers < currentCount) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 400,
            message: `maxMembers cannot be lower than current member count (${currentCount})`,
          });
        }
        patch.maxMembers = input.maxMembers;
      }
    }

    if (input.blockServerFallback !== undefined) {
      patch.blockServerFallback = input.blockServerFallback;
    }

    if (Object.keys(patch).length > 0) {
      patch.updatedAtMs = Math.max(Date.now(), ctx.space.updatedAtMs + 1);
      this.db.update(spaces).set(patch).where(eq(spaces.id, spaceId)).run();
    }

    const updated = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get()!;
    return this.buildSpaceSummary(updated, ctx.role);
  }

  deleteTeamSpace(actorUserId: string, spaceId: string): { deleted: true; spaceId: string } {
    const existingSpace = this.db.select().from(spaces).where(eq(spaces.id, spaceId)).get();
    if (!existingSpace) {
      throw new AppError({
        code: 'SPACE_NOT_FOUND',
        status: 404,
        message: `Space ${spaceId} not found`,
      });
    }
    const ctx = this.resolveExecutionContext(actorUserId, spaceId);
    if (ctx.space.kind === 'personal') {
      throw new AppError({
        code: 'FORBIDDEN',
        status: 403,
        message: 'Cannot delete a personal Account Hub space',
      });
    }
    if (ctx.role !== 'owner' || ctx.space.ownerUserId !== actorUserId) {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Only the space owner can delete a team space',
      });
    }
    this.db.delete(spaces).where(eq(spaces.id, spaceId)).run();
    return { deleted: true, spaceId };
  }

  createSpaceInvitation(
    actorUserId: string,
    spaceId: string,
    input: {
      role?: Exclude<SpaceRole, 'owner'>;
      maxUses?: number;
      expiresInSec?: number;
    } = {},
  ): CreatedSpaceInvitationView {
    const ctx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    if (ctx.space.kind === 'personal') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Cannot create invitations for a personal space',
      });
    }
    const role = input.role ?? 'member';
    const maxUses = input.maxUses ?? 1;
    const expiresInSec = input.expiresInSec ?? 7 * 86_400;
    if (maxUses < 1 || maxUses > 100) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'maxUses must be between 1 and 100',
      });
    }
    if (expiresInSec < 60 || expiresInSec > 30 * 86_400) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'expiresInSec must be between 60 seconds and 30 days',
      });
    }

    const now = Date.now();
    const id = newId('spi');
    const code = `spinv_${randomBytes(18).toString('base64url')}`;
    const codeHash = hashInvitationCode(code);
    const expiresAtMs = now + expiresInSec * 1000;

    this.db
      .insert(spaceInvitations)
      .values({
        id,
        spaceId,
        inviterUserId: actorUserId,
        codeHash,
        role,
        maxUses,
        usedCount: 0,
        expiresAtMs,
        revokedAtMs: null,
        createdAtMs: now,
      })
      .run();

    const created = this.db
      .select()
      .from(spaceInvitations)
      .where(eq(spaceInvitations.id, id))
      .get()!;

    return {
      ...toSpaceInvitationView(created, now),
      code,
    };
  }

  listSpaceInvitations(actorUserId: string, spaceId: string): SpaceInvitationView[] {
    const ctx = this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    if (ctx.space.kind === 'personal') {
      throw new AppError({
        code: 'RBAC_SPACE_ACCESS_DENIED',
        status: 403,
        message: 'Personal spaces do not support invitations',
      });
    }
    const now = Date.now();
    const rows = this.db
      .select()
      .from(spaceInvitations)
      .where(eq(spaceInvitations.spaceId, spaceId))
      .orderBy(desc(spaceInvitations.createdAtMs), desc(spaceInvitations.id))
      .all();
    return rows.map((row) => toSpaceInvitationView(row, now));
  }

  revokeSpaceInvitation(
    actorUserId: string,
    spaceId: string,
    invitationId: string,
  ): { revoked: true; invitationId: string; revokedAtMs: number } {
    this.resolveExecutionContext(actorUserId, spaceId, { requireAdmin: true });
    const row = this.db
      .select()
      .from(spaceInvitations)
      .where(and(eq(spaceInvitations.id, invitationId), eq(spaceInvitations.spaceId, spaceId)))
      .get();
    if (!row) {
      throw new AppError({
        code: 'INVITATION_NOT_FOUND',
        status: 404,
        message: `Invitation ${invitationId} not found`,
      });
    }
    const revokedAtMs = row.revokedAtMs ?? Date.now();
    if (row.revokedAtMs === null) {
      this.db
        .update(spaceInvitations)
        .set({ revokedAtMs })
        .where(eq(spaceInvitations.id, invitationId))
        .run();
    }
    return { revoked: true, invitationId, revokedAtMs };
  }

  acceptSpaceInvitation(actorUserId: string, code: string): AcceptedSpaceInvitationResult {
    const trimmed = code.trim();
    if (!trimmed) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: 'Invitation code is required',
      });
    }
    const codeHash = hashInvitationCode(trimmed);
    const now = Date.now();

    return this.db.transaction(
      (tx) => {
        const inv = tx
          .select()
          .from(spaceInvitations)
          .where(eq(spaceInvitations.codeHash, codeHash))
          .get();

        if (!inv) {
          throw new AppError({
            code: 'INVITATION_NOT_FOUND',
            status: 404,
            message: 'Space invitation not found',
          });
        }
        if (inv.revokedAtMs !== null) {
          throw new AppError({
            code: 'INVITATION_REVOKED',
            status: 410,
            message: 'Space invitation has been revoked',
          });
        }
        if (inv.expiresAtMs <= now) {
          throw new AppError({
            code: 'INVITATION_EXPIRED',
            status: 410,
            message: 'Space invitation has expired',
          });
        }

        const space = tx.select().from(spaces).where(eq(spaces.id, inv.spaceId)).get();
        if (!space) {
          throw new AppError({
            code: 'SPACE_NOT_FOUND',
            status: 404,
            message: `Space ${inv.spaceId} not found`,
          });
        }
        if (space.kind === 'personal') {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: 'Cannot join a personal space via invitation',
          });
        }

        const existingMember = tx
          .select()
          .from(spaceMembers)
          .where(and(eq(spaceMembers.spaceId, inv.spaceId), eq(spaceMembers.userId, actorUserId)))
          .get();

        if (existingMember) {
          const role = existingMember.role as SpaceRole;
          return {
            space: this.buildSpaceSummary(space, role),
            membership: {
              spaceId: space.id,
              userId: actorUserId,
              role,
              joinedAtMs: existingMember.createdAtMs,
            },
            invitationId: inv.id,
            alreadyMember: true,
          };
        }

        if (inv.usedCount >= inv.maxUses) {
          throw new AppError({
            code: 'INVITATION_EXHAUSTED',
            status: 409,
            message: 'Space invitation has reached its maximum number of uses',
          });
        }

        const currentCount = tx
          .select({ id: spaceMembers.id })
          .from(spaceMembers)
          .where(eq(spaceMembers.spaceId, inv.spaceId))
          .all().length;
        if (currentCount >= space.maxMembers) {
          throw new AppError({
            code: 'RBAC_SPACE_ACCESS_DENIED',
            status: 403,
            message: `Space member limit (${space.maxMembers}) reached`,
          });
        }

        const claimed = tx
          .update(spaceInvitations)
          .set({ usedCount: sql`${spaceInvitations.usedCount} + 1` })
          .where(
            and(
              eq(spaceInvitations.id, inv.id),
              isNull(spaceInvitations.revokedAtMs),
              gt(spaceInvitations.expiresAtMs, now),
              lt(spaceInvitations.usedCount, spaceInvitations.maxUses),
            ),
          )
          .run();

        if (claimed.changes !== 1) {
          throw new AppError({
            code: 'INVITATION_EXHAUSTED',
            status: 409,
            message: 'Space invitation has already been exhausted, expired, or revoked',
          });
        }

        const assignedRole = inv.role as Exclude<SpaceRole, 'owner'>;
        tx.insert(spaceMembers)
          .values({
            id: newId('spm'),
            spaceId: inv.spaceId,
            userId: actorUserId,
            role: assignedRole,
            createdAtMs: now,
          })
          .run();

        return {
          space: this.buildSpaceSummary(space, assignedRole),
          membership: {
            spaceId: space.id,
            userId: actorUserId,
            role: assignedRole,
            joinedAtMs: now,
          },
          invitationId: inv.id,
          alreadyMember: false,
        };
      },
      { behavior: 'immediate' },
    );
  }

  pruneExpiredInvitations(nowMs: number = Date.now()): { deleted: number } {
    const res = this.db
      .delete(spaceInvitations)
      .where(lte(spaceInvitations.expiresAtMs, nowMs))
      .run();
    return { deleted: res.changes };
  }

  getUserAuthEpoch(userId: string): number | null {
    const row = this.db
      .select({ authEpoch: users.authEpoch })
      .from(users)
      .where(eq(users.id, userId))
      .get();
    return row ? (row.authEpoch ?? 1) : null;
  }

  incrementUserAuthEpoch(userId: string): number {
    const existing = this.getUserById(userId);
    if (!existing) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 404,
        message: 'User not found',
      });
    }
    const nextUpdatedAtMs = Math.max(Date.now(), existing.updatedAtMs + 1);
    this.db
      .update(users)
      .set({
        authEpoch: sql`${users.authEpoch} + 1`,
        updatedAtMs: nextUpdatedAtMs,
      })
      .where(eq(users.id, userId))
      .run();
    const updated = this.getUserById(userId);
    return updated?.authEpoch ?? (existing.authEpoch ?? 1) + 1;
  }

  updateUserProfile(
    userId: string,
    input: { displayName?: string; avatarUrl?: string | null },
  ): UserSummary {
    const existing = this.getUserById(userId);
    if (!existing) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 404,
        message: 'User not found',
      });
    }

    const patch: Partial<typeof users.$inferInsert> = {};
    if (input.displayName !== undefined) {
      const cleaned = input.displayName.trim();
      if (!cleaned || cleaned.length > 80) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Display name must be between 1 and 80 characters',
        });
      }
      patch.displayName = cleaned;
    }
    if (input.avatarUrl !== undefined) {
      patch.avatarUrl = input.avatarUrl;
    }

    if (Object.keys(patch).length > 0) {
      patch.updatedAtMs = Math.max(Date.now(), existing.updatedAtMs + 1);
      this.db.update(users).set(patch).where(eq(users.id, userId)).run();
    }

    const updated = this.getUserById(userId)!;
    return toUserSummary(updated);
  }

  updateUserPasswordHash(userId: string, passwordHash: string): void {
    const existing = this.getUserById(userId);
    if (!existing) {
      throw new AppError({
        code: 'AUTH_INVALID_CREDENTIALS',
        status: 404,
        message: 'User not found',
      });
    }
    this.db
      .update(users)
      .set({
        passwordHash,
        updatedAtMs: Math.max(Date.now(), existing.updatedAtMs + 1),
      })
      .where(eq(users.id, userId))
      .run();
  }
}

const CreateSpaceSchema = z.object({
  name: z.string().min(1).max(120),
  maxMembers: z.number().int().min(1).max(10).optional(),
  blockServerFallback: z.boolean().optional(),
});

const UpdateSpaceSchema = z.object({
  name: z.string().trim().min(1).max(120).optional(),
  maxMembers: z.number().int().min(1).max(10).optional(),
  blockServerFallback: z.boolean().optional(),
});

const CreateSpaceInvitationSchema = z.object({
  role: z.enum(['admin', 'member', 'viewer']).optional(),
  maxUses: z.number().int().min(1).max(100).optional(),
  expiresInSec: z.number().int().min(60).max(30 * 86_400).optional(),
});

const AcceptSpaceInvitationSchema = z.object({
  code: z.string().trim().min(1).max(256),
});

const UpsertMemberSchema = z.object({
  userId: z.string().min(1),
  role: z.enum(['admin', 'member', 'viewer']),
});

const SandboxConfigSchema = z.object({
  machineSize: z.enum(['s_1c2g', 's_2c2g', 'm_2c4g']),
});

export function createIdentityRoutes(
  identityService: IdentityService,
  requireAuth: MiddlewareHandler<AppEnv>,
  subscriptionService?: SubscriptionService,
): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', requireAuth);

  router.get('/', (c) => {
    const auth = c.get('auth');
    return okJson(c, { items: identityService.listUserSpaces(auth.actorUserId) });
  });

  router.post('/', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, CreateSpaceSchema);
    const created = identityService.createTeamSpace(auth.actorUserId, body);
    return okJson(c, created, 201);
  });

  router.post('/invitations/accept', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, AcceptSpaceInvitationSchema);
    const accepted = identityService.acceptSpaceInvitation(auth.actorUserId, body.code);
    return okJson(c, accepted);
  });

  router.patch('/:spaceId', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, UpdateSpaceSchema);
    const updated = identityService.updateSpace(auth.actorUserId, c.req.param('spaceId'), body);
    return okJson(c, updated);
  });

  router.delete('/:spaceId', (c) => {
    const auth = c.get('auth');
    const deleted = identityService.deleteTeamSpace(auth.actorUserId, c.req.param('spaceId'));
    return okJson(c, deleted);
  });

  router.post('/:spaceId/invitations', async (c) => {
    const auth = c.get('auth');
    const rawText = await c.req.text();
    let parsedRaw: unknown = {};
    if (rawText.trim()) {
      try {
        parsedRaw = JSON.parse(rawText);
      } catch {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Malformed JSON body',
        });
      }
    }
    const body = CreateSpaceInvitationSchema.parse(parsedRaw);
    const created = identityService.createSpaceInvitation(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
    );
    return okJson(c, created, 201);
  });

  router.get('/:spaceId/invitations', (c) => {
    const auth = c.get('auth');
    const items = identityService.listSpaceInvitations(auth.actorUserId, c.req.param('spaceId'));
    return okJson(c, { items });
  });

  router.delete('/:spaceId/invitations/:invitationId', (c) => {
    const auth = c.get('auth');
    const result = identityService.revokeSpaceInvitation(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('invitationId'),
    );
    return okJson(c, result);
  });

  router.patch('/:spaceId/sandbox-config', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, SandboxConfigSchema);
    const updated = identityService.setSpaceSandboxConfig(
      auth.actorUserId,
      c.req.param('spaceId'),
      body,
      subscriptionService,
    );
    return okJson(c, updated);
  });

  router.get('/:spaceId/members', (c) => {
    const auth = c.get('auth');
    const members = identityService.listSpaceMembers(auth.actorUserId, c.req.param('spaceId'));
    return okJson(c, { items: members });
  });

  router.post('/:spaceId/members', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, UpsertMemberSchema);
    const members = identityService.upsertSpaceMember(
      auth.actorUserId,
      c.req.param('spaceId'),
      body.userId,
      body.role,
    );
    return okJson(c, { items: members });
  });

  router.delete('/:spaceId/members/:userId', (c) => {
    const auth = c.get('auth');
    identityService.removeSpaceMember(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('userId'),
    );
    return okJson(c, { removed: true });
  });

  return router;
}
