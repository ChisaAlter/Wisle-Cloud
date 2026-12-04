import { and, desc, eq, lt, type SQL } from 'drizzle-orm';
import { z } from 'zod';
import type { SqliteDb } from '../../db/index.js';
import { siteConfigRevisions } from '../../db/schema.js';
import { AppError } from '../../shared/errors.js';
import { newId } from '../identity/service.js';
import type { AdminAuditTx } from './audit.js';
import type {
  AdminActor,
  AdminSiteConfigDocument,
  PlatformDownloadRelease,
  PublicSiteConfigDocument,
  SiteConfigPayload,
  SiteConfigRevisionView,
} from './types.js';

const OFFICIAL_SITE_CONFIG_KEY = 'official_site';
const REVISION_SCAN_BATCH_SIZE = 50;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

export const DEFAULT_SITE_CONFIG: SiteConfigPayload = {
  downloads: {
    windows: {
      version: '0.3.16',
      labelZh: 'x64 安装包 · v0.3.16',
      labelEn: 'x64 Installer · v0.3.16',
      githubUrl:
        'https://github.com/ChisaAlter/WhaleIsle/releases/download/v0.3.16/Whale-Isle-Setup-0.3.16.exe',
      cnbUrl:
        'https://cnb.cool/ayasealter/WhaleIsle/-/releases/download/v0.3.16/Whale-Isle-Setup-0.3.16.exe',
    },
    macos: {
      version: '0.3.16',
      labelZh: 'Apple Silicon DMG · v0.3.16',
      labelEn: 'Apple Silicon DMG · v0.3.16',
      githubUrl:
        'https://github.com/ChisaAlter/WhaleIsle/releases/download/v0.3.16/Whale-Isle-0.3.16-mac-arm64.dmg',
      cnbUrl:
        'https://cnb.cool/ayasealter/WhaleIsle/-/releases/download/v0.3.16/Whale-Isle-0.3.16-mac-arm64.dmg',
    },
    android: {
      version: '0.3.11',
      labelZh: '移动伴侣 APK · v0.3.11',
      labelEn: 'Mobile Companion APK · v0.3.11',
      githubUrl:
        'https://github.com/ChisaAlter/WhaleIsle/releases/download/android-v0.3.11/Whale-Isle-0.3.11-android.apk',
      cnbUrl:
        'https://cnb.cool/ayasealter/WhaleIsle/-/releases/download/android-v0.3.11/Whale-Isle-0.3.11-android.apk',
    },
  },
  announcement: {
    enabled: false,
    level: 'info',
    textZh: '',
    textEn: '',
    linkUrl: null,
    linkLabelZh: null,
    linkLabelEn: null,
    dismissible: true,
  },
};

export function validateSafeSiteUrl(
  raw: string,
  options: { allowRelative: boolean; field: string },
): string {
  const trimmed = raw.trim();
  if (!trimmed || CONTROL_CHAR_RE.test(trimmed) || trimmed.includes('\\')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${options.field} contains invalid characters`,
    });
  }
  if (trimmed.startsWith('//')) {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${options.field} must not use a protocol-relative URL`,
    });
  }
  if (trimmed.startsWith('/')) {
    if (!options.allowRelative) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${options.field} must be an http:// or https:// URL`,
      });
    }
    let parsed: URL;
    try {
      parsed = new URL(trimmed, 'https://wisle.local');
    } catch {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${options.field} is not a valid path`,
      });
    }
    if (parsed.origin !== 'https://wisle.local') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${options.field} path is invalid`,
      });
    }
    if (!parsed.pathname.startsWith('/') || parsed.pathname.startsWith('//')) {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${options.field} must not normalize to a protocol-relative path`,
      });
    }
    const normalized = `${parsed.pathname}${parsed.search}${parsed.hash}`;
    if (normalized.startsWith('//') || new URL(normalized, 'https://wisle.local').origin !== 'https://wisle.local') {
      throw new AppError({
        code: 'VALIDATION_ERROR',
        status: 400,
        message: `${options.field} path normalization failed`,
      });
    }
    return normalized;
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${options.field} must be a valid http(s) URL`,
    });
  }
  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: `${options.field} protocol ${parsed.protocol} is forbidden`,
    });
  }
  return parsed.toString();
}

const SafeExternalUrlSchema = (field: string) =>
  z
    .string()
    .trim()
    .min(1)
    .max(512)
    .transform((val) => validateSafeSiteUrl(val, { allowRelative: false, field }));

const SafeAnnouncementLinkSchema = z
  .string()
  .trim()
  .max(512)
  .nullable()
  .optional()
  .transform((val) => {
    if (!val) return null;
    return validateSafeSiteUrl(val, { allowRelative: true, field: 'announcement.linkUrl' });
  });

function buildReleaseSchema(platform: 'windows' | 'macos' | 'android'): z.ZodType<PlatformDownloadRelease> {
  return z.object({
    version: z
      .string()
      .trim()
      .min(1)
      .max(40)
      .transform((v) => v.replace(/^v(?=\d)/i, '')),
    labelZh: z.string().trim().min(1).max(120),
    labelEn: z.string().trim().min(1).max(120),
    githubUrl: SafeExternalUrlSchema(`downloads.${platform}.githubUrl`),
    cnbUrl: SafeExternalUrlSchema(`downloads.${platform}.cnbUrl`),
  });
}

export const SiteConfigPayloadSchema: z.ZodType<SiteConfigPayload> = z
  .object({
    downloads: z.object({
      windows: buildReleaseSchema('windows'),
      macos: buildReleaseSchema('macos'),
      android: buildReleaseSchema('android'),
    }),
    announcement: z.object({
      enabled: z.boolean(),
      level: z.enum(['info', 'warn', 'success', 'danger']),
      textZh: z.string().trim().max(400),
      textEn: z.string().trim().max(400),
      linkUrl: SafeAnnouncementLinkSchema,
      linkLabelZh: z
        .string()
        .trim()
        .max(80)
        .nullable()
        .optional()
        .transform((v) => (v ? v : null)),
      linkLabelEn: z
        .string()
        .trim()
        .max(80)
        .nullable()
        .optional()
        .transform((v) => (v ? v : null)),
      dismissible: z.boolean().default(true),
    }),
  })
  .superRefine((val, ctx) => {
    if (val.announcement.enabled && !val.announcement.textZh && !val.announcement.textEn) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['announcement', 'textZh'],
        message: 'Enabled announcement must specify Chinese or English text',
      });
    }
  });

function cloneDefaultSiteConfig(): SiteConfigPayload {
  return structuredClone(DEFAULT_SITE_CONFIG);
}

function safeParseStoredConfig(rawJson: string): SiteConfigPayload | null {
  try {
    const parsed = JSON.parse(rawJson) as unknown;
    const result = SiteConfigPayloadSchema.safeParse(parsed);
    return result.success ? result.data : null;
  } catch {
    return null;
  }
}

export class SiteConfigService {
  constructor(
    private readonly db: SqliteDb,
    private readonly now: () => number = Date.now,
  ) {}

  private findLatestValidRevision(): {
    row: typeof siteConfigRevisions.$inferSelect;
    config: SiteConfigPayload;
  } | null {
    let cursorVersion: number | null = null;
    for (;;) {
      const whereClause: SQL | undefined =
        cursorVersion === null
          ? eq(siteConfigRevisions.configKey, OFFICIAL_SITE_CONFIG_KEY)
          : and(
              eq(siteConfigRevisions.configKey, OFFICIAL_SITE_CONFIG_KEY),
              lt(siteConfigRevisions.version, cursorVersion),
            );
      const batch: Array<typeof siteConfigRevisions.$inferSelect> = this.db
        .select()
        .from(siteConfigRevisions)
        .where(whereClause)
        .orderBy(desc(siteConfigRevisions.version))
        .limit(REVISION_SCAN_BATCH_SIZE)
        .all();
      if (batch.length === 0) {
        return null;
      }
      for (const row of batch) {
        const parsed = safeParseStoredConfig(row.payloadJson);
        if (parsed) {
          return { row, config: parsed };
        }
      }
      cursorVersion = batch[batch.length - 1]!.version;
    }
  }

  getPublicConfig(): PublicSiteConfigDocument {
    const valid = this.findLatestValidRevision();
    if (valid) {
      return {
        version: valid.row.version,
        source: 'database',
        updatedAtMs: valid.row.createdAtMs,
        config: valid.config,
      };
    }

    return {
      version: 0,
      source: 'default',
      updatedAtMs: null,
      config: cloneDefaultSiteConfig(),
    };
  }

  getAdminConfig(): AdminSiteConfigDocument {
    const latest = this.db
      .select()
      .from(siteConfigRevisions)
      .where(eq(siteConfigRevisions.configKey, OFFICIAL_SITE_CONFIG_KEY))
      .orderBy(desc(siteConfigRevisions.version))
      .limit(1)
      .get();

    if (!latest) {
      return {
        version: 0,
        source: 'default',
        corrupted: false,
        updatedAtMs: null,
        updatedByLabel: null,
        config: cloneDefaultSiteConfig(),
      };
    }

    const parsed = safeParseStoredConfig(latest.payloadJson);
    if (!parsed) {
      const validFallback = this.findLatestValidRevision();
      return {
        version: latest.version,
        source: 'corrupted_fallback',
        corrupted: true,
        updatedAtMs: latest.createdAtMs,
        updatedByLabel: latest.updatedByLabel,
        config: validFallback ? validFallback.config : cloneDefaultSiteConfig(),
      };
    }

    return {
      version: latest.version,
      source: 'database',
      corrupted: false,
      updatedAtMs: latest.createdAtMs,
      updatedByLabel: latest.updatedByLabel,
      config: parsed,
    };
  }

  updateConfig(
    input: {
      actor: AdminActor;
      config: unknown;
      expectedVersion?: number;
    },
    onCommitInTx?: (tx: AdminAuditTx, doc: AdminSiteConfigDocument) => void,
  ): AdminSiteConfigDocument {
    const validated = SiteConfigPayloadSchema.parse(input.config);
    const createdAtMs = this.now();
    const updatedByUserId = input.actor.kind === 'admin_user' ? input.actor.userId : null;
    const updatedByLabel = input.actor.label;

    return this.db.transaction(
      (tx) => {
        const latest = tx
          .select()
          .from(siteConfigRevisions)
          .where(eq(siteConfigRevisions.configKey, OFFICIAL_SITE_CONFIG_KEY))
          .orderBy(desc(siteConfigRevisions.version))
          .limit(1)
          .get();
        const currentVersion = latest?.version ?? 0;

        if (input.expectedVersion !== undefined && input.expectedVersion !== currentVersion) {
          throw new AppError({
            code: 'VALIDATION_ERROR',
            status: 409,
            message: `Site config version conflict: expected ${input.expectedVersion}, current is ${currentVersion}`,
            details: {
              expectedVersion: input.expectedVersion,
              currentVersion,
            },
          });
        }

        const nextVersion = currentVersion + 1;
        const id = newId('scfg');
        tx.insert(siteConfigRevisions)
          .values({
            id,
            configKey: OFFICIAL_SITE_CONFIG_KEY,
            version: nextVersion,
            payloadJson: JSON.stringify(validated),
            updatedByUserId,
            updatedByLabel,
            createdAtMs,
          })
          .run();

        const doc: AdminSiteConfigDocument = {
          version: nextVersion,
          source: 'database',
          corrupted: false,
          updatedAtMs: createdAtMs,
          updatedByLabel,
          config: validated,
        };
        onCommitInTx?.(tx, doc);
        return doc;
      },
      { behavior: 'immediate' },
    );
  }

  listRevisions(limit = 20): SiteConfigRevisionView[] {
    const safeLimit = Math.min(100, Math.max(1, limit));
    const rows = this.db
      .select()
      .from(siteConfigRevisions)
      .where(eq(siteConfigRevisions.configKey, OFFICIAL_SITE_CONFIG_KEY))
      .orderBy(desc(siteConfigRevisions.version))
      .limit(safeLimit)
      .all();

    return rows.map((row) => ({
      id: row.id,
      version: row.version,
      updatedByUserId: row.updatedByUserId ?? null,
      updatedByLabel: row.updatedByLabel,
      createdAtMs: row.createdAtMs,
      config: safeParseStoredConfig(row.payloadJson) ?? cloneDefaultSiteConfig(),
    }));
  }
}
