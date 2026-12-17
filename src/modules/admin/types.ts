export type AdminActor =
  | {
      readonly kind: 'admin_token';
      readonly label: 'admin_token';
    }
  | {
      readonly kind: 'admin_user';
      readonly userId: string;
      readonly sessionId: string;
      readonly email: string;
      readonly username: string;
      readonly displayName: string;
      readonly avatarUrl: string | null;
      readonly label: string;
    };

export type AnnouncementLevel = 'info' | 'warn' | 'success' | 'danger';
export type DownloadPlatform = 'windows' | 'macos' | 'android';

export interface PlatformDownloadRelease {
  version: string;
  labelZh: string;
  labelEn: string;
  githubUrl: string;
  cnbUrl: string;
}

export type SiteDownloadsConfig = Record<DownloadPlatform, PlatformDownloadRelease>;

export interface SiteAnnouncementConfig {
  enabled: boolean;
  level: AnnouncementLevel;
  textZh: string;
  textEn: string;
  linkUrl: string | null;
  linkLabelZh: string | null;
  linkLabelEn: string | null;
  dismissible: boolean;
}

export interface SiteConfigPayload {
  downloads: SiteDownloadsConfig;
  announcement: SiteAnnouncementConfig;
}

export interface PublicSiteConfigDocument {
  version: number;
  source: 'database' | 'default';
  updatedAtMs: number | null;
  config: SiteConfigPayload;
}

export interface AdminSiteConfigDocument {
  version: number;
  source: 'database' | 'default' | 'corrupted_fallback';
  corrupted: boolean;
  updatedAtMs: number | null;
  updatedByLabel: string | null;
  config: SiteConfigPayload;
}

export type SiteConfigDocument = AdminSiteConfigDocument;

export interface SiteConfigRevisionView {
  id: string;
  version: number;
  updatedByUserId: string | null;
  updatedByLabel: string;
  createdAtMs: number;
  config: SiteConfigPayload;
}

export type AdminAuditAction =
  | 'redemption_codes.create'
  | 'redemption_codes.disable'
  | 'subscription.grant'
  | 'wallet.topup'
  | 'wallet.usage'
  | 'wallet.quota'
  | 'sandbox.evict.requested'
  | 'sandbox.evict'
  | 'sandbox.evict.failed'
  | 'sandbox.evict.indeterminate'
  | 'device.revoke'
  | 'wal.replay.requested'
  | 'wal.replay'
  | 'wal.replay.failed'
  | 'wal.replay.indeterminate'
  | 'site_config.update';

export type AdminAuditTargetType =
  | 'redemption_code'
  | 'subscription'
  | 'user'
  | 'billing_account'
  | 'space'
  | 'device'
  | 'wal'
  | 'site_config';

export interface AdminAuditLogView {
  id: string;
  actorType: 'admin_token' | 'admin_user';
  actorUserId: string | null;
  actorLabel: string;
  action: AdminAuditAction | string;
  targetType: AdminAuditTargetType | string;
  targetId: string | null;
  summary: string;
  payload: Record<string, unknown>;
  requestId: string | null;
  createdAtMs: number;
}
