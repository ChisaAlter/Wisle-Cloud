import { Hono, type MiddlewareHandler } from 'hono';
import { z } from 'zod';
import { AppError } from '../../shared/errors.js';
import { okJson, parseJsonBody, type AppEnv } from '../../shared/http.js';
import type { FailoverAndImGatewayService } from './failover-gateway.js';
import type { BotPlacementService } from './placement-service.js';
import type { BotWakeScheduler } from './wake-scheduler.js';

const UpsertBotPlacementSchema = z.object({
  folder: z.string().min(1).max(128),
  name: z.string().min(1).max(200).optional(),
  activeHostKind: z.enum(['local', 'cloud-sandbox', 'cloud-local-target']).optional(),
  activeHostId: z.string().min(1).max(128).nullable().optional(),
  targetInstanceId: z.string().min(1).max(128).nullable().optional(),
  leaseEpoch: z.number().int().min(1).optional(),
  leaseTtlMs: z.number().int().min(1000).max(3_600_000).optional(),
  currentRootDigest: z.string().min(1).max(128).nullable().optional(),
  homeLogicalChatId: z.string().min(1).max(128).nullable().optional(),
  activeRawSessionId: z.string().min(1).max(128).nullable().optional(),
  hostState: z.enum(['active', 'switching', 'offline', 'retired', 'taken_over']).optional(),
  autoFailoverEnabled: z.boolean().optional(),
});

const RenewBotLeaseSchema = z.object({
  leaseEpoch: z.number().int().min(1),
  hostId: z.string().min(1).max(128).optional(),
  targetInstanceId: z.string().min(1).max(128).optional(),
  ttlMs: z.number().int().min(1000).max(3_600_000).optional(),
});

const FencingCheckSchema = z.object({
  leaseEpoch: z.number().int().min(1),
  actionKind: z.string().min(1).max(64),
  hostId: z.string().min(1).max(128).optional(),
  targetInstanceId: z.string().min(1).max(128).optional(),
  slotKey: z.string().min(1).max(256).optional(),
  automationId: z.string().min(1).max(128).optional(),
  slotAt: z.union([z.string().min(1).max(128), z.number().finite()]).optional(),
});

const SyncWakeSchedulesSchema = z.object({
  schedules: z.array(
    z.object({
      automationId: z.string().min(1).max(128),
      nextRunAtMs: z.number().int().min(0),
      enabled: z.boolean().optional(),
      definitionVersion: z.number().int().min(1).optional(),
    }),
  ),
});

const TickWakeSchedulerSchema = z.object({
  nowMs: z.number().int().min(0).optional(),
});

const SubmitWorkerReceiptSchema = z.object({
  dispatchId: z.string().min(1).max(128),
  leaseEpoch: z.number().int().min(1),
  outcome: z.string().min(1).max(64),
  result: z.record(z.string(), z.unknown()).optional(),
});

const SubmitGroupDeliverySchema = z.object({
  deliveryId: z.string().min(1).max(128),
  senderBotId: z.string().min(1).max(128),
  targetBotId: z.string().min(1).max(128),
  targetEpoch: z.number().int().min(1),
  payloadDigest: z.string().min(1).max(128),
  payload: z.unknown().optional(),
});

const RecordCheckpointSchema = z.object({
  leaseEpoch: z.number().int().min(1),
  rootDigest: z.string().min(1).max(256),
  watermarks: z.record(z.string(), z.unknown()).optional(),
  replicatedToCloud: z.boolean().optional(),
});

const FailoverChannelDescriptorSchema = z.object({
  channel: z.string().min(1).max(128),
  transport: z.enum(['webhook', 'polling', 'long_connection', 'managed_gateway']).optional(),
  longConnection: z.boolean().optional(),
  managedByControlPlane: z.boolean().optional(),
  exclusiveConsumerSupported: z.boolean().optional(),
});

const FailoverTakeoverSchema = z.object({
  operationId: z.string().min(1).max(128).optional(),
  targetInstanceId: z.string().min(1).max(128).optional(),
  gracePeriodMs: z.number().int().min(0).max(86_400_000).optional(),
  allowOfflineAuthoritativeExecution: z.boolean().optional(),
  channels: z.array(FailoverChannelDescriptorSchema).optional(),
  reason: z.string().min(1).max(256).optional(),
});

const IngestImInboundSchema = z.object({
  botId: z.string().min(1).max(128),
  channel: z.string().min(1).max(128),
  accountId: z.string().min(1).max(256),
  conversationId: z.string().min(1).max(256),
  eventId: z.string().min(1).max(256),
  payload: z.unknown().optional(),
});

const DispatchImOutboundSchema = z.object({
  botId: z.string().min(1).max(128),
  leaseEpoch: z.number().int().min(1),
  channel: z.string().min(1).max(128),
  businessKey: z.string().min(1).max(256),
  payloadDigest: z.string().min(1).max(256),
  providerOutcome: z.enum(['sent', 'unknown', 'failed']).optional(),
  providerReceiptId: z.string().min(1).max(256).nullable().optional(),
  errorMessage: z.string().max(1000).nullable().optional(),
});

const ResolvePendingOutboundSchema = z.object({
  resolution: z.enum(['reconciled', 'failed']),
  providerReceiptId: z.string().min(1).max(256).nullable().optional(),
  errorMessage: z.string().max(1000).nullable().optional(),
});

const SubmitReconcileItemSchema = z.object({
  dataType: z.enum([
    'messages_draft',
    'soul_notes_three_way',
    'journal_tsv_work_items',
    'im_inbox_outbox',
  ]),
  payload: z.unknown(),
  status: z.enum(['open', 'resolved']).optional(),
  resolution: z.unknown().optional(),
});

const SubmitReconcileSchema = z.object({
  clientLeaseEpoch: z.number().int().min(1).optional(),
  baseRootDigest: z.string().min(1).max(256).nullable().optional(),
  items: z.array(SubmitReconcileItemSchema).optional(),
});

async function parseOptionalJsonBody<T extends z.ZodTypeAny>(
  c: { req: { text(): Promise<string> } },
  schema: T,
): Promise<z.infer<T>> {
  const rawText = await c.req.text();
  if (!rawText.trim()) {
    return schema.parse({});
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawText);
  } catch {
    throw new AppError({
      code: 'VALIDATION_ERROR',
      status: 400,
      message: 'Malformed JSON body',
    });
  }
  return schema.parse(parsed);
}

export function createBotRoutes(deps: {
  botPlacements: BotPlacementService;
  wakeScheduler?: BotWakeScheduler;
  failoverGateway?: FailoverAndImGatewayService;
  requireAuth: MiddlewareHandler<AppEnv>;
}): Hono<AppEnv> {
  const router = new Hono<AppEnv>();
  router.use('*', deps.requireAuth);

  // Register static sub-path before /:spaceId/bots/:botId to prevent route shadowing.
  router.post('/:spaceId/bots/wake-scheduler/tick', async (c) => {
    if (!deps.wakeScheduler) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'BotWakeScheduler is not enabled',
      });
    }
    const auth = c.get('auth');
    const rawText = await c.req.text();
    const body = rawText.trim() ? TickWakeSchedulerSchema.parse(JSON.parse(rawText)) : {};
    const result = await deps.wakeScheduler.tickDueSchedules({
      actorUserId: auth.actorUserId,
      spaceId: c.req.param('spaceId'),
      nowMs: body.nowMs,
    });
    return okJson(c, result);
  });

  router.get('/:spaceId/bots', (c) => {
    const auth = c.get('auth');
    const items = deps.botPlacements.listPlacements(auth.actorUserId, c.req.param('spaceId'));
    return okJson(c, { items });
  });

  router.get('/:spaceId/bots/:botId', (c) => {
    const auth = c.get('auth');
    const placement = deps.botPlacements.getPlacementOrThrow(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
    );
    const clientEpochParam = c.req.query('clientEpoch');
    if (clientEpochParam !== undefined) {
      const clientEpoch = Number(clientEpochParam);
      if (!Number.isInteger(clientEpoch) || clientEpoch < 1) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Invalid clientEpoch query parameter',
        });
      }
      return okJson(c, {
        placement,
        stale: clientEpoch !== placement.leaseEpoch,
        authoritativeEpoch: placement.leaseEpoch,
        activeHostKind: placement.activeHostKind,
      });
    }
    return okJson(c, { placement });
  });

  router.put('/:spaceId/bots/:botId/placement', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, UpsertBotPlacementSchema);
    const result = deps.botPlacements.upsertPlacement(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result, result.created ? 201 : 200);
  });

  router.post('/:spaceId/bots/:botId/lease/renew', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RenewBotLeaseSchema);
    const result = deps.botPlacements.renewLease(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result);
  });

  router.post('/:spaceId/bots/:botId/fencing/check', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, FencingCheckSchema);
    const result = deps.botPlacements.checkFencing(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result);
  });

  router.put('/:spaceId/bots/:botId/wake-schedules', async (c) => {
    if (!deps.wakeScheduler) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'BotWakeScheduler is not enabled',
      });
    }
    const auth = c.get('auth');
    const body = await parseJsonBody(c, SyncWakeSchedulesSchema);
    const items = deps.wakeScheduler.syncSchedules(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body.schedules,
    );
    return okJson(c, { items });
  });

  router.get('/:spaceId/bots/:botId/wake-schedules', (c) => {
    if (!deps.wakeScheduler) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'BotWakeScheduler is not enabled',
      });
    }
    const auth = c.get('auth');
    const items = deps.wakeScheduler.listSchedules(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
    );
    return okJson(c, { items });
  });

  router.post('/:spaceId/bots/:botId/worker-receipts', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, SubmitWorkerReceiptSchema);
    const result = deps.botPlacements.submitWorkerReceipt(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result, result.replayed ? 200 : 201);
  });

  router.post('/:spaceId/bot-groups/:groupId/deliver', async (c) => {
    const auth = c.get('auth');
    const body = await parseJsonBody(c, SubmitGroupDeliverySchema);
    const result = deps.botPlacements.submitGroupDelivery(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('groupId'),
      body,
    );
    return okJson(c, result, result.duplicate ? 200 : 201);
  });

  router.get('/:spaceId/bot-groups/:groupId/deliveries', (c) => {
    const auth = c.get('auth');
    const afterSeqParam = c.req.query('afterSeq');
    const afterSeq = afterSeqParam !== undefined ? Number(afterSeqParam) : undefined;
    const items = deps.botPlacements.listGroupDeliveries(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('groupId'),
      afterSeq,
    );
    return okJson(c, { items });
  });

  // ---------------------------------------------------------------------------
  // Phase 3 (G3): Checkpoints, Failover Takeover, Controlled IM Gateway, Reconcile
  // ---------------------------------------------------------------------------

  const requireFailoverGateway = (): FailoverAndImGatewayService => {
    if (!deps.failoverGateway) {
      throw new AppError({
        code: 'RUNTIME_UNAVAILABLE',
        status: 501,
        message: 'FailoverAndImGatewayService is not enabled',
      });
    }
    return deps.failoverGateway;
  };

  router.post('/:spaceId/bots/:botId/checkpoints', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseJsonBody(c, RecordCheckpointSchema);
    const checkpoint = gw.recordCheckpoint(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, { checkpoint }, 201);
  });

  router.get('/:spaceId/bots/:botId/checkpoints/latest', (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const includeUnconfirmed = c.req.query('includeUnconfirmed') === 'true';
    const checkpoint = gw.getLatestCheckpoint(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      { includeUnconfirmed },
    );
    return okJson(c, { checkpoint });
  });

  router.post('/:spaceId/bots/:botId/failover/takeover', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseOptionalJsonBody(c, FailoverTakeoverSchema);
    const result = await gw.executeFailoverTakeover(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result);
  });

  router.post('/:spaceId/bots/:botId/reconcile', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseOptionalJsonBody(c, SubmitReconcileSchema);
    const result = gw.submitReconcile(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      body,
    );
    return okJson(c, result);
  });

  router.get('/:spaceId/bots/:botId/reconcile/conflicts', (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const statusParam = c.req.query('status');
    let status: 'open' | 'resolved' | undefined;
    if (statusParam !== undefined) {
      if (statusParam !== 'open' && statusParam !== 'resolved') {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'status must be "open" or "resolved"',
        });
      }
      status = statusParam;
    }
    const clientEpochParam = c.req.query('clientEpoch');
    let clientLeaseEpoch: number | undefined;
    if (clientEpochParam !== undefined) {
      const parsed = Number(clientEpochParam);
      if (!Number.isInteger(parsed) || parsed < 1) {
        throw new AppError({
          code: 'VALIDATION_ERROR',
          status: 400,
          message: 'Invalid clientEpoch query parameter',
        });
      }
      clientLeaseEpoch = parsed;
    }
    const result = gw.listReconcileConflicts(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('botId'),
      { status, clientLeaseEpoch },
    );
    return okJson(c, result);
  });

  router.post('/:spaceId/im/inbound', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseJsonBody(c, IngestImInboundSchema);
    const result = gw.ingestInboundEvent(auth.actorUserId, c.req.param('spaceId'), body);
    return okJson(c, result, result.duplicate ? 200 : 201);
  });

  router.post('/:spaceId/im/outbound', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseJsonBody(c, DispatchImOutboundSchema);
    const result = gw.dispatchOutboundMessage(auth.actorUserId, c.req.param('spaceId'), body);
    return okJson(c, result, result.replayed ? 200 : 201);
  });

  router.get('/:spaceId/im/outbound/pending-reconcile', (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const botId = c.req.query('botId') || undefined;
    const items = gw.listPendingReconcileOutbound(auth.actorUserId, c.req.param('spaceId'), botId);
    return okJson(c, { items });
  });

  router.post('/:spaceId/im/outbound/:receiptId/resolve', async (c) => {
    const gw = requireFailoverGateway();
    const auth = c.get('auth');
    const body = await parseJsonBody(c, ResolvePendingOutboundSchema);
    const receipt = gw.resolvePendingOutbound(
      auth.actorUserId,
      c.req.param('spaceId'),
      c.req.param('receiptId'),
      body,
    );
    return okJson(c, { receipt });
  });

  return router;
}
