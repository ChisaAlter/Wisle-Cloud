/**
 * Unified `/dsh-bots` HTTP router:
 * - `GET  /dsh-bots/assets/mascots/<filename>` — Whitelisted immutable mascot assets (pre-auth)
 * - `POST /dsh-bots/webhooks/<id>`             — HMAC-SHA256 signed inbound webhooks (pre-auth)
 * - `GET  /dsh-bots/events`                    — Real-time SSE (`event: bots:changed`)
 * - `POST /dsh-bots/rpc`                       — JSON RPC dispatcher (`{ method, params }` -> `{ ok, result | error }`)
 */
import {
  BOT_ALL_TEMPLATES,
  searchTemplates,
} from '../../src/shared/index.js';
import { diffPromptSnapshots, inspectPrompt } from './prompt-engine.js';
import { formatImChannelRouteFields } from './im-routes.js';
import { resolveEffectiveBotPermission } from './permission-sync.js';
import { buildBotsHttpHandler } from './rpc-http.js';
import { continueLegacyTask, legacyProjectHistory } from './service-legacy-projects.js';
import { buildItemRpcHandlers, buildWorkPublishRpcHandlers } from './rpc-work-items.js';
import { buildTaskDeckRpcHandlers } from './rpc-task-deck.js';
import { scanTextForSecrets } from './share-import-service.js';
import { listAcpCodingWorkers } from './acp-worker-bridge.js';
import { getBotView, validateWritableDirsRpc } from './runtime-live-wiring.js';
import { readCordisService } from './cordis-service.js';

/** @param {any} ctx */
function resolveRegisteredWorkspaceDirs(ctx) {
  const reg = readCordisService(ctx, 'workspaceRegistry');
  if (typeof reg?.list !== 'function') return [];
  try {
    return reg.list().map((w) => w?.path).filter((p) => typeof p === 'string' && p.trim());
  } catch {
    return [];
  }
}

/** @param {any} raw */
function formatPromptSnapshotForUi(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const systemPrompt = [raw.identityPrompt, raw.memoryPrompt].filter(Boolean).join('\n\n');
  const tools = Array.isArray(raw.toolsUsed) && raw.toolsUsed.length > 0
    ? raw.toolsUsed
    : (Array.isArray(raw.availableTools) ? raw.availableTools : []);
  return {
    ...raw,
    at: raw.capturedAt ?? raw.at ?? null,
    systemPrompt,
    systemChars: raw.charCount ?? systemPrompt.length,
    tools,
  };
}

/** @param {Record<string, any> | null | undefined} memberSessions @param {string | null} botId @param {string | null} tid @param {Set<string>} ids */
function collectMemberSessionChatIds(memberSessions, botId, tid, ids) {
  for (const [key, sid] of Object.entries(memberSessions ?? {})) {
    if (typeof sid !== 'string' || !sid.trim()) continue;
    const colonIdx = key.indexOf(':');
    const keyBotId = colonIdx === -1 ? key : key.slice(0, colonIdx);
    const keyThreadId = colonIdx === -1 ? '' : key.slice(colonIdx + 1);
    if (botId && keyBotId !== botId) continue;
    if (tid !== null && keyThreadId !== tid) continue;
    ids.add(sid.trim());
  }
}

/** @param {Record<string, any> | null | undefined} formerSessions @param {string | null} botId @param {Set<string>} ids */
function collectFormerSessionChatIds(formerSessions, botId, ids) {
  for (const [keyBotId, entries] of Object.entries(formerSessions ?? {})) {
    if (botId && keyBotId !== botId) continue;
    for (const sid of Array.isArray(entries) ? entries : []) {
      if (typeof sid === 'string' && sid.trim()) ids.add(sid.trim());
    }
  }
}

/** @param {any} group @param {string | null} botId @param {string | null} threadId */
function collectGroupChatIds(group, botId = null, threadId = null) {
  /** @type {Set<string>} */
  const ids = new Set();
  const tid = typeof threadId === 'string' && threadId.trim() ? threadId.trim() : null;
  collectMemberSessionChatIds(group?.memberSessionIds, botId, tid, ids);
  if (tid === null) {
    collectFormerSessionChatIds(group?.formerSessionIds, botId, ids);
  }
  return [...ids];
}

/** @param {any} p */
function buildUpNextSeenOptions(p) {
  const suggestionId = p?.suggestionId ?? (p?.botId ? p?.id : undefined);
  return {
    ...(suggestionId ? { id: suggestionId, suggestionId } : {}),
    ...(Array.isArray(p?.ids) ? { ids: p.ids } : {}),
  };
}

/** @param {Record<string, any>} query @param {any} p */
function applyGroupItemsPagination(query, p) {
  if (Array.isArray(p?.uids)) query.uids = p.uids;
  if (p?.closedOnly === true) query.closedOnly = true;
  if (p?.closedCursor !== undefined) query.closedCursor = p.closedCursor;
  if (p?.cursor !== undefined) query.cursor = p.cursor;
}

/** @param {any} p @param {any} group */
function buildGroupItemsQuery(p, group) {
  const scope = p?.scope === 'all' ? 'all' : 'group';
  const memberBotIds = Array.isArray(group.botIds) ? group.botIds : [];
  const filterBotId = p?.botId ? String(p.botId).trim() : null;
  const targetBotIds = filterBotId
    ? (memberBotIds.includes(filterBotId) ? [filterBotId] : [])
    : memberBotIds;
  const chatIds = scope === 'group' ? collectGroupChatIds(group, filterBotId, p?.threadId ?? null) : null;

  /** @type {Record<string, any>} */
  const query = {
    botIds: targetBotIds, limit: p?.limit ?? 100, attentionFirst: true,
    onlyNeedsYou: p?.onlyNeedsYou === true, statuses: p?.statuses,
  };
  if (chatIds !== null) query.chatIds = chatIds;
  applyGroupItemsPagination(query, p);
  return { targetBotIds, query };
}

/** @param {any} p @param {{ groupsStore: any, itemsStore: any }} deps */
function handleGroupItemsRpc(p, { groupsStore, itemsStore }) {
  const groupId = String(p?.groupId ?? p?.id ?? '').trim();
  if (!groupId) throw Object.assign(new Error('groupId is required'), { code: 'invalid_argument' });
  const group = groupsStore.getGroup(groupId);
  if (!group) throw Object.assign(new Error(`Group not found: ${groupId}`), { code: 'not_found' });

  const { targetBotIds, query } = buildGroupItemsQuery(p, group);
  const { items, nextCursor, counts, pending, byBot } = itemsStore.listView(query);
  const total = Object.values(counts).reduce((a, n) => a + n, 0);
  return {
    items: items.map((/** @type {any} */ row) => ({ ...row, botId: row.ownerBotId })),
    counts: { review: 0, ...counts, total, open: total - counts.done - counts.canceled,
      needsYou: pending.needs_you + pending.review, byBot },
    pending, nextCursor,
    latestEventId: itemsStore.latestEventId(targetBotIds),
  };
}

/** @param {any} inspected */
function formatPromptInspectResult(inspected) {
  const snapshots = Array.isArray(inspected.snapshots)
    ? inspected.snapshots.map(formatPromptSnapshotForUi).filter(Boolean)
    : [];
  const latest = snapshots.length > 0 ? snapshots[snapshots.length - 1] : null;
  const livePrompt = [inspected.live?.identityPrompt, inspected.live?.memoryPrompt].filter(Boolean).join('\n\n');
  return {
    ...inspected,
    snapshots,
    latestSnapshot: latest,
    latest,
    systemPrompt: latest?.systemPrompt || livePrompt,
    tools: latest?.tools ?? [],
    linkedSkills: latest?.linkedSkills ?? inspected.live?.linkedSkills ?? [],
    updatedAt: latest?.at ?? null,
  };
}

/** @param {any} diff */
function formatPromptDiffResult(diff) {
  const addedLines = Array.isArray(diff.addedLines) ? diff.addedLines : [];
  const removedLines = Array.isArray(diff.removedLines) ? diff.removedLines : [];
  const addedTools = Array.isArray(diff.toolsAdded) ? diff.toolsAdded : [];
  const removedTools = Array.isArray(diff.toolsRemoved) ? diff.toolsRemoved : [];
  const changed = addedLines.length > 0 || removedLines.length > 0 || addedTools.length > 0 || removedTools.length > 0;
  return {
    ...diff,
    addedTools,
    removedTools,
    changed,
  };
}

/** @param {any} summary */
function formatBudgetUsageResult(summary) {
  return {
    ...summary,
    ...(summary.today ?? {}),
    isOffPeak: summary.peakValley?.isOffPeak,
    nextPeakSwitchMs: summary.peakValley?.msRemaining ?? null,
    nextPeakSwitchAt: summary.peakValley?.nextSwitchMs ?? null,
  };
}

/** @param {any} connectorsService @param {string} botId */
function formatConnectorsListResult(connectorsService, botId) {
  const base = connectorsService.listConnectors(botId);
  const routeDoc = connectorsService.listChannelBotRoutes?.() ?? {};
  const allRoutes = routeDoc.routes ?? {};
  /** @type {Record<string, string>} */
  const routes = {};
  for (const [key, entry] of Object.entries(allRoutes)) {
    if (entry && entry.targetKind !== 'group' && typeof entry.botId === 'string' && entry.botId) {
      routes[key] = entry.botId;
    }
  }
  const imChannels = Array.isArray(base.imChannels)
    ? base.imChannels.map((/** @type {any} */ ch) => formatImChannelRouteFields(ch, allRoutes, routes))
    : [];
  return { ...base, routes, channelRoutes: allRoutes, imChannels };
}

/** @param {unknown} rawName */
function sanitizeRecordedSkillSlug(rawName) {
  const cleaned = String(rawName ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9-_]+/gu, '-')
    .replace(/^-+|-+$/gu, '')
    .slice(0, 64);
  return cleaned || 'recorded-skill';
}

/** @param {any} runtime @param {any} p */
function saveRecordedSkillToBot(runtime, p) {
  const botId = p?.botId ?? p?.id;
  const skillMd = String(p?.skillMd ?? p?.markdown ?? p?.content ?? '').trim();
  if (!skillMd) {
    throw Object.assign(new Error('skillMd content is required'), { code: 'invalid_argument' });
  }
  const findings = scanTextForSecrets(skillMd, 'SKILL.md');
  if (findings.length > 0) {
    throw Object.assign(
      new Error('Plaintext secret detected in recorded skill draft; redact before saving'),
      { code: 'secret_detected', data: { findings } },
    );
  }
  const slug = sanitizeRecordedSkillSlug(p?.name);
  const relPath = `skills/${slug}/SKILL.md`;
  runtime.botsService.filesWrite(botId, relPath, `${skillMd}\n`);
  runtime.eventBus?.emit({ botIds: [String(botId)], kinds: ['bot'] });
  return { ok: true, botId: String(botId), name: slug, path: relPath };
}

/** @param {any} runtime @param {string} trigger */
function scheduleOwedMailReconcile(runtime, trigger) {
  const reconciler = runtime.mailReconciler;
  if (!reconciler || typeof reconciler.reconcileOwedMail !== 'function') return;
  /** @param {unknown} error @param {Record<string, any>} [extra] */
  const reportErr = (error, extra = {}) => {
    if (typeof runtime.onError === 'function') {
      runtime.onError(error, { phase: 'mail_reconciler', trigger, ...extra });
      return;
    }
    console.error('[dsh-bots:mail-reconciler]', trigger, error instanceof Error ? error.message : String(error), extra);
  };
  void Promise.resolve()
    .then(() => {
      if (runtime.isClosed?.()) return null;
      return reconciler.reconcileOwedMail();
    })
    .then((outcome) => {
      if (outcome && outcome.ok === false && outcome.failedGroups > 0) {
        reportErr(new Error(`owedMail reconcile had ${outcome.failedGroups} failed group(s)`), {
          errors: outcome.errors,
        });
      }
    })
    .catch((error) => {
      reportErr(error);
    });
}

/** @param {any} runtime @param {string} reason */
function triggerOwedMail(runtime, reason) {
  if (runtime.hasCustomWakeBot) {
    scheduleOwedMailReconcile(runtime, reason);
  } else {
    void runtime.sessionRuntime?.sendOwedMail?.().catch(() => {
      /* Best-effort owed mail send. */
    });
  }
}

/** @param {any} runtime @param {any} botId @param {string | null} scope @param {any} p */
function resolveSearchProjectId(runtime, botId, scope, p) {
  if (p?.projectId !== undefined && p?.projectId !== null) return p.projectId;
  if (scope === 'project' && p?.scopeId !== undefined && p?.scopeId !== null) return p.scopeId;
  const bot = botId && runtime.botsStore?.getBot ? runtime.botsStore.getBot(String(botId)) : null;
  return bot?.projectId ?? null;
}

/** @param {any} runtime @param {any} memoryService @param {any} p */
async function handleMemorySearchRpc(runtime, memoryService, p) {
  const rawScope = typeof p?.scope === 'string' ? p.scope.trim().toLowerCase() : '';
  const scope = !rawScope || rawScope === 'all' ? null : rawScope;
  const botId = p?.botId ?? p?.id ?? null;
  const groupId = p?.groupId ?? (scope === 'team' ? (p?.scopeId ?? null) : null);
  const projectId = resolveSearchProjectId(runtime, botId, scope, p);
  const results = await Promise.resolve(
    memoryService.searchMemory({ botId, scope, groupId, projectId, query: p?.query ?? '', limit: p?.limit ?? 20 }),
  );
  return { results, hits: results };
}

/**
 * @param {any} runtime
 * @returns {Record<string, (p: any) => any>}
 */
function buildMemoryAndGovernanceRpcHandlers(runtime) {
  const { botsService, memoryService, budgetService, mcpManager } = runtime;
  /** @param {any} p */
  const readTeam = (p) => memoryService.readTeamMemory(p?.groupId ?? p?.id);
  /** @param {any} p */
  const writeTeam = (p) => memoryService.writeTeamMemory(p?.groupId ?? p?.id, p?.content ?? '');

  return /** @type {Record<string, (p: any) => any>} */ ({
    // Prompt inspector & diff
    'bots.prompt.inspect': (p) => formatPromptInspectResult(inspectPrompt(runtime, p?.botId ?? p?.id)),
    'bots.prompt.diff': (p) => formatPromptDiffResult(
      diffPromptSnapshots(runtime, p?.botId ?? p?.id, p?.fromIdx, p?.toIdx),
    ),

    // Budget & peak/off-peak usage
    'bots.budget.get': (p) => budgetService.getBudget(p?.botId ?? p?.id),
    'bots.budget.set': (p) => budgetService.setBudget(p?.botId ?? p?.id, p?.patch ?? p),
    'bots.budget.usage': (p) => formatBudgetUsageResult(
      budgetService.getBudgetSummary(p?.botId ?? p?.id, { dayUtc: p?.dayUtc, days: p?.days }),
    ),

    // Crew adoption & Decisions TSV
    'bots.crew.list': (p) => botsService.listCrewAdoptions({
      botId: p?.botId ?? p?.id ?? null,
      status: p?.status ?? 'active',
    }),
    'bots.crew.candidates': (p) => botsService.listCrewCandidates(p?.botId),
    'bots.crew.adopt': (p) => botsService.adoptSession(p?.botId ?? p?.id, p),
    'bots.crew.release': (p) => botsService.releaseCrewSession(p?.sessionId ?? p?.id, p),
    'bots.decisions.read': (p) => botsService.decisionsRead(p?.botId ?? p?.id, p?.itemUid ?? p?.uid ?? p?.itemId),
    'bots.decisions.append': (p) => botsService.decisionsAppend(
      p?.botId ?? p?.id,
      p?.itemUid ?? p?.uid ?? p?.itemId,
      p?.row ?? p,
    ),

    // Memory (Capy five-way routing: NOTES.md + FTS5 + team memory; no legacy tidyUp or 90d history)
    'bots.memory.list': (p) => botsService.memoryList(p?.botId ?? p?.id),
    'bots.memory.read': (p) => botsService.memoryList(p?.botId ?? p?.id),
    'bots.memory.add': (p) => botsService.memoryAdd(p?.botId ?? p?.id, p),
    'bots.memory.edit': (p) => botsService.memoryEdit(p?.botId ?? p?.id, p),
    'bots.memory.forget': () => {
      throw Object.assign(
        new Error('bots.memory.forget has been retired; update NOTES.md via bots.memory.edit or bots.files.write'),
        { code: 'method_retired' },
      );
    },
    'bots.memory.slim': (p) => botsService.memorySlim(p?.botId ?? p?.id, p ?? {}),
    'bots.memory.unforget': (p) => botsService.memoryUnforget(p?.botId ?? p?.id, p?.match ?? p?.text ?? ''),
    'bots.memory.search': (p) => handleMemorySearchRpc(runtime, memoryService, p),
    'bots.memory.teamRead': readTeam,
    'bots.memory.team.read': readTeam,
    'bots.memory.teamWrite': writeTeam,
    'bots.memory.team.write': writeTeam,

    // Per-Bot MCP tools problems
    'bots.tools.problems': (p) => mcpManager.listBotToolsProblems(p?.botId ?? p?.id ?? null),
  });
}

/**
 * Build the complete method dispatch table mapping every `bots.*` RPC method
 * to the runtime services.
 * @param {any} runtime
 * @returns {Record<string, (p: any) => any>}
 */
export function buildRpcDispatchTable(runtime) {
  const {
    ctx,
    botsService,
    sessionRuntime,
    itemsStore,
    groupsStore,
    lookAroundService,
    groupsService,
    automationsService,
    connectorsService,
    shareImportService,
    workStore,
  } = runtime;

  const ownerActor = { kind: 'owner' };

  /** @type {Record<string, (p: any) => any>} */
  const table = {
    // Global & list
    'bots.list': () => botsService.listBotsView(),
    'bots.get': (p) => getBotView(runtime, p?.botId ?? p?.id),
    'bots.writableDirs.validate': (p) => validateWritableDirsRpc(p, { dshHome: runtime.dshHome }),
    'bots.settings.get': () => botsService.getGlobalSettings(),
    'bots.settings.set': (p) => botsService.updateGlobalSettings(p),
    'bots.settings.update': (p) => botsService.updateGlobalSettings(p),
    'bots.roster': () => botsService.roster(),
    'bots.models': () => sessionRuntime.listModels(),
    'bots.agentChoices': () => sessionRuntime.listModels(),
    'bots.workerAgents': () => ({ workers: listAcpCodingWorkers(runtime) }),
    'bots.templates.suggest': (p) => searchTemplates(p?.query ?? '', p?.category ?? 'all'),
    'bots.templates.list': () => BOT_ALL_TEMPLATES,
    'bots.projects.list': () => botsService.listProjects(),
    'bots.projects.history': (p) => legacyProjectHistory(runtime, p),
    'bots.projects.continue': (p) => {
      const result = continueLegacyTask(runtime, p, ownerActor);
      if (!result.deduplicated) {
        runtime.eventBus.emit({ botIds: [result.item.ownerBotId], kinds: ['items'] });
        triggerOwedMail(runtime, 'legacy_project');
      }
      return result;
    },
    'bots.permissions.resolved': (p) => {
      const botId = p?.botId ?? p?.id ?? null;
      const bot = botId ? runtime.botsStore?.getBot?.(String(botId)) : null;
      if (botId && !bot) {
        throw Object.assign(new Error(`Bot not found: ${botId}`), { code: 'bot_not_found' });
      }
      return resolveEffectiveBotPermission(bot, ctx);
    },

    // Bot lifecycle
    'bots.create': (p) => botsService.createBot(p),
    'bots.update': async (p) => {
      const targetId = p?.botId ?? p?.id;
      const wasPaused = Boolean(runtime.botsStore?.getBot?.(targetId)?.paused);
      const updated = await botsService.updateBot(targetId, p?.patch ?? p, { skipUnpauseMail: true });
      if (wasPaused && updated?.paused === false) {
        triggerOwedMail(runtime, 'unpause');
      }
      return updated;
    },
    'bots.delete': (p) => botsService.deleteBot(p?.botId ?? p?.id, { deleteFolder: p?.deleteFolder === true }),
    'bots.kickoff.retry': (p) => sessionRuntime.retryKickoff(p?.botId ?? p?.id, p),
    'bots.kickoff.dismiss': (p) => sessionRuntime.dismissKickoff(p?.botId ?? p?.id, p),
    'bots.takeOver': (p) => sessionRuntime.takeOverWorkspace(p?.botId ?? p?.id, p),
    'bots.createOffer': (p) => botsService.createBot({
      ...p,
      ...(p?.purpose && !p?.description ? { description: p.purpose } : {}),
      fromOffer: p?.fromOffer ?? (p?.fromBotId
        ? { proposerBotId: p.fromBotId, purpose: p.purpose, offerId: p.offerId }
        : p),
    }),

    // Avatar
    'bots.avatar.read': (p) => botsService.avatarRead(p?.botId ?? p?.id),
    'bots.avatar.upload': (p) => botsService.avatarUpload(p?.botId ?? p?.id, p?.base64Png ?? p?.dataUrl ?? p?.image),

    // Chats & activity
    'bots.chat.open': (p) => sessionRuntime.openHomeChat(p?.botId ?? p?.id, p),
    'bots.chat.reset': (p) => sessionRuntime.resetHomeChat(p?.botId ?? p?.id, {
      sessionId: p?.sessionId ?? p?.chatId,
      forceStopWorkers: p?.forceStopWorkers === true,
    }),
    'bots.chat.delete': (/** @type {any} */ p) => botsService.deleteChat(
      p?.botId ?? p?.id,
      p?.sessionId ?? p?.chatId,
      { forceStopWorkers: p?.forceStopWorkers === true },
    ),
    'bots.session.start': (p) => sessionRuntime.startSideChat(p?.botId ?? p?.id, p),
    'bots.chats': (p) => sessionRuntime.listChats(p?.botId ?? p?.id, p),
    'bots.chats.own': (p) => sessionRuntime.listChats(p?.botId ?? p?.id, { includeClosed: false }),
    'bots.chats.search': (p) => sessionRuntime.searchChats(p),
    'bots.chats.seen': (p) => sessionRuntime.markSeen(p?.sessionId ?? p?.chatId, p?.botId ?? p?.id),
    'bots.chats.unseen': (p) => sessionRuntime.markUnseen(p?.sessionId ?? p?.chatId),
    'bots.chats.sweepQuiet': (p) => sessionRuntime.sweepQuietChats(p ?? {}),
    'bots.chatTree': (p) => sessionRuntime.buildChatTree(p?.botId ?? p?.id),
    'bots.activity': (p) => sessionRuntime.buildActivity(p?.botId ?? p?.id),
    'bots.request.outcome': (p) => workStore.getRequestOutcome(p?.messageId),

    // SOUL & files
    'bots.soul.read': (p) => botsService.soulRead(p?.botId ?? p?.id),
    'bots.soul.write': (p) => botsService.soulWrite(p?.botId ?? p?.id, {
      content: p?.content ?? p?.text,
      expectedSignature: p?.expectedSignature,
    }),
    'bots.files.list': (p) => botsService.filesList(p?.botId ?? p?.id, p?.subDir ?? p?.path ?? ''),
    'bots.files.read': (p) => botsService.filesRead(p?.botId ?? p?.id, p?.path ?? p?.relPath),
    'bots.files.write': (p) => botsService.filesWrite(p?.botId ?? p?.id, p?.path ?? p?.relPath, p?.content),

    ...buildMemoryAndGovernanceRpcHandlers(runtime),
    ...buildItemRpcHandlers(runtime, ownerActor, triggerOwedMail, scheduleOwedMailReconcile),
    ...buildWorkPublishRpcHandlers(runtime, ownerActor),
    ...buildTaskDeckRpcHandlers(runtime),

    // Look Around & Up Next
    'bots.lookAround.lookNow': (p) => lookAroundService.lookNow(p?.botId ?? p?.id, undefined, {
      isBackground: p?.isBackground === true,
      background: p?.background === true,
    }),
    'bots.lookAround.set': (p) => lookAroundService.setConfig(p?.botId ?? p?.id, p?.patch ?? p),
    'bots.upNext.list': (p) => lookAroundService.getState(p?.botId ?? p?.id),
    'bots.upNext.seen': (p) => lookAroundService.markSeen(p?.botId ?? p?.id, buildUpNextSeenOptions(p)),
    'bots.upNext.unseen': (p) => lookAroundService.markUnseen(p?.botId ?? p?.id, buildUpNextSeenOptions(p)),
    'bots.suggest': (p) => lookAroundService.addSuggestion(p?.botId ?? p?.id, p),
    'bots.suggestions.start': (p) => lookAroundService.startSuggestion(p?.botId, p?.suggestionId ?? p?.id, p),
    'bots.suggestions.dismiss': (p) => lookAroundService.dismissSuggestion(p?.botId, p?.suggestionId ?? p?.id),

    // Multi-bot Groups
    'bots.groups.list': () => groupsService.list(),
    'bots.groups.create': (p) => groupsService.create(p),
    'bots.groups.update': (p) => groupsService.update(p),
    'bots.groups.rename': (p) => {
      if (typeof groupsService?.renameGroup !== 'function') {
        throw Object.assign(new Error('groupsService.renameGroup is unavailable'), { code: 'not_implemented' });
      }
      return groupsService.renameGroup(p);
    },
    'bots.groups.delete': (p) => groupsService.delete(p),
    'bots.groups.reorder': (p) => groupsService.reorder(p?.orderedIds ?? p?.ids ?? []),
    'bots.groups.read': (p) => groupsService.read(p),
    'bots.groups.messages': (p) => groupsService.read(p),
    'bots.groups.send': (p) => groupsService.send(p),
    'bots.groups.approvePlan': (p) => groupsService.approveGroupPlan(p),
    'bots.groups.stop': (p) => groupsService.stop(p),
    'bots.groups.newThread': (p) => groupsService.newThread(p),
    'bots.groups.items': (/** @type {any} */ p) => handleGroupItemsRpc(p, { groupsStore, itemsStore }),

    // Per-Bot MCP Tools, Skill Projects & Work
    'bots.tools.list': (p) => botsService.toolsList(p?.botId ?? p?.id),
    'bots.tools.add': (p) => botsService.toolsAdd(p?.botId ?? p?.id, p?.server ?? p, { expectedVersion: p?.expectedVersion }),
    'bots.tools.update': (p) => botsService.toolsUpdate(p?.botId ?? p?.id, p?.name, p?.patch ?? p?.server ?? p, { expectedVersion: p?.expectedVersion }),
    'bots.tools.remove': (p) => botsService.toolsRemove(p?.botId ?? p?.id, p?.name, { expectedVersion: p?.expectedVersion }),
    'bots.tools.details': (p) => botsService.toolsDetails(p?.botId ?? p?.id, p?.name),
    'bots.skillProjects.scan': (p) => botsService.scanSkillProjects(
      Array.isArray(p?.dirs) ? p.dirs : resolveRegisteredWorkspaceDirs(ctx),
    ),
    'bots.work.list': (p) => workStore.listWork({ botId: p?.botId, openOnly: p?.openOnly === true }),
    'bots.work.stop': (/** @type {any} */ p) => botsService.stopWork(p?.botId ?? p?.id, p?.workId ?? p?.dispatchId ?? p?.sessionId, { sessionId: p?.sessionId ?? null }),
    'bots.work.forget': (p) => workStore.forgetWork(p?.botId, p?.source ?? 'app', p?.externalId ?? p?.sessionId),

    // Automations & Waits
    'bots.automations.list': (p) => automationsService.list(p),
    'bots.automations.create': (p) => automationsService.create(p),
    'bots.automations.update': (p) => automationsService.update(p?.id, p?.patch ?? p),
    'bots.automations.delete': (p) => automationsService.delete(p?.id),
    'bots.automations.runNow': (p) => automationsService.runNow(p?.id, {
      background: p?.background === true,
    }),
    'bots.automations.cancelWait': (p) => automationsService.cancelWait(p?.botId, p?.waitId ?? p?.id),
    'bots.automations.claims': (p) => ({ claims: automationsService.listClaims(p) }),
    'bots.sendRunAgain': (p) => automationsService.sendRunAgain(p),

    // Connectors, Routes, Webhooks & Access
    'bots.connectors': (p) => formatConnectorsListResult(connectorsService, p?.botId ?? p?.id),
    'bots.connectors.list': (p) => formatConnectorsListResult(connectorsService, p?.botId ?? p?.id),
    'bots.connectors.update': (p) => connectorsService.updateConnectors(p?.botId ?? p?.id, p?.patch ?? p),
    'bots.connectors.setRoute': (p) => connectorsService.setChannelBotRoute(p),
    'bots.connectors.setTaskEnabled': (p) => connectorsService.setChannelTaskEnabled(p),
    'bots.connectors.routes': () => connectorsService.listChannelBotRoutes(),
    'bots.connectors.webhooks.list': (p) => ({ webhooks: connectorsService.listWebhooks(p?.botId ?? p?.id) }),
    'bots.connectors.webhooks.create': (p) => connectorsService.createWebhook(p?.botId ?? p?.id, p),
    'bots.connectors.webhooks.delete': (p) => {
      const botId = typeof p?.botId === 'string' && p.botId.trim() ? p.botId.trim() : '';
      if (!botId) {
        throw Object.assign(new Error('botId is required'), { code: 'invalid_argument' });
      }
      return connectorsService.deleteWebhook(botId, p?.webhookId ?? p?.id);
    },
    'bots.access.list': (p) => connectorsService.listAccessRequests(p),
    'bots.access.decide': (p) => connectorsService.decideAccessRequest(p),
    'bots.access.redeem': (p) => connectorsService.redeemAccessToken(p),

    // Skill Recorder & Desktop Pet Voice bridges
    'bots.skill.recordDraft': (p) => runtime.recordSkillDraft(p),
    'bots.skill.recordSave': (p) => saveRecordedSkillToBot(runtime, p),
    'bots.voice.state': () => runtime.voiceState(),
    'bots.voice.toggle': (p) => runtime.voiceToggle(p?.enabled),

    // Sharing & Import
    'bots.share.prepare': (p) => shareImportService.prepareShare(p?.botId ?? p?.id, p),
    'bots.share.export': (p) => shareImportService.prepareShare(p?.botId ?? p?.id, p),
    'bots.share.review': (p) => shareImportService.reviewPackage(p?.packageJson ?? p?.manifest ?? p),
    'bots.share.import': (p) => shareImportService.executeImport(p),
    'bots.import.sources': () => shareImportService.scanImportSources(),
    'bots.import.execute': (p) => shareImportService.executeImport(p),
  };
  return table;
}

/**
 * Create the `/dsh-bots` HTTP request handler (usable both in Harness `webServer`
 * and directly in Node HTTP integration tests).
 * @param {any} runtime
 * @param {{ mascotsDir?: string, requestRejection?: (req: any) => number | undefined }} [options]
 */
export function createBotsHttpHandler(runtime, options = {}) {
  return buildBotsHttpHandler(runtime, buildRpcDispatchTable(runtime), options);
}
