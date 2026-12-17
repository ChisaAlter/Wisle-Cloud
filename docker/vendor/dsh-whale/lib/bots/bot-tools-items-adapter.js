/**
 * Authenticated Bot Tool Adapter for native `bot_item_*` tools.
 * Routes every write through `itemsStore.applyItemCommand(command, botPrincipal)`
 * using the host-resolved bot identity (zero payload actor trust, zero `completeItem`,
 * zero `force=true` bypass; `bot_item_done` submits for host/owner review).
 */
import { genericOutput } from '../shared.js';
import { botItemAskAdvice } from '../../src/shared/bot-item-ask-advice.js';
import { BOT_ITEM_TOOL_SCHEMAS } from '../../src/shared/bot-tools-schema.js';
import { linksOutsideLinkedChains } from './bot-tools-items.js';

/** @param {string} detail */
const okOut = (detail) => ({ ok: true, detail });
/** @param {string} detail */
const errOut = (detail) => ({ ok: false, detail });

/** @param {string} name @param {string} description @param {Record<string, any>} parameters @param {(args: any, exec: any) => Promise<any>} execute */
function makeTool(name, description, parameters, execute) {
  return {
    name,
    description,
    timeoutMs: 20_000,
    parameters,
    output: genericOutput,
    presentCall: () => ({ card: 'generic', title: name, kind: 'other', content: [] }),
    execute,
  };
}

/** @param {any} itemsStore @param {string | number} ref */
function resolveItemUid(itemsStore, ref) {
  const raw = String(ref ?? '').trim();
  const numMatch = /^#?(\d+)$/.exec(raw);
  if (numMatch && itemsStore?.byNumber) {
    const found = itemsStore.byNumber(Number(numMatch[1]));
    if (found) return found.uid;
  }
  return raw;
}

/** @param {any} runtime */
function makeDispatchChainResolver(runtime) {
  return (/** @type {string} */ dispatchRef) => {
    const ref = String(dispatchRef ?? '').trim();
    if (!ref) return '';
    const work = runtime?.workStore?.getWorkByDispatch?.(ref);
    return work ? `${work.botId}\0${work.source}\0${work.externalId}` : ref;
  };
}

/** @param {any} err */
function formatToolError(err) {
  const code = err?.code ? `${err.code}: ` : '';
  return errOut(`${code}${err?.message ?? String(err)}`);
}

/** @param {any} runtime @param {any} caller */
function botAdapterOf(runtime, caller) {
  return runtime.itemsStore.createBotItemAdapter({
    botId: caller.bot.id,
    chatId: caller.sessionId,
  });
}

/** @param {any} runtime @param {any} adapter @param {string} uid @param {string} rawReassign @param {any} args */
function applyBotItemReassign(runtime, adapter, uid, rawReassign, args) {
  const toOwner = rawReassign.toLowerCase() === 'owner';
  let toBot = null;
  if (!toOwner) {
    toBot = runtime.botsStore.getBot(rawReassign) ?? runtime.botsStore.getBotByName?.(rawReassign);
    if (!toBot) return { err: `Target bot not found: ${rawReassign}` };
  }
  const reassignedRes = runtime.itemsStore.reassignItem(uid, {
    toBotId: toOwner ? undefined : toBot.id,
    assigneeKind: toOwner ? 'owner' : 'bot',
    reason: args.reason ?? args.note,
    dshHome: runtime.dshHome,
    botsStore: runtime.botsStore,
  }, adapter.principal.actor);
  return { reassignedRes };
}

/** @param {any} runtime @param {any} latestRes @param {any} reassignedRes */
function emitItemSetUpdates(runtime, latestRes, reassignedRes) {
  const affectedBots = new Set(
    [latestRes?.item?.ownerBotId, reassignedRes?.previousOwnerBotId, reassignedRes?.item?.ownerBotId].filter(Boolean),
  );
  if (affectedBots.size > 0) runtime.eventBus.emit({ botIds: [...affectedBots], kinds: ['items'] });
  if (reassignedRes?.mailQueued) {
    void Promise.resolve(runtime.sessionRuntime?.triggerOwedMail?.()).catch(() => null);
  }
}

/** @param {any} runtime @param {any} caller @param {any} args */
function executeBotItemSet(runtime, caller, args) {
  const adapter = botAdapterOf(runtime, caller);
  const uid = resolveItemUid(runtime.itemsStore, args.id);
  const rawReassign = String(args.reassignTo ?? '').trim();
  const hasReassign = rawReassign.length > 0;
  const hasChanges = [
    args.title, args.description, args.doneMeans, args.status,
    args.waitNote, args.waitUntil, args.comment, args.ask, args.files, args.note,
  ].some((v) => v !== undefined);

  const latestRes = (hasChanges || !hasReassign)
    ? adapter.apply({
        type: 'update', uid, title: args.title, description: args.description, doneMeans: args.doneMeans,
        status: args.status, waitNote: args.waitNote, waitUntil: args.waitUntil,
        comment: args.comment, ask: args.ask, files: args.files,
        reason: hasReassign && args.status !== 'canceled' ? undefined : args.reason,
        note: args.note,
      })
    : null;

  let reassignedRes = null;
  if (hasReassign) {
    const out = applyBotItemReassign(runtime, adapter, uid, rawReassign, args);
    if (out.err) return { err: out.err };
    reassignedRes = out.reassignedRes;
  }

  emitItemSetUpdates(runtime, latestRes, reassignedRes);
  const finalItem = reassignedRes?.item ?? latestRes?.item;
  const needsAskTip = finalItem.status === 'needs_you' && Boolean(args.status === 'needs_you' || args.comment || args.ask);
  const tip = needsAskTip ? botItemAskAdvice({ comment: args.comment, ask: args.ask }) : null;
  return {
    result: {
      uid: finalItem.uid, number: finalItem.number, status: finalItem.status,
      ownerBotId: finalItem.ownerBotId, assigneeKind: finalItem.assigneeKind,
      ...(reassignedRes ? { reassigned: true } : {}),
      ...(tip ? { tip } : {}),
    },
  };
}

/**
 * Build the 8 native `bot_item_*` tools backed by `applyItemCommand`.
 * @param {() => any} getRuntime
 * @param {(runtime: any, exec: any) => { bot: any, sessionId: string } | null} resolveCaller
 */
export function buildZeroTrustBotItemTools(getRuntime, resolveCaller) {
  return [
    makeTool(
      'bot_item_add',
      'Create a new Work Item (deliverable or decision) owned by this bot or another bot via targetBotId.',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_add,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const ownerBotId = args.targetBotId ? String(args.targetBotId).trim() : caller.bot.id;
        const ownerBot = runtime.botsStore.getBot(ownerBotId) ?? runtime.botsStore.getBotByName?.(ownerBotId);
        if (!ownerBot) return errOut(`Target bot not found: ${ownerBotId}`);
        try {
          const res = botAdapterOf(runtime, caller).apply({
            type: 'create',
            ownerBotId: ownerBot.id,
            chatId: ownerBot.id === caller.bot.id ? caller.sessionId : (ownerBot.chatSessionId || caller.sessionId),
            source: { kind: caller.bot.chatSessionId === caller.sessionId ? 'home' : 'chat', title: null },
            madeBy: ownerBot.id !== caller.bot.id ? { botId: caller.bot.id, chatId: caller.sessionId } : null,
            title: args.title,
            description: args.description,
            doneMeans: args.doneMeans,
            status: args.status,
            waitNote: args.waitNote,
            waitUntil: args.waitUntil,
            comment: args.comment,
            ask: args.ask,
            files: args.files,
            links: args.links,
            nodeKind: args.nodeKind,
            parentUid: args.parentUid,
            prerequisites: args.prerequisites,
          });
          runtime.eventBus.emit({ botIds: [ownerBot.id], kinds: ['items'] });
          const tip = res.item.status === 'needs_you'
            ? botItemAskAdvice({ comment: args.comment, ask: args.ask })
            : null;
          return okOut(JSON.stringify({
            uid: res.item.uid,
            number: res.item.number,
            status: res.item.status,
            ...(tip ? { tip } : {}),
          }));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_set',
      'Update fields, status, waiting window, reassignment, or structured needs_you question on an existing Work Item.',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_set,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        try {
          const outcome = executeBotItemSet(runtime, caller, args);
          return outcome.err ? errOut(outcome.err) : okOut(JSON.stringify(outcome.result));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_comment',
      'Post a progress comment, file attachment, or worker summary on a Work Item.',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_comment,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const uid = resolveItemUid(runtime.itemsStore, args.id);
        try {
          const res = botAdapterOf(runtime, caller).apply({
            type: 'comment',
            uid,
            text: args.text,
            ask: args.ask,
            files: args.files,
          });
          runtime.eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
          const tip = res.item.status === 'needs_you' && (args.ask || args.text)
            ? botItemAskAdvice({ text: args.text, ask: args.ask })
            : null;
          return okOut(JSON.stringify({
            uid: res.item.uid,
            eventId: res.event?.eventId ?? null,
            ...(tip ? { tip } : {}),
          }));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_done',
      'Submit a Work Item for host/owner review (bots cannot self-approve directly to done).',
      {
        id: { type: 'string', description: 'Work Item uid or #number.', required: true },
        note: { type: 'string', description: 'Report body or delivery summary for the owner, including sources.' },
        dispatchId: { type: 'string', description: 'Worker dispatch to submit. Required if multiple runs are linked.' },
        candidateDigest: { type: 'string', description: 'Optional frozen candidate tree digest.' },
        candidateOid: { type: 'string', description: 'Optional candidate Git commit OID.' },
        profileId: { type: 'string', description: 'Optional host-configured verify profile id.' },
      },
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const uid = resolveItemUid(runtime.itemsStore, args.id);
        try {
          const adapter = botAdapterOf(runtime, caller);
          const submitCmd = {
            type: 'submit_for_review',
            uid,
            note: args.note,
            dispatchId: args.dispatchId,
            candidateDigest: args.candidateDigest,
            candidateOid: args.candidateOid,
            profileId: args.profileId,
          };
          const res = typeof adapter.submitForReviewAsync === 'function'
            ? await adapter.submitForReviewAsync(submitCmd)
            : adapter.apply(submitCmd);
          runtime.eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
          return okOut(JSON.stringify({
            uid: res.item.uid,
            status: res.item.status,
            reviewUid: res.review?.reviewUid ?? null,
          }));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_cancel',
      'Cancel a Work Item with a required reason.',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_cancel,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const uid = resolveItemUid(runtime.itemsStore, args.id);
        try {
          const res = botAdapterOf(runtime, caller).apply({
            type: 'cancel',
            uid,
            reason: args.reason,
          });
          runtime.eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
          return okOut(JSON.stringify({ uid: res.item.uid, status: res.item.status }));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_link',
      'Attach dispatch, PR, URL, or file links to a Work Item (supports cross-bot attachment on open items with follow-up chain deduplication).',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_link,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const uid = resolveItemUid(runtime.itemsStore, args.id);
        try {
          const existing = runtime.itemsStore.get(uid);
          if (!existing) return errOut(`not_found: Item not found: ${args.id}`);
          const existingLinks = runtime.itemsStore.links(uid);
          const rawLinks = Array.isArray(args.links) ? args.links : [];
          const { kept, skipped } = linksOutsideLinkedChains(
            rawLinks,
            existingLinks,
            makeDispatchChainResolver(runtime),
          );
          if (kept.length === 0) {
            return okOut(JSON.stringify({
              uid: existing.uid,
              added: [],
              ...(skipped.length > 0 ? { skippedChainDuplicates: skipped.map((s) => s.ref) } : {}),
            }));
          }
          const res = botAdapterOf(runtime, caller).apply({ type: 'link', uid, links: kept });
          runtime.eventBus.emit({ botIds: [res.item.ownerBotId], kinds: ['items'] });
          return okOut(JSON.stringify({
            uid: res.item.uid,
            added: res.added,
            ...(skipped.length > 0 ? { skippedChainDuplicates: skipped.map((s) => s.ref) } : {}),
          }));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_list',
      'List Work Items (filterable by botId, all, here, chat, link, status, openOnly, cursor, limit).',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_list,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        let ownerBotId = caller.bot.id;
        if (args.botId !== undefined && args.botId !== null && String(args.botId).trim() !== '') {
          const requested = String(args.botId).trim();
          const target = runtime.botsStore.getBot(requested) ?? runtime.botsStore.getBotByName?.(requested);
          if (!target) return errOut(`Target bot not found: ${requested}`);
          ownerBotId = target.id;
        }
        const chatId = args.chat
          ? String(args.chat).trim()
          : (args.here === true ? caller.sessionId : undefined);
        const includeClosed = args.all === true || args.openOnly === false || Boolean(args.statuses);
        try {
          const res = runtime.itemsStore.list({
            ownerBotId,
            ...(chatId ? { chatId } : {}),
            ...(args.link ? { link: args.link } : {}),
            ...(args.cursor ? { cursor: args.cursor } : {}),
            openOnly: !includeClosed,
            statuses: args.statuses,
            limit: args.limit,
          });
          return okOut(JSON.stringify(res));
        } catch (err) {
          return formatToolError(err);
        }
      },
    ),

    makeTool(
      'bot_item_show',
      'Show full Work Item metadata, links, and incremental events.',
      BOT_ITEM_TOOL_SCHEMAS.bot_item_show,
      async (args, exec) => {
        const runtime = getRuntime();
        const caller = resolveCaller(runtime, exec);
        if (!caller) return errOut('Bot runtime or caller bot context unavailable.');
        const uid = resolveItemUid(runtime.itemsStore, args.id);
        const item = runtime.itemsStore.get(uid);
        if (!item) return errOut(`Item not found: ${args.id}`);
        const links = runtime.itemsStore.links(uid);
        const evs = runtime.itemsStore.events(uid, { after: args.after ?? 0 });
        return okOut(JSON.stringify({ item, links, ...evs }));
      },
    ),
  ];
}
