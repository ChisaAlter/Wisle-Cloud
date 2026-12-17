/**
 * IM Plan-Gate card callback execution helpers (`plan_gate_approve` / `plan_gate_reject`)
 * delegated from `im-needs-you.js` after verified single-owner authentication.
 */

/** @param {any} event */
function parsePlanGateTarget(event) {
  return {
    groupId: String(event?.groupId ?? '').trim(),
    planMessageId: String(event?.planMessageId ?? event?.groupMessageId ?? '').trim(),
    threadId: String(event?.threadId ?? '').trim(),
  };
}

/** @param {any} event @param {any} origin */
function resolvePlanGateDeliveryTarget(event, origin) {
  const ev = event ?? {};
  const orig = origin ?? {};
  const channel = String(ev.channel ?? orig.channel ?? '').trim().toLowerCase();
  const targetId = String(ev.targetId ?? ev.chatId ?? orig.targetId ?? '').trim();
  if (!channel || !targetId) return null;
  const accountId = String(ev.accountId ?? orig.accountId ?? '').trim() || null;
  const replyTo = String(ev.replyTo ?? orig.replyTo ?? '').trim() || undefined;
  return { channel, accountId, targetId, replyTo };
}

/**
 * @param {any} rt
 * @param {any} event
 * @param {{ groupId: string, planMessageId: string, summary: string }} params
 * @param {(params: { ctx?: any }) => any} resolveRawBridge
 */
async function deliverPlanGateSummary(rt, event, { groupId, planMessageId, summary }, resolveRawBridge) {
  if (!summary) return null;
  const origin = rt.imGroupBridge?.getPlanGateOrigin?.(groupId, planMessageId) ?? null;
  const target = resolvePlanGateDeliveryTarget(event, origin);
  if (!target) return null;

  const outbound = rt.imOutboundBridge?.current ?? resolveRawBridge({ ctx: rt.ctx });
  if (!outbound || typeof outbound.deliverReply !== 'function') return null;

  return outbound.deliverReply({
    channel: target.channel,
    accountId: target.accountId,
    targetId: target.targetId,
    text: summary,
    ...(target.replyTo ? { replyTo: target.replyTo } : {}),
  }).catch((/** @type {any} */ err) => ({ ok: false, error: err?.message ?? String(err) }));
}

/**
 * @param {any} rt
 * @param {any} event
 * @param {{ kind: 'owner', device: string }} actor
 * @param {(params: { ctx?: any }) => any} resolveRawBridge
 */
async function handlePlanGateApprove(rt, event, actor, resolveRawBridge) {
  const { groupId, planMessageId, threadId } = parsePlanGateTarget(event);
  if (!groupId || !planMessageId) {
    return { ok: false, handled: false, code: 'invalid_argument', error: 'groupId and planMessageId are required.' };
  }
  if (!rt.groupsService || typeof rt.groupsService.approveGroupPlan !== 'function') {
    return { ok: false, handled: true, code: 'groups_unavailable', error: 'Group service is unavailable.' };
  }
  const approved = await rt.groupsService.approveGroupPlan({
    groupId,
    messageId: planMessageId,
    ...(threadId ? { threadId } : {}),
  });
  const summary = String(approved?.summary ?? approved?.planGate?.summary ?? '').trim();
  const summaryDelivery = await deliverPlanGateSummary(rt, event, { groupId, planMessageId, summary }, resolveRawBridge);
  return {
    ok: true,
    handled: true,
    action: 'plan_gate_approve',
    kind: 'plan_approve',
    groupId,
    planMessageId,
    status: approved?.planGate?.status ?? 'completed',
    summary,
    actor,
    summaryDelivery,
  };
}

/** @param {any} rt @param {any} group @param {string} groupId @param {string} planMessageId @param {string} threadId */
function findGroupPlanMessage(rt, group, groupId, planMessageId, threadId) {
  const threadIds = threadId ? [threadId] : (group.threads ?? [{ id: '' }]).map((/** @type {any} */ t) => String(t.id ?? ''));
  for (const tid of threadIds) {
    const res = rt.groupsStore.readMessages(groupId, { threadId: tid, limit: 200 });
    const found = res.messages.find((/** @type {any} */ m) => m.id === planMessageId);
    if (found) return found;
  }
  return null;
}

/** @param {any} rt @param {any} event @param {{ kind: 'owner', device: string }} actor */
function handlePlanGateReject(rt, event, actor) {
  const { groupId, planMessageId, threadId } = parsePlanGateTarget(event);
  if (!groupId || !planMessageId) {
    return { ok: false, handled: false, code: 'invalid_argument', error: 'groupId and planMessageId are required.' };
  }
  const group = rt.groupsStore?.getGroup?.(groupId);
  if (!group) {
    return { ok: false, handled: true, code: 'not_found', error: `未找到群组：${groupId}` };
  }
  const found = findGroupPlanMessage(rt, group, groupId, planMessageId, threadId);
  if (!found) {
    return { ok: false, handled: true, code: 'not_found', error: `未找到对应的计划消息：${planMessageId}` };
  }
  if (found.planGate?.status !== 'awaiting_approval') {
    return {
      ok: false,
      handled: true,
      code: 'invalid_state',
      error: `当前计划状态为 ${found.planGate?.status ?? 'unknown'}，无需重复拒绝。`,
    };
  }
  const now = Date.now();
  rt.groupsStore.updateMessage(planMessageId, (/** @type {any} */ msg) => ({
    ...msg,
    planGate: {
      ...(msg.planGate ?? {}),
      status: 'rejected',
      rejectedAt: now,
      rejectedBy: actor.device,
      updatedAt: now,
    },
  }));
  rt.eventBus?.emit({ kinds: ['groups'] });
  return {
    ok: true,
    handled: true,
    action: 'plan_gate_reject',
    kind: 'plan_reject',
    groupId,
    planMessageId,
    status: 'rejected',
  };
}

/**
 * Execute a verified `plan_gate_approve` or `plan_gate_reject` callback with
 * synchronous key reservation so concurrent duplicate clicks are ignored.
 * @param {{
 *   rt: any,
 *   action: 'plan_gate_approve' | 'plan_gate_reject',
 *   event: any,
 *   actor: { kind: 'owner', device: string },
 *   dedupCache: Map<string, any>,
 *   dedupKey: string,
 *   recordDedupResult: (cache: Map<string, any>, key: string, value: any) => void,
 *   resolveRawBridge: (params: { ctx?: any }) => any,
 * }} params
 */
export function executePlanGateAction({
  rt,
  action,
  event,
  actor,
  dedupCache,
  dedupKey,
  recordDedupResult,
  resolveRawBridge,
}) {
  const { groupId, planMessageId } = parsePlanGateTarget(event);
  if (action === 'plan_gate_reject') {
    const outcome = handlePlanGateReject(rt, event, actor);
    if (dedupKey && outcome?.ok) recordDedupResult(dedupCache, dedupKey, outcome);
    return outcome;
  }
  if (dedupKey) {
    recordDedupResult(dedupCache, dedupKey, {
      ok: true,
      handled: true,
      action,
      deduplicated: true,
      groupId,
      planMessageId,
      status: 'executing',
    });
  }
  return handlePlanGateApprove(rt, event, actor, resolveRawBridge).then(
    (outcome) => {
      if (dedupKey) {
        if (outcome?.ok) recordDedupResult(dedupCache, dedupKey, outcome);
        else dedupCache.delete(dedupKey);
      }
      return outcome;
    },
    (error) => {
      if (dedupKey) dedupCache.delete(dedupKey);
      throw error;
    },
  );
}
