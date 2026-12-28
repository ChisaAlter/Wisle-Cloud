import { existsSync } from 'node:fs';
import { join } from 'node:path';
import { DatabaseSync } from 'node:sqlite';

const installed = new URL('../dsh-whale/lib/bots/', import.meta.url);
const root = existsSync(installed) ? installed : new URL('../vendor/dsh-whale/lib/bots/', import.meta.url);
const load = (name) => import(new URL(name, root).href);
const [codec, storage, fences, files] = await Promise.all(
  ['whale-domain-codec.js', 'db.js', 'fencing-guard.js', 'fs-home.js'].map(load),
);

function verify(condition) {
  if (!condition) throw new codec.WhaleDomainCodecError('BOT_STATE_INVALID', 'Bot identity or lease mismatch');
}

// An already running Whale owns boot reconciliation. Opening a second boot
// sequence during export would invalidate the owner's in-flight work.
async function withDatabase(dshHome, callback) {
  const file = join(dshHome, 'data', 'bots', 'bots.db');
  if (!existsSync(file)) {
    const handle = storage.openBotsDatabase({ dshHome });
    try { return await callback(handle.db); } finally { handle.close(); }
  }
  const db = new DatabaseSync(file);
  try {
    db.exec('PRAGMA busy_timeout=3000; PRAGMA foreign_keys=ON;');
    return await callback(db);
  } finally { db.close(); }
}

export function verifyDomain({ dshHome, botId, botHomeRel, targetSessionId, domain, leaseEpoch }) {
  codec.verifyBotDomainState(domain, botId);
  verify(botHomeRel === 'data/bots/' + domain.folder && domain.sourceEpoch + 1 === leaseEpoch &&
    targetSessionId !== domain.botRecord.chatSessionId);
  files.assertFolderOwnedByBot(join(dshHome, botHomeRel), botId);
}

export function activate({ dshHome, manifest, domain, spaceId }) {
  const { botId, targetSessionId, leaseEpoch, rootDigest } = manifest;
  verifyDomain({ dshHome, ...manifest, domain });
  return withDatabase(dshHome, async (db) => {
    const prior = fences.getBotPlacementFence(db, botId);
    if (prior?.leaseEpoch === leaseEpoch && prior.currentRootDigest === rootDigest && !prior.retired) {
      const home = db.prepare("SELECT session_id FROM bot_chats WHERE bot_id=? AND kind='home'").get(botId);
      verify(home?.session_id === targetSessionId);
      return;
    }
    verify(!prior || prior.leaseEpoch < leaseEpoch);
    const receipt = await codec.hydrateBotDomainState({
      db, dshHome, botId, whaleDomain: domain, preallocatedHomeSessionId: targetSessionId,
      rootDigest, targetHost: { kind: 'cloud-sandbox', spaceId, leaseEpoch, instanceId: spaceId },
    });
    verify(receipt.ok && receipt.homeSessionId === targetSessionId &&
      receipt.filesHydrated === domain.files.length && receipt.workItemsHydrated === domain.workItems.length);
  });
}

export function freeze({ dshHome, botId, operationId, botHomeRel, expectedLeaseEpoch }) {
  return withDatabase(dshHome, async (db) => {
    const fence = fences.getBotPlacementFence(db, botId);
    verify(fence && !fence.retired && fence.leaseEpoch === expectedLeaseEpoch &&
      fence.activeHostKind === 'cloud-sandbox');
    fences.freezeBotForSwitch(db, botId, operationId, expectedLeaseEpoch);
    verify(!db.prepare('SELECT 1 FROM bot_automations WHERE bot_id=? AND enabled=1').get(botId));
    const domain = await codec.sealBotDomainState({ db, dshHome, botId, sourceEpoch: expectedLeaseEpoch });
    codec.verifyBotDomainState(domain, botId);
    verify(botHomeRel === 'data/bots/' + domain.folder);
    return domain;
  });
}

export function unfreeze(dshHome, operationId) {
  return withDatabase(dshHome, (db) => {
    const rows = db.prepare('SELECT bot_id, lease_epoch FROM bot_placement_fences WHERE frozen_operation_id=? AND retired=0')
      .all(operationId);
    for (const row of rows) {
      verify(fences.unfreezeBotIfAborted(db, row.bot_id, operationId, row.lease_epoch).unfrozen);
    }
  });
}

export async function openEmbeddedWhale(dshHome) {
  const { createBotsRuntime } = await load('runtime.js');
  return createBotsRuntime({ dshHome, allowLegacyMigration: false, enableSchedulers: false });
}
