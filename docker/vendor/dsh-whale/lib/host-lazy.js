/**
 * Lazy host mounting & dynamic feature loaders for `dsh-whale`.
 */
import fs from 'node:fs';
import path from 'node:path';
import { startPulse } from './observe.js';
import { createWhalePulseWake } from './host-hooks.js';
import { whaleHomeDir, whalePresetDefinition } from './preset.js';

/**
 * Dynamically load `side-qa.js` and execute a side question.
 * @param {any} ctx
 * @param {any} scope
 * @param {any} input
 * @param {string} home
 */
export async function runLazySideQuestion(ctx, scope, input, home) {
  const { askSideQuestion } = await import('./side-qa.js');
  return askSideQuestion(ctx, scope, {
    question: input?.question,
    sessionId: input?.sessionId,
    home,
  });
}

/**
 * Mount optional Whale subsystems (`todo-service`, `task-service`, legacy schedule migration,
 * `agentPresets`, and event-driven pulse) with deferred dynamic imports.
 * @param {any} ctx
 * @param {{
 *   scope: any,
 *   home: string,
 *   hadLegacyWhale: boolean,
 *   readSettings: (scope: any) => any,
 *   ensureAssistantSession: (ctx: any, scope: any, controller: any) => Promise<any>,
 * }} options
 */
export function installWhaleLazySubsystems(ctx, { scope, home, hadLegacyWhale, readSettings, ensureAssistantSession }) {
  if (home) {
    ctx.inject?.(['storageDomain', 'sessionController', 'agents'], (/** @type {any} */ host) => host.effect(async () => {
      const { mountWhaleTodos } = await import('./todo-service.js');
      await mountWhaleTodos(host, { home, scope });
    }));
    ctx.inject?.(
      ['storageDomain', 'agents', 'agentPresets', 'sessionController', 'sessions', 'tools'],
      (/** @type {any} */ host) => host.effect(async () => {
        const { mountWhaleTasks } = await import('./task-service.js');
        await mountWhaleTasks(host, { home, scope });
      }),
    );
  }

  const hasLegacySchedulesFile = Boolean(home && fs.existsSync(path.join(whaleHomeDir(home), 'schedules.json')));
  const scheduleMigrationPromise = hasLegacySchedulesFile
    ? import('./schedule-migration.js').then(({ installLegacyScheduleMigration }) =>
      installLegacyScheduleMigration(ctx, scope, home, ensureAssistantSession))
    : null;

  ctx.inject?.(['agentPresets', 'sessionController'], (/** @type {any} */ host) => host.effect(async () => {
    const unregister = await host.agentPresets.register(whalePresetDefinition(home));
    if (hadLegacyWhale) {
      void ensureAssistantSession(ctx, scope, host.sessionController).then(async (ensured) => {
        if (ensured?.ok && home && scheduleMigrationPromise) {
          const runScheduleMigrationOnce = await scheduleMigrationPromise;
          await runScheduleMigrationOnce(host, ensured.sessionId);
        }
      }).catch((error) => {
        ctx.logger?.warn?.(`dsh-whale assistant ensure failed: ${error?.message ?? error}`);
      });
    }
    if (home) {
      startPulse(host, {
        home: whaleHomeDir(home),
        getSelfId: () => String(readSettings(scope).sessionId ?? ''),
        wake: createWhalePulseWake(ctx, host, scope, ensureAssistantSession),
        logger: ctx.logger,
      });
    }
    return unregister;
  }));
}
