export const HOST_RPC_METHODS = new Set([
  'host.describe',
  'host.listDirectory',
  'host.createDirectory',
  'session.list',
  'session.search',
  'session.create',
  'session.history',
  'session.projections',
  'session.models',
  'session.selectModel',
  'session.rename',
  'session.fork',
  'session.prompt',
  'session.attachment',
  'session.updateQueue',
  'session.cancel',
  'session.delete',
  'subagent.list',
  'subagent.history',
  'subagent.prompt',
  'subagent.interrupt',
  'workspace.list',
  'workspace.create',
  'workspace.rename',
  'workspace.delete',
  'workspace.insertBefore',
  'workspace.insertSessionBefore',
  'workspace.archiveSession',
  'workspace.unarchiveSession',
  'skill.list',
  'agentPreset.list',
  'llm.models',
  'llm.providers',
  'workspaceFiles.list',
  'workspaceFiles.read',
  'workspaceFiles.stat',
  'workspaceFiles.readImage',
  'mcpServers.list',
  'mcpServers.upsert',
  'mcpServers.delete',
  'mcpServers.setEnabled',
  'mcpServers.retry',
  'mcpServers.test',
  'mcpServers.authorize',
  'skillInventory.list',
  'skillInventory.get',
  'skillInventory.create',
  'skillInventory.update',
  'skillInventory.delete',
  'skillInventory.setInvocation',
  'skillInventory.searchHub',
  'skillInventory.installHub',
  'pluginInventory.list',
  'pluginManager.listPlugins',
  'pluginManager.listBundles',
  'pluginManager.registries',
  'pluginManager.inspect',
  'pluginManager.setPluginEnabled',
  'pluginManager.setBundleEnabled',
  'pluginManager.installBundle',
  'pluginManager.removeBundle',
  'pluginManager.cancelInstall',
  'pluginManager.waitForInstall',
  'settings.describe',
  'settings.update',
  'settings.replace',
  'settings.mutate',
  'credentials.describe',
  'credentials.set',
  'credentials.unset',
  'account.getState',
  'account.getProfile',
  'account.getBalance',
  'account.getUnnotifiedBonuses',
  'account.ackBonusNotified',
  'account.hasRunningAccountTasks',
  'account.cancelSignIn',
  'account.signOut',
  'account.startSignIn',
  'account.completeSignIn',
  'commands/list',
  'commands/execute',
  'respond',
  'dshBots.rpc',
]);

export const HOST_WRITE_METHODS = new Set([
  'host.createDirectory',
  'session.create',
  'session.selectModel',
  'session.rename',
  'session.fork',
  'session.prompt',
  'session.attachment',
  'session.updateQueue',
  'session.cancel',
  'session.delete',
  'subagent.prompt',
  'subagent.interrupt',
  'workspace.create',
  'workspace.rename',
  'workspace.delete',
  'workspace.insertBefore',
  'workspace.insertSessionBefore',
  'workspace.archiveSession',
  'workspace.unarchiveSession',
  'mcpServers.upsert',
  'mcpServers.delete',
  'mcpServers.setEnabled',
  'mcpServers.retry',
  'mcpServers.test',
  'mcpServers.authorize',
  'skillInventory.create',
  'skillInventory.update',
  'skillInventory.delete',
  'skillInventory.setInvocation',
  'skillInventory.installHub',
  'pluginManager.setPluginEnabled',
  'pluginManager.setBundleEnabled',
  'pluginManager.installBundle',
  'pluginManager.removeBundle',
  'pluginManager.cancelInstall',
  'pluginManager.waitForInstall',
  'settings.update',
  'settings.replace',
  'settings.mutate',
  'credentials.set',
  'credentials.unset',
  'account.ackBonusNotified',
  'account.cancelSignIn',
  'account.signOut',
  'account.startSignIn',
  'account.completeSignIn',
  'commands/execute',
  'respond',
  'dshBots.rpc',
]);

export const GIT_TUNNEL_ACTIONS = new Set([
  'git-status',
  'git-fetch-status',
  'git-pull-request',
  'git-init',
  'git-diff',
  'git-commit',
  'git-push',
  'git-pull',
  'git-create-change-request',
  'git-publish',
  'git-status-entries',
  'git-branch-list',
  'git-switch-branch',
  'git-create-branch',
  'git-stage-patch',
  'git-unstage-patch',
]);

export const GIT_WRITE_ACTIONS = new Set([
  'git-init',
  'git-commit',
  'git-push',
  'git-pull',
  'git-create-change-request',
  'git-publish',
  'git-switch-branch',
  'git-create-branch',
  'git-stage-patch',
  'git-unstage-patch',
]);

const CATALOG_PROJECTIONS = new Set(['title', 'sessionListMetadata']);

export function slimSessionListItems<T extends { projections?: { values?: Record<string, unknown> } }>(
  items: T[],
): T[] {
  return items.map((item) => {
    const values = item.projections?.values;
    if (!values || typeof values !== 'object') return item;
    return {
      ...item,
      projections: {
        ...item.projections,
        values: Object.fromEntries(
          Object.entries(values).filter(([key]) => CATALOG_PROJECTIONS.has(key)),
        ),
      },
    };
  });
}

export function mapGitActionToDeviceMethod(action: string): string {
  switch (action) {
    case 'git-status':
    case 'git-status-entries':
    case 'git-fetch-status':
      return 'git.status';
    case 'git-diff':
      return 'git.diff';
    case 'git-branch-list':
      return 'git.branch_list';
    case 'git-commit':
      return 'git.commit';
    case 'git-switch-branch':
    case 'git-create-branch':
      return 'git.checkout';
    case 'git-stage-patch':
      return 'git.stage_patch';
    case 'git-unstage-patch':
      return 'git.unstage_patch';
    default:
      return 'git.status';
  }
}
