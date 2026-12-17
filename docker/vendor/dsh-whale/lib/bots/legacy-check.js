/**
 * Lightweight, SQLite-free legacy Whale assistant existence check.
 * Kept separate from `legacy-migration.js` so `dsh-whale` host startup can probe
 * `$DSH_HOME/data/whale/` without loading `node:sqlite` or heavy Bots modules.
 */
import fs from 'node:fs';
import path from 'node:path';

export const LEGACY_WHALE_BOT_ID = 'bot-legacy-whale';
export const LEGACY_MIGRATION_SETTING_KEY = 'legacyWhaleMigrated';
export const LEGACY_WHALE_AVATAR = 'mascot:W1';
export const DEFAULT_WHALE_MEMORY_PLACEHOLDER = '（还没有记住什么';

/** @param {string} dshHome */
export function legacyWhaleDir(dshHome) {
  return path.join(dshHome, 'data', 'whale');
}

/** @param {string} dshHome */
export function legacySettingsPath(dshHome) {
  return path.join(legacyWhaleDir(dshHome), 'settings.json');
}

/** @param {string} file */
export function readLegacySettingsJson(file) {
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : null;
  } catch {
    return null;
  }
}

/** @param {Record<string, any> | null} legacy */
export function hasSubstantiveSettings(legacy) {
  if (!legacy || typeof legacy !== 'object') return false;
  const name = String(legacy.name ?? '').trim();
  const personality = String(legacy.personality ?? '').trim();
  return Boolean(
    String(legacy.sessionId ?? '').trim()
    || (name && name !== '鲸鱼娘')
    || (personality && personality !== 'natural')
    || String(legacy.personaText ?? '').trim()
    || String(legacy.userTitle ?? '').trim()
    || String(legacy.modelModel ?? '').trim()
    || String(legacy.modelProvider ?? '').trim()
    || String(legacy.taskRootDir ?? '').trim(),
  );
}

/** @param {string} legacyRoot */
export function hasSubstantiveLegacyMemoryOrSkills(legacyRoot) {
  const memFile = path.join(legacyRoot, 'MEMORY.md');
  if (fs.existsSync(memFile) && fs.lstatSync(memFile).isFile()) {
    const text = fs.readFileSync(memFile, 'utf8').trim();
    if (text && !text.includes(DEFAULT_WHALE_MEMORY_PLACEHOLDER) && text !== '# 鲸鱼娘的长期记忆') {
      return true;
    }
  }
  const memDir = path.join(legacyRoot, 'memory');
  if (fs.existsSync(memDir) && fs.readdirSync(memDir).some((n) => n.endsWith('.md'))) return true;
  const skillsDir = path.join(legacyRoot, 'skills');
  if (fs.existsSync(skillsDir) && fs.readdirSync(skillsDir).length > 0) return true;
  return false;
}

/**
 * Pure read-only check called BEFORE `ensureWhaleHome()` / `ensureAssistantSession()`
 * to determine whether a `$DSH_HOME` already carries real legacy Whale user data.
 * @param {string} dshHome
 */
export function hasPreExistingLegacyWhaleData(dshHome) {
  if (!dshHome) return false;
  const settingsFile = legacySettingsPath(dshHome);
  if (fs.existsSync(settingsFile)) {
    const parsed = readLegacySettingsJson(settingsFile);
    if (hasSubstantiveSettings(parsed)) return true;
  }
  if (fs.existsSync(path.join(dshHome, 'settings.yaml.imported'))) return true;
  return hasSubstantiveLegacyMemoryOrSkills(legacyWhaleDir(dshHome));
}
