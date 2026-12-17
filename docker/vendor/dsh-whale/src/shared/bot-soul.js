// SOUL.md helpers: starter template, proposal template, and first-paragraph description extractor.

const EN_STARTER_LINE = /^Describe .+ here: what it is for, how it talks, and what it must never do\.$/;
const ZH_STARTER_LINES = Object.freeze([
  /^在这里描述.+：它的职责、沟通方式，以及绝对不能做的事。$/,
  /^你是 Wisle 的大肥鱼队友「.+」：在这里写下你的专长、沟通风格，以及绝对不能越过的边界。$/,
  /^你是 WhaleIsle 的大肥鱼队友「.+」：在这里写下你的专长、沟通风格，以及绝对不能越过的边界。$/,
  /^你是鲸屿的大肥鱼队友「.+」：在这里写下你的专长、沟通风格，以及绝对不能越过的边界。$/,
]);

const EN_READ_ONLY_START =
  '- Change anything (comments, labels, pull requests, posts anywhere but here) until my owner says I can. I start by reading and reporting only.';
const ZH_READ_ONLY_START =
  '- 在主人明确许可前，不对外修改任何内容（如评论、标签、PR 或外部消息）；初期仅作只读分析并向你汇报。';

const PROPER_NAMES = new Set(['GitHub', 'Slack', 'Linear', 'Google', 'Apps', 'Wisle', 'WhaleIsle']);

const oneLine = (text) => String(text ?? '').replace(/\s+/g, ' ').trim();

function midSentence(text) {
  const firstWord = text.split(' ', 1)[0] ?? '';
  if (PROPER_NAMES.has(firstWord)) {
    return text;
  }
  return text.charAt(0).toLowerCase() + text.slice(1);
}

function endSentence(text) {
  return /[.!?。！？]$/.test(text) ? text : `${text}.`;
}

/**
 * Generates the initial starter `SOUL.md` for a blank bot.
 * Supports `'zh-CN'` or default `'en-US'`.
 */
export function starterSoul(name, locale = 'en-US') {
  const isZh = typeof locale === 'string' && locale.toLowerCase().startsWith('zh');
  const cleanName = oneLine(name) || (isZh ? '新大肥鱼队友' : 'New bot');
  if (isZh) {
    return `# ${cleanName}\n\n你是 Wisle 的大肥鱼队友「${cleanName}」：在这里写下你的专长、沟通风格，以及绝对不能越过的边界。\n\n## 禁止事项\n\n${ZH_READ_ONLY_START}\n`;
  }
  return `# ${cleanName}\n\nDescribe ${cleanName} here: what it is for, how it talks, and what it must never do.\n\n## Never\n\n${EN_READ_ONLY_START}\n`;
}

/** Formats watches/does/reports into plain identity sentences for New bot UI. */
export function proposalIdentity({ watches, does, reports } = {}) {
  const parts = [
    watches ? `Watches ${midSentence(oneLine(watches))}` : null,
    does ? oneLine(does) : null,
    reports ? `Reports ${midSentence(oneLine(reports))}` : null,
  ].filter(Boolean);
  return parts.map(endSentence).join(' ');
}

/** Builds a proposal object from a built-in template. */
export function templateProposal(template, overrides = {}) {
  return {
    name: template.name,
    mascot: template.mascot,
    purpose: template.line,
    watches: template.watches,
    does: template.does,
    reports: template.reports,
    templateId: template.id,
    ...overrides,
  };
}

/** Extracts the persisted seed portion of a proposal. */
export function proposalSeed({ purpose, watches, does, reports, automations, templateId } = {}) {
  return {
    purpose: oneLine(purpose),
    ...(watches ? { watches: oneLine(watches) } : {}),
    ...(does ? { does: oneLine(does) } : {}),
    ...(reports ? { reports: oneLine(reports) } : {}),
    ...(Array.isArray(automations) && automations.length ? { automations: automations.map(oneLine) } : {}),
    ...(templateId ? { templateId } : {}),
  };
}

/**
 * Generates `SOUL.md` for a bot created from a template or bot proposal:
 * purpose as the first paragraph, how it works, and a read-only default boundary.
 */
export function proposalSoul(name, seed = {}, options = {}) {
  const rawLocale = /** @type {any} */ (options).locale ?? /** @type {any} */ (seed).locale ?? 'zh-CN';
  const isZh = typeof rawLocale === 'string' && rawLocale.toLowerCase().startsWith('zh');
  const cleanName = oneLine(name) || (isZh ? '新大肥鱼队友' : 'New bot');
  const templateName = options.templateName ?? options.template?.name ?? seed.templateName ?? null;
  const labels = isZh
    ? {
      watches: '关注内容：',
      does: '执行职责：',
      reports: '汇报方式：',
      automations: '经你确认后可启用的定时任务：',
      automationSep: '；',
      how: '## 工作方式',
      never: `## 禁止事项\n\n${ZH_READ_ONLY_START}`,
    }
    : {
      watches: 'Watches: ',
      does: 'Does: ',
      reports: 'Reports: ',
      automations: 'Automations to set up once my owner agrees: ',
      automationSep: '; ',
      how: '## How I work',
      never: `## Never\n\n${EN_READ_ONLY_START}`,
    };

  const how = [
    seed.watches ? `- ${labels.watches}${oneLine(seed.watches)}` : null,
    seed.does ? `- ${labels.does}${oneLine(seed.does)}` : null,
    seed.reports ? `- ${labels.reports}${oneLine(seed.reports)}` : null,
    Array.isArray(seed.automations) && seed.automations.length > 0
      ? `- ${labels.automations}${seed.automations.map(oneLine).join(labels.automationSep)}`
      : null,
    templateName
      ? (isZh ? `- 基于「${oneLine(templateName)}」模板创建。` : `- Started from the ${oneLine(templateName)} template.`)
      : null,
  ].filter(Boolean);

  const sections = [
    `# ${cleanName}`,
    oneLine(seed.purpose || ''),
    ...(how.length > 0 ? [`${labels.how}\n\n${how.join('\n')}`] : []),
    labels.never,
  ].filter(Boolean);
  return `${sections.join('\n\n')}\n`;
}

function paragraphsOf(soul) {
  if (typeof soul !== 'string') {
    return [];
  }
  return soul
    .replace(/\r\n/g, '\n')
    .trim()
    .split(/\n\s*\n/)
    .map((paragraph) => paragraph.replace(/\s*\n\s*/g, ' ').trim())
    .filter(Boolean);
}

/**
 * Extracts the first non-heading paragraph of `SOUL.md`, or `null` if missing or still
 * holding the default English/Chinese starter placeholder line.
 */
export function soulDescription(soul) {
  const paragraph = paragraphsOf(soul).find((entry) => !entry.startsWith('#'));
  if (!paragraph) {
    return null;
  }
  if (EN_STARTER_LINE.test(paragraph) || ZH_STARTER_LINES.some((re) => re.test(paragraph))) {
    return null;
  }
  return paragraph;
}

const FENCE_OPEN_RE = /^[ ]{0,3}(`{3,}|~{3,})(.*)$/;
const FENCE_CLOSE_RE = /^[ ]{0,3}(`{3,}|~{3,})[ \t]*$/;
const ATX_HEADING_RE = /^[ ]{0,3}(#{1,6})(?:[ \t]+(.*)|[ \t]*)$/;
const NEVER_HEADING_TITLE_RE = /^(?:never|禁止事项)$/iu;

/**
 * Normalize an ATX Markdown heading's inner text (stripping optional closing `#` sequence).
 * @param {string} rawTitle
 */
function normalizeAtxHeadingTitle(rawTitle) {
  const trimmed = String(rawTitle ?? '').trim();
  return trimmed.replace(/(?:^|[ \t]+)#+[ \t]*$/u, '').trim();
}

/**
 * Fence-aware Markdown ATX heading parser.
 * Ignores any `#` headings inside CommonMark fenced code blocks (`` ``` `` or `~~~`),
 * returning exact character offsets into the original `text` string so sections can be
 * sliced and preserved byte-for-byte without altering line endings or whitespace.
 *
 * @param {string} text
 * @returns {Array<{ level: number, title: string, lineIndex: number, startOffset: number, endOffset: number }>}
 */
export function parseMarkdownHeadings(text) {
  if (typeof text !== 'string' || text.length === 0) return [];
  /** @type {Array<{ level: number, title: string, lineIndex: number, startOffset: number, endOffset: number }>} */
  const headings = [];
  /** @type {{ char: string, len: number } | null} */
  let fence = null;
  let offset = 0;
  let lineIndex = 0;

  while (offset < text.length) {
    const nlIdx = text.indexOf('\n', offset);
    const lineEnd = nlIdx === -1 ? text.length : nlIdx + 1;
    const rawLineWithCr = nlIdx === -1 ? text.slice(offset) : text.slice(offset, nlIdx);
    const line = rawLineWithCr.endsWith('\r') ? rawLineWithCr.slice(0, -1) : rawLineWithCr;

    if (fence) {
      const closeMatch = FENCE_CLOSE_RE.exec(line);
      if (closeMatch && closeMatch[1][0] === fence.char && closeMatch[1].length >= fence.len) {
        fence = null;
      }
    } else {
      const openMatch = FENCE_OPEN_RE.exec(line);
      const isValidFenceOpen = openMatch && (openMatch[1][0] !== '`' || !openMatch[2].includes('`'));
      if (isValidFenceOpen) {
        fence = { char: openMatch[1][0], len: openMatch[1].length };
      } else {
        const headingMatch = ATX_HEADING_RE.exec(line);
        if (headingMatch) {
          headings.push({
            level: headingMatch[1].length,
            title: normalizeAtxHeadingTitle(headingMatch[2] ?? ''),
            lineIndex,
            startOffset: offset,
            endOffset: lineEnd,
          });
        }
      }
    }

    offset = lineEnd;
    lineIndex += 1;
  }

  return headings;
}

/**
 * Locate the unique `## Never` (or `## 禁止事项`) section in `SOUL.md` using a
 * fence-aware Markdown heading parser.
 *
 * Returns `needsRepair: true` whenever the document has 0 or >1 matching level-2
 * sections, refusing to guess or silently overwrite.
 *
 * @param {string} soulText
 */
export function inspectSoulNeverSection(soulText) {
  const text = typeof soulText === 'string' ? soulText : '';
  const headings = parseMarkdownHeadings(text);
  /** @type {Array<{ heading: string, lineIndex: number, startOffset: number, endOffset: number, rawSection: string }>} */
  const matches = [];

  for (let i = 0; i < headings.length; i += 1) {
    const h = headings[i];
    if (h.level !== 2 || !NEVER_HEADING_TITLE_RE.test(h.title)) continue;
    let sectionEnd = text.length;
    for (let j = i + 1; j < headings.length; j += 1) {
      if (headings[j].level <= 2) {
        sectionEnd = headings[j].startOffset;
        break;
      }
    }
    matches.push({
      heading: h.title,
      lineIndex: h.lineIndex,
      startOffset: h.startOffset,
      endOffset: sectionEnd,
      rawSection: text.slice(h.startOffset, sectionEnd),
    });
  }

  if (matches.length === 0) {
    return { status: 'missing', needsRepair: true, count: 0, section: null, rawSection: null, sections: [] };
  }
  if (matches.length > 1) {
    return { status: 'duplicate', needsRepair: true, count: matches.length, section: null, rawSection: null, sections: matches };
  }
  return {
    status: 'ok',
    needsRepair: false,
    count: 1,
    section: matches[0],
    rawSection: matches[0].rawSection,
    sections: matches,
  };
}

/**
 * Rewrite `SOUL.md` in place while preserving the existing `## Never` / `## 禁止事项`
 * section byte-for-byte.
 *
 * - If `existingSoul` is non-empty and lacks a unique `## Never` / `## 禁止事项` section
 *   (0 or >1), refuses to guess and returns `{ ok: false, needsRepair: true, reason }`.
 * - If `nextSoul` contains >1 `## Never` / `## 禁止事项` sections, refuses with `needsRepair: true`.
 * - Otherwise splices `existing.rawSection` byte-for-byte into `nextSoul`.
 *
 * @param {string} existingSoul
 * @param {string} nextSoul
 */
export function rewriteSoulWithPreservedNever(existingSoul, nextSoul) {
  const existing = typeof existingSoul === 'string' ? existingSoul : '';
  const proposed = typeof nextSoul === 'string' ? nextSoul : '';

  if (existing.trim().length > 0) {
    const existingInfo = inspectSoulNeverSection(existing);
    if (existingInfo.needsRepair || existingInfo.rawSection === null) {
      return {
        ok: false,
        needsRepair: true,
        reason: existingInfo.status === 'duplicate' ? 'duplicate_never_section' : 'missing_never_section',
        count: existingInfo.count,
        text: existing,
      };
    }

    const nextInfo = inspectSoulNeverSection(proposed);
    if (nextInfo.count > 1) {
      return {
        ok: false,
        needsRepair: true,
        reason: 'proposed_duplicate_never_section',
        count: nextInfo.count,
        text: existing,
      };
    }

    let merged;
    if (nextInfo.count === 1 && nextInfo.section) {
      const before = proposed.slice(0, nextInfo.section.startOffset);
      const after = proposed.slice(nextInfo.section.endOffset);
      const eol = proposed.includes('\r\n') ? '\r\n' : '\n';
      const trailingGap = after.length > 0 && !existingInfo.rawSection.endsWith('\n') ? eol : '';
      merged = `${before}${existingInfo.rawSection}${trailingGap}${after}`;
    } else {
      const eol = proposed.includes('\r\n') ? '\r\n' : '\n';
      const prefix = proposed.length === 0
        ? ''
        : (proposed.endsWith('\n\n') || proposed.endsWith('\r\n\r\n')
          ? proposed
          : (proposed.endsWith('\n') ? `${proposed}${eol}` : `${proposed}${eol}${eol}`));
      merged = `${prefix}${existingInfo.rawSection}`;
    }

    const verified = inspectSoulNeverSection(merged);
    if (verified.needsRepair || verified.count !== 1 || verified.rawSection !== existingInfo.rawSection) {
      return {
        ok: false,
        needsRepair: true,
        reason: 'unclosed_code_fence_or_invalid_never_section',
        count: verified.count,
        text: existing,
      };
    }

    return {
      ok: true,
      needsRepair: false,
      text: merged,
      preservedNeverSection: existingInfo.rawSection,
    };
  }

  // First write to an empty/non-existent SOUL.md: validate proposed has unique Never section.
  const proposedInfo = inspectSoulNeverSection(proposed);
  if (proposedInfo.needsRepair) {
    return {
      ok: false,
      needsRepair: true,
      reason: proposedInfo.status === 'duplicate' ? 'proposed_duplicate_never_section' : 'missing_never_section',
      count: proposedInfo.count,
      text: existing,
    };
  }
  return {
    ok: true,
    needsRepair: false,
    text: proposed,
    preservedNeverSection: proposedInfo.rawSection,
  };
}
