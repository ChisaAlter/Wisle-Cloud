import { createHash } from 'node:crypto';

// Only the wire contract matters. Source locations, type aliases and prose
// differ between the upstream tarballs and the vendored desktop build.
/** @param {unknown} method */
export function signature(method) {
  const json = JSON.stringify(method, (key, value) => {
    if (['description', 'sourceLocation', 'typeSymbol', 'strictCodec'].includes(key)) return undefined;
    if (!value || typeof value !== 'object' || Array.isArray(value)) return value;
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]]));
  });
  return createHash('sha256').update(json).digest('hex').slice(0, 24);
}
