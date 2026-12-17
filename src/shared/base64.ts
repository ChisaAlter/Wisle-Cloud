/**
 * Linear-time strict Base64 validation (BUG-011).
 *
 * The previous `/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/` form overflows the V8 regexp
 * stack ("Maximum call stack size exceeded") for strings longer than ~4.2M characters (~3 MiB decoded), which made every
 * larger workspace file / handoff pack / attachment blob fail with a misleading 400. This scanner has no recursion.
 *
 * Accepts: standard alphabet, length % 4 === 0, optional trailing `=` / `==` padding only. Empty string is NOT valid
 * (callers that allow empty handle it explicitly).
 */
export function isStrictBase64(value: string): boolean {
  const len = value.length;
  if (len === 0 || len % 4 !== 0) return false;
  let end = len;
  if (value.charCodeAt(end - 1) === 61) end -= 1;
  if (end > 0 && value.charCodeAt(end - 1) === 61) end -= 1;
  for (let i = 0; i < end; i += 1) {
    const c = value.charCodeAt(i);
    const ok =
      (c >= 65 && c <= 90) || // A-Z
      (c >= 97 && c <= 122) || // a-z
      (c >= 48 && c <= 57) || // 0-9
      c === 43 || // +
      c === 47; // /
    if (!ok) return false;
  }
  return true;
}
