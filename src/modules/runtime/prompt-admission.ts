import { AppError } from '../../shared/errors.js';
import { SANDBOX_INTERNAL_TOKEN_HEADER, SANDBOX_SPACE_ID_HEADER } from './docker-sandbox-driver.js';

function busy() {
  return new AppError({
    code: 'RUNTIME_UNAVAILABLE', status: 409, retryable: true,
    message: 'Waiting for the sandbox to persist pending messages',
  });
}

// A stop excludes new prompt requests. Wait for forwarded HTTP requests first,
// then let the Host settle the inbox-to-transcript boundary before termination.
export class PromptAdmission {
  private readonly writers = new Map<string, Set<Promise<void>>>();
  private readonly stopping = new Set<string>();

  open(spaceId: string): Disposable {
    if (this.stopping.has(spaceId)) throw busy();
    const group = this.writers.get(spaceId) ?? new Set<Promise<void>>();
    this.writers.set(spaceId, group);
    let done!: () => void;
    const wait = new Promise<void>(resolve => { done = resolve; });
    group.add(wait);
    return {
      [Symbol.dispose]() {
        group.delete(wait);
        done();
      },
    };
  }

  inactive(spaceId: string) {
    if (!this.writers.get(spaceId)?.size) this.writers.delete(spaceId);
  }

  async stop<T>(spaceId: string, drain: () => Promise<void>, stop: () => Promise<T>): Promise<T> {
    if (this.stopping.has(spaceId)) throw busy();
    this.stopping.add(spaceId);
    try {
      const pending = this.writers.get(spaceId);
      if (pending) {
        if (pending.size) {
          let deadline: NodeJS.Timeout | undefined;
          try {
            await Promise.race([
              Promise.all(pending),
              new Promise<never>((_, reject) => { deadline = setTimeout(() => reject(busy()), 5_000); }),
            ]);
          } finally {
            clearTimeout(deadline);
          }
        }
        await drain();
      }
      const result = await stop();
      this.inactive(spaceId);
      return result;
    } finally {
      this.stopping.delete(spaceId);
    }
  }
}

export async function prepareRuntimeStop(
  url: string, spaceId: string, token: string, fetchImpl: typeof fetch = fetch,
) {
  try {
    const response = await fetchImpl(new URL('/_wisle/runtime/prepare-stop', url), {
      method: 'POST', signal: AbortSignal.timeout(6_000), redirect: 'error',
      headers: { [SANDBOX_INTERNAL_TOKEN_HEADER]: token, [SANDBOX_SPACE_ID_HEADER]: spaceId },
    });
    if (!response.ok) await response.body?.cancel();
    else if ((await response.json() as { ok?: boolean })?.ok === true) return;
  } catch {
    // Failure or an unknown result leaves the runtime running for retry.
  }
  throw busy();
}
