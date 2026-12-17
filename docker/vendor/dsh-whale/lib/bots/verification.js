/** A worker finishing a turn is not evidence that a verification command ran. */

/** @param {readonly string[] | null | undefined} argv */
export function formatVerifyCommand(argv) {
  return argv?.map(value => /[\s"']/u.test(value) ? JSON.stringify(value) : value).join(' ') || '';
}

/** @param {any} spec @param {any} response */
export function verificationEvidence(spec, response) {
  const result = response ?? {};
  const argv = spec?.verifyArgv;
  const requested = Boolean(argv?.length || spec?.verifyCmd || spec?.verifyProfileId);
  return {
    ...commandResult(requested, result, argv), verifyArgv: argv ?? null,
    machineRef: spec?.machineRef || spec?.machineKind || 'local',
  };
}

/** @param {boolean} requested @param {any} result @param {string[]} argv */
function commandResult(requested, result, argv) {
  const unsupported = result.supported === false || ['unsupported', 'verify_unsupported'].includes(result.code);
  const exit = Number.isInteger(result.exitCode) ? result.exitCode : null;
  const output = result.tail ?? result.output;
  if (!requested || unsupported || exit === null) {
    const status = !requested ? 'not_requested' : (unsupported ? 'unsupported' : 'not_run');
    return { verifyStatus: status, verifyExitCode: null, verifyOutput: null };
  }
  let status = 'not_run';
  if (exit !== 0 || result.ok === false || result.timedOut) status = 'failed';
  else if (result.ok === true && typeof output === 'string' && argv?.length) status = 'passed';
  return {
    verifyStatus: status,
    verifyExitCode: exit,
    verifyOutput: typeof output === 'string' ? output.slice(-1600) : null,
  };
}

/** @param {any} proof @param {boolean} passed @param {string} dispatchId */
export function verificationDecision(proof, passed, dispatchId) {
  const status = proof.verifyStatus;
  if (status === 'not_requested') {
    return { phase: 'execute', decision: passed ? 'completed' : 'failed', evidence: `dispatch=${dispatchId} verification=not_requested` };
  }
  const result = proof.verifyExitCode === null ? status : `exit=${proof.verifyExitCode} ${proof.verifyOutput || '(no output)'}`;
  return {
    phase: 'verify', decision: status === 'passed' ? 'verified' : status,
    evidence: `cmd=${formatVerifyCommand(proof.verifyArgv)} ${result}`.slice(0, 500),
  };
}
