/**
 * Guards destructive maintenance scripts from accidental or production execution.
 *
 * - Blocks execution when NODE_ENV === 'production' unless BOTH
 *   ALLOW_DESTRUCTIVE_PRODUCTION=true and (--confirm or CONFIRM_DESTRUCTIVE=true) are set.
 * - Requires --confirm or CONFIRM_DESTRUCTIVE=true in all environments so scripts
 *   never silently delete data when invoked without explicit confirmation.
 */
export function assertDestructiveScriptAllowed(scriptName, actionSummary) {
  const isProd = process.env.NODE_ENV === 'production';
  const hasConfirmFlag =
    process.argv.includes('--confirm') || process.env.CONFIRM_DESTRUCTIVE === 'true';
  const allowProdOverride = process.env.ALLOW_DESTRUCTIVE_PRODUCTION === 'true';

  console.warn(`⚠️  WARNING: ${scriptName} will ${actionSummary}.`);

  if (isProd && (!allowProdOverride || !hasConfirmFlag)) {
    console.error(
      `❌ Blocked: ${scriptName} cannot run when NODE_ENV=production. ` +
        `To override intentionally, set ALLOW_DESTRUCTIVE_PRODUCTION=true and pass --confirm (or CONFIRM_DESTRUCTIVE=true).`
    );
    process.exit(1);
  }

  if (!hasConfirmFlag) {
    console.error(
      `❌ Confirmation required: re-run ${scriptName} with --confirm (or CONFIRM_DESTRUCTIVE=true) to proceed.`
    );
    process.exit(1);
  }
}
