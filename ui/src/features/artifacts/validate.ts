import type { RequiredArtifact } from '@/api/schemas'

/*
 * The Broker's checks on required artifacts (crates/broker-presence/src/required_artifacts.rs),
 * repeated here so the table can point at the field before saving. The Broker stays the judge.
 */

export const MAX_ENTRIES = 256
const MAX_ID_BYTES = 1024
const MAX_VERSION_BYTES = 128

const bytes = (value: string) => new TextEncoder().encode(value).length
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f]/

/** A canonical, nonzero project ULID. */
export const validProducer = (value: string) => /^[0-7][0-9A-HJKMNP-TV-Z]{25}$/.test(value) && value !== '0'.repeat(26)

/** The Hub's artifact-name rule for one path component (`hub_name` in broker-control). */
function hubName(value: string) {
  if (!value || value.trim() !== value || bytes(value) > 255 || value.endsWith('.') || CONTROL.test(value) || /[/\\<>:"|?*]/.test(value)) return false
  const base = value.split('.')[0]!.toUpperCase()
  return !['CON', 'PRN', 'AUX', 'NUL'].includes(base) && !/^(COM|LPT)[1-9¹²³]$/.test(base)
}

export const validId = (value: string) => bytes(value) <= MAX_ID_BYTES && value.split('/').every(hubName)

/** Git hook events a `hook` artifact may be named for (Graphit Code's `git_hooks::Event`). */
const GIT_EVENTS = new Set([
  'applypatch-msg', 'pre-applypatch', 'post-applypatch', 'pre-commit', 'pre-merge-commit', 'prepare-commit-msg', 'commit-msg',
  'post-commit', 'pre-rebase', 'post-checkout', 'post-merge', 'pre-push', 'pre-receive', 'update', 'proc-receive', 'post-receive',
  'post-update', 'reference-transaction', 'push-to-checkout', 'pre-auto-gc', 'post-rewrite', 'sendemail-validate', 'fsmonitor-watchman',
  'p4-changelist', 'p4-prepare-changelist', 'p4-post-changelist', 'p4-pre-submit', 'post-index-change',
])

/**
 * A hook artifact's file name, the ID's last part: `<name>.<event>.sh` (a shell script) or
 * `<name>.<event>.md` (instructions the client's default agent checks). Events that speak a
 * protocol with Git take no `.md` hook.
 */
export function validHook(id: string) {
  const match = /^(.+)\.([^.]+)\.(sh|md)$/.exec(id.split('/').pop() ?? id)
  if (!match || !GIT_EVENTS.has(match[2]!)) return false
  return match[3] === 'sh' || !['proc-receive', 'fsmonitor-watchman'].includes(match[2]!)
}

export type VersionProblem = 'version' | 'latestExact' | null

export function versionProblem(version: string, exact: boolean): VersionProblem {
  if (!version || bytes(version) > MAX_VERSION_BYTES || /\s/.test(version) || CONTROL.test(version)) return 'version'
  if (exact) return version.toLowerCase() === 'latest' ? 'latestExact' : null
  return version === 'latest' || /^\d+(\.\d+)?$/.test(version) ? null : 'version'
}

export type RowProblems = Partial<Record<'producer' | 'id' | 'version', string>> & { duplicate?: boolean }

/** Problems per row, as i18n keys under `requiredArtifacts.errors`. */
export function problems(rows: RequiredArtifact[]): RowProblems[] {
  const seen = new Set<string>()
  return rows.map((row) => {
    const found: RowProblems = {}
    if (!validProducer(row.producer)) found.producer = 'producer'
    if (!validId(row.id)) found.id = 'id'
    else if (row.artifact_type === 'hook' && !validHook(row.id)) found.id = 'hookId'
    const version = versionProblem(row.version, row.exact)
    if (version) found.version = version
    const key = JSON.stringify([row.producer, row.artifact_type, row.id])
    if (seen.has(key)) found.duplicate = true
    seen.add(key)
    return found
  })
}

export const hasProblems = (found: RowProblems) => !!(found.producer || found.id || found.version || found.duplicate)
