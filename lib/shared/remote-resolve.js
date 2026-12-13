/**
 * Best-effort resolution of bare `git push` targets from repo remotes, and
 * of the directory a shell command actually runs in.
 * Used by push guard / preflight when the command has no inline URL.
 */
import { spawnSync } from 'node:child_process'
import { homedir } from 'node:os'
import { isAbsolute, join, resolve as pathResolve } from 'node:path'
import {
  hostFromGitUrl,
  isGitWord,
  splitShellSegments,
  tokenizeShellSegment,
} from './git-policy.js'
import { normalizeProjectKey } from './path.js'

function runGit(args, cwd, timeoutMs = 3000) {
  // Retry once: a transient spawn/lock hiccup must not be mistaken for
  // "no such remote", which the guard treats differently (fail-closed).
  for (let attempt = 0; attempt < 2; attempt++) {
    const r = spawnSync('git', args, {
      cwd: cwd || process.cwd(),
      encoding: 'utf8',
      timeout: timeoutMs,
      env: {
        ...process.env,
        GIT_TERMINAL_PROMPT: '0',
        GIT_ASKPASS: '',
        // Avoid recursive helper prompts while resolving URLs.
        GCM_INTERACTIVE: 'never',
      },
    })
    if (!r.error && r.status === 0) return String(r.stdout || '').trim()
  }
  return ''
}

/** Git global flags that consume a separate value token. */
const GIT_FLAGS_WITH_VALUE = new Set([
  '-C', '-c', '--git-dir', '--work-tree', '--exec-path', '--namespace', '--super-prefix',
])

/** Skip env assignments and PowerShell call operators at the start of a segment. */
function firstCommandIndex(tokens) {
  let i = 0
  while (i < tokens.length) {
    const t = tokens[i]
    if (t === '&' || t === '.') { i++; continue }
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(t)) { i++; continue }
    return i
  }
  return i
}

/**
 * Parse remote name from a push command when no URL is present.
 * Scans shell segments, so `cd repo; git push origin main` resolves `origin`.
 * e.g. `git push`, `git push origin`, `git push --force-with-lease origin main`
 */
export function guessPushRemoteName(command) {
  for (const seg of splitShellSegments(String(command || ''))) {
    const tokens = tokenizeShellSegment(seg)
    let i = firstCommandIndex(tokens)
    if (!isGitWord(tokens[i] || '')) continue
    i++
    while (i < tokens.length && tokens[i].startsWith('-')) {
      i += !tokens[i].includes('=') && GIT_FLAGS_WITH_VALUE.has(tokens[i]) ? 2 : 1
    }
    if (tokens[i] !== 'push') continue
    i++
    const name = tokens.slice(i).find((arg) => arg && !arg.startsWith('-'))
    return name && /^[a-zA-Z0-9_.-]+$/.test(name) ? name : ''
  }
  return ''
}

/** Expand `~`, relative paths and quoting into a normalized absolute directory key. */
function expandDir(raw, base) {
  let p = String(raw || '').trim().replace(/^['"]|['"]$/g, '')
  if (!p) return ''
  if (p === '~') p = homedir()
  else if (p.startsWith('~/') || p.startsWith('~\\')) p = join(homedir(), p.slice(2))
  if (!isAbsolute(p)) p = pathResolve(base, p)
  return normalizeProjectKey(p)
}

/**
 * The directory a shell command actually runs in.
 *
 * The session workspace is the grants key and intentionally does NOT follow
 * `working_directory`; the directory used to read a repo's remotes must be
 * the real one. Precedence: `git -C <path>` → `cd` / `Set-Location` earlier
 * in the same command → `args.workdir` → session workspace.
 *
 * @param {{ sessionCwd?: string, argsWorkdir?: string, command?: string }} input
 */
export function resolveExecutionDir(input) {
  const base = normalizeProjectKey(input.sessionCwd || '') || process.cwd()
  let dir = input.argsWorkdir ? (expandDir(input.argsWorkdir, base) || base) : base

  for (const seg of splitShellSegments(String(input.command || ''))) {
    const tokens = tokenizeShellSegment(seg)
    let i = firstCommandIndex(tokens)
    const word = tokens[i] || ''
    if (!word) continue

    if (isGitWord(word)) {
      let j = i + 1
      while (j < tokens.length && tokens[j].startsWith('-')) {
        if (tokens[j] === '-C' && tokens[j + 1]) {
          const next = expandDir(tokens[j + 1], base)
          if (next) dir = next
          j += 2
          continue
        }
        j += !tokens[j].includes('=') && GIT_FLAGS_WITH_VALUE.has(tokens[j]) ? 2 : 1
      }
      const sub = tokens[j] || ''
      const isWrite = sub === 'push' ||
        (sub === 'remote' && tokens.some((t) => t === 'add' || t === 'set-url'))
      if (isWrite) return dir
      continue
    }

    const baseName = word.replace(/^.*[\\/]/, '').toLowerCase()
    if (baseName === 'cd' || baseName === 'chdir' || baseName === 'set-location' || baseName === 'push-location') {
      let k = i + 1
      if (tokens[k] === '-Path') k++
      if (tokens[k] === '/d') k++
      const target = tokens[k]
      if (target) {
        const next = expandDir(target, base)
        if (next) dir = next
      }
    }
  }
  return dir
}

/**
 * @param {{ workdir?: string, command: string, classification: { kind: string, targets?: Array<{raw:string,host:string}> } }} input
 * @returns {{ kind: string, targets: Array<{raw:string,host:string}>, resolvedFromRemote?: string, resolveError?: boolean, attemptedRemote?: string, attemptedDir?: string }}
 */
export function enrichPushClassification(input) {
  const classification = input.classification || { kind: 'none' }
  if (classification.kind !== 'push') return classification
  if (Array.isArray(classification.targets) && classification.targets.length > 0) {
    return classification
  }

  const workdir = normalizeProjectKey(input.workdir || '') || process.cwd()
  const name = guessPushRemoteName(input.command)
  const branch = name ? '' : runGit(['symbolic-ref', '--quiet', '--short', 'HEAD'], workdir)
  const config = (key) => runGit(['config', '--get', key], workdir)
  const remotes = name ? [] : runGit(['remote'], workdir).split(/\r?\n/).filter(Boolean)
  const remote = name || (branch && config(`branch.${branch}.pushRemote`)) || config('remote.pushDefault') ||
    (branch && config(`branch.${branch}.remote`)) || (remotes.length === 1 ? remotes[0] : 'origin')
  const urls = runGit(['remote', 'get-url', '--push', '--all', '--', remote], workdir)
  const targets = urls ? urls.split(/\r?\n/).map((raw) => ({ raw, host: hostFromGitUrl(raw) })) : []
  if (!targets.length || targets.some((target) => !target.host)) {
    return { kind: 'push', targets: [], resolveError: true, attemptedRemote: remote, attemptedDir: workdir }
  }
  return { kind: 'push', targets, resolvedFromRemote: remote }
}
