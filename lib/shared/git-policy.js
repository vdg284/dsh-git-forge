import { normalizeGitHost } from './account-summary.js'

/**
 * Extract git remote-like URLs / scp-style hosts from a shell command string.
 * Best-effort; used only for push / remote policy checks.
 */
export function extractGitTargets(command) {
  const cmd = String(command || '')
  const targets = []
  const seen = new Set()

  const pushUrl = (raw) => {
    const host = hostFromGitUrl(raw)
    if (!host) return
    const key = host + '|' + String(raw)
    if (seen.has(key)) return
    seen.add(key)
    targets.push({ raw: String(raw), host })
  }

  // scp-style: git@host:owner/repo.git
  const scp = /(?:^|[\s'"])((?:git@)?[A-Za-z0-9._-]+(?::\d+)?):([A-Za-z0-9._~/-]+\.git|[A-Za-z0-9._~/-]+)/g
  let m
  while ((m = scp.exec(cmd)) !== null) {
    const left = m[1]
    // avoid matching plain flags like -u:something poorly; require @ or looks like host
    if (!left.includes('@') && !left.includes('.')) continue
    pushUrl(m[0].trim().replace(/^['"]|['"]$/g, ''))
  }

  // https / ssh urls
  const urlRe = /(?:https?:\/\/|git:\/\/|ssh:\/\/)[^\s'"\\]+/gi
  while ((m = urlRe.exec(cmd)) !== null) {
    pushUrl(m[0].replace(/[;,]+$/, ''))
  }

  return targets
}

/** Parse hostname from a git remote URL or scp form. */
export function hostFromGitUrl(raw) {
  const s = String(raw || '').trim()
  if (!s) return ''

  // git@host:path or host:path
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(s) && s.includes(':') && !s.includes('://')) {
    const left = s.split(':')[0]
    const hostPart = left.includes('@') ? left.split('@').pop() : left
    return normalizeGitHost(hostPart)
  }

  try {
    const u = new URL(s)
    return normalizeGitHost(u.hostname)
  } catch {
    return normalizeGitHost(s)
  }
}

/**
 * Strip single/double-quoted regions from a shell command. Utility export —
 * classification no longer blanket-strips quotes (quoted payloads are
 * classified via recursion instead).
 */
export function stripShellQuotes(command) {
  return String(command || '')
    .replace(/'(?:\\'|[^'])*'/g, "''")
    .replace(/"(?:\\"|[^"])*"/g, '""')
}

/** Git global flags that consume a separate value token. */
const GIT_GLOBAL_FLAGS_WITH_VALUE = new Set([
  '-C', '-c', '--git-dir', '--work-tree', '--exec-path', '--namespace', '--super-prefix',
])

/** Command wrappers that may precede git without changing the subcommand. */
const WRAPPER_COMMANDS = new Set(['sudo', 'time', 'command', 'exec', 'env'])

/** Shell launchers whose payload is a command line of its own. */
const SHELL_COMMANDS = new Set([
  'bash', 'sh', 'zsh',
  'cmd', 'cmd.exe',
  'powershell', 'powershell.exe',
  'pwsh', 'pwsh.exe',
])

/** Shells whose exec flag runs the unquoted remainder, not only a quoted payload. */
const REMAINDER_SHELLS = new Set(['cmd', 'cmd.exe', 'powershell', 'powershell.exe', 'pwsh', 'pwsh.exe'])

/** Shell flags that execute the remainder of the segment. */
const SHELL_EXEC_FLAGS = new Set(['/c', '/k', '-c', '-command'])

function strippedToken(t) {
  return String(t || '').replace(/[)\]}]+$/, '')
}

/** Basename of a possibly path-qualified executable token, lower-cased. */
function executableBase(word) {
  return String(word || '').replace(/^.*[\\/]/, '').toLowerCase()
}

/** Whether a token names the git executable (`git`, `git.exe`, `git.cmd`). */
export function isGitWord(word) {
  const base = executableBase(word)
  return base === 'git' || base === 'git.exe' || base === 'git.cmd'
}

/**
 * Quote-aware word split for one shell segment: whitespace separates tokens,
 * quotes group and are removed. A quoted executable path such as
 * `"C:\\Program Files\\Git\\cmd\\git.exe"` stays one token.
 */
export function tokenizeShellSegment(segment) {
  const s = String(segment || '')
  const tokens = []
  let cur = ''
  let quote = ''
  let quoted = false
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (quote) {
      if (ch === quote) { quote = ''; continue }
      // In double quotes only quoting-relevant characters escape; a Windows
      // path backslash is literal (`"E:\work\repo"` must keep its separators).
      if (ch === '\\' && quote === '"' && i + 1 < s.length) {
        const next = s[i + 1]
        if (next === '"' || next === '\\' || next === '$' || next === '`') { cur += next; i++; continue }
        cur += ch
        continue
      }
      cur += ch
      continue
    }
    if (ch === '"' || ch === "'") { quote = ch; quoted = true; continue }
    if (/\s/.test(ch)) {
      if (quoted || cur) { tokens.push(cur); cur = ''; quoted = false }
      continue
    }
    cur += ch
  }
  if (quoted || cur) tokens.push(cur)
  return tokens
}

/** Raw remainder after a shell exec flag (`cmd /c …`, `pwsh -Command …`). */
function unquotedCommandTail(segment) {
  const tokens = tokenizeShellSegment(segment)
  for (let i = 0; i < tokens.length; i++) {
    if (SHELL_EXEC_FLAGS.has(tokens[i].toLowerCase())) {
      const after = tokens.slice(i + 1).join(' ').trim()
      return after || ''
    }
  }
  return ''
}

/**
 * Quote-aware segment splitter: breaks on \n \r ; | & without cutting inside
 * quoted strings, and unfolds $() / backtick command substitutions so the
 * inner command line is visible to classification.
 */
export function splitShellSegments(command) {
  const s = String(command || '')
  const parts = []
  let cur = ''
  let quote = ''
  for (let i = 0; i < s.length; i++) {
    const ch = s[i]
    if (quote) {
      cur += ch
      if (ch === quote) quote = ''
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      cur += ch
      continue
    }
    if (ch === '$' && s[i + 1] === '(') {
      parts.push(cur)
      cur = ''
      i++
      continue
    }
    if (ch === '`') {
      parts.push(cur)
      cur = ''
      continue
    }
    if (/[\n\r;|&]/.test(ch)) {
      parts.push(cur)
      cur = ''
      continue
    }
    cur += ch
  }
  parts.push(cur)
  return parts.map((p) => p.trim()).filter(Boolean)
}

/**
 * Payloads of `bash -lc '…'` / `sh -c "…"` quoted strings, for recursive
 * classification. Unquoted payloads are ignored on purpose: `bash -c git push`
 * runs `git` with $0=push, which is not a push.
 */
function shellPayloads(seg) {
  const payloads = []
  const re = /(?:^|\s)-(?:lc|c)\s+(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)')/g
  let m
  while ((m = re.exec(seg)) !== null) {
    const p = m[1] !== undefined ? m[1] : m[2]
    if (p) payloads.push(p.replace(/\\(["'\\])/g, '$1'))
  }
  return payloads
}

/**
 * Locate the git subcommand after the `git` token: skip global flags
 * (value-taking ones consume their value token), return the first non-flag
 * word. Returns '' when no subcommand follows.
 */
function gitSubcommandFrom(tokens, gitIdx) {
  let i = gitIdx + 1
  while (i < tokens.length) {
    const t = strippedToken(tokens[i])
    if (t.startsWith('-')) {
      i += !t.includes('=') && GIT_GLOBAL_FLAGS_WITH_VALUE.has(t) ? 2 : 1
      continue
    }
    return t
  }
  return ''
}

/** Skip env assignments, PowerShell call operators and leading `.` tokens. */
function skipSegmentPrefix(tokens, start) {
  const isEnvAssign = (t) => /^[A-Za-z_][A-Za-z0-9_]*=/.test(t)
  let i = start
  while (i < tokens.length) {
    if (isEnvAssign(tokens[i]) || tokens[i] === '&' || tokens[i] === '.') { i++; continue }
    return i
  }
  return i
}

function classifySegment(seg) {
  const tokens = tokenizeShellSegment(seg)
  const out = { push: false, remoteWrite: false, targets: [] }

  let i = skipSegmentPrefix(tokens, 0)
  let word = strippedToken(tokens[i] || '')
  if (WRAPPER_COMMANDS.has(executableBase(word))) {
    i = skipSegmentPrefix(tokens, i + 1)
    word = strippedToken(tokens[i] || '')
  }

  if (isGitWord(word)) {
    const sub = gitSubcommandFrom(tokens, i)
    // Targets are collected from THIS segment only: an unrelated URL in a
    // later command of the same shell line must not decide this write.
    if (sub === 'push') { out.push = true; out.targets = extractGitTargets(seg) }
    if (sub === 'remote' && /\b(?:add|set-url)\b/.test(seg)) { out.remoteWrite = true; out.targets = extractGitTargets(seg) }
  } else if (SHELL_COMMANDS.has(executableBase(word))) {
    const payloads = shellPayloads(seg)
    if (REMAINDER_SHELLS.has(executableBase(word))) {
      const tail = unquotedCommandTail(seg)
      if (tail) payloads.push(tail)
    }
    for (const payload of payloads) {
      const inner = classifyGitWriteCommand(payload)
      if (inner.kind === 'push') {
        out.push = true
        out.targets.push(...(inner.targets || []))
      } else if (inner.kind === 'remote_write') {
        out.remoteWrite = true
        out.targets.push(...(inner.targets || []))
      }
    }
  }
  return out
}

/**
 * Whether a shell command is a git write that may change remotes or push.
 * Detection anchors on the subcommand token after `git` (global flags and
 * env assignments skipped) instead of scanning for the word "push", so
 * prose inside quoted strings no longer triggers false positives, while
 * quoted payloads of bash -lc / sh -c and the executable forms git.exe,
 * cmd /c, pwsh -c and powershell -Command are classified recursively.
 *
 * Targets are gathered per segment: a URL that belongs to an unrelated
 * command in the same line is not attributed to the git write.
 */
export function classifyGitWriteCommand(command) {
  const raw = String(command || '')
  const segments = splitShellSegments(raw)
  const targets = []
  const seen = new Set()
  let sawPush = false
  let sawRemoteWrite = false
  for (const seg of segments) {
    const r = classifySegment(seg)
    if (r.push) sawPush = true
    if (r.remoteWrite) sawRemoteWrite = true
    for (const t of r.targets || []) {
      if (!t || !t.host) continue
      const key = t.host + '|' + t.raw
      if (seen.has(key)) continue
      seen.add(key)
      targets.push(t)
    }
  }
  if (sawPush) return { kind: 'push', targets }
  if (sawRemoteWrite) return { kind: 'remote_write', targets }
  return { kind: 'none' }
}

export function grantedGitHosts(ids, accounts) {
  const granted = new Set(ids || [])
  return [...new Set((accounts || []).filter(a => granted.has(a.id)).map(a => normalizeGitHost(a.gitHost)).filter(Boolean))]
}

/** Append non-empty diagnostic lines to a denial reason. */
function withDetails(reason, details) {
  const lines = (details || []).map((line) => String(line || '').trim()).filter(Boolean)
  return lines.length ? `${reason}\n${lines.join('\n')}` : reason
}

/**
 * Evaluate whether targets are allowed under project grants.
 * @param {{ projectPathKey?: string, accountIds?: string[], accounts?: any[], enforce?: string, classification?: any, details?: string[] }} opts
 * @returns {{ ok: true } | { ok: false, reason: string }}
 */
export function evaluatePushPolicy(opts) {
  const {
    projectPathKey,
    accountIds,
    accounts,
    enforce,
    classification,
    details,
  } = opts

  if (!classification || classification.kind === 'none') return { ok: true }

  const granted = Array.isArray(accountIds) ? accountIds : []
  // No grants configured for this project → open (same convenience as unbound SSH tools not existing)
  if (!granted.length) {
    if (enforce === 'deny_unbound') {
      return {
        ok: false,
        reason: withDetails(
          `git-forge: project "${projectPathKey || '(unknown)'}" has no authorized forge accounts; grant accounts in the Git Forge sidebar before push/remote writes.`,
          details,
        ),
      }
    }
    return { ok: true }
  }

  const allowedHosts = new Set(grantedGitHosts(granted, accounts))

  if (!allowedHosts.size) {
    return {
      ok: false,
      reason: withDetails(
        `git-forge: granted accounts have no gitHost configured for project "${projectPathKey}".`,
        details,
      ),
    }
  }

  const targets = classification.targets || []
  if (!targets.length) {
    return {
      ok: false,
      reason: withDetails(
        'git-forge: could not verify a Git destination; pass workdir, use an explicit remote URL, or grant the account in the Git Forge sidebar.',
        details,
      ),
    }
  }

  for (const t of targets) {
    const host = normalizeGitHost(t.host)
    if (!host) continue
    if (!allowedHosts.has(host)) {
      return {
        ok: false,
        reason: withDetails(
          `git-forge: blocked ${classification.kind} to "${host}". Project "${projectPathKey}" may only push/remote to: ${[...allowedHosts].join(', ')}`,
          details,
        ),
      }
    }
  }
  return { ok: true }
}
