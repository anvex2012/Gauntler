// Created by anvex2012
'use strict';
const { t } = require('../core/i18n');
/**
 * The "gauntler" terminal command.
 * A small sh launcher written to ~/.local/bin/gauntler (no sudo). It runs the CLI with the Node.js
 * runtime built into Gauntler.app (ELECTRON_RUN_AS_NODE), so it works even without Node installed;
 * from a source checkout it falls back to the system node.
 *
 * Windows: a gauntler.cmd launcher in %LOCALAPPDATA%\Gauntler\bin (works in both PowerShell and the
 * Command Prompt), with that folder added to the user PATH (HKCU\Environment, no administrator rights).
 * It runs the CLI with Gauntler.exe (ELECTRON_RUN_AS_NODE) or, from the sources, with node.
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const MARKER = '# GAUNTLER-LAUNCHER v1';
const TOKEN = 'GAUNTLER-LAUNCHER v1'; // present in both the sh and the .cmd launcher
const BUNDLE_ID = 'app.gauntler.desktop';
const PROJECT = path.join(__dirname, '..');
const WIN = process.platform === 'win32';
const localAppData = () => process.env.LOCALAPPDATA || path.join(os.homedir(), 'AppData', 'Local');
const defaultDir = () => (WIN ? path.join(localAppData(), 'Gauntler', 'bin') : path.join(os.homedir(), '.local', 'bin'));
const target = (dir = defaultDir()) => path.join(dir, WIN ? 'gauntler.cmd' : 'gauntler');
const ours = (p) => fs.readFileSync(p, 'utf8').includes(TOKEN);
const q = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`; // POSIX single-quote escaping

/** Is this file (path) the Gauntler app bundle's own copy of the CLI? */
const appFromCli = () => {
  const m = PROJECT.match(/^(.*?\.app)\/Contents\/Resources\/app$/);
  return m ? m[1] : null;
};

/** Packaged app on Linux (resources/app inside the app folder): its own Electron runtime runs the CLI */
const bundledRuntime = () => (process.versions.electron && !appFromCli() && /[\\/]resources[\\/]app$/.test(PROJECT) && fs.existsSync(process.execPath) ? process.execPath : null);

/** Gauntler.app locations, most specific first */
function appCandidates() {
  return [process.env.GAUNTLER_APP, appFromCli(), '/Applications/Gauntler.app', path.join(os.homedir(), 'Applications', 'Gauntler.app'), path.join(PROJECT, 'release', 'Gauntler.app')].filter(Boolean);
}

/** Gauntler.exe locations on Windows: installer (per user / per machine), install.ps1, this app */
function winAppCandidates() {
  const env = process.env.GAUNTLER_APP;
  return [
    env && (/\.exe$/i.test(env) ? env : path.join(env, 'Gauntler.exe')),
    bundledRuntime(),
    path.join(localAppData(), 'Programs', 'Gauntler', 'Gauntler.exe'),
    path.join(localAppData(), 'Gauntler', 'app', 'Gauntler.exe'),
    process.env.ProgramFiles && path.join(process.env.ProgramFiles, 'Gauntler', 'Gauntler.exe'),
  ].filter(Boolean);
}

/** The desktop app: Gauntler.app on macOS, Gauntler.exe on Windows (null if not found) */
function findApp() {
  if (WIN) return winAppCandidates().find((a) => fs.existsSync(a) && fs.existsSync(path.join(path.dirname(a), 'resources', 'app', 'cli', 'gauntler.js'))) || null;
  if (process.platform !== 'darwin') return null;
  for (const a of appCandidates()) if (fs.existsSync(path.join(a, 'Contents', 'MacOS', 'Gauntler'))) return a;
  try {
    const a = execFileSync('mdfind', [`kMDItemCFBundleIdentifier == '${BUNDLE_ID}'`], { encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore'] }).split('\n')[0];
    if (a && fs.existsSync(path.join(a, 'Contents', 'MacOS', 'Gauntler'))) return a;
  } catch { /* Spotlight unavailable */ }
  return null;
}

/** cmd.exe value inside set "X=…": only % needs escaping (paths cannot contain ") */
const cq = (s) => String(s).replace(/%/g, '%%');

/** gauntler.cmd: CRLF line endings, as cmd.exe expects */
function windowsLauncher() {
  const runtime = bundledRuntime();
  const project = runtime ? null : PROJECT;
  const js = path.join(PROJECT, 'cli', 'gauntler.js');
  const L = [
    '@echo off',
    'rem ' + MARKER.slice(2),
    'rem Comando da terminale di Gauntler (PowerShell e Prompt dei comandi). Rimuovilo con: gauntler uninstall-command',
    'setlocal',
  ];
  if (runtime) L.push(
    'rem Installato dall\'app: usa il runtime incluso in Gauntler.exe (non serve Node.js)',
    `set "GAUNTLER_EXE=${cq(runtime)}"`,
    `set "GAUNTLER_JS=${cq(js)}"`,
    'if exist "%GAUNTLER_EXE%" if exist "%GAUNTLER_JS%" goto run',
  );
  if (project) L.push(
    'rem Installato dai sorgenti: usa il codice della cartella del progetto (sempre aggiornato)',
    `set "GAUNTLER_JS=${cq(js)}"`,
    'if not exist "%GAUNTLER_JS%" goto findapp',
    'where node >nul 2>nul || goto findapp',
    'node "%GAUNTLER_JS%" %* & goto :eof',
  );
  L.push(
    ':findapp',
    'for %%A in ("%GAUNTLER_APP%" "%LOCALAPPDATA%\\Programs\\Gauntler\\Gauntler.exe" "%LOCALAPPDATA%\\Gauntler\\app\\Gauntler.exe" "%ProgramFiles%\\Gauntler\\Gauntler.exe") do (',
    '  if exist "%%~A" if exist "%%~dpAresources\\app\\cli\\gauntler.js" (',
    '    set "GAUNTLER_EXE=%%~fA"',
    '    set "GAUNTLER_JS=%%~dpAresources\\app\\cli\\gauntler.js"',
    '    goto run',
    '  )',
    ')',
    'echo gauntler: app Gauntler non trovata. Reinstallala, oppure installa il comando dall\'app ^(Impostazioni - Sistema^). 1>&2',
    'exit /b 127',
    ':run',
    'set "ELECTRON_RUN_AS_NODE=1"',
    'set "GAUNTLER_APP=%GAUNTLER_EXE%"',
    // Same line: cmd.exe re-reads a batch file after each command, so nothing must follow once the
    // CLI has replaced or removed this file (gauntler install-command / uninstall-command)
    '"%GAUNTLER_EXE%" "%GAUNTLER_JS%" %* & goto :eof',
    '',
  );
  return L.join('\r\n');
}

function launcherScript() {
  if (WIN) return windowsLauncher();
  // A source checkout (not the copy inside the app) is used as fallback with the system node
  const project = appFromCli() ? null : PROJECT;
  const runtime = bundledRuntime();
  return `#!/bin/sh
${MARKER}
# Comando da terminale di Gauntler. Rimuovilo con: gauntler uninstall-command
${runtime ? `# Installato dall'app: usa il runtime incluso nell'app (non serve Node.js)
if [ -x ${q(runtime)} ] && [ -f ${q(path.join(PROJECT, 'cli', 'gauntler.js'))} ]; then
  ELECTRON_RUN_AS_NODE=1 exec ${q(runtime)} ${q(path.join(PROJECT, 'cli', 'gauntler.js'))} "$@"
fi
` : ''}${project ? `# Installato dai sorgenti: usa il codice della cartella del progetto (sempre aggiornato)
if command -v node >/dev/null 2>&1 && [ -f ${q(path.join(project, 'cli', 'gauntler.js'))} ]; then
  exec node ${q(path.join(project, 'cli', 'gauntler.js'))} "$@"
fi
` : ''}for APP in "$GAUNTLER_APP" '/Applications/Gauntler.app' "$HOME/Applications/Gauntler.app"${project ? ` ${q(path.join(project, 'release', 'Gauntler.app'))}` : ''}; do
  if [ -n "$APP" ] && [ -x "$APP/Contents/MacOS/Gauntler" ]; then
    GAUNTLER_APP="$APP" ELECTRON_RUN_AS_NODE=1 exec "$APP/Contents/MacOS/Gauntler" "$APP/Contents/Resources/app/cli/gauntler.js" "$@"
  fi
done
APP=$(command -v mdfind >/dev/null 2>&1 && mdfind "kMDItemCFBundleIdentifier == '${BUNDLE_ID}'" 2>/dev/null | head -n 1)
if [ -n "$APP" ] && [ -x "$APP/Contents/MacOS/Gauntler" ]; then
  GAUNTLER_APP="$APP" ELECTRON_RUN_AS_NODE=1 exec "$APP/Contents/MacOS/Gauntler" "$APP/Contents/Resources/app/cli/gauntler.js" "$@"
fi
echo "gauntler: app Gauntler non trovata. Spostala in Applicazioni oppure reinstalla il comando dall'app (Impostazioni → Sistema)." >&2
exit 127
`;
}

/* ── Windows: user PATH in HKCU\Environment (no administrator rights) ── */

const normDir = (d) => path.resolve(d.replace(/%([^%]+)%/g, (all, k) => process.env[k] ?? all)).replace(/[\\/]+$/, '').toLowerCase();
/** User PATH as stored in the registry (unexpanded), or '' */
function winUserPath() {
  try {
    const out = execFileSync('reg', ['query', 'HKCU\\Environment', '/v', 'Path'], { encoding: 'utf8', timeout: 5000, stdio: ['ignore', 'pipe', 'ignore'], windowsHide: true });
    const m = out.match(/^\s*Path\s+REG_(?:EXPAND_)?SZ\s+(.*)$/im);
    return m ? m[1].trim() : '';
  } catch { return ''; }
}
/** Adds (add=true) or removes dir from the user PATH. PowerShell keeps the value REG_EXPAND_SZ (entries like
 *  %USERPROFILE%\… stay intact) and notifies Windows, so new terminals see the change without logging out */
function winSetUserPath(dir, add) {
  const ps = `
$d = $env:GAUNTLER_PATH_DIR.TrimEnd('\\')
$cur = (Get-Item 'HKCU:\\Environment').GetValue('Path', '', 'DoNotExpandEnvironmentNames')
$parts = @($cur -split ';' | Where-Object { $_ -ne '' })
$same = { param($x) [Environment]::ExpandEnvironmentVariables($x).TrimEnd('\\') -ieq $d }
$has = @($parts | Where-Object { & $same $_ }).Count -gt 0
if (${add ? '$has' : '-not $has'}) { 'unchanged'; exit 0 }
$new = ${add ? '(@($parts) + $d)' : '@($parts | Where-Object { -not (& $same $_) })'} -join ';'
[Microsoft.Win32.Registry]::SetValue('HKEY_CURRENT_USER\\Environment', 'Path', $new, [Microsoft.Win32.RegistryValueKind]::ExpandString)
[Environment]::SetEnvironmentVariable('GAUNTLER_PATH_REFRESH', '1', 'User')
[Environment]::SetEnvironmentVariable('GAUNTLER_PATH_REFRESH', $null, 'User')
'changed'`;
  const out = execFileSync('powershell.exe', ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')],
    { encoding: 'utf8', timeout: 30000, stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true, env: { ...process.env, GAUNTLER_PATH_DIR: path.resolve(dir) } });
  return /^changed\s*$/m.test(out);
}
const WIN_PATH_LABEL = 'HKCU\\Environment (PATH)';

/** PATH of the user's login shell (GUI apps do not inherit it); on Windows the current one plus the user PATH */
function shellPath() {
  if (WIN) return [process.env.PATH || '', winUserPath()].filter(Boolean).join(';');
  try {
    const out = execFileSync(process.env.SHELL || '/bin/zsh', ['-ilc', 'printf "\\n__P__%s" "$PATH"'], { encoding: 'utf8', timeout: 4000, stdio: ['ignore', 'pipe', 'ignore'] });
    const m = out.match(/__P__(.*)$/m);
    if (m) return m[1];
  } catch { /* */ }
  return process.env.PATH || '';
}

const RC_BEGIN = '# >>> gauntler >>>';
const RC_END = '# <<< gauntler <<<';
/** Startup file of the user's shell */
function rcFile() {
  if (WIN) return WIN_PATH_LABEL;
  const sh = path.basename(process.env.SHELL || (process.platform === 'darwin' ? '/bin/zsh' : '/bin/bash'));
  const h = os.homedir();
  if (sh === 'zsh') return path.join(h, '.zshrc');
  if (sh === 'bash') return path.join(h, process.platform === 'darwin' ? '.bash_profile' : '.bashrc');
  if (sh === 'fish') return path.join(h, '.config', 'fish', 'config.fish');
  return path.join(h, '.profile');
}
const homeRel = (dir) => (dir.startsWith(os.homedir() + path.sep) ? '$HOME' + dir.slice(os.homedir().length) : dir);
/** Is dir already in PATH (current process) or added by the shell startup file? Fast: no shell is started */
function pathConfigured(dir = defaultDir()) {
  if (WIN) {
    const abs = normDir(dir);
    return shellPath().split(';').some((d) => d && normDir(d) === abs);
  }
  const abs = path.resolve(dir);
  if ((process.env.PATH || '').split(path.delimiter).some((d) => d && path.resolve(d) === abs)) return true;
  // Our own block, anywhere: already added
  const all = [rcFile(), path.join(os.homedir(), '.zprofile'), path.join(os.homedir(), '.profile')];
  if (all.some((f) => { try { return fs.readFileSync(f, 'utf8').includes(RC_BEGIN); } catch { return false; } })) return true;
  // Someone else's line: trusted only where every new terminal reads it. On macOS each Terminal window is
  // a login shell (~/.zprofile, ~/.profile). On Linux new terminals read only ~/.bashrc: Ubuntu's ~/.profile
  // adds ~/.local/bin only "if it exists" and only at login, so right after installing it is not in PATH
  const files = process.platform === 'darwin' ? all : [rcFile()];
  return files.some((f) => { try { const t = fs.readFileSync(f, 'utf8'); return t.includes(abs) || t.includes(homeRel(abs)); } catch { return false; } });
}
/** Adds dir to PATH in the shell startup file (marked block, added only once), on Windows to the user PATH.
 *  Returns what was changed, or null */
function ensurePath(dir = defaultDir()) {
  if (pathConfigured(dir)) return null;
  if (WIN) return winSetUserPath(dir, true) ? WIN_PATH_LABEL : null;
  const f = rcFile();
  const line = f.endsWith('config.fish') ? `fish_add_path ${homeRel(dir)}` : `export PATH="${homeRel(dir)}:$PATH"`;
  fs.mkdirSync(path.dirname(f), { recursive: true });
  let cur = ''; try { cur = fs.readFileSync(f, 'utf8'); } catch { /* new file */ }
  fs.appendFileSync(f, `${cur && !cur.endsWith('\n') ? '\n' : ''}\n${RC_BEGIN}\n# "gauntler" command (added by Gauntler, remove with: gauntler uninstall-command)\n${line}\n${RC_END}\n`);
  return f;
}
function removePath(dir = defaultDir()) {
  if (WIN) { try { return winSetUserPath(dir, false) ? WIN_PATH_LABEL : null; } catch { return null; } }
  const f = rcFile();
  try {
    const t = fs.readFileSync(f, 'utf8');
    const re = new RegExp(`\\n?${RC_BEGIN.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}[\\s\\S]*?${RC_END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\n?`);
    if (re.test(t)) { fs.writeFileSync(f, t.replace(re, '\n')); return f; }
  } catch { /* nothing to remove */ }
  return null;
}

/**
 * First start (terminal or desktop app): installs the "gauntler" command if it is missing and
 * puts its folder in PATH. Never overwrites a launcher that already exists. Returns what it did, or null.
 * Disabled with GAUNTLER_NO_AUTOINSTALL=1.
 */
function autoInstall(dir = defaultDir()) {
  if (process.env.GAUNTLER_NO_AUTOINSTALL) return null;
  try {
    const p = target(dir);
    if (fs.existsSync(p)) {
      // Already there: only make sure it can be found
      if (!ours(p)) return null;
      const rc = ensurePath(dir);
      return rc ? { path: p, rc, installed: false } : null;
    }
    install(dir);
    return { path: p, rc: ensurePath(dir), installed: true };
  } catch (e) {
    return { error: e.message };
  }
}

function status(dir = defaultDir()) {
  const p = target(dir);
  let installed = false, foreign = false;
  try { installed = ours(p); foreign = !installed; } catch { /* missing */ }
  const inPath = WIN ? pathConfigured(dir) : shellPath().split(':').some((d) => d && path.resolve(d.replace(/^~/, os.homedir())) === path.resolve(dir));
  return { path: p, dir, installed, foreign, inPath, app: findApp() };
}

function install(dir = defaultDir()) {
  const p = target(dir);
  if (fs.existsSync(p) && !ours(p)) throw new Error(t('{p} esiste già e non è stato creato da Gauntler: non lo sovrascrivo', { p }));
  fs.mkdirSync(dir, { recursive: true });
  const body = launcherScript();
  // Unchanged: not rewritten (on Windows the launcher may be the very batch file running this command)
  let same = false; try { same = fs.readFileSync(p, 'utf8') === body; } catch { /* new */ }
  if (!same) {
    const tmp = `${p}.tmp-${process.pid}`;
    fs.writeFileSync(tmp, body, { mode: 0o755 });
    fs.renameSync(tmp, p);
  }
  return status(dir);
}

function uninstall(dir = defaultDir()) {
  const p = target(dir);
  if (!fs.existsSync(p)) return { removed: false, path: p };
  if (!ours(p)) throw new Error(t('{p} non è stato creato da Gauntler: non lo rimuovo', { p }));
  fs.unlinkSync(p);
  return { removed: true, path: p, rc: removePath(dir) };
}

module.exports = { appFromCli, install, uninstall, status, autoInstall, ensurePath, pathConfigured, rcFile, findApp, launcherScript, windowsLauncher, shellPath, MARKER, defaultDir };
