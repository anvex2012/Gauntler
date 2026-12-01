// Created by anvex2012
'use strict';
/*
 * Gauntler — interactive terminal interface (full screen, fixed layout).
 * Started by "gauntler" with no arguments in an interactive terminal (or "gauntler shell").
 *
 *   ┌ header bar: name · version · engines ───────────────┐
 *   │ results (scrollable cards)                          │
 *   │                          ┌ add menu / colour menu ┐ │
 *   ├ input box ──────────────────────────────────────────┤
 *   └ status bar: [+] · hints · session counters ─────────┘
 *
 * No dependencies: raw mode, ANSI sequences, SGR mouse, bracketed paste.
 * The accent colour is chosen with /tema (or Ctrl+T) and saved in the configuration ("theme").
 */
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFile } = require('child_process');
const core = require('../core');
const config = require('../core/config');
const history = require('../core/history');
const report = require('../core/report');
const { ScanPool } = require('../core/pool');
const ui = require('./ui');
const i18n = require('../core/i18n');
const { t } = i18n;

/* ───────────────────────── styles and themes ───────────────────────── */

const TRUE = /truecolor|24bit/i.test(process.env.COLORTERM || '') || /iTerm|WezTerm|vscode|ghostty|kitty|Hyper|Tabby/i.test(process.env.TERM_PROGRAM || '') || !!process.env.WT_SESSION;
const rgb = (hex) => [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16));
/** Nearest xterm-256 colour (6×6×6 cube or gray ramp), for terminals without true colour */
function to256([r, g, b]) {
  const LV = [0, 95, 135, 175, 215, 255];
  const q = (v) => (v < 48 ? 0 : v < 115 ? 1 : Math.min(5, Math.floor((v - 35) / 40)));
  const cube = 16 + 36 * q(r) + 6 * q(g) + q(b);
  const dc = (LV[q(r)] - r) ** 2 + (LV[q(g)] - g) ** 2 + (LV[q(b)] - b) ** 2;
  const gi = Math.max(0, Math.min(23, Math.round(((r + g + b) / 3 - 8) / 10)));
  const gv = 8 + 10 * gi;
  return (gv - r) ** 2 + (gv - g) ** 2 + (gv - b) ** 2 < dc ? 232 + gi : cube;
}
const fg = (hex) => (TRUE ? `38;2;${rgb(hex).join(';')}` : `38;5;${to256(rgb(hex))}`);
const bg = (hex) => (TRUE ? `48;2;${rgb(hex).join(';')}` : `48;5;${to256(rgb(hex))}`);
const mix = (a, b, k) => { const B = rgb(b); return '#' + rgb(a).map((v, i) => Math.round(v * (1 - k) + B[i] * k).toString(16).padStart(2, '0')).join(''); };
const luma = (hex) => { const [r, g, b] = rgb(hex); return (0.2126 * r + 0.7152 * g + 0.0722 * b) / 255; };
const S = (...codes) => (s) => `\x1b[${codes.join(';')}m${s}\x1b[0m`;

/* Accent themes: the id is saved in the configuration ("theme"); a #rrggbb colour works too */
const THEMES = [
  { id: 'blu', en: 'blue', name: 'Blu', hex: '#6b9bf2' },
  { id: 'ciano', en: 'cyan', name: 'Ciano', hex: '#45c4d9' },
  { id: 'verde', en: 'green', name: 'Verde', hex: '#4fd18b' },
  { id: 'viola', en: 'purple', name: 'Viola', hex: '#a78bfa' },
  { id: 'rosa', en: 'pink', name: 'Rosa', hex: '#f472b6' },
  { id: 'rosso', en: 'red', name: 'Rosso', hex: '#f87171' },
  { id: 'arancio', en: 'orange', name: 'Arancione', hex: '#fb923c' },
  { id: 'ambra', en: 'amber', name: 'Ambra', hex: '#f5c451' },
  { id: 'grafite', en: 'graphite', name: 'Grafite', hex: '#c3c9d2' },
];
const HEX_RE = /^#?([0-9a-f]{6}|[0-9a-f]{3})$/i;
/** "blu" / "blue" / "#6b9bf2" / "6b9bf2" / "#69f" → { id, hex } or null */
function resolveTheme(v) {
  if (!v || typeof v !== 'string') return null;
  const s = v.trim().toLowerCase();
  const th = THEMES.find((x) => x.id === s || x.en === s);
  if (th) return { id: th.id, hex: th.hex };
  const m = HEX_RE.exec(s);
  if (!m) return null;
  const h = m[1].length === 3 ? m[1].split('').map((c) => c + c).join('') : m[1];
  return { id: '#' + h, hex: '#' + h };
}
const themeName = (th) => { const p = THEMES.find((x) => x.id === th.id); return p ? t(p.name) : th.hex; };

const BASE = { text: '#e6e8eb', bright: '#f4f6f8', muted: '#8b929c', faint: '#5d636d', line: '#353b45', bar: '#161b22', key: '#262c35', ink: '#0d1015', safe: '#4ec98a', low: '#56b6c2', medium: '#e5b454', high: '#ef6b5e', critical: '#ff4d42' };

function makeStyles(accent) {
  const ink = luma(accent) > 0.42 ? BASE.ink : '#ffffff';
  const nb = (st) => (s) => st(s.replace(/ /g, ' '));
  const pill = (hex) => S('1', fg(hex), bg(mix(hex, BASE.ink, 0.78)));
  const s = {
    hex: accent,
    text: S(fg(BASE.text)), muted: S(fg(BASE.muted)), faint: S(fg(BASE.faint)), line: S(fg(BASE.line)),
    accent: S(fg(accent)), accentB: S('1', fg(accent)), bold: S('1', fg(BASE.bright)),
    keyRaw: S(fg('#c9ced6'), bg(BASE.key)),
    plusRaw: S('1', fg(ink), bg(accent)), plusOnRaw: S('1', fg(ink), bg(mix(accent, '#ffffff', 0.3))),
    sel: S(fg(BASE.bright), bg(mix(accent, BASE.ink, 0.62))),
    barBg: bg(BASE.bar),
    safe: S(fg(BASE.safe)), low: S(fg(BASE.low)), medium: S(fg(BASE.medium)), high: S(fg(BASE.high)), critical: S('1', fg('#ffffff'), bg('#c23b30')),
    critFg: S('1', fg(BASE.critical)),
    ok: S(fg(BASE.safe)), warn: S(fg(BASE.medium)), err: S(fg(BASE.high)),
    pill: { critical: S('1', fg('#ffffff'), bg('#c23b30')), high: pill(BASE.high), medium: pill(BASE.medium), low: pill(BASE.low), safe: pill(BASE.safe) },
    swatch: (hex) => S(fg(hex))('██'),
    chip: S('1', fg(ink), bg(accent)), chipIdle: S('1', fg(BASE.muted), bg(BASE.key)),
    sev: { critical: S('1', fg(BASE.critical)), high: S(fg(BASE.high)), medium: S(fg(BASE.medium)), low: S(fg(BASE.low)), info: S(fg(BASE.faint)) },
  };
  s.key = nb(s.keyRaw); s.plus = nb(s.plusRaw); s.plusOn = nb(s.plusOnRaw); s.plusK = s.plus;
  return s;
}
let T = makeStyles(THEMES[0].hex);
const levelOf = (score) => (score >= 90 ? 'safe' : score >= 70 ? 'low' : score >= 40 ? 'medium' : score >= 15 ? 'high' : 'critical');
const scoreStyle = (s) => T[levelOf(s)];
/** Foreground-only colour of a score (critical without a background) */
const scoreFg = (s) => (levelOf(s) === 'critical' ? T.critFg : T[levelOf(s)]);
const scorePill = (s) => T.pill[levelOf(s)];
const SPIN = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];

/* ───────────────────────── ANSI-aware text helpers ───────────────────────── */

const ESC_RE = /\x1b\[[0-9;?]*[A-Za-z]/y;
const vlen = (s) => ui.strip(s).length;
/** Visible slice [from, to) that preserves the escape sequences */
function cut(s, from, to = Infinity) {
  let out = '', vis = 0, open = false;
  for (let i = 0; i < s.length;) {
    ESC_RE.lastIndex = i;
    const m = ESC_RE.exec(s);
    if (m) { out += m[0]; open = m[0] !== '\x1b[0m'; i += m[0].length; continue; }
    const ch = String.fromCodePoint(s.codePointAt(i));
    if (vis >= from && vis < to) out += ch;
    vis++; i += ch.length;
    if (vis >= to) break;
  }
  return out + (open ? '\x1b[0m' : '');
}
const fit = (s, w) => { const n = vlen(s); return n > w ? cut(s, 0, Math.max(0, w - 1)) + T.faint('…') : s + ' '.repeat(w - n); };
function wrap(text, w) {
  const out = [];
  for (const para of String(text).split('\n')) {
    let line = '';
    for (const word of para.split(' ')) {
      if (line && vlen(line) + 1 + vlen(word) > w) { out.push(line); line = word; } else line = line ? line + ' ' + word : word;
    }
    out.push(line);
  }
  return out;
}
const home = os.homedir();
const tilde = (p) => (p && p.startsWith(home + path.sep) ? '~' + p.slice(home.length) : p);

/* ───────────────────────── path parsing (drag & drop, paste, typing) ───────────────────────── */

const WIN = process.platform === 'win32';
function expandHome(p) { return p === '~' ? home : p.startsWith('~/') || (WIN && p.startsWith('~\\')) ? path.join(home, p.slice(2)) : p; }
function fromUrl(p) {
  if (!p.startsWith('file://')) return p;
  try { const u = new URL(p); return WIN ? require('url').fileURLToPath(u) : decodeURIComponent(u.pathname); } catch { return p; }
}
/** Shell-like tokenizer: quotes, backslash escapes ("My\ File.pdf"), file:// URLs, ~.
 *  Windows: the backslash is the path separator, never an escape ("C:\Users\me\x.pdf", drag & drop
 *  from Explorer gives "C:\My Files\x.pdf" in double quotes; PowerShell and cmd.exe do the same) */
function tokenize(s, win = WIN) {
  const out = []; let cur = '', q = null, any = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { if (ch === q) q = null; else if (!win && ch === '\\' && q === '"' && i + 1 < s.length) cur += s[++i]; else cur += ch; continue; }
    if (!win && ch === '\\' && i + 1 < s.length) { cur += s[++i]; any = true; continue; }
    if (ch === '"' || ch === "'") { q = ch; any = true; continue; }
    if (/\s/.test(ch)) { if (cur || any) out.push(cur); cur = ''; any = false; continue; }
    cur += ch;
  }
  if (cur || any) out.push(cur);
  return out.map((t) => path.resolve(expandHome(fromUrl(t))));
}
/** Returns the paths in the text, or null if it does not look like a list of existing paths */
function parsePaths(text) {
  const t = text.trim();
  if (!t) return null;
  const whole = path.resolve(expandHome(fromUrl(t)));
  if (fs.existsSync(whole)) return [whole];
  const toks = tokenize(t);
  return toks.length && toks.every((p) => fs.existsSync(p)) ? toks : null;
}

/* ───────────────────────── native picker (macOS) ───────────────────────── */

/** Windows: Explorer's "Open" dialog (several files) or the folder dialog, through PowerShell */
function windowsPick(kind, onChild) {
  const title = (kind === 'folder' ? t('Scegli le cartelle da analizzare') : t('Scegli i file da analizzare'));
  const ps = `
[Console]::OutputEncoding = [Text.Encoding]::UTF8
Add-Type -AssemblyName System.Windows.Forms
$owner = New-Object System.Windows.Forms.Form -Property @{ TopMost = $true; ShowInTaskbar = $false }
if ($env:GAUNTLER_PICK -eq 'folder') {
  $d = New-Object System.Windows.Forms.FolderBrowserDialog
  $d.Description = $env:GAUNTLER_PICK_TITLE
  $d.ShowNewFolderButton = $false
  if ($d.ShowDialog($owner) -eq 'OK') { $d.SelectedPath }
} else {
  $d = New-Object System.Windows.Forms.OpenFileDialog
  $d.Title = $env:GAUNTLER_PICK_TITLE
  $d.Multiselect = $true
  $d.Filter = '*.*|*.*'
  if ($d.ShowDialog($owner) -eq 'OK') { $d.FileNames }
}`;
  return new Promise((res) => {
    onChild(execFile('powershell.exe', ['-NoProfile', '-NonInteractive', '-STA', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', Buffer.from(ps, 'utf16le').toString('base64')],
      { timeout: 10 * 60 * 1000, windowsHide: true, encoding: 'utf8', env: { ...process.env, GAUNTLER_PICK: kind, GAUNTLER_PICK_TITLE: title } }, (err, stdout) => {
        if (err && err.killed) return res({ paths: [] });
        if (err && err.code === 'ENOENT') return res({ unsupported: true, paths: [] });
        if (err) return res({ error: String(err.message).split('\n')[0], paths: [] });
        res({ paths: stdout.replace(/^\uFEFF/, '').split(/\r?\n/).map((x) => x.trim()).filter(Boolean) });
      }));
  });
}

function nativePick(kind, onChild = () => {}) {
  if (WIN) return windowsPick(kind, onChild);
  if (process.platform !== 'darwin') return Promise.resolve({ unsupported: true, paths: [] });
  const prompt = (kind === 'folder' ? t('Scegli le cartelle da analizzare') : t('Scegli i file da analizzare')).replace(/["\\]/g, '');
  const what = kind === 'folder' ? `choose folder with prompt "${prompt}"` : `choose file with prompt "${prompt}"`;
  const script = [
    'set out to ""',
    'try',
    `  tell application (path to frontmost application as text) to set picked to (${what} with multiple selections allowed)`,
    'on error number -128',
    '  return ""',
    'end try',
    'repeat with f in picked',
    '  set out to out & POSIX path of f & linefeed',
    'end repeat',
    'return out',
  ].join('\n');
  return new Promise((res) => {
    onChild(execFile('osascript', ['-e', script], { timeout: 10 * 60 * 1000 }, (err, stdout) => {
      if (err && err.killed) return res({ paths: [] });
      if (err) return res({ error: err.message.split('\n')[0], paths: [] });
      res({ paths: stdout.split('\n').map((s) => s.trim()).filter(Boolean).map((p) => (p.length > 1 ? p.replace(/\/$/, '') : p)) });
    }));
  });
}


/* ───────────────────────── layout helpers ───────────────────────── */

/** left … right on one line of width w (the left side is cut first) */
function spread(left, right, w) {
  const r = vlen(right);
  if (!r) return fit(left, w);
  if (vlen(left) + r + 2 <= w) return left + ' '.repeat(w - vlen(left) - r) + right;
  if (r + 12 <= w) return fit(left, w - r - 2) + '  ' + right;
  return fit(left, w);
}
/** Full-width bar with a background colour that survives the inner resets */
function paintBar(content, W) {
  const B = `\x1b[${T.barBg}m`;
  return B + fit(content, W).split('\x1b[0m').join('\x1b[0m' + B) + '\x1b[0m';
}
/** Thin meter for a score */
function meter(score, w) {
  const n = Math.max(0, Math.min(w, Math.round((score / 100) * w)));
  return scoreFg(score)('━'.repeat(n)) + T.line('━'.repeat(w - n));
}
/** Card: a coloured rule at the left of each line */
function card(rule, lines, W) {
  const inner = Math.max(10, W - 5);
  return ['', ...lines.map((l) => `  ${rule('▎')} ${fit(l, inner)}`)];
}
const box = {
  top: (mw, title) => (title ? T.line('╭─ ') + T.bold(title) + ' ' + T.line('─'.repeat(Math.max(0, mw - 5 - vlen(title))) + '╮') : T.line('╭' + '─'.repeat(mw - 2) + '╮')),
  row: (s, mw) => `${T.line('│')} ${fit(s, mw - 4)} ${T.line('│')}`,
  sep: (mw) => T.line('├' + '─'.repeat(mw - 2) + '┤'),
  bot: (mw) => T.line('╰' + '─'.repeat(mw - 2) + '╯'),
};
const plural = (n, one, many) => t(n === 1 ? one : many, { n });

/* ───────────────────────── commands ───────────────────────── */

// Commands: Italian names in Italian, English names in the other languages (both always work)
const CMDS = [
  { id: '/file', it: '/file', en: '/file', d: 'Scegli uno o più file da analizzare' },
  { id: '/cartella', it: '/cartella', en: '/folder', d: 'Scegli una cartella da analizzare' },
  { id: '/report', it: '/report', en: '/report', d: 'Report completo di un risultato: {cmd} 2' },
  { id: '/dettagli', it: '/dettagli', en: '/details', d: 'Report con righe segnalate e controlli: {cmd} 2' },
  { id: '/elenco', it: '/elenco', en: '/list', d: 'Tutti i file analizzati in questa sessione' },
  { id: '/esporta', it: '/esporta', en: '/export', d: 'Salva i risultati: {cmd} report.html (json, sarif, csv, md, html)' },
  { id: '/tema', it: '/tema', en: '/theme', d: 'Colore dell\'interfaccia: {cmd} viola, oppure {cmd} #ff8800' },
  { id: '/pulisci', it: '/pulisci', en: '/clear', d: 'Pulisci lo schermo' },
  { id: '/mouse', it: '/mouse', en: '/mouse', d: 'Attiva o disattiva il mouse (per selezionare testo)' },
  { id: '/lingua', it: '/lingua', en: '/language', d: 'Cambia la lingua: {cmd} en (it, en, es, fr, de)' },
  { id: '/aiuto', it: '/aiuto', en: '/help', d: 'Guida e scorciatoie da tastiera' },
  { id: '/esci', it: '/esci', en: '/quit', d: 'Chiudi Gauntler' },
];
const cmdName = (id) => { const c = CMDS.find((x) => x.id === id); return i18n.getLanguage() === 'it' ? c.it : c.en; };
const COMMANDS = () => CMDS.map((c) => { const n = cmdName(c.id); return [n, t(c.d, { cmd: n })]; });
const CMD_ALIAS = { '/help': '/aiuto', '/?': '/aiuto', '/clear': '/pulisci', '/quit': '/esci', '/exit': '/esci', '/q': '/esci', '/folder': '/cartella', '/list': '/elenco', '/export': '/esporta', '/r': '/report', '/d': '/dettagli', '/details': '/dettagli', '/language': '/lingua', '/lang': '/lingua', '/theme': '/tema', '/colore': '/tema', '/color': '/tema', '/colour': '/tema' };
const MENU = [
  { id: 'file', get label() { return t('File…'); }, hint: 'Ctrl+O' },
  { id: 'folder', get label() { return t('Cartella…'); }, hint: 'Ctrl+K' },
  { id: 'type', get label() { return t('Digita un percorso'); }, hint: '' },
];

/* ───────────────────────── application ───────────────────────── */

class Tui {
  constructor() {
    this.out = process.stdout;
    this.in = process.stdin;
    this.cfg = config.load();
    this.blocks = [];          // { render(width) → string[] }
    this.results = [];         // { n, path, name, status, result?, error? }
    this.input = '';
    this.cur = 0;
    this.hist = [];
    this.histIdx = -1;
    this.scroll = 0;           // lines from the bottom
    this.menu = null;          // { sel }
    this.themes = null;        // colour menu: { sel, items, prev }
    this.sugSel = 0;
    this.mouse = true;
    this.busy = 0;             // analyses in progress
    this.picking = false;
    this.flash = null;         // { text, until }
    this.frame = 0;
    this.pool = null;
    this.pending = '';         // incomplete escape sequence
    this.pasteBuf = null;
    this.hits = {};            // clickable areas of the last frame
    this.layout = { body: 0 };
    this.t0 = Date.now();
    this.env = { clamav: core.clamavAvailable(), sevenZip: false };
    try { this.env.sevenZip = !!require('../core/extract').tools().sevenZip; } catch { /* optional */ }
    this.theme = resolveTheme(this.cfg.theme) || { id: THEMES[0].id, hex: THEMES[0].hex };
    T = makeStyles(this.theme.hex);
  }

  /* ── lifecycle ── */
  start() {
    return new Promise((resolve) => {
      this.done = resolve;
      this.in.setRawMode(true);
      this.in.resume();
      this.in.setEncoding('utf8');
      this.write('\x1b[?1049h\x1b[?2004h\x1b[H\x1b[2J');
      this.setMouse(this.mouse);
      this.onData = (d) => this.feed(d);
      this.onResize = () => this.render();
      this.in.on('data', this.onData);
      this.out.on('resize', this.onResize);
      this.restoreOnExit = () => this.restore();
      process.on('exit', this.restoreOnExit);
      this.timer = setInterval(() => { this.frame++; if (this.busy || this.picking || this.flash) this.render(); }, 90);
      this.blocks.push(this.welcomeBlock());
      if (this.firstRun) {
        const f = this.firstRun;
        this.blocks.push({ render: () => ['', `  ${T.ok('✓')} ${T.text(f.installed ? t('Comando "gauntler" installato.') : t('Comando "gauntler" aggiunto al PATH.'))} ${T.muted(t('Da una nuova finestra del terminale basta scrivere'))} ${T.accent('gauntler')}`, ...(f.rc ? [`    ${T.faint(t('PATH aggiornato in {rc}', { rc: tilde(f.rc) }))}`] : [])] });
      }
      this.render();
    });
  }
  setMouse(on) { this.mouse = on; this.write(on ? '\x1b[?1000h\x1b[?1006h' : '\x1b[?1000l\x1b[?1006l'); }
  restore() {
    if (this.restored) return;
    this.restored = true;
    this.write('\x1b[?1000l\x1b[?1006l\x1b[?2004l\x1b[0m\x1b[?25h\x1b[?1049l');
    try { this.in.setRawMode(false); } catch { /* already closed */ }
  }
  async quit() {
    if (this.quitting) return;
    this.quitting = true;
    if (this.themes) this.closeThemes(false);
    if (this.picker) try { this.picker.kill(); } catch { /* already closed */ }
    clearInterval(this.timer);
    this.in.off('data', this.onData);
    this.out.off('resize', this.onResize);
    this.in.pause();
    this.restore();
    process.off('exit', this.restoreOnExit);
    const sum = this.summaryLines();
    if (sum.length) console.log(sum.join('\n'));
    if (this.pool) await this.pool.close().catch(() => {});
    this.done(0);
  }

  /** Session summary printed when Gauntler closes: every level counts, not only the worst ones */
  summaryLines(W = Math.min(this.out.columns || 80, 100)) {
    const all = this.results;
    if (!all.length) return [];
    const done = all.filter((r) => r.status === 'done');
    const errs = all.filter((r) => r.status === 'error');
    const open = all.filter((r) => r.status === 'scanning');
    const by = { safe: 0, low: 0, medium: 0, high: 0, critical: 0 };
    for (const r of done) by[levelOf(r.result.overall.score)]++;
    const danger = by.high + by.critical;
    const out = [''];
    const head = `${T.accentB('◆')} ${T.bold('Gauntler')} ${T.faint(core.VERSION)}  ${T.muted(t('sessione chiusa'))}`;
    out.push(spread(head, T.faint(ui.fmtDur(Date.now() - this.t0)), W));
    out.push(T.line('─'.repeat(W)));
    let verdict;
    if (danger) verdict = T.err('✖ ') + T.bold(plural(danger, '{n} file pericoloso', '{n} file pericolosi')) + T.muted('  ' + t(danger === 1 ? 'Non aprirlo: spostalo nel cestino o in quarantena.' : 'Non aprirli: spostali nel cestino o in quarantena.'));
    else if (by.medium) verdict = T.warn('▲ ') + T.bold(plural(by.medium, '{n} file sospetto', '{n} file sospetti')) + T.muted('  ' + t(by.medium === 1 ? 'Controllalo prima di aprirlo.' : 'Controllali prima di aprirli.'));
    else if (done.length) verdict = T.ok('✓ ') + T.bold(t('Nessun file pericoloso o sospetto'));
    else verdict = T.warn('▲ ') + T.bold(t('Nessuna analisi completata'));
    out.push('  ' + verdict);
    const counts = [['safe', '{n} sicuro', '{n} sicuri'], ['low', '{n} basso rischio', '{n} basso rischio'], ['medium', '{n} sospetto', '{n} sospetti'], ['high', '{n} pericoloso', '{n} pericolosi'], ['critical', '{n} malevolo', '{n} malevoli']]
      .filter(([l]) => by[l]).map(([l, one, many]) => `${(l === 'critical' ? T.critFg : T[l])('●')} ${T.text(plural(by[l], one, many))}`);
    out.push(`  ${T.muted(t('{n} file analizzati', { n: done.length }))}${counts.length ? T.faint('   ') + counts.join(T.faint('  ·  ')) : ''}`);
    const risky = done.filter((r) => r.result.overall.score < 70).sort((a, b) => a.result.overall.score - b.result.overall.score);
    if (risky.length) {
      out.push('', `  ${T.bold(t('Da controllare'))}`);
      for (const r of risky.slice(0, 12)) {
        const s = r.result.overall.score;
        out.push(fit(`  ${scorePill(s)(' ' + String(s).padStart(3) + ' ')} ${fit(scoreFg(s)(r.result.overall.verdict), 14)} ${T.text(tilde(r.path))}`, W));
      }
      if (risky.length > 12) out.push(`  ${T.faint(t('… altri {n}', { n: risky.length - 12 }))}`);
    }
    if (errs.length) out.push('', `  ${T.warn('!')} ${T.text(plural(errs.length, '{n} file non analizzato (errore)', '{n} file non analizzati (errore)'))}`);
    if (open.length) out.push(`  ${T.warn('!')} ${T.text(plural(open.length, '{n} analisi interrotta alla chiusura', '{n} analisi interrotte alla chiusura'))} ${T.faint('— ' + t('il risultato non è noto'))}`);
    out.push('');
    return out;
  }

  write(s) { this.out.write(s); }
  note(text, kind = 'info') { this.flash = { text, kind, until: Date.now() + 4000 }; this.render(); }
  push(block) { this.blocks.push(block); this.scroll = 0; this.render(); }
  pushLines(lines) { const l = Array.isArray(lines) ? lines : String(lines).split('\n'); this.push({ render: () => l }); }

  /* ── colour theme ── */
  setTheme(th, save) {
    this.theme = th;
    T = makeStyles(th.hex);
    if (!save) return true;
    try { config.set('theme', th.id); return true; } catch (e) { this.note(t('Impossibile salvare il colore: {msg}', { msg: e.message }), 'err'); return false; }
  }
  openThemes() {
    this.menu = null;
    const items = THEMES.map((x) => ({ id: x.id, hex: x.hex, name: t(x.name) }));
    if (!THEMES.some((x) => x.id === this.theme.id)) items.push({ id: this.theme.id, hex: this.theme.hex, name: t('Personalizzato') + ' ' + this.theme.hex });
    this.themes = { items, sel: Math.max(0, items.findIndex((x) => x.id === this.theme.id)), prev: this.theme };
  }
  previewTheme(i) { const th = this.themes; th.sel = (i + th.items.length) % th.items.length; T = makeStyles(th.items[th.sel].hex); }
  closeThemes(save) {
    const th = this.themes; this.themes = null;
    if (!th) return;
    if (!save) { T = makeStyles(th.prev.hex); return; }
    const it = th.items[th.sel];
    if (this.setTheme({ id: it.id, hex: it.hex }, true)) this.note(t('Colore impostato: {name}', { name: it.name }));
  }

  /* ── input decoding ── */
  feed(data) {
    let s = this.pending + data;
    this.pending = '';
    // Fast path: a chunk of plain printable text larger than one key is a drag & drop or a paste without bracketing
    if (this.pasteBuf === null && s.length > 3 && !/[\x00-\x1f\x7f]/.test(s.replace(/\n$/, ''))) { this.onPaste(s.replace(/\n$/, '')); return; }
    let i = 0;
    while (i < s.length) {
      if (this.pasteBuf !== null) {
        const end = s.indexOf('\x1b[201~', i);
        if (end === -1) {
          // keep a possible partial terminator for the next chunk
          const keep = Math.min(5, s.length - i);
          this.pasteBuf += s.slice(i, s.length - keep); this.pending = s.slice(s.length - keep); return;
        }
        this.pasteBuf += s.slice(i, end); i = end + 6;
        const p = this.pasteBuf; this.pasteBuf = null; this.onPaste(p); continue;
      }
      const ch = s[i];
      if (ch === '\x1b') {
        const rest = s.slice(i);
        if (rest.startsWith('\x1b[200~')) { this.pasteBuf = ''; i += 6; continue; }
        let m = /^\x1b\[<(\d+);(\d+);(\d+)([Mm])/.exec(rest);
        if (m) { this.onMouse(+m[1], +m[2], +m[3], m[4] === 'M'); i += m[0].length; continue; }
        m = /^\x1b\[[0-9;]*[A-Za-z~]/.exec(rest) || /^\x1bO[A-Za-z]/.exec(rest) || /^\x1b[bfdy\x7f]/.exec(rest);
        if (m) { this.onKey(m[0]); i += m[0].length; continue; }
        if (rest.length < 6 && /^\x1b(\[[0-9;<]*)?$/.test(rest) && rest.length > 1) { this.pending = rest; break; }
        this.onKey('\x1b'); i++; continue;
      }
      const cp = s.codePointAt(i);
      const c = String.fromCodePoint(cp);
      this.onKey(c); i += c.length;
    }
    this.render();
  }

  onPaste(text) {
    if (this.themes) this.closeThemes(false);
    const paths = parsePaths(text.replace(/\r/g, '\n').split('\n').filter(Boolean).join(' '));
    if (paths && !this.input.trim()) { this.menu = null; this.add(paths, 'Trascinato'); return; }
    this.insert(text.replace(/[\r\n]+/g, ' '));
    this.render();
  }

  onMouse(b, x, y, press) {
    if (!press) return;
    if (b === 64) { this.scrollBy(3); return this.render(); }
    if (b === 65) { this.scrollBy(-3); return this.render(); }
    if ((b & 3) !== 0) return;
    const hit = Object.entries(this.hits).find(([, r]) => y === r.y && x >= r.x && x < r.x + r.w);
    if (!hit) {
      if (this.menu) this.menu = null;
      if (this.themes) this.closeThemes(false);
      return this.render();
    }
    const [id] = hit;
    if (id === 'plus') { this.menu = this.menu ? null : { sel: 0 }; if (this.themes) this.closeThemes(false); }
    else if (id.startsWith('menu:')) { this.menu = null; this.menuAction(id.slice(5)); }
    else if (id.startsWith('theme:')) { this.previewTheme(+id.slice(6)); this.closeThemes(true); }
    else if (id.startsWith('sug:')) { this.input = id.slice(4) + ' '; this.cur = this.input.length; }
    this.render();
  }

  insert(t) { this.input = this.input.slice(0, this.cur) + t + this.input.slice(this.cur); this.cur += t.length; this.histIdx = -1; this.sugSel = 0; }
  scrollBy(n) { this.scroll = Math.max(0, Math.min(this.maxScroll || 0, this.scroll + n)); }

  suggestions() {
    if (!this.input.startsWith('/') || this.input.includes(' ')) return [];
    const q = this.input.toLowerCase();
    return COMMANDS().filter(([c]) => c.startsWith(q));
  }

  onKey(k) {
    // Colour menu open: arrows preview live, Enter saves, anything else cancels
    if (this.themes) {
      const th = this.themes;
      if (k === '\x1b[A' || k === '\x1bOA' || k === '\x10' || k === 'k') this.previewTheme(th.sel - 1);
      else if (k === '\x1b[B' || k === '\x1bOB' || k === '\x0e' || k === '\t' || k === 'j') this.previewTheme(th.sel + 1);
      else if (/^[1-9]$/.test(k) && +k <= th.items.length) this.previewTheme(+k - 1);
      else if (k === '\r' || k === '\n') this.closeThemes(true);
      else if (k === '\x03') { this.closeThemes(false); this.quit(); }
      else this.closeThemes(false);
      return;
    }
    // Add menu open: it takes the keyboard
    if (this.menu) {
      if (k === '\x1b[A' || k === '\x1bOA' || k === '\x10') this.menu.sel = (this.menu.sel + MENU.length - 1) % MENU.length;
      else if (k === '\x1b[B' || k === '\x1bOB' || k === '\x0e' || k === '\t') this.menu.sel = (this.menu.sel + 1) % MENU.length;
      else if (k === '\r' || k === '\n') { const id = MENU[this.menu.sel].id; this.menu = null; this.menuAction(id); }
      else if (k === 'f' || k === '1') { this.menu = null; this.menuAction('file'); }
      else if (k === 'c' || k === '2') { this.menu = null; this.menuAction('folder'); }
      else if (k === 'd' || k === '3') { this.menu = null; this.menuAction('type'); }
      else if (k === '\x03') this.quit();
      else this.menu = null;
      return;
    }
    const sug = this.suggestions();
    switch (k) {
      case '\x03': if (this.input) { this.input = ''; this.cur = 0; } else this.quit(); return;
      case '\x04': if (!this.input) this.quit(); else this.input = this.input.slice(0, this.cur) + this.input.slice(this.cur + 1); return;
      case '\r': case '\n':
        if (sug.length && this.input !== sug[this.sugSel]?.[0] && sug[this.sugSel]) { this.input = sug[this.sugSel][0]; this.cur = this.input.length; }
        this.submit(); return;
      case '\t':
        if (sug.length) { this.input = sug[this.sugSel][0] + ' '; this.cur = this.input.length; }
        else if (!this.input) this.menu = { sel: 0 };
        return;
      case '\x0f': this.menuAction('file'); return;       // Ctrl+O
      case '\x0b': this.menuAction('folder'); return;     // Ctrl+K
      case '\x14': this.openThemes(); return;             // Ctrl+T
      case '\x0c': this.blocks = []; this.scroll = 0; this.write('\x1b[2J'); return; // Ctrl+L
      case '\x7f': case '\b': if (this.cur > 0) { this.input = this.input.slice(0, this.cur - 1) + this.input.slice(this.cur); this.cur--; this.sugSel = 0; } return;
      case '\x1b[3~': this.input = this.input.slice(0, this.cur) + this.input.slice(this.cur + 1); return;
      case '\x01': case '\x1b[H': case '\x1bOH': case '\x1b[1~': this.cur = 0; return;
      case '\x05': case '\x1b[F': case '\x1bOF': case '\x1b[4~': this.cur = this.input.length; return;
      case '\x15': this.input = this.input.slice(this.cur); this.cur = 0; return;            // Ctrl+U
      case '\x17': case '\x1b\x7f': { const l = this.input.slice(0, this.cur).replace(/\S+\s*$/, ''); this.input = l + this.input.slice(this.cur); this.cur = l.length; return; }
      case '\x1b[D': case '\x1bOD': this.cur = Math.max(0, this.cur - 1); return;
      case '\x1b[C': case '\x1bOC': this.cur = Math.min(this.input.length, this.cur + 1); return;
      case '\x1bb': case '\x1b[1;3D': case '\x1b[1;5D': { const m = /\S+\s*$/.exec(this.input.slice(0, this.cur)); this.cur = m ? m.index : 0; return; }
      case '\x1bf': case '\x1b[1;3C': case '\x1b[1;5C': { const m = /^\s*\S+/.exec(this.input.slice(this.cur)); this.cur += m ? m[0].length : 0; return; }
      case '\x1b[A': case '\x1bOA':
        if (sug.length) { this.sugSel = (this.sugSel + sug.length - 1) % sug.length; return; }
        if (this.hist.length && this.histIdx < this.hist.length - 1) { this.histIdx++; this.input = this.hist[this.hist.length - 1 - this.histIdx]; this.cur = this.input.length; }
        return;
      case '\x1b[B': case '\x1bOB':
        if (sug.length) { this.sugSel = (this.sugSel + 1) % sug.length; return; }
        if (this.histIdx > 0) { this.histIdx--; this.input = this.hist[this.hist.length - 1 - this.histIdx]; } else { this.histIdx = -1; this.input = ''; }
        this.cur = this.input.length; return;
      case '\x1b[5~': this.scrollBy(Math.max(1, this.layout.body - 2)); return;
      case '\x1b[6~': this.scrollBy(-Math.max(1, this.layout.body - 2)); return;
      case '\x1b[1;2A': this.scrollBy(1); return;
      case '\x1b[1;2B': this.scrollBy(-1); return;
      case '\x1b': this.input = ''; this.cur = 0; return;
      default:
        if (k === '+' && !this.input) { this.menu = { sel: 0 }; return; }
        if (k.length === 1 && k < ' ') return;
        if (k.startsWith('\x1b')) return;
        this.insert(k);
    }
  }

  /* ── actions ── */
  async menuAction(id) {
    if (id === 'type') { this.note(t('Digita o incolla il percorso di un file o di una cartella, poi premi Invio')); return; }
    if (this.picking) return;
    this.picking = true; this.render();
    const r = await nativePick(id, (ch) => { this.picker = ch; });
    this.picker = null;
    this.picking = false;
    if (this.restored) return;
    if (r.unsupported) { this.note(t('Il selettore grafico è disponibile solo su macOS e Windows: digita il percorso e premi Invio'), 'warn'); return; }
    if (r.error) { this.note(t('Impossibile aprire il selettore: {msg}', { msg: r.error }), 'err'); return; }
    if (!r.paths.length) { this.note(t('Selezione annullata')); return; }
    this.add(r.paths, id === 'folder' ? 'Cartella scelta' : 'File scelto');
  }

  submit() {
    const line = this.input.trim();
    this.input = ''; this.cur = 0; this.histIdx = -1; this.sugSel = 0;
    if (!line) return;
    if (this.hist[this.hist.length - 1] !== line) this.hist.push(line);
    const first = line.split(/\s+/)[0].toLowerCase();
    if (CMDS.some((c) => c.it === first || c.en === first) || CMD_ALIAS[first]) return this.command(line);
    const paths = parsePaths(line);
    if (!paths) {
      const missing = tokenize(line).filter((p) => !fs.existsSync(p));
      this.pushLines(['', `  ${T.err('✗')} ${T.text(t('Percorso non trovato:'))} ${T.muted(tilde(missing[0] || line))}`, `    ${T.faint(t('Suggerimento: premi'))} ${T.key(' + ')} ${T.faint(t('per scegliere il file dal Finder, oppure trascinalo in questa finestra.'))}`]);
      return;
    }
    this.add(paths, 'Percorso');
  }

  command(line) {
    const [raw, ...args] = line.split(/\s+/);
    const low = raw.toLowerCase();
    const name = CMD_ALIAS[low] || (CMDS.find((c) => c.en === low) || {}).id || low;
    const pickN = () => {
      const n = args[0] ? parseInt(args[0].replace('#', ''), 10) : this.results.filter((r) => r.status === 'done').slice(-1)[0]?.n;
      const r = this.results.find((x) => x.n === n);
      if (!r) { this.note(args[0] ? t('Nessun risultato #{n}', { n: args[0] }) : t('Nessun file analizzato: premi + per aggiungerne uno'), 'warn'); return null; }
      if (r.status !== 'done') { this.note(r.status === 'error' ? `#${n}: ${r.error}` : t('#{n} è ancora in analisi', { n }), 'warn'); return null; }
      return r;
    };
    switch (name) {
      case '/file': return this.menuAction('file');
      case '/cartella': return this.menuAction('folder');
      case '/aiuto': return this.push(this.helpBlock());
      case '/pulisci': this.blocks = []; this.scroll = 0; return this.render();
      case '/esci': return this.quit();
      case '/mouse': this.setMouse(!this.mouse); return this.note(this.mouse ? t('Mouse attivo: clic su + e rotella per scorrere') : t('Mouse disattivato: ora puoi selezionare e copiare il testo'));
      case '/tema': {
        if (!args[0]) { this.openThemes(); return this.render(); }
        const th = resolveTheme(args[0]);
        if (!th) return this.note(t('Colore non valido: {v}. Usa un nome ({list}) o un codice #rrggbb', { v: args[0], list: THEMES.map((x) => (i18n.getLanguage() === 'it' ? x.id : x.en)).join(', ') }), 'warn');
        if (this.setTheme(th, true)) this.note(t('Colore impostato: {name}', { name: themeName(th) }));
        return this.render();
      }
      case '/lingua': {
        const code = i18n.normalize(args[0]);
        if (!code) {
          const cmd = cmdName('/lingua');
          return this.push({ render: () => ['', `  ${T.bold(t('Lingua'))}  ${T.muted(t('scrivi {cmd} seguito dal codice', { cmd }))}`, ...i18n.LANGUAGES.map((l) => `    ${l.code === i18n.getLanguage() ? T.ok('●') : T.faint('○')} ${T.accent(cmd + ' ' + l.code)}  ${T.text(l.name)}`)] });
        }
        try { require('./language').save(code); } catch (e) { return this.note(t(e.message), 'err'); }
        return this.note(t('Lingua impostata: {name}', { name: i18n.LANGUAGES.find((l) => l.code === code).name }));
      }
      case '/report': case '/dettagli': {
        const r = pickN(); if (!r) return;
        const full = name === '/dettagli';
        return this.push({ render: (w) => this.reportBlock(r, full, w) });
      }
      case '/elenco': {
        const done = this.results;
        if (!done.length) return this.note(t('Nessun file analizzato: premi + per aggiungerne uno'), 'warn');
        return this.push({ render: (w) => ['', `  ${T.accent('▎')} ${T.bold(t('File analizzati'))} ${T.faint('· ' + done.length)}`, ...[...done].sort((a, b) => (a.result?.overall.score ?? -1) - (b.result?.overall.score ?? -1)).map((r) => this.resultLine(r, w))] });
      }
      case '/esporta': {
        const ok = this.results.filter((r) => r.status === 'done').map((r) => r.result);
        if (!ok.length) return this.note(t('Niente da esportare'), 'warn');
        const dest = path.resolve(expandHome(args.join(' ') || `gauntler-report.html`));
        const ext = path.extname(dest).slice(1).toLowerCase();
        const fmt = { htm: 'html', markdown: 'md' }[ext] || ext;
        if (!report.FORMATS[fmt]) return this.note(t('Estensione non supportata: usa .html .json .sarif .csv .md'), 'warn');
        try { fs.writeFileSync(dest, report.render(fmt, ok, {})); this.pushLines(['', `  ${T.ok('✓')} ${T.text(t('Report salvato'))} ${T.muted(tilde(dest))}`]); } catch (e) { this.note(t('Errore: {msg}', { msg: e.message }), 'err'); }
        return;
      }
      default: this.note(t('Comando sconosciuto: {cmd} — digita {help}', { cmd: raw, help: cmdName('/aiuto') }), 'warn');
    }
  }

  /* ── analysis ── */
  getPool() { return this.pool || (this.pool = new ScanPool({ size: this.cfg.jobs, timeoutMs: this.cfg.timeout * 1000 })); }

  add(paths, origin) {
    this.menu = null;
    const files = []; const folders = [];
    for (const p of paths) {
      let st; try { st = fs.statSync(p); } catch { continue; }
      if (st.isDirectory()) folders.push(p); else files.push(p);
    }
    for (const f of files) this.scanOne(f);
    for (const d of folders) this.scanFolder(d);
    if (!files.length && !folders.length) this.note(t('Nessun file valido'), 'warn');
    void origin;
  }

  scanOpts() {
    return { passwords: [], only: null, skip: [], noClamav: false, yara: [], online: false, suppress: [], cache: this.cfg.cache, lang: i18n.getLanguage() };
  }

  track(file) {
    const r = { n: this.results.length + 1, path: file, name: path.basename(file), status: 'scanning', t0: Date.now() };
    this.results.push(r);
    this.busy++;
    return this.getPool().scan(file, this.scanOpts()).then(
      (res) => { r.status = 'done'; r.result = res; r.ms = Date.now() - r.t0; try { if (this.cfg.history !== false) history.record(res); } catch { /* history optional */ } },
      (e) => { r.status = 'error'; r.error = t(e.message); },
    ).finally(() => { this.busy--; this.render(); }).then(() => r);
  }

  scanOne(file) {
    const p = this.track(file);
    const r = this.results[this.results.length - 1];
    this.push({ render: (w) => this.fileBlock(r, w) });
    p.then(() => { if (this.results.filter((x) => x.status === 'done').length === 1 && r.status === 'done') this.pushLines(['', `  ${T.faint(t('Digita'))} ${T.accent(cmdName('/report') + ' ' + r.n)} ${T.faint(t('per il report completo, oppure premi'))} ${T.key(' + ')} ${T.faint(t('per analizzare altri file.'))}`]); });
  }

  scanFolder(dir) {
    const errs = [];
    let files;
    try { files = core.walk(dir, { recursive: true, exclude: this.cfg.exclude, include: [], followSymlinks: false, onError: (d) => errs.push(d) }); } catch (e) { this.note(t('Impossibile leggere la cartella: {msg}', { msg: e.message }), 'err'); return; }
    const uniq = [...new Set(files.map((f) => path.resolve(f)))];
    const g = { dir, items: [], total: uniq.length, t0: Date.now(), errs };
    this.push({ render: (w) => this.folderBlock(g, w) });
    if (!uniq.length) return;
    Promise.all(uniq.map((f) => { const p = this.track(f); g.items.push(this.results[this.results.length - 1]); return p; }))
      .then(() => { g.ms = Date.now() - g.t0; this.render(); });
  }

  /* ── blocks ── */
  welcomeBlock() {
    return {
      render: (W) => {
        const w = Math.min(W - 4, 78);
        if (w < 30) return ['', `  ${T.accentB('◆ Gauntler')}`, `  ${T.muted(t('Premi + per aggiungere un file'))}`];
        const inner = w - 4;
        const row = (s = '') => `  ${T.line('│')} ${fit(s, inner)} ${T.line('│')}`;
        const title = ` ${T.accentB('◆')} ${T.bold('Gauntler')} ${T.faint(core.VERSION)} `;
        const step = (n, text) => wrap(text, inner - 6).map((l, i) => `  ${i ? '  ' : T.accentB(n + '.')}  ${l}`);
        const sc = (k, l) => `${T.key(` ${k} `)} ${T.muted(l)}`;
        return [
          '',
          `  ${T.line('╭─')}${title}${T.line('─'.repeat(Math.max(0, w - 3 - vlen(title))) + '╮')}`,
          row(),
          ...wrap(t('Analisi di sicurezza approfondita di qualsiasi file. Tutto avviene su questo computer: nessun file viene inviato in rete.'), inner - 2).map((l) => row(' ' + T.muted(l))),
          row(),
          row(' ' + T.accent('▎') + T.bold(t('Come aggiungere un file'))),
          row(),
          ...step(1, t('Premi {plus} in basso a sinistra (o il tasto {tab}) e scegli {file} o {folder}: si apre il selettore del Finder.', { plus: T.plusK(' + '), tab: T.key(' Tab '), file: T.text(t('File')), folder: T.text(t('Cartella')) })).map(row),
          ...step(2, t('Trascina un file o una cartella dal Finder dentro questa finestra.')).map(row),
          ...step(3, t('Digita o incolla un percorso, es. {path}, e premi {enter}.', { path: T.accent('~/Downloads/fattura.pdf'), enter: T.key(' ' + t('Invio') + ' ') })).map(row),
          row(),
          row(' ' + T.accent('▎') + T.bold(t('Scorciatoie'))),
          row(),
          row(`   ${fit(sc('Ctrl+O', t('file')), 22)}${fit(sc('Ctrl+K', t('cartella')), 24)}${sc(' / ', t('comandi'))}`),
          row(`   ${fit(sc('Ctrl+T', t('colore')), 22)}${fit(sc('PgUp', t('scorri')), 24)}${sc('Ctrl+C', t('esci'))}`),
          row(),
          `  ${T.line('╰' + '─'.repeat(w - 2) + '╯')}`,
          `  ${T.faint(t(this.env.clamav ? '{n} criteri di analisi · ClamAV attivo · digita {help} per la guida completa' : '{n} criteri di analisi · ClamAV non installato · digita {help} per la guida completa', { n: core.analyzers.length, help: cmdName('/aiuto') }))}`,
        ];
      },
    };
  }

  helpBlock() {
    const k = (a, b) => `    ${fit(T.key(` ${a} `), 18)}${T.muted(b)}`;
    const h = (s) => `  ${T.accent('▎')} ${T.bold(s)}`;
    return {
      render: () => [
        '',
        h(t('Aggiungere file')),
        k('+  /  Tab', t('Apre il menu: File… · Cartella… · Digita un percorso')),
        k('Ctrl+O', t('Selettore di file (selezione multipla)')),
        k('Ctrl+K', t('Selettore di cartelle')),
        `    ${T.muted(t('Puoi anche trascinare file dal Finder o incollare un percorso e premere Invio.'))}`,
        '',
        h(t('Comandi')),
        ...COMMANDS().map(([c, d]) => `    ${fit(T.accent(c), 16)}${T.muted(d)}`),
        '',
        h(t('Navigazione')),
        k(t('PagSu / PagGiù'), t('Scorre i risultati (anche rotella del mouse)')),
        k('↑ / ↓', t('Comandi precedenti')),
        k('Ctrl+T', t('Sceglie il colore dell\'interfaccia (anteprima dal vivo)')),
        k('Esc', t('Cancella la riga · chiude il menu')),
        k('Ctrl+L', t('Pulisce lo schermo')),
        k('Ctrl+C', t('Esce (con la riga vuota)')),
        '',
        `${h(t('Punteggio'))}  ${T.muted(t('100 = sicuro · 1 = malevolo'))}`,
        `    ${T.safe('■ 90–100 ' + t('Sicuro'))}   ${T.low('■ 70–89 ' + t('Basso rischio'))}   ${T.medium('■ 40–69 ' + t('Sospetto'))}   ${T.high('■ 15–39 ' + t('Pericoloso'))}   ${T.critical(' 1–14 ' + t('Malevolo') + ' ')}`,
      ],
    };
  }

  resultLine(r, W) {
    const idx = T.faint(('#' + r.n).padStart(4));
    const nameW = Math.max(10, W - 31);
    if (r.status === 'scanning') return `  ${idx}  ${T.accent(' ' + SPIN[this.frame % SPIN.length] + '   ')} ${fit(T.muted(t('in analisi')), 15)} ${fit(T.text(r.name), nameW)}`;
    if (r.status === 'error') return `  ${idx}  ${T.warn('  !  ')} ${fit(T.warn(t('errore')), 15)} ${fit(T.text(r.name) + '  ' + T.faint(r.error), nameW)}`;
    const o = r.result.overall;
    const top = r.result.findings.find((f) => f.severity !== 'info');
    return `  ${idx}  ${scorePill(o.score)(' ' + String(o.score).padStart(3) + ' ')} ${fit(scoreFg(o.score)(o.verdict), 15)} ${fit(T.text(r.name) + (top && o.score < 90 ? T.faint('  — ' + top.title) : ''), nameW)}`;
  }

  fileBlock(r, W) {
    const inner = Math.max(10, W - 5);
    const where = T.faint(tilde(path.dirname(r.path)));
    if (r.status === 'scanning') {
      return card(T.accent, [
        spread(`${T.bold(r.name)}  ${where}`, T.faint('#' + r.n), inner),
        `${T.accent(SPIN[this.frame % SPIN.length])} ${T.muted(t('in analisi'))} ${T.faint('· ' + ui.fmtDur(Date.now() - r.t0))}`,
      ], W);
    }
    if (r.status === 'error') {
      return card(T.warn, [spread(`${T.bold(r.name)}  ${where}`, T.faint('#' + r.n), inner), `${T.warn('!')} ${T.warn(t('errore'))}  ${T.muted(r.error)}`], W);
    }
    const res = r.result, o = res.overall;
    const issues = res.findings.filter((f) => f.severity !== 'info');
    const meta = T.faint(`#${r.n} · ${res.file.type.label} · ${res.file.sizeHuman} · ${ui.fmtDur(r.ms || res.durationMs || 0)}${res.cached ? ' · cache' : ''}`);
    const barW = Math.max(10, Math.min(32, inner - 40));
    const lines = [
      spread(`${T.bold(r.name)}  ${where}`, meta, inner),
      `${scorePill(o.score)(' ' + String(o.score).padStart(3) + '/100 ')}  ${meter(o.score, barW)}  ${scoreFg(o.score)('\x1b[1m' + o.verdict.toUpperCase())}`,
    ];
    for (const l of wrap(o.advice, Math.max(20, inner - 2))) lines.push(T.muted(l));
    const tagW = Math.max(...['critical', 'high', 'medium', 'low'].map((s) => ui.SEV[s][1].trim().length)) + 2;
    if (issues.length) lines.push('');
    for (const f of issues.slice(0, 5)) lines.push(`${(T.pill[f.severity] || T.pill.low)(fit(' ' + ui.SEV[f.severity][1].trim(), tagW))} ${T.text(f.title)} ${T.faint('· ' + f.category)}`);
    if (issues.length > 5) lines.push(T.faint(t('… altri {n} problemi', { n: issues.length - 5 }) + ` · ${cmdName('/report')} ${r.n}`));
    if (!issues.length) lines.push(`${T.ok('✓')} ${T.muted(t('Nessun problema rilevato'))}`);
    return card(scoreFg(o.score), lines, W);
  }

  folderBlock(g, W) {
    const inner = Math.max(10, W - 5);
    const done = g.items.filter((r) => r.status !== 'scanning').length;
    const head = spread(`${T.bold(path.basename(g.dir) + '/')}  ${T.faint(tilde(path.dirname(g.dir)))}`, T.faint(t('{n} file', { n: g.total })), inner);
    if (!g.total) return card(T.warn, [head, T.warn(t('Nessun file da analizzare in questa cartella'))], W);
    if (done < g.total) {
      const bw = Math.max(10, Math.min(40, inner - 30));
      const n = Math.round((done / g.total) * bw);
      return card(T.accent, [head, `${T.accent(SPIN[this.frame % SPIN.length])} ${T.accent('━'.repeat(n))}${T.line('━'.repeat(bw - n))}  ${T.text(done + '/' + g.total)} ${T.faint('· ' + ui.fmtDur(Date.now() - g.t0))}`], W);
    }
    const ok = g.items.filter((r) => r.status === 'done');
    const by = (l) => ok.filter((r) => levelOf(r.result.overall.score) === l).length;
    const lines = [head, `${T.ok('✓')} ${T.text(t('{n} file analizzati', { n: ok.length }))} ${T.faint(t('in {d}', { d: ui.fmtDur(g.ms || 0) }))}   ` +
      [[by('safe'), T.safe, '{n} sicuri'], [by('low'), T.low, '{n} basso rischio'], [by('medium'), T.medium, '{n} sospetti'], [by('high'), T.high, '{n} pericolosi'], [by('critical'), T.critFg, '{n} malevoli']].filter(([n]) => n).map(([n, st, l]) => st(t(l, { n }))).join(T.faint(' · '))];
    const worst = [...g.items].filter((r) => r.status === 'error' || r.result.overall.score < 90).sort((a, b) => (a.result?.overall.score ?? 0) - (b.result?.overall.score ?? 0));
    const minScore = Math.min(100, ...ok.map((r) => r.result.overall.score));
    const out = card(minScore < 90 ? scoreFg(minScore) : T.ok, lines, W);
    for (const r of worst.slice(0, 8)) out.push(this.resultLine(r, W));
    if (worst.length > 8) out.push(`        ${T.faint(t('… altri {n} · {cmd} per vederli tutti', { n: worst.length - 8, cmd: cmdName('/elenco') }))}`);
    if (!worst.length) out.push(`  ${T.ok('▎')} ${T.muted(t('Tutti i file risultano sicuri.'))}`);
    return out;
  }

  /** Full report of a result, drawn with the interface styles (/report, /dettagli) */
  reportBlock(r, full, W) {
    const res = r.result, o = res.overall, inner = Math.max(10, W - 5);
    const sec = (title, extra = '') => { const h = ` ${T.bold(title.toUpperCase())}${extra !== '' ? '  ' + T.faint(extra) : ''} `; return '  ' + T.line('──') + h + T.line('─'.repeat(Math.max(0, W - 4 - vlen(h)))); };
    const out = card(scoreFg(o.score), [
      spread(`${T.faint(t('Report'))}  ${T.bold(r.name)}`, T.faint(`#${r.n} · ${res.file.type.label} · ${res.file.sizeHuman} · ${ui.fmtDur(res.durationMs || r.ms || 0)}`), inner),
      T.faint(tilde(r.path)),
      '',
      `${scorePill(o.score)(' ' + String(o.score).padStart(3) + '/100 ')}  ${meter(o.score, Math.max(10, Math.min(36, inner - 40)))}  ${scoreFg(o.score)('\x1b[1m' + o.verdict.toUpperCase())}`,
      ...wrap(o.advice, Math.max(20, inner - 2)).map((l) => T.muted(l)),
    ], W);

    // Categories
    const cats = res.categories.filter((k) => k.applicable || full || k.skipped);
    const nameW = Math.min(34, Math.max(12, ...cats.map((k) => vlen(k.name)))) + 2;
    const mW = Math.max(8, Math.min(24, W - nameW - 30));
    out.push('', sec(t('Categorie'), String(res.categories.filter((k) => k.applicable).length)));
    for (const k of cats) {
      if (!k.applicable) { out.push(`    ${fit(T.faint(k.name), nameW)}${T.faint(k.skipped ? t('n/d — {r}', { r: k.reason }) : t('non applicabile'))}`); continue; }
      const n = k.findings.filter((f) => f.severity !== 'info').length;
      out.push(`    ${fit(T.text(k.name), nameW)}${meter(k.score, mW)} ${scoreFg(k.score)(String(k.score).padStart(4))}  ${n ? T.faint(plural(n, '{n} problema', '{n} problemi')) : ''}`);
    }
    const tt = res.totals, L = i18n.locale();
    out.push('', `    ${T.faint([tt.lines ? t('{n} righe analizzate', { n: tt.lines.toLocaleString(L) }) : t('{n} stringhe analizzate', { n: (tt.strings || 0).toLocaleString(L) }), t('{n} controlli ({f} non superati)', { n: tt.checks, f: tt.checksFailed }), t('{n} contenuti estratti', { n: tt.extracted }), t('{n} file interni', { n: tt.children })].join(' · '))}`);

    // Findings
    const shown = res.findings.filter((f) => full || f.severity !== 'info');
    const limit = full ? Infinity : 25;
    const tagW = Math.max(...['critical', 'high', 'medium', 'low', 'info'].map((x) => ui.SEV[x][1].trim().length)) + 2;
    const ind = ' '.repeat(4 + tagW + 1);
    out.push('', sec(t('Problemi'), String(shown.length)));
    if (!shown.length) out.push(`    ${T.ok('✓')} ${T.muted(t('Nessun problema rilevato'))}`);
    for (const f of shown.slice(0, limit)) {
      const tag = (T.pill[f.severity] || T.chipIdle)(fit(' ' + ui.SEV[f.severity][1].trim(), tagW));
      out.push('    ' + spread(`${tag} ${T.text(f.title)}`, T.faint(f.category + (f.where ? ' · ' + f.where : '')), W - 6));
      if (f.detail) for (const l of wrap(f.detail, Math.max(20, W - ind.length - 2))) out.push(ind + T.muted(l));
      if (f.evidence && f.evidence.length) out.push(fit(`${ind}${T.accent('→')} ${T.faint(f.evidence.slice(0, full ? 10 : 3).join('  |  '))}`, W - 2));
    }
    if (shown.length > limit) out.push(`    ${T.faint(t('… altri {n} · {cmd}', { n: shown.length - limit, cmd: cmdName('/dettagli') + ' ' + r.n }))}`);
    if (res.suppressed && res.suppressed.length) out.push(`    ${T.faint(t('({n} segnalazioni nascoste dalle regole "suppress" della configurazione)', { n: res.suppressed.length }))}`);

    // Flagged lines and checks (details only)
    if (full) {
      const ls = (res.lines || []).filter((l) => l.sev !== 'info');
      if (ls.length) {
        out.push('', sec(t('Righe segnalate'), String(ls.length)));
        let src = null;
        for (const l of ls) {
          if ((l.source || '') !== src) { src = l.source || ''; out.push(`    ${T.accent(src || r.name)}`); }
          const st = T.sev[l.sev] || T.faint;
          const pos = l.line != null ? String(l.line).padStart(6) : ('0x' + l.offset.toString(16)).padStart(10);
          out.push(fit(`    ${st('▌')}${T.faint(pos)} ${T.line('│')} ${T.text(l.text)}`, W - 2));
          for (const tg of l.tags) if (tg.sev !== 'info') out.push(fit(`    ${st('▌')}${' '.repeat(pos.length)} ${T.line('│')} ${(T.sev[tg.sev] || T.faint)('↳ ' + tg.label)} ${T.faint(tg.desc)}`, W - 2));
        }
      }
      const withChecks = res.categories.filter((k) => k.checks && k.checks.length);
      if (withChecks.length) {
        out.push('', sec(t('Controlli'), `${tt.checks - tt.checksFailed}/${tt.checks}`));
        for (const k of withChecks) {
          const okN = k.checks.filter((x) => x.ok).length;
          out.push(`    ${fit(T.text(k.name), nameW)}${okN === k.checks.length ? T.ok('✓') : T.err('✗')} ${T.faint(`${okN}/${k.checks.length}`)}`);
          for (const x of k.checks) if (!x.ok) out.push(fit(`      ${T.err('✗')} ${T.muted(x.name)}${x.note ? T.faint(' (' + x.note + ')') : ''}`, W - 2));
        }
      }
    }

    // Inner files
    if (res.children && res.children.length) {
      const ch = [...res.children].sort((a, b) => a.overall.score - b.overall.score);
      const max = full ? Infinity : 15;
      out.push('', sec(t('File interni'), String(ch.length)));
      for (const k of ch.slice(0, max)) out.push(fit(`    ${scorePill(k.overall.score)(' ' + String(k.overall.score).padStart(3) + ' ')} ${T.text(k.file.name)}  ${T.faint(k.file.type.label + (k.file.origin ? ' · ' + k.file.origin : ''))}`, W - 2));
      if (ch.length > max) out.push(`    ${T.faint(t('… altri {n} · {cmd}', { n: ch.length - max, cmd: cmdName('/dettagli') + ' ' + r.n }))}`);
    }

    // Fingerprints
    out.push('', sec(t('Impronte')));
    for (const [k, v] of Object.entries(res.file.hashes || {})) if (full || k === 'sha256') out.push(fit(`    ${T.muted(k.toUpperCase().padEnd(8))}${T.text(v)}`, W - 2));
    if (!full) out.push('', `    ${T.faint(t('Righe segnalate e tutti i controlli: {cmd}', { cmd: cmdName('/dettagli') + ' ' + r.n }))}`);
    return out;
  }

  /** Header row with the session at a glance: stacked bar by level and counters */
  sessionRow(W) {
    const done = this.results.filter((r) => r.status === 'done');
    const by = { critical: 0, high: 0, medium: 0, low: 0, safe: 0 };
    for (const r of done) by[levelOf(r.result.overall.score)]++;
    const total = this.results.length;
    const bw = Math.max(8, Math.min(24, W - 70));
    let bar = '', used = 0;
    for (const l of ['critical', 'high', 'medium', 'low', 'safe']) {
      if (!by[l]) continue;
      const n = Math.max(1, Math.round((by[l] / total) * bw));
      const k = Math.min(n, bw - used); used += k;
      bar += (l === 'critical' ? T.critFg : T[l])('━'.repeat(k));
    }
    bar += T.line('━'.repeat(Math.max(0, bw - used)));
    const counts = [['critical', '{n} malevolo', '{n} malevoli'], ['high', '{n} pericoloso', '{n} pericolosi'], ['medium', '{n} sospetto', '{n} sospetti'], ['low', '{n} basso rischio', '{n} basso rischio'], ['safe', '{n} sicuro', '{n} sicuri']]
      .filter(([l]) => by[l]).map(([l, one, many]) => `${(l === 'critical' ? T.critFg : T[l])('●')} ${T.muted(plural(by[l], one, many))}`);
    const left = ` ${T.faint(t('Sessione'))}  ${bar}  ${T.text(t('{n} file', { n: total }))}${counts.length ? T.faint('   ') + counts.join('  ') : ''}`;
    const right = `${T.faint(ui.fmtDur(Date.now() - this.t0))} `;
    return paintBar(spread(left, right, W), W);
  }

  /* ── frame ── */
  render() {
    if (this.restored) return;
    const W = Math.max(20, this.out.columns || 80);
    const H = Math.max(10, this.out.rows || 24);
    if (this.flash && Date.now() > this.flash.until) this.flash = null;
    this.hits = {};
    const rows = [];

    // Header bar
    const left = ` ${T.accentB('◆')} ${T.bold('Gauntler')} ${T.faint(core.VERSION)}  ${T.line('│')}  ${T.muted(t('Analisi di sicurezza dei file'))}`;
    const short = ` ${T.accentB('◆')} ${T.bold('Gauntler')} ${T.faint(core.VERSION)}`;
    const dot = (on, name) => `${on ? T.ok('●') : T.faint('○')} ${on ? T.muted(name) : T.faint(name)}`;
    const right = `${dot(true, 'Offline')}   ${dot(this.env.clamav, 'ClamAV')}   ${dot(this.env.sevenZip, '7-Zip')} `;
    rows.push(paintBar(vlen(left) + vlen(right) + 2 <= W ? spread(left, right, W) : spread(short, right, W), W));
    if (this.results.length && H >= 16) rows.push(this.sessionRow(W));

    // Bottom layout: input box (3) + status bar (1)
    const bodyH = H - rows.length - 4;
    this.layout.body = bodyH;
    const all = [];
    const BW = W - 2; // last column: scrollbar
    for (const b of this.blocks) all.push(...b.render(BW));
    this.maxScroll = Math.max(0, all.length - bodyH);
    this.scroll = Math.min(this.scroll, this.maxScroll);
    const end = all.length - this.scroll;
    const view = all.slice(Math.max(0, end - bodyH), end).map((l) => fit(l, W));
    while (view.length < bodyH) view.push(' '.repeat(W));
    if (this.scroll > 0) view[view.length - 1] = fit(`  ${T.accent('↓')} ${T.muted(t('{n} righe sotto · PagGiù per tornare in fondo', { n: this.scroll }))}`, W);
    const top = rows.length;
    const startIdx = Math.max(0, end - bodyH);

    // Overlay helper: a box at the bottom left of the body, with clickable rows
    const overlay = (lines, mw, clickable) => {
      const start = Math.max(0, view.length - lines.length);
      lines.forEach((b, i) => {
        const y = start + i; if (y >= view.length) return;
        view[y] = ' ' + b + ' '.repeat(Math.max(0, W - mw - 1));
      });
      for (const [i, id] of clickable) { const y = start + i; if (y >= 0 && y < view.length) this.hits[id] = { y: top + y + 1, x: 2, w: mw }; }
    };

    // Overlay: command suggestions (above the input)
    const sug = this.menu || this.themes ? [] : this.suggestions();
    if (sug.length) {
      this.sugSel = Math.min(this.sugSel, sug.length - 1);
      const list = sug.slice(0, Math.max(1, bodyH - 1));
      list.forEach(([c, d], i) => {
        const y = view.length - list.length + i;
        const on = i === this.sugSel;
        const line = `  ${on ? T.accent('▸') : ' '} ${fit(on ? T.accentB(c) : T.text(c), 14)} ${T.muted(d)}`;
        view[y] = fit(line, W);
        this.hits['sug:' + c] = { y: top + y + 1, x: 1, w: W };
      });
    }

    // Overlay: add menu
    if (this.menu) {
      const mw = Math.min(42, W - 2);
      const lines = [box.top(mw, t('Aggiungi da analizzare'))];
      const click = [];
      MENU.forEach((m, i) => {
        const on = i === this.menu.sel;
        const icon = m.id === 'file' ? '▤' : m.id === 'folder' ? '▣' : '›';
        const inner = fit(` ${icon}  ${m.label}`, mw - 4 - m.hint.length) + m.hint;
        click.push([lines.length, 'menu:' + m.id]);
        lines.push(`${T.line('│')} ${on ? T.sel(ui.strip(inner)) : T.text(cut(inner, 0, mw - 4 - m.hint.length)) + T.faint(m.hint)} ${T.line('│')}`);
      });
      lines.push(box.sep(mw), box.row(T.faint(t('↑↓ scegli · Invio apri · Esc chiudi')), mw), box.bot(mw));
      overlay(lines, mw, click);
    }

    // Overlay: colour menu (live preview)
    if (this.themes) {
      const th = this.themes;
      const mw = Math.min(46, W - 2);
      const maxItems = Math.max(1, bodyH - 6);
      const from = Math.max(0, Math.min(th.sel - maxItems + 1, th.items.length - maxItems));
      const lines = [box.top(mw, t('Colore dell\'interfaccia'))];
      const click = [];
      th.items.slice(from, from + maxItems).forEach((it, j) => {
        const i = from + j;
        const on = i === th.sel;
        const w = mw - 4 - 3;
        const right = (it.id === th.prev.id ? '✓ ' : '  ') + (i < 9 ? String(i + 1) : ' ');
        const label = fit(' ' + it.name, w - right.length);
        click.push([lines.length, 'theme:' + i]);
        lines.push(box.row(`${T.swatch(it.hex)} ${on ? T.sel(ui.strip(label) + right) : T.text(label) + T.faint(right)}`, mw));
      });
      lines.push(box.sep(mw), box.row(T.faint(t('↑↓ anteprima · Invio salva · Esc annulla')), mw), box.row(T.faint(t('Altro colore: {cmd} #rrggbb', { cmd: cmdName('/tema') })), mw), box.bot(mw));
      overlay(lines, mw, click);
    }
    // Scrollbar in the last column, only when there is more than one screen
    if (this.maxScroll > 0) {
      const thumb = Math.max(1, Math.round((bodyH * bodyH) / all.length));
      const pos = Math.round((startIdx / this.maxScroll) * (bodyH - thumb));
      for (let y = 0; y < view.length; y++) view[y] = cut(view[y], 0, W - 1) + (y >= pos && y < pos + thumb ? T.accent('┃') : T.line('│'));
    }
    rows.push(...view);

    // Input box
    const prompt = ` ${T.accentB('›')} `;
    const boxW = W - 2;
    const fieldW = boxW - 2 - vlen(prompt) - 1;
    let shown = this.input, curX = this.cur;
    if (shown.length > fieldW) { const off = Math.max(0, Math.min(this.cur - fieldW + 1, shown.length - fieldW)); shown = shown.slice(off, off + fieldW); curX = this.cur - off; }
    const placeholder = this.picking ? T.accent(SPIN[this.frame % SPIN.length] + ' ' + t('Finestra di selezione aperta: scegli i file nel Finder…'))
      : T.faint(t('Trascina qui un file, digita un percorso o un /comando…'));
    const field = this.input ? T.text(shown) : placeholder;
    const focus = this.menu || this.themes ? T.line : T.accent;
    rows.push(' ' + focus('╭' + '─'.repeat(boxW - 2) + '╮'));
    rows.push(' ' + focus('│') + prompt + fit(field, fieldW + 1) + focus('│'));
    rows.push(' ' + focus('╰' + '─'.repeat(boxW - 2) + '╯'));

    // Status bar: + button bottom-left, shortcuts or message, session counters
    const plus = (this.menu ? T.plusOn : T.plus)(' + ');
    this.hits.plus = { y: H, x: 2, w: 3 };
    let hint;
    if (this.flash) hint = { info: T.accent('● '), warn: T.warn('▲ '), err: T.err('✖ ') }[this.flash.kind] + { info: T.text, warn: T.warn, err: T.err }[this.flash.kind](this.flash.text);
    else {
      const kb = (k, l) => `${T.key(` ${k} `)} ${T.muted(l)}`;
      const variants = [
        [T.muted(t('Aggiungi file')), kb(t('Invio'), t('analizza')), kb('/', t('comandi')), kb('Ctrl+T', t('colore')), kb('Ctrl+C', t('esci'))].join('   '),
        [T.muted(t('Aggiungi file')), kb('/', t('comandi')), kb('Ctrl+C', t('esci'))].join('   '),
        T.muted(t('Aggiungi file')),
      ];
      hint = variants.find((v) => vlen(v) + 36 <= W) || variants[2];
    }
    const ok = this.results.filter((r) => r.status === 'done');
    const danger = ok.filter((r) => r.result.overall.score < 40).length;
    const risky = ok.filter((r) => r.result.overall.score < 70).length;
    const risk = this.busy || !ok.length ? '' : risky ? (danger ? T.err : T.warn)('● ' + t('{n} a rischio', { n: risky })) + '  ' : T.ok('● ' + t('nessun rischio')) + '  ';
    const mode = this.themes ? T.chip(' ' + t('Colore').toUpperCase() + ' ')
      : this.menu ? T.chip(' ' + t('Aggiungi').toUpperCase() + ' ')
        : this.picking ? T.chip(` ${SPIN[this.frame % SPIN.length]} ${t('Selezione').toUpperCase()} `)
          : this.busy ? T.chip(` ${SPIN[this.frame % SPIN.length]} ${t('In analisi').toUpperCase()} ${this.busy} `)
            : T.chipIdle(' ' + t('Pronto').toUpperCase() + ' ');
    rows.push(paintBar(spread(' ' + plus + '  ' + hint, risk + mode, W), W));

    // Output: one write, cursor in the input box
    let frame = '\x1b[?25l\x1b[H';
    rows.slice(0, H).forEach((r, i) => { frame += (i ? '\r\n' : '') + r + '\x1b[0m\x1b[K'; });
    const cy = H - 2, cx = 2 + 1 + vlen(prompt) + (this.input ? curX : 0);
    frame += `\x1b[${cy};${cx}H` + (this.menu || this.themes || this.picking ? '' : '\x1b[?25h');
    this.write(frame);
  }
}

function run(opts = {}) {
  if (!process.stdin.isTTY || !process.stdout.isTTY) throw new Error(t('L\'interfaccia interattiva richiede un terminale. Usa: gauntler <file> (vedi gauntler --help)'));
  const tui = new Tui();
  tui.firstRun = opts.firstRun || null;
  process.on('uncaughtException', (e) => { tui.restore(); console.error(ui.c.red('✖ ' + (e.stack || e.message))); process.exit(3); });
  return tui.start();
}

module.exports = {
  run, parsePaths, tokenize, cut, resolveTheme, THEMES, Tui,
  get summary() { return t('Interfaccia interattiva a schermo intero (predefinita senza argomenti)'); },
  get HELP() { return `\n${ui.c.bold('gauntler shell')}\n\n${t('Apre l\'interfaccia interattiva: aggiungi file con il pulsante + in basso a sinistra (o Tab),\ntrascinandoli nella finestra o digitandone il percorso. Si avvia anche con "gauntler" senza argomenti.')}\n`; },
};
