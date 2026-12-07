type SharePaperEdition = 'studio' | 'sage' | 'editorial' | 'graphite';

interface SharedWordCardPayload {
  v: 1;
  kind: 'word' | 'phrase';
  term: string;
  ipa: string;
  pos: string;
  gloss: string;
  ctx: string;
  mn: string;
  quote: string;
  srcTitle: string;
  srcUrl: string;
  paper: SharePaperEdition;
  author?: string;
  cardNo?: number;
  moment?: string;
}

interface D1ResultMeta {
  changes?: number;
}

interface D1RunResult {
  success: boolean;
  meta?: D1ResultMeta;
}

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  run(): Promise<D1RunResult>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

interface ShareEnv {
  SEMA_SHARES?: D1Database;
}

interface PagesContext<Env = ShareEnv> {
  request: Request;
  env: Env;
}

const MAX_BODY_BYTES = 2048;
const SHORT_ID_LENGTH = 7;
const BASE62_ALPHABET =
  '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz';
const SHORT_URL_PREFIX = 'https://usesema.com/c/';

const CORS_HEADERS: Record<string, string> = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type',
  'Access-Control-Max-Age': '86400',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...CORS_HEADERS,
      'Content-Type': 'application/json; charset=utf-8',
    },
  });
}

function clampText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  const clean = val.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, Math.max(1, maxLen - 1)).trim()}…`;
}

function normalizeShareEdition(raw: unknown): SharePaperEdition {
  if (raw === 'sage' || raw === 'editorial' || raw === 'graphite' || raw === 'studio') {
    return raw;
  }
  if (raw === 'ivory') return 'editorial';
  return 'studio';
}

function isDisallowedHost(hostname: string): boolean {
  const host = hostname
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '')
    .replace(/\.+$/, '');
  if (
    !host ||
    host === 'localhost' ||
    host.endsWith('.localhost') ||
    host.endsWith('.local') ||
    host.endsWith('.internal') ||
    host === '0.0.0.0' ||
    host === '::1' ||
    host === '::'
  ) {
    return true;
  }
  if (host.includes(':')) {
    if (
      host.startsWith('fc') ||
      host.startsWith('fd') ||
      host.startsWith('fe80:') ||
      host.startsWith('::ffff:')
    ) {
      return true;
    }
  }
  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (ipv4Match) {
    const a = Number(ipv4Match[1]);
    const b = Number(ipv4Match[2]);
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }
  return false;
}

function sanitizeShareHttpUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 400) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return '';
    }
    if (parsed.username || parsed.password) {
      return '';
    }
    if (isDisallowedHost(parsed.hostname)) {
      return '';
    }
    const out = parsed.toString();
    return out.length > 400 ? '' : out;
  } catch {
    return '';
  }
}

function normalizePayload(raw: unknown): SharedWordCardPayload | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;

  const term = clampText(obj.term, 80);
  if (!term) return null;

  const kind: 'word' | 'phrase' =
    obj.kind === 'phrase' || (obj.kind !== 'word' && term.includes(' '))
      ? 'phrase'
      : 'word';
  const paper = normalizeShareEdition(obj.paper);
  const author = clampText(obj.author, 24);
  const moment = clampText(obj.moment, 24);

  let cardNo: number | undefined;
  if (typeof obj.cardNo === 'number' && Number.isFinite(obj.cardNo) && obj.cardNo >= 1) {
    cardNo = Math.min(99999, Math.floor(obj.cardNo));
  } else if (
    typeof obj.cardNo === 'string' &&
    /^\d{1,5}$/.test(obj.cardNo.trim())
  ) {
    const parsed = Number(obj.cardNo.trim());
    if (parsed >= 1) cardNo = Math.min(99999, parsed);
  }

  const normalized: SharedWordCardPayload = {
    v: 1,
    kind,
    term,
    ipa: clampText(obj.ipa, 64),
    pos: clampText(obj.pos, 20),
    gloss: clampText(obj.gloss, 120),
    ctx: clampText(obj.ctx, 220),
    mn: clampText(obj.mn, 180),
    quote: clampText(obj.quote, 360),
    srcTitle: clampText(obj.srcTitle, 100),
    srcUrl: sanitizeShareHttpUrl(obj.srcUrl),
    paper,
  };

  if (author) normalized.author = author;
  if (cardNo !== undefined) normalized.cardNo = cardNo;
  if (moment) normalized.moment = moment;

  return normalized;
}

async function sha256Hex(text: string): Promise<string> {
  const bytes = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  const view = new Uint8Array(digest);
  let hex = '';
  for (let i = 0; i < view.length; i++) {
    hex += view[i].toString(16).padStart(2, '0');
  }
  return hex;
}

function generateBase62Id(length = SHORT_ID_LENGTH): string {
  const maxValid = 248; // 62 * 4 = 248 (unbiased modulo 62)
  const buf = new Uint8Array(length * 2);
  let id = '';
  while (id.length < length) {
    crypto.getRandomValues(buf);
    for (let i = 0; i < buf.length && id.length < length; i++) {
      if (buf[i] < maxValid) {
        id += BASE62_ALPHABET[buf[i] % 62];
      }
    }
  }
  return id;
}

export async function onRequestOptions(): Promise<Response> {
  return new Response(null, { status: 204, headers: CORS_HEADERS });
}

async function readCappedBody(
  request: Request,
  maxBytes: number,
): Promise<{ bytes: Uint8Array | null; tooLarge: boolean }> {
  const body = request.body;
  if (!body) {
    const buf = new Uint8Array(await request.arrayBuffer());
    return buf.byteLength > maxBytes
      ? { bytes: null, tooLarge: true }
      : { bytes: buf, tooLarge: false };
  }
  const reader = body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        try {
          await reader.cancel();
        } catch {
          // ignore cancel errors
        }
        return { bytes: null, tooLarge: true };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { bytes: merged, tooLarge: false };
}

export async function onRequestPost(context: PagesContext<ShareEnv>): Promise<Response> {
  const { request, env } = context;

  const contentLengthHeader = request.headers.get('content-length');
  if (contentLengthHeader) {
    const declaredLen = Number(contentLengthHeader);
    if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
      return jsonResponse({ ok: false, error: 'Payload exceeds 2048 bytes limit' }, 413);
    }
  }

  let rawBytes: Uint8Array;
  try {
    const readResult = await readCappedBody(request, MAX_BODY_BYTES);
    if (readResult.tooLarge) {
      return jsonResponse({ ok: false, error: 'Payload exceeds 2048 bytes limit' }, 413);
    }
    rawBytes = readResult.bytes ?? new Uint8Array(0);
  } catch {
    return jsonResponse({ ok: false, error: 'Failed to read request body' }, 400);
  }

  if (rawBytes.byteLength === 0) {
    return jsonResponse({ ok: false, error: 'Empty request body' }, 400);
  }

  let parsedBody: unknown;
  try {
    const rawText = new TextDecoder('utf-8', { fatal: true }).decode(rawBytes);
    parsedBody = JSON.parse(rawText);
  } catch {
    return jsonResponse({ ok: false, error: 'Invalid JSON payload' }, 400);
  }

  const normalized = normalizePayload(parsedBody);
  if (!normalized) {
    return jsonResponse({ ok: false, error: 'Missing or invalid term' }, 400);
  }

  const db = env.SEMA_SHARES;
  if (!db) {
    return jsonResponse({ ok: false, error: 'Share store unavailable' }, 503);
  }

  const payloadJson = JSON.stringify(normalized);
  if (new TextEncoder().encode(payloadJson).byteLength > MAX_BODY_BYTES) {
    return jsonResponse({ ok: false, error: 'Normalized payload too large' }, 413);
  }

  const contentHash = await sha256Hex(payloadJson);

  try {
    const existing = await db
      .prepare('SELECT id FROM shared_cards WHERE content_hash = ? LIMIT 1')
      .bind(contentHash)
      .first<{ id: string }>();

    if (existing?.id) {
      return jsonResponse({
        ok: true,
        id: existing.id,
        url: `${SHORT_URL_PREFIX}${existing.id}`,
      });
    }

    const now = Date.now();
    for (let attempt = 0; attempt < 5; attempt++) {
      const id = generateBase62Id(SHORT_ID_LENGTH);
      const insertResult = await db
        .prepare(
          'INSERT OR IGNORE INTO shared_cards (id, content_hash, payload_json, created_at) VALUES (?, ?, ?, ?)',
        )
        .bind(id, contentHash, payloadJson, now)
        .run();

      if (insertResult.success && (insertResult.meta?.changes ?? 0) > 0) {
        return jsonResponse({
          ok: true,
          id,
          url: `${SHORT_URL_PREFIX}${id}`,
        });
      }

      // Check if a concurrent insert won the content_hash uniqueness race
      const raced = await db
        .prepare('SELECT id FROM shared_cards WHERE content_hash = ? LIMIT 1')
        .bind(contentHash)
        .first<{ id: string }>();
      if (raced?.id) {
        return jsonResponse({
          ok: true,
          id: raced.id,
          url: `${SHORT_URL_PREFIX}${raced.id}`,
        });
      }
    }

    return jsonResponse({ ok: false, error: 'Unable to allocate short id' }, 503);
  } catch {
    return jsonResponse({ ok: false, error: 'Database error' }, 500);
  }
}
