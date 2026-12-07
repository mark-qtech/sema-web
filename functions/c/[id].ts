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

interface D1PreparedStatement {
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
}

interface D1Database {
  prepare(query: string): D1PreparedStatement;
}

interface AssetsFetcher {
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
}

interface CardEnv {
  SEMA_SHARES?: D1Database;
  ASSETS?: AssetsFetcher;
}

interface PagesContext<Env = CardEnv> {
  request: Request;
  env: Env;
  params: Record<string, string | string[] | undefined>;
}

const VALID_ID_RE = /^[A-Za-z0-9]{6,10}$/;
const HEAD_META_RE = /<!--SEMA_HEAD_META_START-->[\s\S]*?<!--SEMA_HEAD_META_END-->/;
const INJECTED_DATA_TOKEN = '<!--SEMA_INJECTED_DATA-->';
const OG_IMAGE_URL = 'https://usesema.com/og-image.png';
const CANONICAL_PREFIX = 'https://usesema.com/c/';
const CARD_SECURITY_HEADERS: Record<string, string> = {
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'strict-origin-when-cross-origin',
  'X-Frame-Options': 'SAMEORIGIN',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), interest-cohort=()',
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'",
};

function escapeHtml(raw: string): string {
  return raw
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function serializeSafeJsonForScript(data: unknown): string {
  return JSON.stringify(data)
    .replace(/</g, '\\u003c')
    .replace(/>/g, '\\u003e')
    .replace(/&/g, '\\u0026')
    .replace(/\u2028/g, '\\u2028')
    .replace(/\u2029/g, '\\u2029');
}

function clampText(val: unknown, maxLen: number): string {
  if (typeof val !== 'string') return '';
  const clean = val.replace(/[\u0000-\u001F\u007F]/g, ' ').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, Math.max(1, maxLen - 1)).trim()}…`;
}

function normalizeEdition(raw: unknown): SharePaperEdition {
  if (raw === 'sage' || raw === 'editorial' || raw === 'graphite' || raw === 'studio') {
    return raw;
  }
  if (raw === 'ivory') return 'editorial';
  return 'studio';
}

function sanitizeHttpUrl(raw: unknown): string {
  if (typeof raw !== 'string') return '';
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 400) return '';
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return '';
    if (parsed.username || parsed.password) return '';
    const host = parsed.hostname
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
      host === '::' ||
      (host.includes(':') &&
        (host.startsWith('fc') ||
          host.startsWith('fd') ||
          host.startsWith('fe80:') ||
          host.startsWith('::ffff:'))) ||
      /^127\./.test(host) ||
      /^10\./.test(host) ||
      /^0\./.test(host) ||
      /^192\.168\./.test(host) ||
      /^169\.254\./.test(host) ||
      /^172\.(1[6-9]|2\d|3[01])\./.test(host) ||
      /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(host)
    ) {
      return '';
    }
    const out = parsed.toString();
    return out.length > 400 ? '' : out;
  } catch {
    return '';
  }
}

function normalizeStoredPayload(raw: unknown): SharedWordCardPayload | null {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) return null;
  const obj = raw as Record<string, unknown>;
  const term = clampText(obj.term, 80);
  if (!term) return null;

  const kind: 'word' | 'phrase' =
    obj.kind === 'phrase' || (obj.kind !== 'word' && term.includes(' '))
      ? 'phrase'
      : 'word';
  const author = clampText(obj.author, 24);
  const moment = clampText(obj.moment, 24);
  const cardNo =
    typeof obj.cardNo === 'number' && Number.isFinite(obj.cardNo) && obj.cardNo >= 1
      ? Math.min(99999, Math.floor(obj.cardNo))
      : undefined;

  return {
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
    srcUrl: sanitizeHttpUrl(obj.srcUrl),
    paper: normalizeEdition(obj.paper),
    ...(author ? { author } : {}),
    ...(cardNo !== undefined ? { cardNo } : {}),
    ...(moment ? { moment } : {}),
  };
}

function buildOgDescription(payload: SharedWordCardPayload): string {
  const meaning = (payload.ctx || payload.gloss).replace(/\*\*([^*\n]+)\*\*/g, '$1').replace(/\*\*/g, '');
  const quote = payload.quote ? `“${payload.quote.replace(/^[“"']+|[”"']+$/g, '')}”` : '';
  let combined = '';
  if (meaning && quote) {
    combined = `${meaning} ${quote}`;
  } else if (meaning) {
    combined = meaning;
  } else if (quote) {
    combined = quote;
  } else {
    combined = '来自语点 Sema 的语境词卡书摘：懂语境，更记得住。';
  }
  return clampText(combined, 180);
}

function buildDynamicHeadMeta(id: string, payload: SharedWordCardPayload): string {
  const titleText = `${payload.term} · 语点 Sema 语境书摘`;
  const descText = buildOgDescription(payload);
  const canonicalUrl = `${CANONICAL_PREFIX}${id}`;

  const escTitle = escapeHtml(titleText);
  const escDesc = escapeHtml(descText);
  const escUrl = escapeHtml(canonicalUrl);
  const escImage = escapeHtml(OG_IMAGE_URL);

  return [
    `<title>${escTitle}</title>`,
    `  <meta name="description" content="${escDesc}" />`,
    `  <meta property="og:site_name" content="语点 Sema" />`,
    `  <meta property="og:type" content="article" />`,
    `  <meta property="og:title" content="${escTitle}" />`,
    `  <meta property="og:description" content="${escDesc}" />`,
    `  <meta property="og:url" content="${escUrl}" />`,
    `  <meta property="og:image" content="${escImage}" />`,
    `  <meta property="og:image:width" content="1200" />`,
    `  <meta property="og:image:height" content="630" />`,
    `  <meta name="twitter:card" content="summary_large_image" />`,
    `  <meta name="twitter:title" content="${escTitle}" />`,
    `  <meta name="twitter:description" content="${escDesc}" />`,
    `  <meta name="twitter:image" content="${escImage}" />`,
    `  <link rel="canonical" href="${escUrl}" />`,
  ].join('\n');
}

function renderNotFoundPage(): Response {
  const html = `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>未找到这张书摘 · 语点 Sema</title>
  <meta name="robots" content="noindex" />
  <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect width='32' height='32' rx='8' fill='%23111111'/%3E%3Cpath d='M16 7.5C13 11.4 10.5 14.9 10.5 18.2a5.5 5.5 0 0 0 11 0c0-3.3-2.5-6.8-5.5-10.7z' fill='%23ffffff'/%3E%3C/svg%3E" type="image/svg+xml" />
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      background: #f5f5f7;
      color: #1d1d1f;
      font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", "PingFang SC", sans-serif;
      -webkit-font-smoothing: antialiased;
    }
    .topbar {
      height: 48px;
      background: rgba(255, 255, 255, 0.82);
      backdrop-filter: saturate(180%) blur(20px);
      -webkit-backdrop-filter: saturate(180%) blur(20px);
      border-bottom: 1px solid rgba(0, 0, 0, 0.06);
    }
    .nav {
      max-width: 1024px;
      height: 100%;
      margin: 0 auto;
      padding: 0 24px;
      display: flex;
      align-items: center;
      justify-content: space-between;
    }
    .brand {
      display: inline-flex;
      align-items: center;
      gap: 9px;
      text-decoration: none;
      color: #1d1d1f;
      font-weight: 600;
      font-size: 14.5px;
      letter-spacing: -0.015em;
    }
    .brand svg { width: 24px; height: 24px; border-radius: 6px; display: block; }
    main {
      flex: 1;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 36px 20px;
    }
    .card {
      width: 100%;
      max-width: 480px;
      background: #ffffff;
      border: 1px solid rgba(0, 0, 0, 0.07);
      border-radius: 24px;
      box-shadow: 0 24px 56px -18px rgba(0, 0, 0, 0.09);
      padding: 40px 32px;
      text-align: center;
    }
    .code {
      display: inline-block;
      font-size: 11.5px;
      font-weight: 600;
      letter-spacing: 0.08em;
      color: #86868b;
      background: #f5f5f7;
      padding: 4px 10px;
      border-radius: 980px;
      margin-bottom: 16px;
    }
    h1 {
      font-size: 22px;
      font-weight: 700;
      letter-spacing: -0.024em;
      margin-bottom: 10px;
    }
    p {
      font-size: 14.5px;
      line-height: 1.62;
      color: #6e6e73;
      margin-bottom: 24px;
    }
    .actions {
      display: inline-flex;
      gap: 10px;
      flex-wrap: wrap;
      justify-content: center;
    }
    .btn {
      text-decoration: none;
      font-size: 14px;
      font-weight: 500;
      padding: 10px 20px;
      border-radius: 980px;
      transition: background-color 0.15s ease;
    }
    .btn-primary { background: #0071e3; color: #ffffff; }
    .btn-primary:hover { background: #0077ed; }
    .btn-secondary { background: #f5f5f7; color: #1d1d1f; }
    .btn-secondary:hover { background: #ececf0; }
  </style>
</head>
<body>
  <header class="topbar">
    <nav class="nav">
      <a class="brand" href="https://usesema.com/">
        <svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 128 128" fill="none">
          <defs>
            <linearGradient id="g404" x1="16" y1="0" x2="112" y2="128" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stop-color="#2297FF" />
              <stop offset="100%" stop-color="#0A6CFF" />
            </linearGradient>
            <clipPath id="c404"><rect x="2" y="2" width="124" height="124" rx="28" /></clipPath>
          </defs>
          <g clip-path="url(#c404)">
            <rect x="2" y="2" width="124" height="124" fill="url(#g404)" />
            <path d="M 64 19 C 68.62 34.12, 85 43.3, 85 54.1 C 85 65.818, 75.76 73, 64 73 C 52.24 73, 43 65.818, 43 54.1 C 43 43.3, 59.38 34.12, 64 19 Z" fill="#FFFFFF" />
            <path d="M -4 88 Q 28 77 64 88 T 132 88 L 132 132 L -4 132 Z" fill="#BCE1FF" />
            <path d="M -4 102 Q 32 93 68 102 T 132 102 L 132 132 L -4 132 Z" fill="#E6F3FF" />
          </g>
        </svg>
        <span>语点 Sema</span>
      </a>
    </nav>
  </header>
  <main>
    <section class="card">
      <div class="code">404 · NOT FOUND</div>
      <h1>找不到这张语境书摘</h1>
      <p>短链可能已失效或拼写有误。你可以去语点官网体验指词即译，或查看示范书摘卡片。</p>
      <div class="actions">
        <a class="btn btn-primary" href="https://usesema.com/">前往 语点 Sema 官网</a>
        <a class="btn btn-secondary" href="https://usesema.com/card">查看示范书摘</a>
      </div>
    </section>
  </main>
</body>
</html>`;

  return new Response(html, {
    status: 404,
    headers: {
      ...CARD_SECURITY_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'no-store',
    },
  });
}

async function loadCardTemplate(
  assets: AssetsFetcher | undefined,
  requestUrl: string,
): Promise<string | null> {
  if (!assets) return null;
  for (const pathname of ['/card', '/card.html']) {
    try {
      const resp = await assets.fetch(
        new Request(new URL(pathname, requestUrl).toString(), { method: 'GET' }),
      );
      if (resp.ok) {
        const text = await resp.text();
        if (text.includes(INJECTED_DATA_TOKEN)) {
          return text;
        }
      }
    } catch {
      // try next path
    }
  }
  return null;
}

function renderFallbackCardHtml(
  id: string,
  payload: SharedWordCardPayload,
  headMeta: string,
): string {
  const escTerm = escapeHtml(payload.term);
  const escCtx = escapeHtml(payload.ctx || payload.gloss || '');
  const escQuote = escapeHtml(payload.quote || '');
  return `<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  ${headMeta}
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:#f5f5f7;color:#1d1d1f;font-family:-apple-system,BlinkMacSystemFont,"SF Pro Text","PingFang SC",sans-serif;padding:24px}
    .card{max-width:520px;width:100%;background:#fff;border-radius:24px;padding:30px;border:1px solid rgba(0,0,0,.07);box-shadow:0 20px 50px -18px rgba(0,0,0,.1)}
    h1{margin:0 0 10px;font-size:26px}
    p{margin:0 0 12px;line-height:1.65;color:#3a3a3c}
    blockquote{margin:0 0 18px;padding:0;font-family:Georgia,serif;font-size:18px;color:#1d1d1f}
    a{color:#0071e3;text-decoration:none;font-weight:500}
  </style>
</head>
<body>
  <article class="card">
    ${escQuote ? `<blockquote>“${escQuote}”</blockquote>` : ''}
    <h1>${escTerm}</h1>
    ${escCtx ? `<p>${escCtx}</p>` : ''}
    <a href="https://usesema.com/">语点 Sema · usesema.com/c/${escapeHtml(id)}</a>
  </article>
</body>
</html>`;
}

export async function onRequestGet(context: PagesContext<CardEnv>): Promise<Response> {
  const rawId = Array.isArray(context.params.id)
    ? context.params.id[0]
    : context.params.id;
  const id = typeof rawId === 'string' ? rawId.trim() : '';

  if (!VALID_ID_RE.test(id)) {
    return renderNotFoundPage();
  }

  const db = context.env.SEMA_SHARES;
  if (!db) {
    return renderNotFoundPage();
  }

  let row: { payload_json: string; created_at: number } | null = null;
  try {
    row = await db
      .prepare('SELECT payload_json, created_at FROM shared_cards WHERE id = ? LIMIT 1')
      .bind(id)
      .first<{ payload_json: string; created_at: number }>();
  } catch {
    return renderNotFoundPage();
  }

  if (!row || typeof row.payload_json !== 'string') {
    return renderNotFoundPage();
  }

  let parsedPayload: SharedWordCardPayload | null = null;
  try {
    parsedPayload = normalizeStoredPayload(JSON.parse(row.payload_json));
  } catch {
    parsedPayload = null;
  }

  if (!parsedPayload) {
    return renderNotFoundPage();
  }

  const headMeta = buildDynamicHeadMeta(id, parsedPayload);
  const createdAt =
    typeof row.created_at === 'number' && Number.isFinite(row.created_at)
      ? row.created_at
      : Date.now();
  const injectedScript = `<script>window.__SEMA_SHARED_CARD__=${serializeSafeJsonForScript(
    parsedPayload,
  )};window.__SEMA_SHARE_META__=${serializeSafeJsonForScript({
    id,
    createdAt,
  })};</script>`;

  const template = await loadCardTemplate(context.env.ASSETS, context.request.url);
  const html = template
    ? template
        .replace(HEAD_META_RE, () => headMeta)
        .replace(INJECTED_DATA_TOKEN, () => injectedScript)
    : renderFallbackCardHtml(id, parsedPayload, headMeta);

  return new Response(html, {
    status: 200,
    headers: {
      ...CARD_SECURITY_HEADERS,
      'Content-Type': 'text/html; charset=utf-8',
      'Cache-Control': 'public, max-age=3600, stale-while-revalidate=604800',
    },
  });
}
