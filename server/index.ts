import cors from 'cors';
import express from 'express';
import axios from 'axios';
import { load } from 'cheerio';

const app = express();
app.use(cors());
app.use(express.json());

const REQUIRED_HEADERS = [
  'content-security-policy',
  'strict-transport-security',
  'x-content-type-options',
  'x-frame-options',
  'referrer-policy',
  'permissions-policy',
];

app.post('/scan', async (req, res) => {
  const inputUrl = String(req.body?.url ?? '').trim();
  if (!inputUrl) {
    return res.status(400).json({ message: 'URL requerida' });
  }

  let targetUrl: URL;
  try {
    targetUrl = new URL(inputUrl.startsWith('http') ? inputUrl : `https://${inputUrl}`);
  } catch {
    return res.status(400).json({ message: 'URL inválida' });
  }

  const started = Date.now();
  const rawErrors: string[] = [];

  try {
    const response = await axios.get(targetUrl.toString(), {
      timeout: 15000,
      maxRedirects: 5,
      validateStatus: () => true,
      headers: {
        'user-agent': 'ScanOpsBot/1.0 (+https://scanops.local)',
      },
    });

    const responseTimeMs = Date.now() - started;
    const headers = normalizeHeaders(response.headers);
    const html = String(response.data ?? '');
    const $ = load(html);

    const wordpressDetected =
      /wp-content|wp-includes|wordpress/i.test(html) || /wordpress/i.test($('meta[name="generator"]').attr('content') ?? '');

    const plugins = extractPlugins(html);
    const theme = extractTheme(html);
    const elementorDetected = /elementor/i.test(html) || plugins.includes('elementor');

    const missingHeaders = REQUIRED_HEADERS.filter((header) => !headers[header]);
    const findings = buildSecurityFindings(headers, missingHeaders);
    const securityScore = Math.max(10, 100 - missingHeaders.length * 12 - findings.length * 4);

    const webServer = headers.server;
    const cacheLayers = [headers['x-cache'], headers.via, headers['cf-cache-status']].filter(Boolean) as string[];
    const compressionEnabled = ['br', 'gzip', 'deflate'].some((encoding) => headers['content-encoding']?.includes(encoding));

    const conflicts = detectConflicts({ plugins, missingHeaders, cacheLayers, compressionEnabled, headers });
    const improvements = buildImprovements({
      wordpressDetected,
      plugins,
      theme,
      elementorDetected,
      headers,
      missingHeaders,
      responseTimeMs,
      cacheLayers,
      webServer,
      compressionEnabled,
    });

    return res.json({
      targetUrl: targetUrl.toString(),
      fetchedAt: new Date().toISOString(),
      wordpress: {
        detected: wordpressDetected,
        version: parseWpVersion($('meta[name="generator"]').attr('content')),
        theme,
        plugins,
        elementorDetected,
      },
      php: {
        version: parsePhpVersion(headers['x-powered-by']),
        exposed: /php/i.test(headers['x-powered-by'] ?? ''),
      },
      security: {
        score: securityScore,
        headers,
        missingHeaders,
        findings,
      },
      performance: {
        responseTimeMs,
        contentLengthKb: Number(((Number(headers['content-length'] ?? html.length) || 0) / 1024).toFixed(2)),
        compressionEnabled,
        cacheStatus: headers['cache-control'] ?? 'No declarado',
      },
      infrastructure: {
        webServer,
        webServerConfigHints: buildWebServerHints(webServer, headers),
        dbEngine: undefined,
        dbConfigHints: ['No detectable de forma externa. Requiere acceso al servidor o Query Monitor/New Relic.'],
        cacheLayers,
        cdn: detectCdn(headers),
        cpu: 'No detectable externamente',
        ram: 'No detectable externamente',
        ssd: 'No detectable externamente',
      },
      conflicts,
      improvements,
      rawErrors,
    });
  } catch (error) {
    rawErrors.push(error instanceof Error ? error.message : 'Error desconocido');
    return res.status(500).json({
      message: 'No se pudo escanear la URL',
      rawErrors,
    });
  }
});

function normalizeHeaders(headers: Record<string, unknown>) {
  return Object.fromEntries(Object.entries(headers).map(([key, value]) => [key.toLowerCase(), String(value)]));
}

function extractPlugins(html: string) {
  const plugins = new Set<string>();
  const matches = html.matchAll(/\/wp-content\/plugins\/([a-zA-Z0-9-_]+)/g);
  for (const match of matches) {
    if (match[1]) plugins.add(match[1]);
  }
  return Array.from(plugins).slice(0, 25);
}

function extractTheme(html: string) {
  const match = html.match(/\/wp-content\/themes\/([a-zA-Z0-9-_]+)/);
  return match?.[1];
}

function parseWpVersion(generator?: string) {
  const match = generator?.match(/([0-9]+\.[0-9]+(?:\.[0-9]+)?)/);
  return match?.[1];
}

function parsePhpVersion(header?: string) {
  const match = header?.match(/PHP\/?([0-9]+\.[0-9]+(?:\.[0-9]+)?)/i);
  return match?.[1];
}

function buildSecurityFindings(headers: Record<string, string>, missingHeaders: string[]) {
  const findings = [];
  if (missingHeaders.length) {
    findings.push({
      title: 'Headers de seguridad incompletos',
      severity: 'high',
      detail: `Faltan ${missingHeaders.length} headers críticos: ${missingHeaders.join(', ')}`,
      category: 'headers',
    });
  }
  if ((headers['set-cookie'] ?? '').includes('PHPSESSID') && !/secure/i.test(headers['set-cookie'] ?? '')) {
    findings.push({
      title: 'Cookie potencialmente insegura',
      severity: 'medium',
      detail: 'Se detectó cookie PHPSESSID sin atributo Secure visible en cabecera.',
      category: 'cookies',
    });
  }
  return findings;
}

function detectCdn(headers: Record<string, string>) {
  if (headers['cf-ray'] || /cloudflare/i.test(headers.server ?? '')) return 'Cloudflare';
  if (headers['x-amz-cf-id']) return 'CloudFront';
  if (headers['x-fastly-request-id']) return 'Fastly';
  return undefined;
}

function buildWebServerHints(webServer: string | undefined, headers: Record<string, string>) {
  const hints = [];
  if (!webServer) hints.push('Ocultar o definir header Server puede reducir fingerprinting.');
  if (/nginx/i.test(webServer ?? '') && !headers['strict-transport-security']) hints.push('Configurar HSTS en bloque server de Nginx.');
  if (/apache/i.test(webServer ?? '') && !headers['x-content-type-options']) hints.push('Agregar Header always set X-Content-Type-Options nosniff.');
  if (hints.length === 0) hints.push('Sin pistas críticas detectadas en configuración pública del servidor.');
  return hints;
}

function detectConflicts(input: {
  plugins: string[];
  missingHeaders: string[];
  cacheLayers: string[];
  compressionEnabled: boolean;
  headers: Record<string, string>;
}) {
  const conflicts = [];
  const hasMultipleCache = input.plugins.filter((plugin) => /(cache|rocket|litespeed|w3-total-cache)/i.test(plugin)).length > 1;
  if (hasMultipleCache) {
    conflicts.push('Posible conflicto: múltiples plugins de cache activos detectados por huellas en frontend.');
  }
  if (input.cacheLayers.length > 1 && /no-cache/i.test(input.headers['cache-control'] ?? '')) {
    conflicts.push('Cache contradictorio: capas de cache detectadas pero Cache-Control indica no-cache.');
  }
  if (!input.compressionEnabled) {
    conflicts.push('Compresión HTTP no detectada; puede impactar tiempo de carga.');
  }
  if (input.missingHeaders.length > 2) {
    conflicts.push('Riesgo de seguridad por múltiples headers críticos ausentes.');
  }
  return conflicts;
}

function buildImprovements(input: {
  wordpressDetected: boolean;
  plugins: string[];
  theme?: string;
  elementorDetected: boolean;
  headers: Record<string, string>;
  missingHeaders: string[];
  responseTimeMs: number;
  cacheLayers: string[];
  webServer?: string;
  compressionEnabled: boolean;
}) {
  const recommendations = [];

  if (input.wordpressDetected) {
    recommendations.push({
      area: 'WordPress',
      action: 'Hardening de wp-config.php y permisos de archivos',
      why: 'Reducís superficie de ataque deshabilitando edición de archivos y bloqueando acceso a archivos sensibles.',
      priority: 'alta',
    });
    if (!input.theme) {
      recommendations.push({
        area: 'WordPress',
        action: 'Validar tema activo desde panel',
        why: 'No se detectó theme por huella pública; verificá que no esté sirviendo assets minificados que oculten rastros de conflicto.',
        priority: 'media',
      });
    }
  }

  if (input.elementorDetected) {
    recommendations.push({
      area: 'Elementor',
      action: 'Regenerar CSS y limpiar cache de Elementor',
      why: 'Ayuda a resolver roturas visuales y conflictos cuando hay cambios de plugin o cache.',
      priority: 'media',
    });
  }

  if (input.plugins.some((plugin) => /(cache|rocket|litespeed|w3-total-cache)/i.test(plugin))) {
    recommendations.push({
      area: 'Cache',
      action: 'Auditar reglas de exclusión y precarga del plugin de cache',
      why: 'Una mala exclusión genera errores de sesión, checkout o contenido desactualizado.',
      priority: 'alta',
    });
  }

  if (!input.compressionEnabled) {
    recommendations.push({
      area: 'Performance',
      action: 'Activar compresión Brotli/Gzip en servidor',
      why: 'Reduce el peso transferido y mejora LCP/TTFB percibido.',
      priority: 'alta',
    });
  }

  if (input.responseTimeMs > 1200) {
    recommendations.push({
      area: 'Servidor',
      action: 'Optimizar TTFB con object cache y revisión de queries',
      why: 'El tiempo de respuesta detectado es alto para un primer byte eficiente.',
      priority: 'alta',
    });
  }

  if (input.missingHeaders.length) {
    recommendations.push({
      area: 'Seguridad',
      action: 'Implementar headers de seguridad faltantes',
      why: `Se detectó ausencia de ${input.missingHeaders.join(', ')}, lo que incrementa riesgo de ataques de navegador.`,
      priority: 'alta',
    });
  }

  if (input.cacheLayers.length === 0) {
    recommendations.push({
      area: 'CDN/Cache',
      action: 'Evaluar CDN con cache edge',
      why: 'No se detectaron capas de cache en headers públicos.',
      priority: 'media',
    });
  }

  if (!input.webServer) {
    recommendations.push({
      area: 'Servidor',
      action: 'Documentar stack real (web server, DB, recursos CPU/RAM/SSD)',
      why: 'CPU/RAM/SSD y motor de DB no son detectables externamente; centralizar esta telemetría habilita recomendaciones más precisas.',
      priority: 'media',
    });
  }

  if (!input.headers['x-powered-by']) {
    recommendations.push({
      area: 'PHP',
      action: 'Monitorear versión de PHP internamente y plan de upgrade',
      why: 'No está expuesta públicamente (buena práctica), pero se requiere inventario interno para evitar versiones EOL.',
      priority: 'media',
    });
  }

  return recommendations;
}

app.listen(8787, () => {
  console.log('API scanner corriendo en http://localhost:8787');
});
