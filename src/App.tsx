import { useMemo, useState } from 'react';
import { AlertTriangle, Gauge, ShieldCheck, Sparkles, Wrench } from 'lucide-react';
import { Badge } from '@/components/ui/badge';
import { Button } from '@/components/ui/button';
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card';
import { Input } from '@/components/ui/input';
import type { Recommendation, ScanResult } from '@/types';

function priorityClass(priority: Recommendation['priority']) {
  if (priority === 'alta') return 'text-red-300 border-red-400/50';
  if (priority === 'media') return 'text-amber-300 border-amber-400/50';
  return 'text-emerald-300 border-emerald-400/50';
}

export default function App() {
  const [url, setUrl] = useState('https://humand.co');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);

  const groupedRecommendations = useMemo(() => {
    if (!result) return {} as Record<string, Recommendation[]>;
    return result.improvements.reduce<Record<string, Recommendation[]>>((acc, rec) => {
      acc[rec.area] = [...(acc[rec.area] ?? []), rec];
      return acc;
    }, {});
  }, [result]);

  async function runScan() {
    setLoading(true);
    setError(null);
    try {
      const response = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url }),
      });
      if (!response.ok) {
        throw new Error('No se pudo completar el escaneo');
      }
      const data = (await response.json()) as ScanResult;
      setResult(data);
    } catch (scanError) {
      setError(scanError instanceof Error ? scanError.message : 'Error desconocido');
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="mx-auto min-h-screen max-w-7xl p-6">
      <Card className="mb-6">
        <CardHeader>
          <CardTitle className="flex items-center gap-2 text-2xl">
            <Sparkles className="h-6 w-6 text-primary" /> ScanOps WordPress Analyzer
          </CardTitle>
          <p className="text-sm text-muted-foreground">
            Escaneá una URL y obtené hallazgos accionables de WordPress, seguridad, cache, performance e infraestructura.
          </p>
        </CardHeader>
        <CardContent>
          <div className="flex flex-col gap-3 md:flex-row">
            <Input value={url} onChange={(event) => setUrl(event.target.value)} placeholder="https://tu-sitio.com" />
            <Button onClick={runScan} size="lg" disabled={loading}>
              {loading ? 'Escaneando...' : 'Escanear URL'}
            </Button>
          </div>
          {error ? <p className="mt-3 text-sm text-red-300">{error}</p> : null}
        </CardContent>
      </Card>

      {result ? (
        <div className="grid gap-6">
          <div className="grid gap-6 md:grid-cols-3">
            <MetricCard icon={<ShieldCheck className="h-5 w-5" />} title="Seguridad" value={`${result.security.score}/100`} />
            <MetricCard icon={<Gauge className="h-5 w-5" />} title="Respuesta" value={`${result.performance.responseTimeMs} ms`} />
            <MetricCard icon={<Wrench className="h-5 w-5" />} title="Servidor" value={result.infrastructure.webServer ?? 'No detectado'} />
          </div>

          <Card>
            <CardHeader>
              <CardTitle>WordPress & PHP</CardTitle>
            </CardHeader>
            <CardContent className="space-y-3 text-sm">
              <p>WordPress detectado: {result.wordpress.detected ? 'Sí' : 'No'}</p>
              <p>Theme: {result.wordpress.theme ?? 'No detectado'}</p>
              <p>Plugins detectados: {result.wordpress.plugins.length ? result.wordpress.plugins.join(', ') : 'Sin huellas detectables'}</p>
              <p>Elementor: {result.wordpress.elementorDetected ? 'Detectado' : 'No detectado'}</p>
              <p>PHP expuesto: {result.php.exposed ? `Sí (${result.php.version ?? 'versión oculta'})` : 'No'}</p>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Headers & Seguridad</CardTitle>
            </CardHeader>
            <CardContent>
              <div className="mb-4 flex flex-wrap gap-2">
                {result.security.missingHeaders.map((header) => (
                  <Badge key={header} className="border-red-400/50 text-red-300">
                    Falta: {header}
                  </Badge>
                ))}
              </div>
              <ul className="space-y-2 text-sm">
                {result.security.findings.map((finding) => (
                  <li key={finding.title} className="rounded-md border border-border p-3">
                    <div className="font-semibold">{finding.title}</div>
                    <div className="text-muted-foreground">{finding.detail}</div>
                  </li>
                ))}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Conflictos y Errores detectados</CardTitle>
            </CardHeader>
            <CardContent>
              <ul className="space-y-2 text-sm">
                {result.conflicts.length ? (
                  result.conflicts.map((conflict) => (
                    <li key={conflict} className="flex items-start gap-2">
                      <AlertTriangle className="mt-0.5 h-4 w-4 text-amber-300" />
                      <span>{conflict}</span>
                    </li>
                  ))
                ) : (
                  <li>Sin conflictos obvios por escaneo externo.</li>
                )}
              </ul>
            </CardContent>
          </Card>

          <Card>
            <CardHeader>
              <CardTitle>Mejoras sugeridas (vinculadas al escaneo)</CardTitle>
            </CardHeader>
            <CardContent className="space-y-5">
              {Object.entries(groupedRecommendations).map(([area, recommendations]) => (
                <div key={area}>
                  <h4 className="mb-2 text-sm font-bold uppercase tracking-wide text-muted-foreground">{area}</h4>
                  <div className="space-y-2">
                    {recommendations.map((recommendation) => (
                      <div key={recommendation.action} className="rounded-md border border-border p-3">
                        <div className="mb-1 flex items-center justify-between gap-2">
                          <p className="font-semibold">{recommendation.action}</p>
                          <Badge className={priorityClass(recommendation.priority)}>{recommendation.priority}</Badge>
                        </div>
                        <p className="text-sm text-muted-foreground">{recommendation.why}</p>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      ) : null}
    </main>
  );
}

function MetricCard({ icon, title, value }: { icon: React.ReactNode; title: string; value: string }) {
  return (
    <Card>
      <CardContent className="flex items-center gap-3 p-5">
        <span className="rounded-md border border-border p-2 text-primary">{icon}</span>
        <div>
          <div className="text-sm text-muted-foreground">{title}</div>
          <div className="text-lg font-bold">{value}</div>
        </div>
      </CardContent>
    </Card>
  );
}
