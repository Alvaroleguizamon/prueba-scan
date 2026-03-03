export interface Finding {
  title: string;
  severity: 'low' | 'medium' | 'high';
  detail: string;
  category: string;
}

export interface Recommendation {
  area: string;
  action: string;
  why: string;
  priority: 'alta' | 'media' | 'baja';
}

export interface ScanResult {
  targetUrl: string;
  fetchedAt: string;
  wordpress: {
    detected: boolean;
    version?: string;
    theme?: string;
    plugins: string[];
    elementorDetected: boolean;
  };
  php: {
    version?: string;
    exposed: boolean;
  };
  security: {
    score: number;
    headers: Record<string, string>;
    missingHeaders: string[];
    findings: Finding[];
  };
  performance: {
    responseTimeMs: number;
    contentLengthKb: number;
    compressionEnabled: boolean;
    cacheStatus: string;
  };
  infrastructure: {
    webServer?: string;
    webServerConfigHints: string[];
    dbEngine?: string;
    dbConfigHints: string[];
    cacheLayers: string[];
    cdn?: string;
    cpu?: string;
    ram?: string;
    ssd?: string;
  };
  conflicts: string[];
  improvements: Recommendation[];
  rawErrors: string[];
}
