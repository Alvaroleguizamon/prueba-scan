# ScanOps Web Analyzer

App web en **React + componentes estilo Shadcn UI** para escanear URLs y generar hallazgos/mejoras sobre WordPress, PHP, seguridad, cache, performance y capa de infraestructura visible externamente.

## Qué analiza

- WordPress (detección, plugins, theme, Elementor)
- Señales de PHP (si se expone en headers)
- Seguridad y headers críticos
- Métricas rápidas de performance (tiempo de respuesta, tamaño, compresión)
- Web server (Apache/Nginx/otros según `Server`)
- Cache/CDN por headers
- Conflictos potenciales (cache contradictorio, múltiples plugins cache, etc.)
- Recomendaciones accionables vinculadas al resultado del escaneo

> Nota: CPU, RAM, SSD, motor/config DB **no son detectables de forma confiable solo con escaneo externo HTTP**. La app los marca como "no detectable externamente" y sugiere cómo complementar.

---

## Stack

- Frontend: React + Vite + TypeScript + Tailwind
- UI: componentes estilo Shadcn (`Button`, `Card`, `Input`, `Badge`)
- Backend: Express + Axios + Cheerio (análisis de HTML/headers)

---

## Paso a paso para montarlo localmente (Chrome)

### 1) Requisitos

- Node.js 20+ (recomendado 22)
- npm 10+
- Google Chrome

### 2) Clonar e instalar

```bash
git clone <tu-repo>
cd prueba-scan
npm install
```

### 3) Levantar frontend + API

```bash
npm run dev
```

Esto inicia:
- Frontend Vite en `http://localhost:5173`
- API scanner en `http://localhost:8787`

### 4) Abrir en Chrome

Abrí:

```text
http://localhost:5173
```

Pegá una URL (por ejemplo `https://humand.co`) y presioná **Escanear URL**.

### 5) Build de producción (opcional)

```bash
npm run build
```

Si querés compilar backend aparte:

```bash
npm run build:server
```

---

## Endpoint API

### `POST /api/scan`

Body:

```json
{
  "url": "https://humand.co"
}
```

Devuelve un JSON con:
- `wordpress`
- `php`
- `security`
- `performance`
- `infrastructure`
- `conflicts`
- `improvements`

---

## Limitaciones esperadas

- Algunos sitios bloquean bots o ocultan headers.
- Plugins/themes solo se detectan si hay huellas públicas.
- No reemplaza acceso root/panel para auditar configuración profunda de servidor, DB o recursos físicos.
