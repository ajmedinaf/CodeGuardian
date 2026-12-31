# Landing de CodeGuardian (`site/`)

Página estática de un solo fichero: `index.html` (CSS y JS en línea, sin
dependencias) más `demo-poster.svg` como póster del vídeo.

## Antes de publicar (lo hace el propietario)

1. **Vídeo**: el MP4 **no está en el repo**. Copiarlo junto a `index.html`
   con el nombre exacto que espera la página:

   ```sh
   cp /ruta/a/tu/grabacion.mp4 site/codeguardian-demo-v2.mp4
   ```

   Si la resolución real no es 1280×720, ajustar `width`/`height` del
   `<video>` en `index.html` (evita saltos de layout). Sin el MP4, el
   reproductor muestra el póster y el texto alternativo, y la demo local
   sigue funcionando con el comando de la propia página.
2. **Dominio**: la URL canónica y las de Open Graph/Twitter apuntan a
   `https://ajmedinaf.github.io/CodeGuardian/` (GitHub Pages desde este
   repo). Si se publica en un dominio propio, cambiar esas tres URLs en
   el `<head>` y la `url` del JSON-LD.
3. **Imagen social**: `og:image`/`twitter:image` usan
   `docs/images/review.png` servida desde `raw.githubusercontent.com`.
   Si esa captura cambia de sitio, actualizar ambas etiquetas.
4. **Precios**: Pro (149 €) y Auditoría (desde 490 €) son orientativos y
   **no hay pago activo**; la página ya lo dice en la sección de precios
   y en el FAQ. No enlazar una pasarela sin actualizar esos textos.

## Verificación rápida

- Abrir `index.html` en local: tema claro/oscuro, navegación por teclado
  (los bloques `<pre>` son regiones enfocables) y póster del vídeo.
- Contraste comprobado (WCAG AA, texto normal): pares principales entre
  6,08:1 y 16,67:1 en claro y oscuro; diff sobre fondo de código ≥ 8,36:1.
