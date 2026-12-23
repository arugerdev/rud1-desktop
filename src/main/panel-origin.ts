// En qué dominios confía la aplicación y en cuál está ahora el panel.
//
// El panel vive en www.rud1.es y pasará a app.rud1.es. La aplicación arranca
// siempre en www y sigue a la plataforma si esta la lleva a app: la misma
// versión sirve antes y después del cambio, y también si hubiera que volver.

/** Coincidencia exacta de esquema, host y puerto. El dominio sin www solo redirige. */
export const PRODUCTION_ORIGINS: readonly string[] = [
  "https://rud1.es",
  "https://www.rud1.es",
  "https://app.rud1.es",
];

/**
 * Marca del User-Agent. Sin ella la plataforma deja al escritorio en www, porque
 * las versiones hasta la 0.3.7 no confían en app.rud1.es.
 */
export const APP_ORIGIN_MARK = "Rud1AppOrigin/1";

export function parseOrigins(raw: string | undefined): string[] {
  return (raw ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter((s) => s.length > 0);
}

/** `RUD1_APP_ORIGIN` (lista separada por comas) sustituye a los de producción. */
export function trustedOrigins(env: NodeJS.ProcessEnv = process.env): readonly string[] {
  const own = parseOrigins(env.RUD1_APP_ORIGIN);
  return own.length > 0 ? own : PRODUCTION_ORIGINS;
}

/**
 * Recuerda en qué dominio está abierto el panel. La sesión es una cookie de ese
 * dominio: preguntar por los equipos o los avisos en el otro daría «sin sesión».
 */
export class PanelOrigin {
  private origin: string;

  constructor(
    appUrl: string,
    private readonly trusted: readonly string[] = trustedOrigins(),
    private readonly onChange?: (origin: string) => void,
  ) {
    this.origin = new URL(appUrl).origin;
  }

  get(): string {
    return this.origin;
  }

  /** Cada dirección que abre la ventana. Solo cuenta el panel, no la web comercial. */
  follow(url: string): void {
    let next: URL;
    try {
      next = new URL(url);
    } catch {
      return;
    }
    if (next.pathname !== "/dashboard" && !next.pathname.startsWith("/dashboard/")) return;
    if (next.origin === this.origin || !this.trusted.includes(next.origin)) return;
    this.origin = next.origin;
    this.onChange?.(next.origin);
  }
}
