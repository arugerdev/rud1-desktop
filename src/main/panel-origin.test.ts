import { describe, expect, it, vi } from "vitest";
import { PanelOrigin, PRODUCTION_ORIGINS, trustedOrigins } from "./panel-origin";

const WWW = "https://www.rud1.es";
const APP = "https://app.rud1.es";

describe("trustedOrigins", () => {
  it("confía en www y en app sin configurar nada", () => {
    expect(trustedOrigins({})).toEqual(PRODUCTION_ORIGINS);
    expect(trustedOrigins({ RUD1_APP_ORIGIN: " , " })).toEqual(PRODUCTION_ORIGINS);
    expect(PRODUCTION_ORIGINS).toContain(WWW);
    expect(PRODUCTION_ORIGINS).toContain(APP);
  });

  it("un entorno propio sustituye a producción, no se suma", () => {
    expect(trustedOrigins({ RUD1_APP_ORIGIN: "https://a.test, https://b.test" })).toEqual([
      "https://a.test",
      "https://b.test",
    ]);
  });
});

describe("PanelOrigin", () => {
  const start = (onChange = vi.fn()) => ({
    onChange,
    panel: new PanelOrigin(`${WWW}/dashboard`, PRODUCTION_ORIGINS, onChange),
  });

  it("empieza en www y se queda ahí mientras el panel siga en www", () => {
    const { panel, onChange } = start();
    panel.follow(`${WWW}/dashboard/devices`);
    expect(panel.get()).toBe(WWW);
    expect(onChange).not.toHaveBeenCalled();
  });

  it("sigue al panel a app, avisa una vez y vuelve si el panel vuelve", () => {
    const { panel, onChange } = start();
    panel.follow(`${APP}/dashboard`);
    panel.follow(`${APP}/dashboard/devices/x?autoconnect=1`);
    expect(panel.get()).toBe(APP);
    expect(onChange).toHaveBeenCalledTimes(1);
    panel.follow(`${WWW}/dashboard`);
    expect(panel.get()).toBe(WWW);
  });

  it("abrir la web comercial o la entrada no mueve el panel", () => {
    const { panel } = start();
    panel.follow(`${APP}/dashboard`);
    for (const url of [`${WWW}/`, `${WWW}/docs/vpn/`, `${WWW}/login`, `${WWW}/dashboardx`]) panel.follow(url);
    expect(panel.get()).toBe(APP);
  });

  it("no sigue a dominios que no son de confianza", () => {
    const { panel } = start();
    for (const url of [
      "https://evil.rud1.es/dashboard",
      "https://app.rud1.es.evil.com/dashboard",
      "http://app.rud1.es/dashboard",
      "https://app.rud1.es:8443/dashboard",
      "no es una url",
    ])
      panel.follow(url);
    expect(panel.get()).toBe(WWW);
  });
});
