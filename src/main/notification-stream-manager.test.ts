import { afterEach, describe, expect, it, vi } from "vitest";

const fetchMock = vi.hoisted(() => vi.fn());
vi.mock("electron", () => ({ net: { fetch: fetchMock } }));
vi.mock("./preferences-manager", () => ({ isNotificationEnabled: () => true }));
vi.mock("./toast-overlay", () => ({ onToastAction: vi.fn(), pushToast: vi.fn() }));
vi.mock("./i18n", () => ({ t: (key: string) => key }));

import { NotificationStreamManager } from "./notification-stream-manager";

/** Conexión que queda abierta hasta que se corta, como la de verdad. */
function openStream(_url: string, init: { signal: AbortSignal }) {
  const body = new ReadableStream({
    start(controller) {
      init.signal.addEventListener("abort", () => controller.error(new Error("aborted")));
    },
  });
  return Promise.resolve({ ok: true, status: 200, body });
}

afterEach(() => {
  vi.useRealTimers();
  fetchMock.mockReset();
});

describe("NotificationStreamManager", () => {
  it("al cambiar de dominio queda una sola conexión, en el nuevo", async () => {
    vi.useFakeTimers();
    fetchMock.mockImplementation(openStream);
    let origin = "https://www.rud1.es";
    const stream = new NotificationStreamManager({ baseUrl: () => origin, onNotificationClick: vi.fn() });
    stream.start();
    await vi.advanceTimersByTimeAsync(10);

    origin = "https://app.rud1.es";
    stream.restart();
    await vi.advanceTimersByTimeAsync(120_000);

    expect(fetchMock.mock.calls.map(([url]) => url)).toEqual([
      "https://www.rud1.es/api/v1/notifications/stream",
      "https://app.rud1.es/api/v1/notifications/stream",
    ]);
    stream.stop();
  });

  it("restart no arranca una conexión que estaba parada", () => {
    const stream = new NotificationStreamManager({ baseUrl: () => "https://www.rud1.es", onNotificationClick: vi.fn() });
    stream.restart();
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
