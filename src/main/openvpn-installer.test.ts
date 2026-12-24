/**
 * Unit tests for openvpn-installer.
 *
 * Scope: the pure decision helper `tapAdapterNeedsEnable`. The rest of the
 * module is shell-out orchestration (PowerShell / tapctl / UAC) that isn't
 * meaningfully unit-testable without a Windows host, so we cover the one
 * branch that decides whether a Connect must re-enable the TAP adapter.
 *
 * binary-helper imports electron at module-load time — stub it so vitest
 * can load openvpn-installer without an Electron runtime (mirror of the
 * vpn-manager.test.ts strategy).
 */

import { describe, expect, it, vi } from "vitest";
import * as os from "os";

vi.mock("electron", () => ({
  app: {
    isPackaged: false,
    getAppPath: () => process.cwd(),
    getPath: (_n: string) => os.tmpdir(),
  },
}));

import {
  createTapAdapterWithFallback,
  installDriverAndRemoveDefaultAdapter,
  isTapDriverListed,
  newTapAdapters,
  tapAdapterNeedsEnable,
} from "./openvpn-installer";

describe("tapAdapterNeedsEnable", () => {
  it("returns false for usable statuses (openvpn can open these)", () => {
    expect(tapAdapterNeedsEnable("Up")).toBe(false);
    expect(tapAdapterNeedsEnable("Disconnected")).toBe(false);
    // Case / whitespace insensitive — PowerShell's Status can vary in case.
    expect(tapAdapterNeedsEnable("up")).toBe(false);
    expect(tapAdapterNeedsEnable("DISCONNECTED")).toBe(false);
    expect(tapAdapterNeedsEnable("  Disconnected  ")).toBe(false);
  });

  it("returns true for an administratively disabled adapter", () => {
    // The state that broke the tunnel: present under -IncludeHidden but
    // CreateFile fails errno=2. Windows reports either 'Disabled' or, for a
    // root-enumerated TAP, 'Not Present' while CM_PROB_DISABLED.
    expect(tapAdapterNeedsEnable("Disabled")).toBe(true);
    expect(tapAdapterNeedsEnable("Not Present")).toBe(true);
  });

  it("returns false when the adapter is absent (no status string)", () => {
    // Absent → the create path (ensureTapDriverInstalled), not the enable
    // path, is responsible. Don't claim work that isn't ours.
    expect(tapAdapterNeedsEnable(null)).toBe(false);
    expect(tapAdapterNeedsEnable(undefined)).toBe(false);
    expect(tapAdapterNeedsEnable("")).toBe(false);
    expect(tapAdapterNeedsEnable("   ")).toBe(false);
  });

  it("rejects non-string input without throwing", () => {
    // @ts-expect-error — exercising the runtime guard
    expect(tapAdapterNeedsEnable(42)).toBe(false);
    // @ts-expect-error
    expect(tapAdapterNeedsEnable({})).toBe(false);
  });
});

describe("createTapAdapterWithFallback", () => {
  it("creates on the first try and never touches the installer", async () => {
    const createAdapter = vi.fn().mockResolvedValue(undefined);
    const forceInstallDriver = vi.fn().mockResolvedValue(undefined);

    const res = await createTapAdapterWithFallback({
      allowInstallerFallback: true,
      forceInstallDriver,
      createAdapter,
    });

    expect(res).toEqual({ forcedInstaller: false });
    expect(createAdapter).toHaveBeenCalledTimes(1);
    expect(forceInstallDriver).not.toHaveBeenCalled();
  });

  it("forces the installer and retries once when a false-positive probe let the create fail (eCatcher case)", async () => {
    // The bug: with eCatcher installed the store probe said the driver was
    // already there, so the bundled installer was skipped — but
    // root\tap0901 isn't actually registered, so the first create fails.
    // The fallback must force the installer in and retry, then succeed.
    const createAdapter = vi
      .fn()
      .mockRejectedValueOnce(
        new Error("tapctl: failed to create adapter (root\\tap0901 not found)"),
      )
      .mockResolvedValueOnce(undefined);
    const forceInstallDriver = vi.fn().mockResolvedValue(undefined);

    const res = await createTapAdapterWithFallback({
      allowInstallerFallback: true,
      forceInstallDriver,
      createAdapter,
    });

    expect(res).toEqual({ forcedInstaller: true });
    expect(forceInstallDriver).toHaveBeenCalledTimes(1);
    expect(createAdapter).toHaveBeenCalledTimes(2);
  });

  it("does NOT retry when the installer already ran this pass (real failure surfaces)", async () => {
    // allowInstallerFallback=false means Step 1 already ran the installer,
    // so a create failure is genuine — don't loop, surface it verbatim.
    const err = new Error("tapctl: device busy");
    const createAdapter = vi.fn().mockRejectedValue(err);
    const forceInstallDriver = vi.fn().mockResolvedValue(undefined);

    await expect(
      createTapAdapterWithFallback({
        allowInstallerFallback: false,
        forceInstallDriver,
        createAdapter,
      }),
    ).rejects.toThrow("device busy");
    expect(forceInstallDriver).not.toHaveBeenCalled();
    expect(createAdapter).toHaveBeenCalledTimes(1);
  });

  it("surfaces the retry's error when the create still fails after forcing the installer", async () => {
    const finalErr = new Error("tapctl: create failed again");
    const createAdapter = vi
      .fn()
      .mockRejectedValueOnce(new Error("first create fail"))
      .mockRejectedValueOnce(finalErr);
    const forceInstallDriver = vi.fn().mockResolvedValue(undefined);

    await expect(
      createTapAdapterWithFallback({
        allowInstallerFallback: true,
        forceInstallDriver,
        createAdapter,
      }),
    ).rejects.toThrow("create failed again");
    expect(forceInstallDriver).toHaveBeenCalledTimes(1);
    expect(createAdapter).toHaveBeenCalledTimes(2);
  });
});

describe("isTapDriverListed", () => {
  const entry = (provider: string, signer: string) =>
    [
      "Nombre publicado:     oem55.inf",
      "Nombre original:      oemvista.inf",
      `Nombre del proveedor:      ${provider}`,
      `Nombre del firmante:        ${signer}`,
    ].join("\r\n");

  it("recognises the driver whoever signed it", () => {
    for (const signer of [
      "OpenVPN Technologies, Inc.",
      "Microsoft Windows Hardware Compatibility Publisher",
    ]) {
      expect(isTapDriverListed(entry("TAP-Windows Provider V9", signer))).toBe(true);
    }
  });

  it("does not take another TAP driver with the same signer for ours", () => {
    expect(
      isTapDriverListed(entry("TAP-Win32 Provider V9", "OpenVPN Technologies, Inc.")),
    ).toBe(false);
    expect(isTapDriverListed("")).toBe(false);
  });
});

describe("newTapAdapters", () => {
  it("returns only what appeared since the first listing, ignoring case", () => {
    expect(newTapAdapters(["{AAA}"], ["{aaa}", "{BBB}"])).toEqual(["{BBB}"]);
    expect(newTapAdapters([], ["{BBB}"])).toEqual(["{BBB}"]);
    expect(newTapAdapters(["{AAA}"], ["{AAA}"])).toEqual([]);
  });
});

describe("installDriverAndRemoveDefaultAdapter", () => {
  const OTHER_VPN = "{11111111-0000-0000-0000-000000000000}";
  const DEFAULT = "{22222222-0000-0000-0000-000000000000}";

  function makeOps() {
    return {
      listOtherTapAdapters: vi.fn<() => Promise<string[]>>(),
      installDriver: vi.fn().mockResolvedValue(undefined),
      deleteAdapter: vi.fn().mockResolvedValue(undefined),
      sleep: vi.fn().mockResolvedValue(undefined),
    };
  }

  it("deletes the installer's default adapter and keeps another VPN's", async () => {
    const ops = makeOps();
    ops.listOtherTapAdapters
      .mockResolvedValueOnce([OTHER_VPN])
      .mockResolvedValueOnce([OTHER_VPN, DEFAULT]);
    await installDriverAndRemoveDefaultAdapter(ops);
    expect(ops.deleteAdapter.mock.calls).toEqual([[DEFAULT]]);
  });

  it("waits for the default adapter when Windows lists it late", async () => {
    const ops = makeOps();
    ops.listOtherTapAdapters
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([])
      .mockResolvedValueOnce([DEFAULT]);
    await installDriverAndRemoveDefaultAdapter(ops);
    expect(ops.sleep).toHaveBeenCalledTimes(1);
    expect(ops.deleteAdapter.mock.calls).toEqual([[DEFAULT]]);
  });

  it("deletes nothing when no new adapter shows up", async () => {
    const ops = makeOps();
    ops.listOtherTapAdapters.mockResolvedValue([OTHER_VPN]);
    await installDriverAndRemoveDefaultAdapter(ops);
    expect(ops.deleteAdapter).not.toHaveBeenCalled();
  });

  it("installs but deletes nothing when the first listing failed", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const ops = makeOps();
    ops.listOtherTapAdapters
      .mockRejectedValueOnce(new Error("WMI down"))
      .mockResolvedValue([OTHER_VPN, DEFAULT]);
    await installDriverAndRemoveDefaultAdapter(ops);
    expect(ops.installDriver).toHaveBeenCalledTimes(1);
    expect(ops.deleteAdapter).not.toHaveBeenCalled();
    warn.mockRestore();
  });

  it("surfaces an installer failure but not a cleanup one", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const failing = makeOps();
    failing.listOtherTapAdapters.mockResolvedValue([]);
    failing.installDriver.mockRejectedValue(new Error("driver failed"));
    await expect(installDriverAndRemoveDefaultAdapter(failing)).rejects.toThrow("driver failed");

    const stuck = makeOps();
    stuck.listOtherTapAdapters.mockResolvedValueOnce([]).mockResolvedValueOnce([DEFAULT]);
    stuck.deleteAdapter.mockRejectedValue(new Error("in use"));
    await expect(installDriverAndRemoveDefaultAdapter(stuck)).resolves.toBeUndefined();
    warn.mockRestore();
  });
});
