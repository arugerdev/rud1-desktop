import { execFileSync } from "child_process";
import fs from "fs";
import path from "path";
import { describe, expect, it } from "vitest";

const DIR = path.join(__dirname, "..", "..", "resources", "win32", "openvpn");

// El instalador los lanza con Windows PowerShell 5.1, que lee como ANSI un
// .ps1 sin BOM: una raya "—" dentro de un texto cierra la comilla y el script
// entero deja de ser válido. Falla sin que nadie lo vea, porque el instalador
// no se detiene por ello.
describe.each(["setup-tap.ps1", "teardown-tap.ps1"])("%s", (name) => {
  const file = path.join(DIR, name);

  it("está y es ASCII puro", () => {
    const bytes = fs.readFileSync(file);
    expect(bytes.findIndex((b) => b > 0x7f)).toBe(-1);
  });

  it.runIf(process.platform === "win32")("lo entiende Windows PowerShell (sin ejecutarlo)", () => {
    const script =
      "$t=$null;$e=$null;" +
      `[void][System.Management.Automation.Language.Parser]::ParseFile('${file.replace(/'/g, "''")}',[ref]$t,[ref]$e);` +
      "$e.Count";
    const out = execFileSync("powershell.exe", ["-NoProfile", "-NonInteractive", "-Command", script], {
      encoding: "utf8",
    });
    expect(out.trim()).toBe("0");
  }, 30_000);
});
