const fs = require("node:fs"),
  path = require("node:path"),
  { spawnSync } = require("node:child_process"),
  { isDeepStrictEqual: equal } = require("node:util");
const windows = String.raw`
$ErrorActionPreference="Stop"
[Console]::InputEncoding=[Text.Encoding]::UTF8
[Console]::OutputEncoding=[Text.Encoding]::UTF8
$r=[Console]::In.ReadToEnd() | ConvertFrom-Json
$key="HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
$names=@("ProxyEnable","ProxyServer","AutoConfigURL")
$old=Get-ItemProperty -Path $key
$vals=@{}
foreach($n in $names){if($null -ne $old.$n){$vals[$n]=$old.$n}}
if($r.set){
 foreach($n in $names){ if($vals[$n] -cne $r.expected.$n){throw "conflict"} }
 Add-Type -Name Internet -Namespace Native -MemberDefinition '[System.Runtime.InteropServices.DllImport("wininet.dll")] public static extern bool InternetSetOption(System.IntPtr h,int opt,System.IntPtr b,int len);'
 foreach($n in @("ProxyServer","ProxyEnable")){
  if($null -eq $r.set.$n){if($vals.ContainsKey($n)){Remove-ItemProperty -Path $key -Name $n}}
  else{$type=if($n -eq "ProxyEnable"){"DWord"}else{"String"};New-ItemProperty -Path $key -Name $n -Value $r.set.$n -PropertyType $type -Force | Out-Null}
 }
 foreach($opt in 39,37){[void][Native.Internet]::InternetSetOption([IntPtr]::Zero,$opt,[IntPtr]::Zero,0)}
}
@{values=$vals;service="WinINET"}|ConvertTo-Json -Compress
`;
function adapter(base, platform) {
  return (input) => {
    const win = platform === "win32";
    const cmd = win
      ? path.join(
          process.env.SystemRoot,
          "System32",
          "WindowsPowerShell",
          "v1.0",
          "powershell.exe",
        )
      : path.join(base, "proxy-helper");
    const args = win
      ? [
          "-NoProfile",
          "-NonInteractive",
          "-EncodedCommand",
          Buffer.from(windows, "utf16le").toString("base64"),
        ]
      : [];
    const r = spawnSync(cmd, args, {
      input: JSON.stringify(input),
      encoding: "utf8",
      windowsHide: true,
      timeout: 60000,
    });
    if (r.status !== 0) throw Error("System proxy unavailable");
    return JSON.parse(r.stdout.trim());
  };
}
class SystemProxy {
  constructor(
    dir,
    base,
    platform = process.platform,
    io = adapter(base, platform),
  ) {
    this.file = path.join(dir, "restore.bin");
    this.io = io;
    this.win = platform === "win32";
  }
  get active() {
    return fs.existsSync(this.file);
  }
  enable(port) {
    this.failed = false;
    if (this.active) throw Error();
    const { service, values } = this.io({});
    if (
      values.AutoConfigURL ||
      values.ProxyAutoConfigEnable ||
      values.ProxyAutoDiscoveryEnable ||
      values.SOCKSEnable ||
      values.HTTPEnable ||
      values.HTTPSEnable ||
      values.ProxyEnable
    )
      throw Error("Existing proxy");
    const host = "127.0.0.1";
    const set = this.win
      ? { ...values, ProxyServer: host + ":" + port, ProxyEnable: 1 }
      : {
          ...values,
          HTTPEnable: 1,
          HTTPSEnable: 1,
          HTTPProxy: host,
          HTTPSProxy: host,
          HTTPPort: port,
          HTTPSPort: port,
        };
    fs.writeFileSync(
      this.file,
      this.codec.encryptString(JSON.stringify({ service, values, set })),
      { flag: "wx", mode: 0o600, flush: true },
    );
    try {
      this.io({ service, expected: values, set });
      if (!equal(this.io({ service }).values, set)) throw Error();
    } catch (e) {
      this.restore();
      throw e;
    }
  }
  restore() {
    if (!this.active) return;
    const { service, values, set } = JSON.parse(
      this.codec.decryptString(fs.readFileSync(this.file)),
    );
    const current = this.io({ service }).values;
    if (!equal(current, values)) {
      for (const key of new Set([
        ...Object.keys(current),
        ...Object.keys(set),
      ])) {
        if (current[key] !== set[key] && current[key] !== values[key])
          throw Error("External change");
      }
      this.io({ service, expected: current, set: values });
      if (!equal(this.io({ service }).values, values)) throw Error();
    }
    fs.unlinkSync(this.file);
    this.failed = false;
  }
}
module.exports = { SystemProxy };
