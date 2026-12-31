const fs = require("node:fs"),
  path = require("node:path"),
  { execFileSync: exec } = require("node:child_process"),
  { createHash } = require("node:crypto"),
  { packager } = require("@electron/packager");
const version = require("electron/package.json").version;
const targets = {
  "darwin-arm64": [
    "darwin-arm64",
    "49ef7ee8877093f645c1c3b233af7846411591fca2c02c95e9626ae558536acb",
  ],
  "darwin-x64": [
    "darwin-amd64-compatible",
    "36cd7990fe964a73fc17d0cfa7faf95e29e2d4cdfbd7c810bdb395f3e34c3f63",
  ],
  "win32-x64": [
    "windows-amd64-compatible",
    "db4f54de11ebc2e8dcfeb1fe5bee722a4cdcafe66c5f79fc652a55ad98911609",
  ],
};
function artifact(repo, v, file, hash) {
  const dest = "build/" + file;
  if (!fs.existsSync(dest))
    exec("gh", [
      "release",
      "download",
      v,
      "-R",
      repo,
      "-p",
      file,
      "-D",
      "build",
    ]);
  const bytes = fs.readFileSync(dest);
  if (createHash("sha256").update(bytes).digest("hex") !== hash)
    throw Error("Checksum mismatch: " + file);
  return bytes;
}
async function build() {
  fs.mkdirSync("build/NightRay.iconset", { recursive: true });
  exec("clang", [
    "-arch",
    "arm64",
    "-arch",
    "x86_64",
    "-fobjc-arc",
    "-framework",
    "Security",
    "-framework",
    "Foundation",
    "-framework",
    "SystemConfiguration",
    "mac.m",
    "-o",
    "build/proxy-helper",
  ]);
  const images = [];
  for (const size of [16, 32, 128, 256, 512])
    for (const scale of [1, 2]) {
      const out =
        "build/NightRay.iconset/icon_" +
        size +
        "x" +
        size +
        (scale === 2 ? "@2x" : "") +
        ".png";
      exec("sips", ["-Z", String(size * scale), "logo.png", "--out", out]);
      if ((scale === 1 && size <= 256) || (size === 32 && scale === 2))
        images.push(out);
    }
  exec("iconutil", ["-c", "icns", "build/NightRay.iconset"]);
  const ico = await (await import("png-to-ico")).default(images);
  fs.writeFileSync("build/NightRay.ico", ico);
  for (const [target, [cpu, hash]] of Object.entries(targets)) {
    if (process.argv[2] && target !== process.argv[2]) continue;
    const [platform, arch] = target.split("-"),
      win = platform === "win32";
    fs.mkdirSync("build/" + target, { recursive: true });
    const bin = process.argv.includes("--core")
      ? "build/mihomo"
      : "build/" + target + (win ? "/mihomo.exe" : "/mihomo");
    const archive = artifact(
      "MetaCubeX/mihomo",
      "v1.19.36",
      "mihomo-" + cpu + "-v1.19.36." + (win ? "zip" : "gz"),
      hash,
    );
    fs.writeFileSync(
      bin,
      win
        ? new (require("adm-zip"))(archive)
            .getEntries()
            .find((e) => e.entryName.endsWith(".exe"))
            .getData()
        : require("node:zlib").gunzipSync(archive),
      { mode: 0o755 },
    );
    const helpers = ["tunnel", "brook", "juicity"].map((name) => {
      const file = path.resolve(
        path.dirname(bin),
        "nr-" + name + (win ? ".exe" : ""),
      );
      exec(
        "go",
        [
          "build",
          "-mod=readonly",
          "-buildvcs=false",
          "-trimpath",
          "-ldflags=-s -w",
          ...(name === "tunnel" ? ["-tags", "with_gvisor"] : []),
          "-o",
          file,
          ".",
        ],
        {
          cwd: path.resolve("native", name),
          env: {
            ...process.env,
            GOOS: win ? "windows" : "darwin",
            GOARCH: arch === "x64" ? "amd64" : "arm64",
            CGO_ENABLED: "0",
          },
        },
      );
      return file;
    });
    const [variant, digest] = {
      "darwin-x64": [
        "macos-64",
        "feb840618e02b5df981a920f19b00222c5ff939dfde8e56ac2f7b2cf5a91e6da",
      ],
      "darwin-arm64": [
        "macos-arm64-v8a",
        "c3557df4142391c5d10e9f05ef35bd7ed5ea0bb6e6d847eeb03ec350db2f130d",
      ],
      "win32-x64": [
        "windows-64",
        "911102b2e68f91e38c44a54081657c25c586a1f4119a809b68e24c2e382a369d",
      ],
    }[target];
    const xr = path.resolve(path.dirname(bin), win ? "nr-xray.exe" : "nr-xray");
    const bundle = new (require("adm-zip"))(
      artifact(
        "XTLS/Xray-core",
        "v26.12.22",
        "Xray-" + variant + ".zip",
        digest,
      ),
    );
    fs.writeFileSync(xr, bundle.getEntry(win ? "xray.exe" : "xray").getData(), {
      mode: 0o755,
    });
    helpers.push(xr);
    if (process.argv.includes("--core")) continue;
    const zip = "electron-v" + version + "-" + target + ".zip";
    artifact(
      "electron/electron",
      "v" + version,
      zip,
      require("./node_modules/electron/checksums.json")[zip],
    );
    const [dir] = await packager({
      dir: ".",
      name: "NightRay",
      out: "dist/" + require("./package.json").version,
      overwrite: true,
      platform,
      arch,
      electronVersion: version,
      electronZipDir: path.resolve("build"),
      appBundleId: "io.github.nightray.desktop",
      asar: true,
      icon: win ? undefined : "build/NightRay.icns",
      extraResource: [
        bin,
        ...helpers,
        "native/AGPL-3.0.txt",
        "native/Xray-LICENSE.txt",
        "COMPATIBILITY.md",
        "RUNBOOK.md",
        ...(win ? ["native/Wintun-LICENSE.txt"] : ["build/proxy-helper"]),
        "LICENSE",
        "README.md",
      ],
      ignore: (file) =>
        !!file &&
        !/^\/(node_modules(\/|$)|(package\.json|updates\.js|path-test\.js|subscription\.js|health\.js|preferences\.js|scenario\.js|portable\.js|xhttp\.js|system\.js|tunnel\.js|transports\.js|rules\.js|engine\.js|main\.js|preload\.js|profiles\.js|index\.html|style\.css|ui\.js|logo\.png)$)/.test(
          file,
        ),
    });
    if (win) {
      const pe = await import("pe-library"),
        re = await import("resedit"),
        file = path.join(dir, "NightRay.exe");
      const exe = pe.NtExecutable.from(fs.readFileSync(file), {
          ignoreCert: true,
        }),
        res = pe.NtExecutableResource.from(exe);
      const icon = re.Resource.IconGroupEntry.fromEntries(res.entries)[0];
      re.Resource.IconGroupEntry.replaceIconsForResource(
        res.entries,
        icon.id,
        icon.lang,
        re.Data.IconFile.from(ico).icons.map((i) => i.data),
      );
      res.outputResource(exe);
      fs.writeFileSync(file, Buffer.from(exe.generate()));
    } else
      exec("codesign", [
        "--force",
        "--deep",
        "--sign",
        "-",
        dir + "/NightRay.app",
      ]);
    exec("ditto", [
      "-c",
      "-k",
      "--norsrc",
      "--keepParent",
      win ? dir : dir + "/NightRay.app",
      dir + ".zip",
    ]);
    console.log(target, "ready");
  }
}
build().catch((e) => {
  console.error(e);
  process.exitCode = 1;
});
