"""Package and verify existing NightRay builds. Never run an installer."""
import hashlib
import getpass
import zlib
import json
from pathlib import Path
import plistlib
import subprocess as sp
import tempfile
import uuid
import xml.etree.ElementTree as ET

version = json.loads(Path("package.json").read_text())["version"]
dist = Path("dist") / version


def run(*args, cwd=None):
    return sp.check_output(args, cwd=cwd, text=True)


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def manifest(root):
    assert root.is_dir()
    return {p.relative_to(root).as_posix(): ("link:" + str(p.readlink()) if p.is_symlink() else digest(p))
            for p in root.rglob("*") if p.is_symlink() or p.is_file()}


def mac(arch, tmp):
    target = "NightRay-darwin-" + arch
    app = dist / target / "NightRay.app"
    run("codesign", "--verify", "--deep", "--strict", app)
    out = dist / (target + ".pkg")
    assert not out.exists()
    stage = tmp / "root"
    stage.mkdir()
    run("ditto", "--norsrc", app, stage / app.name)
    plist = tmp / "components.plist"
    run("pkgbuild", "--analyze", "--root", stage, plist)
    components = plistlib.loads(plist.read_bytes())
    for item in components:
        item["BundleIsRelocatable"] = False
        item["BundleOverwriteAction"] = "upgrade"
    plist.write_bytes(plistlib.dumps(components))
    original = tmp / "unsigned.pkg"
    built = tmp / out.name
    run("pkgbuild", "--root", stage, "--component-plist", plist,
        "--ownership", "recommended", "--identifier", "io.github.nightray.desktop." + arch,
        "--version", version, "--install-location", "/Applications", original)
    # pkgbuild records the build account in the outer XAR, even with recommended ownership.
    raw = tmp / "parts"
    raw.mkdir()
    run("xar", "-xf", original, cwd=raw)
    assert sorted(p.name for p in raw.iterdir()) == ["Bom", "PackageInfo", "Payload"]
    run("xar", "--distribution", "--compression=none", "--toc-cksum=sha256",
        "--file-cksum=sha256", "-cf", built, "PackageInfo", "Bom", "Payload", cwd=raw)
    with built.open("rb") as f:
        header = f.read(28)
        assert header[:4] == b"xar!"
        f.seek(int.from_bytes(header[4:6], "big"))
        toc = zlib.decompress(f.read(int.from_bytes(header[8:16], "big")))
        assert all(k not in toc for k in (b"<user>", b"<uid>", b"<group>", b"<gid>", b"<ea ", b"/Users/"))
        assert b"/Users/" not in (raw / "PackageInfo").read_bytes()
        assert ("<user>" + getpass.getuser() + "</user>").encode() not in toc
    expanded = tmp / "expanded"
    run("pkgutil", "--expand-full", built, expanded)
    meta = ET.parse(expanded / "PackageInfo").getroot()
    assert meta.get("install-location") == "/Applications" and meta.get("version") == version
    assert not (expanded / "Scripts").exists()
    assert manifest(stage) == manifest(expanded / "Payload")
    assert manifest(app) == manifest(stage / app.name)
    run("codesign", "--verify", "--deep", "--strict", expanded / "Payload" / app.name)
    built.rename(out)
    print(out.name, "payload verified", flush=True)


def guid(key):
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/lilkirkuz/NightRay/" + key)).upper()


def windows(tmp):
    source = dist / "NightRay-win32-x64"
    out = dist / "NightRay-win32-x64.msi"
    assert not out.exists()
    root = ET.Element("Wix", xmlns="http://schemas.microsoft.com/wix/2006/wi")
    product = ET.SubElement(root, "Product", Id=guid("product/" + version), Name="NightRay",
                            Language="1033", Version=version, Manufacturer="NightRay", UpgradeCode=guid("upgrade"))
    ET.SubElement(product, "Package", InstallerVersion="500", Compressed="yes", InstallScope="perUser")
    ET.SubElement(product, "Media", Id="1", Cabinet="nightray.cab", EmbedCab="yes")
    feature = ET.SubElement(product, "Feature", Id="Main", Title="NightRay", Level="1")
    drive = ET.SubElement(product, "Directory", Id="TARGETDIR", Name="SourceDir")
    local = ET.SubElement(drive, "Directory", Id="LocalAppDataFolder")
    programs = ET.SubElement(local, "Directory", Id="Programs", Name="Programs")
    app = ET.SubElement(programs, "Directory", Id="INSTALLDIR", Name="NightRay")
    ET.SubElement(drive, "Directory", Id="ProgramMenuFolder")
    dirs = {Path("."): app}
    for i, p in enumerate(sorted(source.rglob("*"))):
        assert not p.is_symlink()
        rel = p.relative_to(source)
        parent = dirs[rel.parent]
        if p.is_dir():
            dirs[rel] = ET.SubElement(parent, "Directory", Id=f"D{i}", Name=p.name)
            continue
        component = ET.SubElement(parent, "Component", Id=f"C{i}", Guid=guid(str(rel)), Win64="yes")
        ET.SubElement(component, "File", Id=f"F{i}", Source=str(p), Name=p.name, KeyPath="yes")
        if rel == Path("NightRay.exe"):
            ET.SubElement(component, "Shortcut", Id="NightRayMenu", Directory="ProgramMenuFolder",
                          Name="NightRay", Target="[INSTALLDIR]NightRay.exe", WorkingDirectory="INSTALLDIR")
        ET.SubElement(feature, "ComponentRef", Id=f"C{i}")
    # WiX resolves payloads relative to the input document.
    xml = tmp / "installer.wxs"
    (tmp / "dist").symlink_to(Path("dist").resolve(), target_is_directory=True)
    ET.ElementTree(root).write(xml, encoding="utf-8", xml_declaration=True)
    built = tmp / out.name
    run("wixl", "-a", "x64", "-o", out.name, xml.name, cwd=tmp)
    summary = run("msiinfo", "suminfo", built)
    assert "x64" in summary
    tables = run("msiinfo", "tables", built).splitlines()
    for t in ("CustomAction", "ServiceInstall", "ServiceControl"):
        assert t not in tables or len(run("msiinfo", "export", built, t).splitlines()) <= 3
    assert "NightRay.exe" in run("msiinfo", "export", built, "Shortcut")
    props = run("msiinfo", "export", built, "Property")
    assert "ProductVersion\t" + version in props and "ALLUSERS\t1" not in props
    expanded = tmp / "expanded"
    expanded.mkdir()
    run("msiextract", "-C", expanded, built)
    apps = list(expanded.rglob("NightRay.exe"))
    assert len(apps) == 1
    assert manifest(source) == manifest(apps[0].parent)
    assert len(manifest(expanded)) == len(manifest(source))
    built.rename(out)
    print(out.name, "payload verified", flush=True)


if __name__ == "__main__":
    for arch in ["windows", "arm64", "x64"]:
        with tempfile.TemporaryDirectory(dir="build") as directory:
            tmp = Path(directory).resolve()
            if arch == "windows":
                windows(tmp)
            else:
                mac(arch, tmp)
