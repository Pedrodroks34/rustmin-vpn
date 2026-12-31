#!/usr/bin/env python3
"""Check finished packages and the source archive: the same files in every format, root as owner, safe modes, the scripts
and the service exactly as in this repository, and nothing private inside.
usage: verify.py <file...>     It needs readelf, zstd for the Arch package, dpkg-deb for .deb, and bsdtar and rpm for .rpm."""
import io
import pathlib
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile

NAME = "rustmin-vpn"
REPO = pathlib.Path(__file__).resolve().parent.parent
SIZES = (16, 22, 24, 32, 48, 64, 128, 256, 512)
SERVICE = f"lib/systemd/system/{NAME}.service"
COMMON = {
    "bin/rustmin", "bin/rustmin-gui", SERVICE, f"lib/sysusers.d/{NAME}.conf",
    f"share/applications/{NAME}.desktop", f"share/icons/hicolor/scalable/apps/{NAME}.svg",
    *(f"share/icons/hicolor/{s}x{s}/apps/{NAME}.png" for s in SIZES),
    *(f"share/doc/{NAME}/{f}.md" for f in ("README", "README.pt-BR", "CHANGELOG", "CONTRIBUTING", "CODE_OF_CONDUCT", "SECURITY", "SUPPORT")),
    *(f"share/doc/{NAME}/{f.relative_to(REPO)}" for f in [*REPO.glob("docs/*.md"), *REPO.glob("docs/images/*.png")]),
}
LICENSES = {f"share/licenses/{NAME}/{f}" for f in ("LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.txt")}
DEBIAN = {f"share/doc/{NAME}/{f}" for f in ("THIRD_PARTY_LICENSES.txt.gz", "NOTICE", "copyright", "changelog.Debian.gz")}
PRIVATE = {
    "a private key": rb"-----BEGIN [A-Z ]*PRIVATE KEY-----\s+[A-Za-z0-9+/]{40}",
    "a home directory": rb"/home/(?!user\b|alice\b|builder/\.)[a-z][a-z0-9_-]+/",
    "the directory of root": rb"/root/\.",
    "a build directory": rb"rustmin-build\.(?!X{8})[A-Za-z0-9]{8}",
    "a private address": rb"\b192\.168\.\d+\.\d+\b",
}
# The names of development phases do not belong in what a user sees. The source has them in no file either.
PHASE = rb"\b[Ff]ase[ _-]?\d\d\b|\b[Pp]hase[ _-]?\d\d\b|\bF\d\d_[A-Z]"
OLDEST_GLIBC = (2, 35)
# The number of the processor in the header of a program.
MACHINES = {"x86_64": b"\x3e\x00", "amd64": b"\x3e\x00", "aarch64": b"\xb7\x00", "arm64": b"\xb7\x00"}


def run(*command, **options):
    return subprocess.run(command, check=True, capture_output=True, **options).stdout


def source(path):
    return (REPO / "packaging" / path).read_bytes()


def members(path):
    if path.name.endswith(".deb"):
        data = run("dpkg-deb", "--fsys-tarfile", path)
    elif path.name.endswith(".rpm"):
        data = run("bsdtar", "-cf", "-", f"@{path}")
    else:
        data = run(*(("zstd", "-dc") if path.name.endswith(".zst") else ("gzip", "-dc")), path)
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for m in tar:
            yield m, tar.extractfile(m).read() if m.isfile() else b""


def entries(path, problems):
    files = {}
    for m, data in members(path):
        name = m.name.removeprefix("./").rstrip("/")
        if m.uid or m.gid:
            problems.append(f"{name}: the owner is {m.uid}:{m.gid}, not root")
        if m.mode & 0o7000:
            problems.append(f"{name}: setuid, setgid or sticky")
        if m.mode & 0o022 and not m.issym():
            problems.append(f"{name}: other users can write (mode {m.mode:o})")
        if any("security." in key for key in m.pax_headers):
            problems.append(f"{name}: has capabilities or another security attribute")
        if m.isdir():
            continue
        if not m.isfile():
            problems.append(f"{name}: a link or a special file")
        files[name] = (m.mode & 0o777, data)
    return files


def private(name, data, problems, phases=True):
    patterns = dict(PRIVATE, **({"a development phase": PHASE} if phases else {}))
    for what, pattern in patterns.items():
        found = re.search(pattern, data)
        if found:
            problems.append(f"{name}: contains {what}: {found.group()[:60]!r}")


def glibc(program):
    with tempfile.NamedTemporaryFile() as file:
        file.write(program)
        file.flush()
        text = run("readelf", "--version-info", file.name).decode()
    return max((tuple(map(int, v.split("."))) for v in re.findall(r"GLIBC_(\d+\.\d+)", text)), default=None)


def same(name, found, wanted, problems):
    if found.strip() != wanted.strip():
        problems.append(f"{name}: differs from the repository")


def scripts(path, files, problems):
    """The parts that run as root when a user installs or removes the package."""
    if path.name.endswith(".deb"):
        with tarfile.open(fileobj=io.BytesIO(run("dpkg-deb", "--ctrl-tarfile", path))) as tar:
            control = {m.name.removeprefix("./"): tar.extractfile(m).read() for m in tar if m.isfile()}
        if control.keys() != {"control", "md5sums", "postinst", "prerm", "postrm"}:
            problems.append(f"control files: {sorted(control)}")
        for script in ("postinst", "prerm", "postrm"):
            wanted = source(f"debian/{NAME}.{script}").replace(b"#DEBHELPER#", b"")
            same(script, control.get(script, b""), wanted, problems)
    elif path.name.endswith(".zst"):
        same(".INSTALL", files.get(".INSTALL", (0, b""))[1], source(f"arch/{NAME}.install"), problems)
    elif path.name.endswith(".rpm"):
        text = run("rpm", "-qp", "--nosignature", "--scripts", path).decode()
        for wanted in ("systemd-update-helper install-system-units", "systemd-update-helper remove-system-units",
                       "systemd-update-helper mark-restart-system-units"):
            if text.count(f"{wanted} {NAME}.service") != 1:
                problems.append(f"scripts: expected once: {wanted}")
        allowed = "|".join((
            r"(postinstall|preuninstall|postuninstall) scriptlet \(using /bin/sh\):", "fi", "#[ \\w,]*",
            r'if \[ \$1 -(eq|ge) [01] \] && \[ -x "/usr/lib/systemd/systemd-update-helper" \]; then',
            rf"/usr/lib/systemd/systemd-update-helper [a-z-]+ {NAME}\.service \|\| :",
            r"if \[ -e /usr/local/share/rustmin-vpn/manifest \]; then",
            r'echo "WARNING: an installation in /usr/local [\w .:/-]*"'))
        problems += [f"scripts: unexpected line: {line}" for line in text.splitlines()
                     if line.strip() and not re.fullmatch(allowed, line.strip())]
        for query in ("--triggers", "--filetriggers"):
            if run("rpm", "-qp", "--nosignature", query, path).strip():
                problems.append(f"scripts: has {query[2:]}")
        if run("rpm", "-qp", "--nosignature", "--qf", "[%{FILECAPS}]", path).strip():
            problems.append("a file has capabilities")
        host = run("rpm", "-qp", "--nosignature", "--qf", "%{BUILDHOST}", path).decode()
        if host != "localhost":
            problems.append("the name of the build computer is in the package")
    else:
        top = path.name.removesuffix(".tar.gz")
        for script in ("install.sh", "uninstall.sh"):
            same(script, files.get(f"{top}/{script}", (0, b""))[1], source(f"archive/{script}"), problems)


def check_source(path):
    problems = []
    files = entries(path, problems)
    top = path.name.removesuffix(".tar.gz") + "/"
    for name, (_, data) in files.items():
        inner = name.removeprefix(top)
        original = REPO / inner
        if not name.startswith(top) or not original.is_file() or original.read_bytes() != data:
            problems.append(f"{name}: differs from the repository")
        # These two describe the patterns or test with invented values.
        if inner not in ("packaging/verify.py",) and not inner.startswith(("src/", "gui/src/")):
            private(name, data, problems)
        if re.search(r"(^|/)(\.env|identity|identidade\.txt|.*\.(pem|key|pcap|pcapng|log|exe|dll|sys|zip))$", inner):
            problems.append(f"{name}: this kind of file does not belong in the source")
    return problems, f"{len(files)} files"


def check_package(path):
    problems = []
    files = entries(path, problems)
    archive = path.name.endswith(".tar.gz")
    processor = re.search(r"[-_.](x86_64|amd64|aarch64|arm64)\.", path.name)
    if not processor:
        return ["the name does not say the processor"], "not checked"
    processor = processor[1]
    extra = set()
    if archive:
        top = path.name.removesuffix(".tar.gz")
        prefix, expected = f"{top}/files/", COMMON | LICENSES
        extra = {f"{top}/{f}" for f in ("install.sh", "uninstall.sh", "SHA256SUMS", "LICENSE", "INSTALLATION.md")}
    else:
        prefix = "usr/"
        expected = COMMON | (DEBIAN if path.suffix == ".deb" else LICENSES)
        if path.name.endswith(".zst"):
            extra = {".BUILDINFO", ".MTREE", ".PKGINFO", ".INSTALL"}
    wanted = {prefix + f for f in expected} | extra
    problems += [f"{f}: missing" for f in sorted(wanted - files.keys())]
    problems += [f"{f}: unexpected" for f in sorted(files.keys() - wanted)]

    for name, (mode, data) in files.items():
        program = name.startswith(prefix + "bin/") or name.endswith("install.sh")
        if mode != (0o755 if program else 0o644):
            problems.append(f"{name}: mode {mode:o}")
        if "THIRD_PARTY_LICENSES" not in name and name != ".BUILDINFO":
            private(name, data, problems)
        if name.endswith(".md") and re.search(rb"@[A-Z]+[0-9]*@", data):
            problems.append(f"{name}: has a gap that nobody filled in")
    glibcs = []
    for program in ("rustmin", "rustmin-gui"):
        data = files.get(f"{prefix}bin/{program}", (0, b""))[1]
        if data[:4] != b"\x7fELF" or data[18:20] != MACHINES[processor]:
            problems.append(f"{program}: not an {processor} program")
            continue
        needs = glibc(data)
        glibcs.append(f"{program} glibc {'.'.join(map(str, needs))}")
        if (archive or path.suffix == ".deb") and needs > OLDEST_GLIBC:
            problems.append(f"{program}: needs glibc {needs}, newer than {OLDEST_GLIBC}. Build it on an older distribution")

    unit = source(f"systemd/{NAME}.service")
    if archive:
        unit = unit.replace(b"/usr/bin/", b"/usr/local/bin/").replace(b"/usr/share/", b"/usr/local/share/")
    same(SERVICE, files.get(prefix + SERVICE, (0, b""))[1], unit, problems)
    same("sysusers", files.get(f"{prefix}lib/sysusers.d/{NAME}.conf", (0, b""))[1], source(f"systemd/{NAME}.sysusers"), problems)
    same("menu entry", files.get(f"{prefix}share/applications/{NAME}.desktop", (0, b""))[1], source(f"desktop/{NAME}.desktop"), problems)
    scripts(path, files, problems)
    return problems, f"{len(files)} files, {', '.join(glibcs)}"


def check(path):
    is_source = re.fullmatch(rf"{NAME}-[0-9.]+\.tar\.gz", path.name)
    problems, summary = (check_source if is_source else check_package)(path)
    print(f"{'FAIL' if problems else 'ok  '} {path.name}: {summary}")
    for p in problems:
        print("     " + p)
    return not problems


if __name__ == "__main__":
    if not shutil.which("readelf"):
        sys.exit("readelf is missing")
    results = [check(pathlib.Path(p)) for p in sys.argv[1:]]
    sys.exit(0 if results and all(results) else 1)
