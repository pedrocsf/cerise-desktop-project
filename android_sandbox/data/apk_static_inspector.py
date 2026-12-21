import glob
import hashlib
import os
import re
import shutil
import struct
import subprocess
import zipfile
from typing import Dict, List, Optional, Tuple

from android_sandbox.domain.entities import (
    ApkComponentSummary,
    ApkStaticProfile,
    DANGEROUS_PERMISSIONS,
    PACKAGE_NAME_PATTERN,
)
from android_sandbox.domain.errors import ApkInspectionError

APK_ZIP_MAGIC = b"PK\x03\x04"
AAPT2_TIMEOUT_SECONDS = 25
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
AXML_MAGIC = 0x00080003
AXML_STRING_POOL_TYPE = 0x0001

_PACKAGE_RE = re.compile(r"package:\s+name='([^']+)'(?:\s+versionCode='([^']*)')?(?:\s+versionName='([^']*)')?")
_SDK_RE = re.compile(r"(?:minS|s)dkVersion:'(\d+)'")
_TARGET_SDK_RE = re.compile(r"targetSdkVersion:'(\d+)'")
_USES_PERM_RE = re.compile(r"uses-permission:\s+name='([^']+)'")
_LAUNCHABLE_RE = re.compile(r"launchable-activity:\s+name='([^']+)'")
_CERT_SHA256_RE = re.compile(r"SHA-256 digest:\s*([0-9a-fA-F]{64})")
_CERT_DN_RE = re.compile(r"Signer #1 certificate DN:\s*(.+)")
_ATTR_NAME_RE = re.compile(r'A:\s+(?:http://schemas\.android\.com/apk/res/android:|android:)name\([^)]+\)="([^"]+)"')
_ATTR_BOOL_RE = re.compile(
    r"A:\s+(?:http://schemas\.android\.com/apk/res/android:|android:)(usesCleartextTraffic|debuggable)\([^)]+\)=(true|false|\(type 0x12\)0x[0-9a-fA-F]+)"
)
_XML_ELEM_RE = re.compile(r"^(\s*)E:\s+([a-zA-Z0-9_-]+)\s")
_ARM_ABIS = frozenset({"armeabi", "armeabi-v7a", "arm64-v8a"})
_X86_ABIS = frozenset({"x86", "x86_64"})


def _find_sdk_tool(tool_name: str) -> Optional[str]:
    direct = shutil.which(tool_name)
    if direct:
        return direct
    sdk_roots = [
        os.environ.get("ANDROID_SDK_ROOT", ""),
        os.environ.get("ANDROID_HOME", ""),
        os.path.expanduser("~/Android/Sdk"),
    ]
    for root in sdk_roots:
        if not root:
            continue
        candidates = sorted(glob.glob(os.path.join(root, "build-tools", "*", tool_name)), reverse=True)
        for path in candidates:
            if os.path.isfile(path) and os.access(path, os.X_OK):
                return path
    return None


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _extract_native_abis(zf: zipfile.ZipFile) -> Tuple[str, ...]:
    abis = set()
    for name in zf.namelist():
        if name.startswith("lib/") and name.endswith(".so"):
            parts = name.split("/")
            if len(parts) >= 3 and parts[1]:
                abis.add(parts[1])
    return tuple(sorted(abis))


def _extract_cert_fallback(zf: zipfile.ZipFile) -> Tuple[str, str]:
    for name in sorted(zf.namelist()):
        upper = name.upper()
        if upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC")):
            raw = zf.read(name)
            return hashlib.sha256(raw).hexdigest(), f"META-INF/{os.path.basename(name)}"
    return "", ""


def _inspect_signature(apk_path: str, zf: zipfile.ZipFile) -> Tuple[str, str]:
    apksigner = _find_sdk_tool("apksigner")
    if apksigner:
        try:
            proc = subprocess.run(
                [apksigner, "verify", "--print-certs", apk_path],
                capture_output=True,
                text=True,
                timeout=AAPT2_TIMEOUT_SECONDS,
            )
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            sha_match = _CERT_SHA256_RE.search(combined)
            dn_match = _CERT_DN_RE.search(combined)
            if sha_match:
                return sha_match.group(1).lower(), dn_match.group(1).strip() if dn_match else ""
        except (OSError, subprocess.SubprocessError):
            pass
    return _extract_cert_fallback(zf)


def _extract_axml_strings(data: bytes) -> List[str]:
    if len(data) < 36:
        return []
    magic = struct.unpack_from("<I", data, 0)[0]
    if magic != AXML_MAGIC:
        return []
    chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, 8)
    if chunk_type != AXML_STRING_POOL_TYPE or chunk_size > len(data) - 8:
        return []
    string_count, _, flags, strings_start = struct.unpack_from("<IIII", data, 16)
    is_utf8 = bool(flags & (1 << 8))
    offsets_base = 8 + header_size
    pool_base = 8 + strings_start
    strings: List[str] = []
    for idx in range(min(string_count, 4096)):
        off_pos = offsets_base + idx * 4
        if off_pos + 4 > len(data):
            break
        rel = struct.unpack_from("<I", data, off_pos)[0]
        pos = pool_base + rel
        if pos + 2 > len(data):
            break
        if is_utf8:
            pos += 2 if (data[pos] & 0x80) else 1
            if pos >= len(data):
                break
            byte_len = data[pos]
            pos += 1
            if byte_len & 0x80:
                if pos >= len(data):
                    break
                byte_len = ((byte_len & 0x7F) << 8) | data[pos]
                pos += 1
            raw = data[pos:pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            char_len = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if char_len & 0x8000:
                if pos + 2 > len(data):
                    break
                char_len = ((char_len & 0x7FFF) << 16) | struct.unpack_from("<H", data, pos)[0]
                pos += 2
            raw = data[pos:pos + char_len * 2]
            strings.append(raw.decode("utf-16le", errors="replace"))
    return strings


def _parse_xmltree_components(xmltree_text: str) -> Tuple[ApkComponentSummary, bool, bool]:
    activities: List[str] = []
    services: List[str] = []
    receivers: List[str] = []
    providers: List[str] = []
    accessibility_services: List[str] = []
    device_admins: List[str] = []
    boot_receivers: List[str] = []
    cleartext = False
    debuggable = False
    current_tag = ""
    current_indent = -1
    current_name = ""

    for line in xmltree_text.splitlines():
        elem_match = _XML_ELEM_RE.match(line)
        if elem_match:
            indent = len(elem_match.group(1))
            tag = elem_match.group(2)
            if tag in ("activity", "activity-alias", "service", "receiver", "provider"):
                current_tag = tag
                current_indent = indent
                current_name = ""
            elif indent <= current_indent:
                current_tag = ""
                current_indent = -1
                current_name = ""
            continue
        bool_match = _ATTR_BOOL_RE.search(line)
        if bool_match:
            flag_name, raw_val = bool_match.groups()
            if raw_val in ("true", "false"):
                is_true = raw_val == "true"
            else:
                hex_part = raw_val.split("0x", 1)[1]
                is_true = int(hex_part, 16) != 0
            if flag_name == "usesCleartextTraffic":
                cleartext = is_true
            elif flag_name == "debuggable":
                debuggable = is_true
            continue
        name_match = _ATTR_NAME_RE.search(line)
        if not name_match:
            continue
        val = name_match.group(1)
        if current_tag and not current_name and not val.startswith("android."):
            current_name = val
            if current_tag in ("activity", "activity-alias") and val not in activities:
                activities.append(val)
            elif current_tag == "service" and val not in services:
                services.append(val)
            elif current_tag == "receiver" and val not in receivers:
                receivers.append(val)
            elif current_tag == "provider" and val not in providers:
                providers.append(val)
        if val == "android.accessibilityservice.AccessibilityService" and current_name:
            if current_name not in accessibility_services:
                accessibility_services.append(current_name)
        elif val == "android.app.action.DEVICE_ADMIN_ENABLED" and current_name:
            if current_name not in device_admins:
                device_admins.append(current_name)
        elif val in ("android.intent.action.BOOT_COMPLETED", "android.intent.action.LOCKED_BOOT_COMPLETED") and current_name:
            if current_name not in boot_receivers:
                boot_receivers.append(current_name)

    summary = ApkComponentSummary(
        activities=tuple(activities),
        services=tuple(services),
        receivers=tuple(receivers),
        providers=tuple(providers),
        accessibility_services=tuple(accessibility_services),
        device_admin_receivers=tuple(device_admins),
        boot_receivers=tuple(boot_receivers),
    )
    return summary, cleartext, debuggable


def _build_abi_warnings(native_abis: Tuple[str, ...], avd_abi: str) -> Tuple[str, ...]:
    if not native_abis or not avd_abi:
        return ()
    if avd_abi in native_abis:
        return ()
    abi_set = set(native_abis)
    if avd_abi in _X86_ABIS and abi_set.issubset(_ARM_ABIS):
        return (
            f"APK contains ARM-only native libraries ({', '.join(native_abis)}) on {avd_abi} AVD; "
            "native code will rely on binary translation (libndk_translation) or fail if unavailable.",
        )
    return (f"APK native ABIs ({', '.join(native_abis)}) do not directly include AVD ABI {avd_abi}.",)


def _parse_manifest_fallback(zf: zipfile.ZipFile, filename: str) -> Dict[str, object]:
    raw = zf.read("AndroidManifest.xml")[:MAX_MANIFEST_BYTES]
    strings = _extract_axml_strings(raw)
    if not strings:
        decoded = raw.decode("utf-8", errors="ignore")
        strings = re.findall(r"[A-Za-z0-9_.-]{4,}", decoded)
    permissions = sorted({s for s in strings if s.startswith("android.permission.")})
    pkg = ""
    for candidate in strings:
        if PACKAGE_NAME_PATTERN.match(candidate) and not candidate.startswith("android."):
            pkg = candidate
            break
    if not pkg:
        stem = re.sub(r"[^A-Za-z0-9_]", "_", os.path.splitext(filename)[0]).strip("_") or "sample"
        pkg = f"unknown.{stem}"
    return {
        "package_name": pkg,
        "version_name": "",
        "version_code": "",
        "min_sdk": None,
        "target_sdk": None,
        "permissions": tuple(permissions),
        "components": ApkComponentSummary(),
        "uses_cleartext_traffic": False,
        "debuggable": False,
    }


def _parse_with_aapt2(aapt2_path: str, apk_path: str) -> Optional[Dict[str, object]]:
    try:
        badging = subprocess.run(
            [aapt2_path, "dump", "badging", apk_path],
            capture_output=True,
            text=True,
            timeout=AAPT2_TIMEOUT_SECONDS,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if badging.returncode != 0:
        return None
    out = badging.stdout or ""
    pkg_match = _PACKAGE_RE.search(out)
    if not pkg_match:
        return None
    pkg_name, version_code, version_name = pkg_match.groups()
    min_match = _SDK_RE.search(out)
    target_match = _TARGET_SDK_RE.search(out)
    launch_match = _LAUNCHABLE_RE.search(out)
    permissions = tuple(sorted(set(_USES_PERM_RE.findall(out))))

    components = ApkComponentSummary(main_activity=launch_match.group(1) if launch_match else "")
    cleartext = False
    debuggable = False
    try:
        tree = subprocess.run(
            [aapt2_path, "dump", "xmltree", apk_path, "--file", "AndroidManifest.xml"],
            capture_output=True,
            text=True,
            timeout=AAPT2_TIMEOUT_SECONDS,
        )
        if tree.returncode == 0 and tree.stdout:
            parsed_comp, cleartext, debuggable = _parse_xmltree_components(tree.stdout)
            components = ApkComponentSummary(
                activities=parsed_comp.activities,
                services=parsed_comp.services,
                receivers=parsed_comp.receivers,
                providers=parsed_comp.providers,
                accessibility_services=parsed_comp.accessibility_services,
                device_admin_receivers=parsed_comp.device_admin_receivers,
                boot_receivers=parsed_comp.boot_receivers,
                main_activity=launch_match.group(1) if launch_match else (parsed_comp.activities[0] if parsed_comp.activities else ""),
            )
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "package_name": pkg_name,
        "version_name": version_name or "",
        "version_code": version_code or "",
        "min_sdk": int(min_match.group(1)) if min_match else None,
        "target_sdk": int(target_match.group(1)) if target_match else None,
        "permissions": permissions,
        "components": components,
        "uses_cleartext_traffic": cleartext,
        "debuggable": debuggable,
    }


class ApkStaticInspector:
    def inspect(self, apk_path: str, avd_abi: str = "x86_64") -> ApkStaticProfile:
        with open(apk_path, "rb") as fh:
            header = fh.read(4)
        if header != APK_ZIP_MAGIC:
            raise ApkInspectionError("Uploaded file is not a valid APK/ZIP archive")
        try:
            zf = zipfile.ZipFile(apk_path, "r")
        except zipfile.BadZipFile as exc:
            raise ApkInspectionError(f"Corrupted APK archive: {exc}") from exc

        with zf:
            if "AndroidManifest.xml" not in zf.namelist():
                raise ApkInspectionError("Archive does not contain AndroidManifest.xml")
            native_abis = _extract_native_abis(zf)
            cert_sha, cert_subject = _inspect_signature(apk_path, zf)
            aapt2 = _find_sdk_tool("aapt2")
            meta = _parse_with_aapt2(aapt2, apk_path) if aapt2 else None
            if meta is None:
                meta = _parse_manifest_fallback(zf, os.path.basename(apk_path))

        permissions = tuple(meta["permissions"])
        dangerous = tuple(sorted(p for p in permissions if p in DANGEROUS_PERMISSIONS))
        return ApkStaticProfile(
            filename=os.path.basename(apk_path),
            sha256=_sha256_file(apk_path),
            size_bytes=os.path.getsize(apk_path),
            package_name=str(meta["package_name"]),
            version_name=str(meta["version_name"]),
            version_code=str(meta["version_code"]),
            min_sdk=meta["min_sdk"],
            target_sdk=meta["target_sdk"],
            permissions=permissions,
            dangerous_permissions=dangerous,
            native_abis=native_abis,
            components=meta["components"],
            signing_cert_sha256=cert_sha,
            signing_cert_subject=cert_subject,
            uses_cleartext_traffic=bool(meta["uses_cleartext_traffic"]),
            debuggable=bool(meta["debuggable"]),
            abi_warnings=_build_abi_warnings(native_abis, avd_abi),
            stored_path=os.path.abspath(apk_path),
        )
