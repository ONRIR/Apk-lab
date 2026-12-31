#!/usr/bin/env python3
"""apk_check.py - decide whether a finished APK will install, before anyone sends it.

Pure standard library: no Android SDK, no aapt, no apksigner required.
Checks, on the file itself:
  * resources.arsc: present? stored uncompressed? data offset 4-byte aligned?
  * AndroidManifest (binary XML parsed here): package, versionCode/Name, minSdk, targetSdk
  * ABIs actually packaged under lib/
  * signature: APK Signing Block schemes (v2/v3) + first certificate SHA-256;
    if apksigner is on PATH it is run and its verdict is reported as well.
Two verdicts: install on Android 11+ (API 30+) and install on the target device.

Exit codes: 0 both verdicts PASS, 1 any FAIL, 2 the APK could not be read.
"""
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import zipfile

ANDROID_NS = "http://schemas.android.com/apk/res/android"


# ---------- binary XML ----------
def _u16(b, o):
    return struct.unpack_from("<H", b, o)[0]


def _u32(b, o):
    return struct.unpack_from("<I", b, o)[0]


def _varint8(d, o):
    n = d[o]
    o += 1
    if n & 0x80:
        n = ((n & 0x7F) << 8) | d[o]
        o += 1
    return n, o


class StringPool:
    def __init__(self, data, base):
        self.data = data
        hs = _u16(data, base + 2)
        count = _u32(data, base + 8)
        flags = _u32(data, base + 16)
        sstart = _u32(data, base + 20)
        self.utf8 = bool(flags & 0x100)
        self.offsets = [_u32(data, base + hs + i * 4) for i in range(count)]
        self.strings_off = base + sstart

    def get(self, i):
        if i is None or i < 0 or i >= len(self.offsets):
            return None
        d = self.data
        o = self.strings_off + self.offsets[i]
        try:
            if self.utf8:
                _, o = _varint8(d, o)          # utf-16 length
                n, o = _varint8(d, o)          # utf-8 byte length
                return d[o:o + n].decode("utf-8", "replace")
            n = _u16(d, o)
            o += 2
            if n & 0x8000:
                n = ((n & 0x7FFF) << 16) | _u16(d, o)
                o += 2
            return d[o:o + n * 2].decode("utf-16-le", "replace")
        except Exception:
            return None


def parse_manifest(data):
    """Return {'package':..,'versionCode':..,'versionName':..,'minSdk':..,'targetSdk':..}."""
    if _u16(data, 0) != 0x0003:
        raise ValueError("AndroidManifest.xml is not binary XML (type 0x%04x)" % _u16(data, 0))
    off = _u16(data, 2)
    total = min(_u32(data, 4), len(data))
    pool = None
    out = {}
    while off + 8 <= total:
        ctype = _u16(data, off)
        chs = _u16(data, off + 2)
        csz = _u32(data, off + 4)
        if csz < 8 or off + csz > total:
            break
        if ctype == 0x0001:
            pool = StringPool(data, off)
        elif ctype == 0x0102 and pool is not None:
            name = pool.get(_u32(data, off + chs + 4))
            a_start = _u16(data, off + chs + 8)
            a_size = _u16(data, off + chs + 10)
            a_count = _u16(data, off + chs + 12)
            attrs = {}
            for i in range(a_count):
                ao = off + chs + a_start + i * a_size
                if ao + 20 > len(data):
                    break
                aname = pool.get(_u32(data, ao + 4))
                raw = _u32(data, ao + 8)
                dtype = data[ao + 15]
                dval = _u32(data, ao + 16)
                if dtype == 0x03:
                    val = pool.get(dval)
                elif dtype == 0x10:
                    val = dval
                elif dtype == 0x11:
                    val = struct.unpack("<i", struct.pack("<I", dval))[0]
                elif dtype == 0x12:
                    val = bool(dval)
                else:
                    val = pool.get(raw) if raw != 0xFFFFFFFF else dval
                attrs[aname] = val
            if name == "manifest":
                out["package"] = attrs.get("package")
                out["versionCode"] = attrs.get("versionCode")
                out["versionName"] = attrs.get("versionName")
            elif name == "uses-sdk":
                out["minSdk"] = attrs.get("minSdkVersion")
                out["targetSdk"] = attrs.get("targetSdkVersion")
        off += csz
    return out


# ---------- zip layout ----------
def data_offset(path, info):
    """Byte offset of an entry's payload, from its local file header."""
    with open(path, "rb") as f:
        f.seek(info.header_offset)
        h = f.read(30)
    if len(h) < 30 or h[:4] != b"PK\x03\x04":
        return None
    name_len = struct.unpack_from("<H", h, 26)[0]
    extra_len = struct.unpack_from("<H", h, 28)[0]
    return info.header_offset + 30 + name_len + extra_len


# ---------- signature ----------
def _lp(buf, o):
    n = struct.unpack_from("<I", buf, o)[0]
    return buf[o + 4:o + 4 + n], o + 4 + n


def _cn_from_der(der):
    oid = b"\x06\x03\x55\x04\x03"
    i = der.find(oid)
    if i < 0:
        return None
    o = i + len(oid)
    if o >= len(der):
        return None
    tag = der[o]
    o += 1
    if o >= len(der):
        return None
    n = der[o]
    o += 1
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(der[o:o + k], "big")
        o += k
    body = der[o:o + n]
    try:
        return body.decode("utf-8" if tag == 0x0C else "latin-1")
    except Exception:
        return None


def signing_block(path):
    """Return {'schemes': [ids], 'cert_sha256': hex, 'cert_cn': str} or {}."""
    with open(path, "rb") as f:
        f.seek(0, os.SEEK_END)
        size = f.tell()
        f.seek(max(0, size - 65557))
        tail = f.read()
    i = tail.rfind(b"PK\x05\x06")
    if i < 0:
        return {}
    eocd = tail[i:]
    if len(eocd) < 20:
        return {}
    cd_off = struct.unpack_from("<I", eocd, 16)[0]
    if cd_off < 32:
        return {}
    with open(path, "rb") as f:
        f.seek(cd_off - 24)
        hdr = f.read(24)
        if len(hdr) < 24 or hdr[8:24] != b"APK Sig Block 42":
            return {}
        blk_size = struct.unpack_from("<Q", hdr, 0)[0]
        start = cd_off - blk_size - 8
        if start < 0:
            return {}
        f.seek(start)
        block = f.read(blk_size + 8)
    pairs_data = block[8:len(block) - 24]
    pairs = {}
    o = 0
    while o + 12 <= len(pairs_data):
        ln = struct.unpack_from("<Q", pairs_data, o)[0]
        pid = struct.unpack_from("<I", pairs_data, o + 8)[0]
        if ln < 4 or o + 8 + ln > len(pairs_data):
            break
        pairs[pid] = pairs_data[o + 12:o + 8 + ln]
        o += 8 + ln
    res = {"schemes": []}
    if 0x7109871A in pairs:
        res["schemes"].append("v2")
    if 0xF05368C0 in pairs:
        res["schemes"].append("v3")
    if 0x1B93AD61 in pairs:
        res["schemes"].append("v3.1")
    blob = pairs.get(0xF05368C0) or pairs.get(0x7109871A)
    if blob:
        try:
            seq, _ = _lp(blob, 0)
            signer, _ = _lp(seq, 0)
            signed_data, _ = _lp(signer, 0)
            _, o2 = _lp(signed_data, 0)          # digests
            certs, _ = _lp(signed_data, o2)      # certificates
            cert, _ = _lp(certs, 0)
            res["cert_sha256"] = hashlib.sha256(cert).hexdigest()
            cn = _cn_from_der(cert)
            if cn:
                res["cert_cn"] = cn
        except Exception:
            pass
    return res


def apksigner_verify(path):
    exe = shutil.which("apksigner")
    if not exe:
        return None
    try:
        p = subprocess.run([exe, "verify", "--verbose", "--print-certs", path],
                           capture_output=True, text=True, timeout=180)
    except Exception as e:
        return ("error", str(e))
    lines = [l for l in (p.stdout + p.stderr).splitlines()
             if l.startswith(("Verified using", "ERROR", "DOES NOT VERIFY",
                              "Signer #1 certificate SHA-256", "V3.0 Signer: certificate SHA-256",
                              "V2.0 Signer: certificate SHA-256"))]
    return ("ok" if p.returncode == 0 else "fail", "\n".join(lines))


# ---------- main ----------
def main():
    if len(sys.argv) < 2:
        print("usage: apk_check.py <file.apk> [--device-sdk 34] [--device-abi arm64-v8a]")
        return 2
    path = sys.argv[1]
    dev_sdk = 34
    dev_abi = "arm64-v8a"
    for i, a in enumerate(sys.argv):
        if a == "--device-sdk" and i + 1 < len(sys.argv):
            dev_sdk = int(sys.argv[i + 1])
        if a == "--device-abi" and i + 1 < len(sys.argv):
            dev_abi = sys.argv[i + 1]

    if not os.path.isfile(path):
        print("ERROR: no such file: %s" % path)
        return 2
    print("APK: %s" % path)
    print("size: %d bytes" % os.path.getsize(path))
    print("sha256: %s" % hashlib.sha256(open(path, "rb").read()).hexdigest())
    try:
        zf = zipfile.ZipFile(path)
        names = zf.namelist()
    except Exception as e:
        print("ERROR: not a readable zip/APK: %s" % e)
        return 2

    fails = []

    # manifest
    man = {}
    if "AndroidManifest.xml" in names:
        try:
            man = parse_manifest(zf.read("AndroidManifest.xml"))
        except Exception as e:
            print("manifest: could not parse (%s)" % e)
            fails.append("manifest unreadable")
    else:
        print("manifest: MISSING AndroidManifest.xml - not an APK")
        return 2
    print("package: %s  versionName: %s  versionCode: %s"
          % (man.get("package"), man.get("versionName"), man.get("versionCode")))
    min_sdk = man.get("minSdk")
    tgt_sdk = man.get("targetSdk")
    if min_sdk is None:
        min_sdk = 1
    if tgt_sdk is None:
        tgt_sdk = min_sdk
    print("minSdk: %s  targetSdk: %s" % (min_sdk, tgt_sdk))

    # ABIs
    abis = sorted({n.split("/")[1] for n in names
                   if n.startswith("lib/") and n.count("/") >= 2 and n.split("/")[1]})
    print("ABIs packaged: %s" % (", ".join(abis) if abis else "none (no lib/ entries)"))

    # resources.arsc
    arsc_state = "MISSING"
    arsc_off = None
    info = next((i for i in zf.infolist() if i.filename == "resources.arsc"), None)
    if info is None:
        print("resources.arsc: MISSING")
    else:
        stored = info.compress_type == zipfile.ZIP_STORED
        arsc_off = data_offset(path, info)
        aligned4 = (arsc_off % 4 == 0) if arsc_off is not None else False
        print("resources.arsc: %s, %d -> %d bytes, data offset %s, 4-byte aligned: %s"
              % ("stored" if stored else "DEFLATED (compress_type=%d)" % info.compress_type,
                 info.file_size, info.compress_size, arsc_off, "yes" if aligned4 else "NO"))
        if stored and aligned4:
            arsc_state = "OK"
        elif not stored:
            arsc_state = "COMPRESSED"
        else:
            arsc_state = "UNALIGNED"

    # native lib alignment (informational; Android 15 16 KB pages)
    lib_offs = []
    for i in zf.infolist():
        if i.filename.startswith("lib/") and i.filename.endswith(".so") and i.compress_type == zipfile.ZIP_STORED:
            o = data_offset(path, i)
            if o is not None:
                lib_offs.append(o)
    if lib_offs:
        p4k = all(o % 4096 == 0 for o in lib_offs)
        p16k = all(o % 16384 == 0 for o in lib_offs)
        print("uncompressed .so entries: %d, 4 KB page aligned: %s, 16 KB page aligned: %s"
              % (len(lib_offs), "yes" if p4k else "no", "yes" if p16k else "no"))

    # signature
    sb = signing_block(path)
    v1 = [n for n in names if n.startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
    schemes = sb.get("schemes", [])
    print("signature schemes: %s%s"
          % (", ".join(schemes) if schemes else "none found in APK Signing Block",
             ", v1 (META-INF/%s)" % v1[0].split("/")[-1] if v1 else ""))
    if sb.get("cert_sha256"):
        print("signer cert sha256: %s  CN: %s" % (sb["cert_sha256"], sb.get("cert_cn") or "(unread)"))
    av = apksigner_verify(path)
    if av is None:
        print("apksigner: not installed here - signature NOT cryptographically verified "
              "(block/scheme presence only)")
    else:
        state, detail = av
        print("apksigner verify: %s" % state)
        for l in detail.splitlines():
            print("  %s" % l)

    # ---- verdicts ----
    if not schemes and not v1:
        fails.append("unsigned")

    v11 = []
    if int(tgt_sdk) >= 30:
        if arsc_state == "MISSING":
            v11.append("resources.arsc missing (required with targetSdk>=30)")
        elif arsc_state == "COMPRESSED":
            v11.append("resources.arsc is compressed; Android 11+ requires it stored "
                       "(install fails with -124 'Targeting R+ ... requires the resources.arsc "
                       "of installed APKs to be stored uncompressed and aligned on a 4-byte boundary')")
        elif arsc_state == "UNALIGNED":
            v11.append("resources.arsc is stored but its data offset is not a multiple of 4; "
                       "run: zipalign -p -f 4 in.apk out.apk before signing")
    if not schemes and not v1:
        v11.append("no signature found")
    if int(min_sdk) > 30:
        v11.append("minSdk %s is above API 30" % min_sdk)
    if v11:
        fails.extend(v11)
        print("VERDICT android-11+ (API 30+): FAIL - " + "; ".join(v11))
    else:
        print("VERDICT android-11+ (API 30+): PASS - resources.arsc %s, signed with %s"
              % (arsc_state, "/".join(schemes) if schemes else "v1"))

    dev = []
    if int(min_sdk) > dev_sdk:
        dev.append("minSdk %s > device API %d" % (min_sdk, dev_sdk))
    if int(tgt_sdk) < 23 and dev_sdk >= 34:
        dev.append("targetSdk %s < 23 is refused by Android 14" % tgt_sdk)
    if abis and dev_abi not in abis:
        dev.append("device ABI %s not in APK (%s)" % (dev_abi, ", ".join(abis)))
    if not abis:
        dev.append("no native libs packaged")
    if arsc_state != "OK" and int(tgt_sdk) >= 30:
        dev.append("resources.arsc %s (same rule as Android 11+)" % arsc_state.lower())
    if not schemes and not v1:
        dev.append("unsigned")
    if dev:
        fails.extend(dev)
        print("VERDICT device (API %d, %s): FAIL - %s" % (dev_sdk, dev_abi, "; ".join(dev)))
    else:
        print("VERDICT device (API %d, %s): PASS - minSdk %s, targetSdk %s, ABI %s present, "
              "resources.arsc %s, signed %s"
              % (dev_sdk, dev_abi, min_sdk, tgt_sdk, dev_abi, arsc_state,
                 "/".join(schemes) if schemes else "v1"))

    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
