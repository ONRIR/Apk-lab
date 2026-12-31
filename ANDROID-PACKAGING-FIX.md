# Packaging fix: resources.arsc must be stored and 4-byte aligned

## The failure

Installing `GeneralsXZH-android-lobbyfix2.apk` on Android 14 was refused by the package manager:

```
Failure [-124: Failed parse during installPackageLI: Targeting R+ (version 30 and above)
requires the resources.arsc of installed APKs to be stored uncompressed and aligned on a
4-byte boundary]
```

Measured on that file with `tools/apk-install-check.sh`:

| fact | value |
|---|---|
| targetSdk / minSdk | 35 / 28 |
| resources.arsc | compress_type 8 (deflate), 1,964,100 -> 496,055 bytes |
| resources.arsc payload offset | 11,644,751 (not a multiple of 4) |
| ABIs | arm64-v8a |

The rule is Android 11+ (API 30+), not emulator-specific. Any phone on Android 11 or newer refuses this APK, including the Realme 10 on Android 14.

## Fix A: Gradle / AGP builds (the MineZH pipeline)

Nothing to change. That pipeline packages with `gradle assembleDebug` and signs with the committed debug keystore through `signingConfig`; there is no zip, zipalign or apksigner step anywhere in `scripts/build/android/package-android-zh.sh` or the workflow, so resources.arsc handling is AGP's, and AGP writes it stored.

Cross-check on a real AGP-built APK (F-Droid 2.0.3, targetSdk 37): resources.arsc stored, payload offset 10,320,492, divisible by 4.

Add the guard step below so every build proves it instead of assuming it.

## Fix B: manual aapt2 / zip pipelines

The defect comes from re-zipping the exploded tree with default deflate (`zip -r`, `jar cf`, a Python `ZipFile.write`). Two exact steps, in this order:

```bash
# 1. rebuild keeping everything else compressed, then add resources.arsc stored
cd unpacked
zip -q -r -X ../app.apk . -x resources.arsc
zip -q -X -0 ../app.apk resources.arsc

# 2. align after storing, before signing; -p also page-aligns uncompressed .so
zipalign -p -f 4 app.apk aligned.apk

# 3. sign last, and do not touch the file afterwards
apksigner sign --ks <keystore> --out signed.apk aligned.apk
```

Why that order: `zipalign` rewrites the archive, so aligning before storing breaks alignment again, and aligning after signing invalidates the signature. `apksigner` must be the last write.

If the pipeline can only afford one command, this one always produces an installable APK:

```bash
zip -q -r -X -0 app.apk .
```

It stores every entry uncompressed, so zipalign then has nothing to fight. It costs size: a 30.7 MB APK became 75.7 MB in the test run. The two-step version keeps the normal size.

Do not use `jar cf` or plain `zip -r` without `-X`: both add extra fields and deflate resources.arsc.

## Guard: run this before any APK goes to a phone

```bash
tools/apk-install-check.sh app.apk                        # defaults to the Realme 10: API 34, arm64-v8a
tools/apk-install-check.sh app.apk --device-sdk 34 --device-abi arm64-v8a
```

Exit 0 = would install on both targets, 1 = would not, 2 = the file is not a readable APK. It prints package, versionName/versionCode, minSdk, targetSdk, packaged ABIs, resources.arsc compression and payload offset, signature schemes and the signer certificate SHA-256, then:

```
VERDICT android-11+ (API 30+): PASS|FAIL - reason
VERDICT device (API 34, arm64-v8a): PASS|FAIL - reason
```

No Android SDK needed: it parses the binary AndroidManifest and the APK Signing Block itself with the Python standard library. When `apksigner` is on PATH it also runs it and reports its verdict; when it is not, the script says the signature was not cryptographically verified instead of claiming a pass.

CI step:

```yaml
      - name: Would this APK install?
        run: bash tools/apk-install-check.sh "${{ steps.locate.outputs.path }}" --device-sdk 34 --device-abi arm64-v8a
```

Tested against four files: the original ZH APK (FAIL, resources.arsc compressed), the repackaged ZH APK from run 52951443909 (PASS), F-Droid 2.0.3 (PASS), a truncated 400 KB APK (exit 2, not a zip).

## Signature side effect of a test repackage

A repackage changes the signer: the test copy is `CN=APK Lab Test`, the build's key is `CN=GeneralsX Android Debug` (sha256 `644a3b0f8234c6ea8960ece9b55a161c00966b8dd522d2558d84883f4f77c48e`). A phone that already has one cannot install the other without uninstalling first. Fixing the build removes that problem.
