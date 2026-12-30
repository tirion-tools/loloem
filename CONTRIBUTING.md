# Contributing to LOLOEM

Thank you for helping document vulnerable and abandoned OEM software so defenders and everyday users can spot it.

## What Belongs in LOLOEM

- OEM driver co-installers (`.dll` / `.exe`) triggered by Windows Update, Plug-and-Play, or driver setup
- Preinstalled laptop/motherboard updaters, diagnostic suites, RGB/fan/touchpad helpers, and hardware bridge services
- Peripheral companion installers (mice, keyboards, headsets, printers, webcams) with documented LPE, CWE-427 DLL hijacking, or localhost RCE
- Abandoned (EOL) OEM utilities that retain privileged services or hijackable search paths with no vendor patch

## What Does NOT Belong Here

- Kernel `.sys` BYOVD drivers on their own (submit those to [LOLDrivers](https://www.loldrivers.io/) instead; you may reference a `.sys` only as secondary context when documenting a user-mode OEM helper suite)
- Unverified rumors, speculative advisories without a public reference, or fabricated file hashes

## Adding an Entry

1. Create a new JSON file under `entries/<vendor>/<id>.json` (lowercase kebab-case, e.g. `entries/asus/asus-asgcoinstaller-cve-2026-137719.json`).
2. Follow `schema/entry.schema.json`:
   - Set `"detection_mode": "eol_file_presence"` ONLY when `"eol": true` and the vendor has confirmed no patched version will ever ship under that filename.
   - Set `"detection_mode": "version_or_hash"` whenever the vendor has shipped a patched version under the same filename. Include `fixed_version` and any verified `vulnerable_sha256` hashes.
   - Provide at least one authoritative public URL in `references` (vendor advisory, NVD/CVE record, or researcher writeup).
   - Provide clear, actionable `remediation` steps (vendor cleanup tool, fixed version, or uninstall guidance).
3. Run the validator and regenerate the compiled feeds:

```bash
python3 scripts/build_and_validate.py
```

4. Commit both your entry file and the updated `api/v1/loloem.json` and `api/v1/loloem.csv`, then open a pull request.
