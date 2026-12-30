# LOLOEM (Living Off The Land OEMs)

An open, machine-readable catalog of vulnerable, hijackable, and abandoned OEM driver co-installers, preinstalled vendor updaters, peripheral installers, and privileged helper services.

## Why this exists

Projects like [LOLDrivers](https://www.loldrivers.io/) and [LOLRMM](https://lolrmm.io/) do a great job tracking signed `.sys` kernel drivers and remote-management agents.

A large gap remains on consumer and enterprise endpoints: **OEM user-mode helpers and driver co-installers** shipped with laptops, motherboards, mice, keyboards, and printers. These components often:

- Run with `NT AUTHORITY\SYSTEM` privileges via Windows Update, Plug-and-Play co-installers, or privileged OEM services.
- Introduce DLL search-order hijacking (CWE-427), writable staging directories, unquoted service paths, or localhost RCE.
- Are quietly abandoned when a laptop or peripheral reaches End-of-Life (EOL), leaving hundreds of hardware models permanently vulnerable with no vendor patch.
- Are not `.sys` kernel drivers and often lack published SHA-256 hashes in vendor advisories, so they do not fit existing kernel-driver registries.

`loloem` gives defenders, incident responders, and open-source security tools a clean, versioned, strictly validated catalog they can consume directly.

## Machine-Readable Feeds

Compiled feeds are automatically verified in CI and published directly from `main`:

- **JSON feed:** `api/v1/loloem.json`
  `https://raw.githubusercontent.com/tirion-tools/loloem/main/api/v1/loloem.json`
- **CSV feed:** `api/v1/loloem.csv`
  `https://raw.githubusercontent.com/tirion-tools/loloem/main/api/v1/loloem.csv`
- **JSON Schema:** `schema/entry.schema.json`

## Zero-False-Positive Detection Model

Every entry explicitly declares `detection_mode`:

- `eol_file_presence`: The vendor declared the component End-of-Life and will never release a patched binary with the same filename. Scanners can alert on matching `file_globs` in `default_paths` or `DriverStore\FileRepository` without false positives once the user removes the component.
- `version_or_hash`: The vendor released a fixed version under the same filename. Scanners MUST require either an exact `vulnerable_sha256` match or a confirmed vulnerable version below `fixed_version` rather than alerting on file presence alone.

## Repository Layout

```text
entries/
  <vendor>/
    <entry-id>.json        # One entry per vulnerable OEM component / advisory
schema/
  entry.schema.json        # Formal JSON Schema for entries
scripts/
  build_and_validate.py    # Zero-dependency Python 3 validator & feed compiler
api/v1/
  loloem.json              # Compiled deterministic JSON feed
  loloem.csv               # Compiled flat CSV feed
```

## Validating and Rebuilding Locally

```bash
python3 scripts/build_and_validate.py
```

To verify that `api/v1/loloem.json` and `api/v1/loloem.csv` are up to date without writing files (used in CI):

```bash
python3 scripts/build_and_validate.py --check
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Pull requests for verified OEM co-installer, updater, peripheral helper, and abandoned hardware utility advisories are welcome.

## License

Apache License 2.0. See [LICENSE](LICENSE).
