# Dexmond Technologies Homebrew Tap

Official Homebrew tap for Dexmond Technologies command-line tools.

## Install Dexmond MIE

```bash
brew tap Dexmond-Technologies/tap
brew install mie
```

Or in a single command:

```bash
brew install Dexmond-Technologies/tap/mie
```

### Platform Notes

- **Dexmond MIE `v1.1.0`** (`Formula/mie.rb`) uses Linux kernel confinement (Landlock + seccomp-bpf) for its per-file scanning worker (`mie-worker`), so this formula currently targets **Linux** (`depends_on :linux`).
- Start the local per-user scanning service and run a scan:

```bash
mie-service &
mie scan /path/to/file
mie --json scan /path/to/folder
```

## Source & Releases

- Repository: [Dexmond-Technologies/MIE](https://github.com/Dexmond-Technologies/MIE)
- Releases & SHA-256 manifests: [Dexmond-Technologies/MIE/releases](https://github.com/Dexmond-Technologies/MIE/releases)
- License: Apache-2.0
