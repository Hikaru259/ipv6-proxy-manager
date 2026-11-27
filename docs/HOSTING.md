# Hosting, Release Packaging & VPS Verification Guide

This guide covers building deterministic release artifacts for `ipv6proxy`, hosting them on **GitHub** or a **self-hosted HTTP/HTTPS server**, migrating seamlessly from a temporary dev server to production, and running end-to-end verification on a disposable Ubuntu 22.04 / 24.04 VPS.

> [!CAUTION]
> **Secret Hygiene:** Never commit real VPS IP addresses, SSH private keys, passwords, Personal Access Tokens (PATs), Bearer tokens, or `.env` files to Git. Supply credentials at runtime only.

---

## 1. Build Release Artifacts

Both `scripts/build-release.sh` (Linux/macOS/Git Bash) and `scripts/build_release.py` (cross-platform Python 3.10+, including Windows) build deterministic release artifacts:

```bash
# On Linux / macOS / Git Bash:
./scripts/build-release.sh --out dist

# Or cross-platform via Python (Windows or Linux):
python scripts/build_release.py --out dist
```

Generated files inside `dist/`:

| Artifact | Purpose |
| :--- | :--- |
| `dist/ipv6proxy-bundle.tar.gz` | Deterministic PAX tar.gz (`mtime=0`, `uid/gid=0`, `0755` on `bin/` & `scripts/*.sh`, `0644` on Python/systemd assets). |
| `dist/install.sh` | Copy of root `install.sh` matching the release bundle. |
| `dist/manifest.sha256` | SHA-256 digests for both `ipv6proxy-bundle.tar.gz` and `install.sh`. |

Before packing, `build_release.py` verifies that all packaged files and `install.sh` use strict LF (`\n`) line endings with zero CRLF (`\r\n`).

Compute the manifest pin hash (optional, for `--expected-manifest-sha256`):

```bash
sha256sum dist/manifest.sha256
```

---

## 2. Option A: Hosting on GitHub

### A1. Public GitHub Repository (Branch `dist/`)

By default, `install.sh` sets:

```bash
SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist}"
```

If you publish `dist/install.sh`, `dist/ipv6proxy-bundle.tar.gz`, and `dist/manifest.sha256` to a release branch or `main/dist` (note: `.gitignore` ignores `dist/` by default so build outputs aren't committed accidentally):

```bash
curl -fsSL https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist/install.sh | \
  sudo bash -s -- --base-url https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist
```

### A2. GitHub Releases (Recommended for Tagged Versions)

1. Tag your release and build `dist/`:
   ```bash
   python3 scripts/build_release.py --out dist
   ```
2. Upload the 3 files from `dist/` (`install.sh`, `ipv6proxy-bundle.tar.gz`, `manifest.sha256`) as release assets on GitHub Releases for tag `<TAG>`.
3. Install on an Ubuntu 22.04 / 24.04 VPS:
   ```bash
   curl -fsSL https://github.com/<OWNER>/<REPO>/releases/download/<TAG>/install.sh | \
     sudo SCRIPT_RELEASE_TAG="<TAG>" bash -s -- \
       --base-url https://github.com/<OWNER>/<REPO>/releases/download/<TAG> \
       --expected-manifest-sha256 <64-HEX-SHA256>
   ```

### A3. Private GitHub Repository (with PAT)

Create a **fine-grained Personal Access Token** with read-only `Contents` access to the repository, and pass it at runtime via `SCRIPT_AUTH_TOKEN` or `--token`:

```bash
curl -fsSL -H "Authorization: Bearer <GITHUB_PAT>" \
  https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist/install.sh | \
  sudo SCRIPT_AUTH_TOKEN="<GITHUB_PAT>" bash -s -- \
    --base-url https://raw.githubusercontent.com/<OWNER>/<REPO>/main/dist
```

For future upgrades via `ipv6proxy update`:

```bash
export SCRIPT_AUTH_TOKEN="<GITHUB_PAT>"
sudo -E ipv6proxy update --token-env SCRIPT_AUTH_TOKEN
unset SCRIPT_AUTH_TOKEN
```

---

## 3. Option B: Self-Hosted Server (Temporary Dev -> Production)

### Phase 1: Temporary Dev Server (HTTP)

During local/staging testing, you can serve `dist/` directly over plain HTTP using Python's built-in file server:

```bash
python3 -m http.server 8080 --directory dist --bind 127.0.0.1
```

On a test VPS pointing at a temporary plain-HTTP server, `install.sh` **rejects `http://` unless `--allow-insecure-http` is explicitly passed**. Always combine it with `--expected-manifest-sha256`:

```bash
curl -fsSL http://scripts.example.com:8080/install.sh | sudo bash -s -- \
  --base-url http://scripts.example.com:8080 \
  --allow-insecure-http \
  --expected-manifest-sha256 <64-HEX-SHA256>
```

### Phase 2: Production Custom HTTPS Server

1. Configure **Nginx** ([nginx-selfhost.conf.example](nginx-selfhost.conf.example)) or **Caddy** ([caddy-selfhost.Caddyfile.example](caddy-selfhost.Caddyfile.example)) on `scripts.example.com` to serve `/srv/ipv6proxy/dist` over HTTPS.
2. Upload the contents of `dist/` (`install.sh`, `ipv6proxy-bundle.tar.gz`, `manifest.sha256`) to `/srv/ipv6proxy/dist/`.
3. Choose one of two ways to point installers to the production server:
   - **1-line `install.sh` customization (cleanest for 1-line `curl | bash`):**
     Edit line 7 of `install.sh`:
     ```bash
     SCRIPT_BASE_URL="${SCRIPT_BASE_URL:-https://scripts.example.com}"
     ```
     Then rebuild `dist/` (`python3 scripts/build_release.py --out dist`) so `dist/install.sh` and `dist/manifest.sha256` match!
   - **Runtime flag override (no repo edit required):**
     Pass `--base-url https://scripts.example.com` (or `SCRIPT_BASE_URL="https://scripts.example.com"`).
4. Pin `EXPECTED_MANIFEST_SHA256` in `install.sh` or pass `--expected-manifest-sha256 <64-HEX-SHA256>` on the command line:
   ```bash
   curl -fsSL https://scripts.example.com/install.sh | sudo bash -s -- \
     --base-url https://scripts.example.com \
     --expected-manifest-sha256 <64-HEX-SHA256>
   ```
5. `install.sh` records `script_base_url` into `/etc/ipv6proxy/config.json`. Subsequent updates only require:
   ```bash
   sudo ipv6proxy update --expected-manifest-sha256 <NEW_64_HEX_SHA256>
   ```
   If you also switched hosting URLs on an already-installed VPS, pass `--base-url`:
   ```bash
   sudo ipv6proxy update --base-url https://scripts.example.com
   ```

---

## 4. Safe Live VPS Smoke Testing (`scripts/vps-smoke-test.sh`)

Run `scripts/vps-smoke-test.sh` only against a **disposable / staging Ubuntu 22.04 or 24.04 VPS** using runtime SSH aliases or keys:

1. Build the release bundle locally:
   ```bash
   python3 scripts/build_release.py --out dist
   ```
2. Copy `dist/` and `scripts/vps-smoke-test.sh` to the test VPS at runtime (example using an SSH config alias `ipv6-test-vps` defined in your private `~/.ssh/config`):
   ```bash
   ssh ipv6-test-vps 'mkdir -p /tmp/ipv6proxy-smoke'
   scp -r dist scripts/vps-smoke-test.sh ipv6-test-vps:/tmp/ipv6proxy-smoke/
   ```
3. Run the smoke test on the VPS (verifies tamper rejection, clean install, UI disabled by default, HTTP+SOCKS5 IPv6 egress, no-IPv4-leak fail-closed check, rotation, `ipv6proxy check --json`, opt-in Web UI HTTPS login/API, service restart persistence, UFW SSH guard, RSS budget, and clean `uninstall --yes`):
   ```bash
   ssh ipv6-test-vps 'sudo bash /tmp/ipv6proxy-smoke/vps-smoke-test.sh --bundle-dir /tmp/ipv6proxy-smoke/dist'
   ```
   Optional flags supported by `scripts/vps-smoke-test.sh`:
   - `--base-url <url>`: Test downloading from a release server instead of `--bundle-dir`.
   - `--subnet <cidr>` / `--gateway <ip>`: Override auto-detected IPv6 subnet/gateway when the VPS requires explicit settings.
   - `--keep-installed`: Skip final `uninstall --yes` if you want to inspect the test VPS afterward.
4. Clean up temporary staging files on the test VPS:
   ```bash
   ssh ipv6-test-vps 'sudo rm -rf /tmp/ipv6proxy-smoke'
   ```

Record the exact `/etc/os-release` (`Ubuntu 22.04` or `Ubuntu 24.04`) and kernel version (`uname -r`) observed during the run. Do not extrapolate a pass on one Ubuntu LTS version to the other without running it there too.
