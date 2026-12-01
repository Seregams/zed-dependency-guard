# Dependency Guard

Dependency update and vulnerability inspector for [Zed](https://zed.dev): outdated packages and known vulnerabilities shown inline in your manifests, with safe one-click upgrades.

> **Status:** pre-alpha, under active development. Not in the Zed extension gallery yet; to try it, install it from source (see [Installation](#installation)).

## Supported ecosystems

| Language | Package managers | Files | Status |
|---|---|---|---|
| JavaScript / TypeScript | npm, Bun, pnpm, Yarn | `package.json` with `package-lock.json`, `npm-shrinkwrap.json`, `bun.lock`, `pnpm-lock.yaml` or `yarn.lock` | ✅ Supported |
| PHP | Composer | `composer.json` with `composer.lock`, versions from [Packagist](https://packagist.org); the PHP version itself | ✅ Supported |
| Go | Go modules | `go.mod` | 🚧 Planned |
| Python | pip, uv, Poetry, PDM, Pipenv | `pyproject.toml`, `requirements.txt` and their lock-files | 🚧 Planned |
| Java | Maven, Gradle | `pom.xml`, `build.gradle`, `build.gradle.kts`, `libs.versions.toml` | 🚧 Planned |

Supported ecosystems get version hints, update quick fixes and vulnerability checks, described below. Planned ones come after v0.1.0.

## Installation

Dependency Guard is not in the Zed extension gallery yet. Once it is, installing it will take one click in `zed: extensions`, and the extension will download the language server itself. Until then, install both from source.

Requirements:

- [Zed](https://zed.dev)
- [Go](https://go.dev/dl/) 1.27 or later
- Rust installed with [rustup](https://rustup.rs): Zed builds dev extensions with it and adds the `wasm32-wasip2` target itself

1. Clone the repository:

   ```bash
   git clone https://github.com/Seregams/zed-dependency-guard.git
   cd zed-dependency-guard
   ```

2. Install the language server. It goes to `$(go env GOPATH)/bin`, `~/go/bin` by default:

   ```bash
   make install
   ```

   The extension runs the server from `lsp.dependency-guard.binary.path`, then from your `PATH`; only when it finds neither does it download the latest release from GitHub. If that directory is not on your `PATH`, give Zed the full path in `settings.json`:

   ```json
   {
     "lsp": {
       "dependency-guard": {
         "binary": { "path": "/Users/you/go/bin/dependency-guard-lsp" }
       }
     }
   }
   ```

3. Install the extension: in Zed, run `zed: install dev extension` from the command palette and pick the cloned directory.

4. Turn on inlay hints (see [Zed settings](#zed-settings)) and open a `package.json` or `composer.json`. Versions appear as hints next to each dependency, and hover over a dependency shows the details.

To update, run `git pull` and `make install`, then click **Rebuild** next to Dependency Guard in `zed: extensions`.

If nothing shows up after installing or rebuilding the extension, open the manifest and run `editor: restart language server` from the command palette: Zed does not always start the server for files that were already open.

## How it works

A thin Zed extension (Rust → WASM) starts a native language server written in Go. The server parses manifests and lockfiles, checks registries (npm, Packagist) for newer versions and [OSV](https://osv.dev) for known vulnerabilities, and reports results through LSP diagnostics, inlay hints, hover and code actions.

## Zed settings

Version hints are inlay hints, which Zed shows only when they are enabled. Zed also ships its own `package-version-server`, whose hover for `package.json` repeats part of ours in a second window; turn it off for JSON to keep one window:

```json
{
  "inlay_hints": { "enabled": true },
  "languages": {
    "JSON": { "language_servers": ["!package-version-server", "..."] }
  }
}
```

## Extension settings

Settings go under `lsp.dependency-guard.settings` in Zed's `settings.json`, apply to npm and Composer alike, and take effect without restarting the server. These are the defaults:

```json
{
  "lsp": {
    "dependency-guard": {
      "settings": {
        "updates": { "enabled": true, "prereleases": false, "diagnostic": "off" },
        "vulnerabilities": { "enabled": true, "diagnostic": "error" }
      }
    }
  }
}
```

- `updates.enabled`: inlay hints and quick fixes for newer versions. With `false` the hover still shows the latest versions.
- `updates.prereleases`: also show the newest pre-release (`19.1.0-rc.1`, `2.0.0-beta1`) when it is newer than the newest stable version and beyond your constraint, in the inlay hint, the hover and a quick fix. The nearest unaffected version of a vulnerable dependency does not depend on it.
- `updates.diagnostic`: a diagnostic on outdated dependencies besides the inlay hint, `"off"` by default. Levels: `"off"`, `"hint"`, `"info"`, `"warning"`, `"error"`.
- `vulnerabilities.enabled`: check installed versions against OSV. With `false` nothing is sent to `api.osv.dev`.
- `vulnerabilities.diagnostic`: the level of the diagnostic on a vulnerable dependency, from the same list. With `"off"` the inlay hint, hover and quick fixes stay.

An unknown setting or an invalid value keeps its default; the server names it in a warning message and in its log.

### Ignoring

Ignore the updates of a package, or a vulnerability, with a reason and the last day the ignore applies:

```json
{
  "lsp": {
    "dependency-guard": {
      "settings": {
        "updates": {
          "ignore": [{ "package": "react", "reason": "Stays on 18 until the router supports 19", "until": "2027-03-31" }]
        },
        "vulnerabilities": {
          "ignore": [{ "id": "CVE-2021-44906", "reason": "Only parses our own CLI flags", "until": "2026-12-31" }]
        }
      }
    }
  }
}
```

- A package ignore hides the update hints, update quick fixes and outdated diagnostic of a package, named as it is declared or by its registry name. Its vulnerabilities are still reported.
- A vulnerability ignore names an advisory by its ID or any alias (`GHSA-…`, `CVE-…`), in any case. The diagnostic, inlay hint and quick fixes leave it out, and the nearest unaffected version is found without it.
- `reason` and `until` are optional. `until` is a date, `YYYY-MM-DD`: the ignore applies through that day, local time. An entry without a name or with an invalid date is not applied.
- The hover lists what is ignored, with the reason and the date.
- Zed reads `lsp` settings from a project's `.zed/settings.json` too, so ignores can live with the code and be reviewed with it.
- When an ignore expires while a manifest is open, a vulnerability it hid comes back with the next analysis: an edit, a lock-file change or reopening the file.

## Lock-files

The hover shows the installed version of a dependency, read from the lock-file next to the manifest.

- `package.json`: `npm-shrinkwrap.json`, `package-lock.json`, `bun.lock`, `pnpm-lock.yaml` or `yarn.lock` (classic and berry). The binary `bun.lockb` is not read. When lock-files of several package managers are present, the `packageManager` field of `package.json` (for example `"packageManager": "bun@1.2.0"`) decides which one is read; without it the hover says the installed version is unknown.
- `composer.json`: `composer.lock`. Packages from path repositories and branches (`dev-main`) have no installed version in the hover and are not checked for vulnerabilities.

## Composer

- `require` and `require-dev` are read. Platform requirements (`php`, `ext-*`, `lib-*`, `composer-plugin-api`) are shown as such and not looked up; `php` itself is checked for vulnerabilities (see [PHP itself](#php-itself)).
- Version constraints follow Composer's own rules: `~1.2` allows 1.x, a version without an operator is exact, and pre-releases count only with a stability flag (`^2.0@beta`) or a pre-release written in the constraint. Constraints on branches (`dev-main`, `2.x-dev`) get no version hints.
- `minimum-stability` and `prefer-stable` are not read yet; hints assume the default, stable releases only.
- An abandoned package says so in the hover, with the package its authors suggest instead.

## Vulnerabilities

The versions the lock-file installs are checked against [OSV](https://osv.dev). A vulnerable version gets an error diagnostic and an inlay hint such as `⚠ HIGH → 4.17.21`: the highest severity among its advisories and the nearest version that none of them affects. The hover lists the advisories with their aliases, severity and affected ranges, and links to each one. Without a lock-file nothing is reported: a version range alone does not tell which version is installed.

Code actions (`cmd-.`) on a vulnerable dependency:

- **Update to the nearest unaffected version**: replaces only the version in the manifest and keeps the operator, so `^4.17.15` becomes `^4.18.1`. Run your package manager (`npm install`, `composer update <package>`) afterwards to update the lock-file.
- **Open advisory**: opens the advisory page on osv.dev in your browser. Requires Zed 1.21 or later.

To check them, the server sends the names and installed versions of your dependencies to `api.osv.dev`; `vulnerabilities.enabled: false` turns that off.

## PHP itself

OSV does not cover vulnerabilities of PHP itself, so the `php` requirement of `composer.json` is checked against the advisories the PHP project publishes in [php/php-src](https://github.com/php/php-src/security/advisories). A vulnerable PHP gets the same diagnostic, inlay hint (`⚠ CRITICAL → 8.5.13`) and hover as a vulnerable package, but no quick fix: editing the requirement does not upgrade PHP.

The PHP version comes from:

1. `config.platform.php` in `composer.json`, the version Composer itself assumes, such as the one your servers run:

   ```json
   { "config": { "platform": { "php": "8.4.28" } } }
   ```

2. otherwise the `php` on your `PATH`, which the server runs as `php -n -r 'echo PHP_VERSION;'` at most once every 10 minutes.

The diagnostic names the source: `Installed version 8.5.11 (php on PATH)`. With neither, the hover says the installed version could not be found. Linux distributions backport fixes without changing the version: `8.1.2-1ubuntu2.14` is checked as 8.1.2, so it may be reported for advisories it is already patched against. Ignore those by ID, or set `config.platform.php`.

The nearest unaffected version comes from the list of PHP releases on php.net. With vulnerability checks on, the server fetches the php-src advisories from `api.github.com` at most once an hour, and the releases from `www.php.net`; neither request says anything about your project. GitHub allows 60 such requests an hour per IP address; when that is used up, the hover says the vulnerability database limits requests.

## Offline and private packages

- Without network, the manifest stays quiet: no errors on its lines, and the hover of a dependency says what is unknown and why (`npm could not be reached: versions unknown`). The server log gets one warning per host it cannot reach and one line when the host answers again. While a host is unreachable, requests to it are tried once, without retries.
- A package the registry does not show (HTTP 404) or asks authorization for (401, 403), such as one from a private registry or repository, gets no hints, and its hover says so. Private registries and their credentials are not supported yet.
- When the vulnerability database cannot be reached, the hover says the installed version's vulnerabilities are unknown rather than showing none.

## Development

Requirements: Go, [golangci-lint](https://golangci-lint.run) v2, [GoReleaser](https://goreleaser.com) v2, Rust with the `wasm32-wasip2` target.

```bash
make check     # tidy check, linters (incl. module dependency rules), tests with -race, GoReleaser config check
make build     # server/bin/dependency-guard-lsp
make install   # install the server into $GOPATH/bin for the dev extension
make snapshot  # release archives for all platforms in dist/, without publishing
```

## License

[MIT](LICENSE)
