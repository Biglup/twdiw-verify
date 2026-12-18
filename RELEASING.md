# Releasing

A release publishes every binding from CI when a tag `v<version>` is pushed. The workflow is
[.github/workflows/release.yml](.github/workflows/release.yml). This page says what has to be set up once, how
to cut a release and how to try the whole release without publishing anything.

| Package | Registry | How CI authenticates |
|---------|----------|----------------------|
| `@biglup/twdiw-verify` | npm | The secret `NPM_TOKEN` for the first release, trusted publishing afterwards |
| `twdiw-verify` | PyPI | Trusted publishing |
| `twdiw-verify` | crates.io | The secret `CARGO_REGISTRY_TOKEN` for the first release, trusted publishing afterwards |
| `Biglup.TwdiwVerify` | NuGet | Trusted publishing, with the user name in the secret `NUGET_USER` |
| `io.biglup:twdiw-verify` | Maven Central | A user token of the Central Portal and a signing key, in four secrets |
| `github.com/Biglup/twdiw-verify` | Go module proxy | Nothing: the tag is the release, and CI asks the proxy to fetch it |
| Every package above | GitHub release | The token of the workflow |

## What a release does

1. **Check the version.** The tag, the [VERSION](VERSION) file and every file that holds the version must
   agree: [scripts/release-version.py](scripts/release-version.py) checks them. The same check runs on every
   pull request.
2. **Build.** The native libraries of the Java and .NET bindings are built on Linux x64, Linux arm64, macOS
   arm64, macOS x64 and Windows x64, and put together into one jar and one NuGet package that carry all five.
   The Python wheels are built with cibuildwheel for CPython 3.10 to 3.14 on the same five platforms, next to
   a source distribution. The npm package is built with Emscripten 4.0.10, and the crate with
   `cargo package`.
3. **Check what was built.** Each package is installed from the file that was built, away from the checkout,
   and verifies samples of the shared test data: the jar and the NuGet package on each of the five platforms,
   each wheel with the whole Python test suite on its platform, the source distribution and the crate with
   their whole test suites, and the npm package from a small program. The jars and the crate are then built
   again on another machine, and each must be byte for byte the one that was checked, so that the jobs that
   publish, which build them again, are known to publish what was checked.
4. **Publish.** Only for a tag, and only after a reviewer approves the environment `release`. Each registry
   has its own job, so one that fails can be run again without the others. The GitHub release gets every
   package, a `SHA256SUMS` file and an attestation of the build provenance of each package.

The native libraries for Linux need nothing newer than glibc 2.17, and the ones for macOS need macOS 11 or
newer. The workflow checks both. The libraries for Windows need only `KERNEL32.dll` and the Universal C
Runtime, part of Windows 10 and newer.

## One-time setup

Do these once, in this order. Nothing in the repository holds a credential: every secret below is a secret of
the environment `release`, so only the jobs that publish can read it.

### GitHub

1. **The environment.** In Settings, Environments, create the environment `release`.
   - Required reviewers: add yourself, so that nothing is published before you approve it.
   - Deployment branches and tags: choose selected branches and tags and add the tag rule `v*`, so that only
     a version tag can reach the environment.
2. **Tags.** Optionally add a ruleset for tags matching `v*` that only you can create, update or delete.
3. **Secrets.** Add the secrets of the sections below to the environment `release`, not to the repository.

Without the environment, GitHub creates it on the first release with no rule at all, and the jobs then
publish without asking. Create it first.

### PyPI

PyPI lets a project be created by its first trusted upload, so no token is ever needed.

1. Sign in to pypi.org and open Your account, Publishing, then add a pending publisher for GitHub.
2. Fill in: PyPI project name `twdiw-verify`, owner `Biglup`, repository name `twdiw-verify`, workflow name
   `release.yml`, environment name `release`.
3. The first release creates the project and turns the pending publisher into a trusted publisher.

### npm

npm accepts trusted publishing only for a package that exists, so the first release uses a token.

1. Create the organization `biglup` on npmjs.com if it does not exist, because the package is published under
   the scope `@biglup`.
2. Create a granular access token: expiration 30 days, packages and scopes read and write, limited to the
   scope `@biglup`. If the account requires two-factor authentication for publishing, allow the token to
   bypass it, because CI cannot answer the prompt.
3. Store it as the secret `NPM_TOKEN`.
4. After the first release, open the package settings on npmjs.com and add a trusted publisher for GitHub
   Actions: organization or user `Biglup`, repository `twdiw-verify`, workflow filename `release.yml`,
   environment `release`. Then set publishing access to require two-factor authentication and disallow
   tokens.
5. Delete the secret `NPM_TOKEN` and revoke the token. From then on the job publishes through trusted
   publishing, which needs npm 11.5.1 or newer: the job installs one.

The job publishes with provenance, under the tag `latest`.

### crates.io

crates.io accepts trusted publishing only for a crate that exists, so the first release uses a token.

1. On crates.io, open Account Settings, API Tokens, and create a token: expiration 30 days, scopes
   `publish-new` and `publish-update`, crate pattern `twdiw-verify`.
2. Store it as the secret `CARGO_REGISTRY_TOKEN`.
3. After the first release, open the settings of the crate `twdiw-verify`, Trusted Publishing, and add a
   GitHub publisher: repository owner `Biglup`, repository name `twdiw-verify`, workflow filename
   `release.yml`, environment `release`.
4. Delete the secret `CARGO_REGISTRY_TOKEN` and revoke the token. When the secret is not set, the job gets a
   short-lived token through trusted publishing.

`cargo publish` cannot upload a `.crate` file that was built before: it packages the crate again. So the job
first packages the crate again without the token and checks that it is byte for byte the crate that was
checked and listed in `SHA256SUMS`, then publishes, then checks the crate that `cargo publish` packaged in the
same way. Every dry run makes the same check.

### NuGet

1. On nuget.org, open your account menu, Trusted Publishing, and add a policy: repository owner `Biglup`,
   repository `twdiw-verify`, workflow file `release.yml`, environment `release`.
2. Store your nuget.org user name, the profile name and not the email address, as the secret `NUGET_USER`.
3. Optionally reserve the prefix `Biglup.` for your account.

The job exchanges the token of the workflow for an API key that is valid for one hour, and pushes with it.

### Maven Central

1. **Account.** Sign in to the Central Portal, central.sonatype.com.
2. **Namespace.** Add the namespace `io.biglup`. The portal gives a verification key: add it as a TXT record
   of the domain `biglup.io`, wait until the record is visible, and verify the namespace in the portal.
3. **User token.** In the portal, generate a user token. Store its user name as the secret
   `MAVEN_CENTRAL_USERNAME` and its password as `MAVEN_CENTRAL_PASSWORD`. These are not the sign-in
   credentials of the portal.
4. **Signing key.** Central requires every file to be signed. Make a key used for nothing else, on a machine
   you trust:

   ```bash
   gpg --quick-gen-key "Biglup Labs release signing <you@biglup.io>" rsa4096 sign 2y
   gpg --armor --export <fingerprint> > release-signing.pub.asc
   gpg --armor --export-secret-keys <fingerprint> > release-signing.asc
   ```

   Upload the public key to keys.openpgp.org and confirm the email it sends, so that the key carries its user
   id there, which Central needs to check the signatures. Store the content of `release-signing.asc` as the
   secret `MAVEN_GPG_PRIVATE_KEY` and its passphrase as `MAVEN_GPG_PASSPHRASE`, then delete the exported
   file. Keep a backup of the key and of a revocation certificate offline.

The job builds the jars again with the profile `release` of [bindings/java/pom.xml](bindings/java/pom.xml),
which signs every file with the key and puts them in a bundle for the Central Portal without uploading it.
Only that step gets the signing key. The job then checks that the jar, the jar of the sources, the jar of the
documentation and the POM in the bundle are byte for byte the ones that were checked, and only then uploads
that bundle to the Central Portal with the user token, through the Publisher API. The portal validates the
bundle and publishes it. The job waits until it does, and fails if the portal does not return a deployment,
rejects the bundle, or has not published it within 30 minutes.

### Go

Nothing to set up. A Go module is released by its tag. After the tag is pushed, the job asks
proxy.golang.org for the version, so that it is cached there and appears on pkg.go.dev.

## Cutting a release

1. **Pick the version.** Only versions of three numbers, `MAJOR.MINOR.PATCH`, can be released. A suffix
   such as `-rc.1` is refused, because the C header and CMake hold the version as three numbers, so there
   are no pre-releases.
2. **Set it everywhere.** On a branch named `release/v<version>`:

   ```bash
   python3 scripts/release-version.py set 0.2.0
   python3 scripts/release-version.py check
   ```

   The script writes the version to `VERSION`, `lib/include/twdiw/version.h`, `docs/Doxyfile` and the
   manifests and lock files of the TypeScript, Rust and Java bindings. The Python and .NET bindings read
   `VERSION` when they are built. Update the status table of `README.md` and `README.en.md`, commit, and open
   a pull request.
3. **Let CI pass.** Every workflow runs on the pull request, the release workflow among them as a dry run.
4. **Merge, then tag the merge commit** on `main`. The workflow refuses a tag on a commit that is not on
   `main`:

   ```bash
   git switch main
   git pull
   git tag -s v0.2.0 -m "twdiw-verify 0.2.0"
   git push origin v0.2.0
   ```

5. **Approve.** The release workflow builds and checks every package, then the jobs that publish wait for the
   environment `release`. Review the run and approve them.
6. **Check the result.** The packages appear on npm, PyPI, crates.io, NuGet and Maven Central, where a new
   version can take a while to show, and the GitHub release holds every package and `SHA256SUMS`.

### When a job that publishes fails

Run the failed job again from the page of the run. The other jobs do not depend on it. No registry accepts
the same version twice: a job that failed after its upload succeeded fails again when it is run again, and
that registry already has the release. A broken package cannot be replaced, only followed by a new version.

## Dry run

A dry run builds and checks every package exactly as a release does, and publishes nothing. It runs:

- on a pull request that changes the release workflow, the version script, `VERSION` or a file a package is
  built from (the path filters are in the workflow);
- on a push to a branch named `release/**` that changes one of those files;
- by hand, from the Actions tab, Release, Run workflow, on any branch, once the workflow is on `main`.

Every package is uploaded as an artifact of the run. The artifact `release-<version>` holds all of them with
their `SHA256SUMS`, the same files a release attaches to its GitHub release.
