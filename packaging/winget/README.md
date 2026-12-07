# The winget manifest

Registry Cleaner is published to `winget` as a **portable** package: the
archive is the same one users download from the GitHub release, and
`winget install jr12866.RegistryCleaner` puts `RegistryCleaner.exe` on the
`PATH`.

## How the manifest is produced

The manifest is **not** maintained by hand. `tools\Build-Release.ps1` fills in
the version, the SHA-256 of the archive and the release date from the build
that actually happened, and writes the finished file to:

```
artifacts\release\winget\jr12866.registry-cleaner.yaml
```

The template it starts from is `jr12866.registry-cleaner.yaml.template` in this
folder. The checksum in the manifest is therefore always the checksum of the
file that was built — it cannot drift from the archive.

## How to submit it

The `winget` manifests live in their own repository, `microsoft/winget-pkgs`.
The procedure is:

1. Fork <https://github.com/microsoft/winget-pkgs> and create a branch.
2. Create the folder for the version, for example:

   ```
   manifests/j/jr12866/registry-cleaner/0.1.0/
   ```

3. Put the generated manifest in it, named `jr12866.registry-cleaner.yaml`.
   The folder and the `PackageVersion` inside the file have to agree.
4. Open a pull request against `microsoft/winget-pkgs`.

The `winget-pkgs` repository runs its own validation on the pull request. The
checks that usually matter here:

- The `InstallerSha256` has to match the archive the release actually serves.
- The archive URL has to be a permanent one. A GitHub release asset is
  permanent, and the URL is stable:

  ```
  https://github.com/jr12866/registry_cleaner/releases/download/v<version>/RegistryCleaner-<version>-win-x64.zip
  ```

- The `Publisher` has to match the account that owns the repository, which is
  why the template takes it from `Directory.Build.props` rather than from a
  literal.

## Which archive the manifest points at

The self-contained one: `RegistryCleaner-<version>-win-x64.zip`. It carries the
.NET runtime, so it runs on a machine with no .NET installed, which is the
point of the package.

The framework-dependent archive is published alongside it for managed
environments, but it is not what `winget` installs.
