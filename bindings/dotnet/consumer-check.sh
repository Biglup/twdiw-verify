#!/bin/bash

# Checks a package of the .NET binding the way a program that uses it would: a console program in a
# folder away from the checkout references the package from a folder of packages, and from no other
# source, and verifies samples of the shared test data with it.
#
# The program targets the version of .NET of the SDK that runs it, so the SDK downloads nothing for
# it. It is restored with the NuGet.Config this script writes and with no other, and the packages it
# restores are kept inside the work folder and not in the cache of the machine, so a package that was
# built again under the same version is not confused with an older one.
#
#   ./consumer-check.sh <package folder> [work folder]
#
#   package folder  The folder dotnet pack wrote the package to.
#   work folder     Where the program is written. It is a new temporary folder when left out, which
#                   is removed at the end.

set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "Usage: $0 <package folder> [work folder]" >&2
  exit 1
fi

binding_folder="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root_folder="$(cd "$binding_folder/../.." && pwd)"
# The folder is written into the NuGet.Config of the program. In the Git for Windows shell, pwd -W gives
# it as Windows names it, such as D:/a/packages, which NuGet understands, and not as /d/a/packages.
package_folder="$(cd "$1" && { pwd -W 2> /dev/null || pwd; })"
version="$(tr -d '[:space:]' < "$root_folder/VERSION")"

if [ ! -f "$package_folder/Biglup.TwdiwVerify.$version.nupkg" ]; then
  echo "The package Biglup.TwdiwVerify.$version.nupkg was not found in $package_folder." >&2
  exit 1
fi

if [ "$#" -eq 2 ]; then
  mkdir -p "$2"
  work_folder="$(cd "$2" && pwd)"
else
  work_folder="$(mktemp -d)"
  trap 'rm -rf "$work_folder"' EXIT
fi

cat > "$work_folder/NuGet.Config" <<CONFIG
<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <packageSources>
    <clear />
    <add key="local" value="$package_folder" />
  </packageSources>
  <packageSourceMapping>
    <clear />
    <packageSource key="local">
      <package pattern="*" />
    </packageSource>
  </packageSourceMapping>
  <disabledPackageSources>
    <clear />
  </disabledPackageSources>
  <fallbackPackageFolders>
    <clear />
  </fallbackPackageFolders>
</configuration>
CONFIG

cat > "$work_folder/Consumer.csproj" <<PROJECT
<Project Sdk="Microsoft.NET.Sdk">

  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net\$(BundledNETCoreAppTargetFrameworkVersion)</TargetFramework>
    <Nullable>enable</Nullable>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <RestoreConfigFile>\$(MSBuildProjectDirectory)/NuGet.Config</RestoreConfigFile>
    <RestorePackagesPath>\$(MSBuildProjectDirectory)/packages</RestorePackagesPath>
    <DisableImplicitNuGetFallbackFolder>true</DisableImplicitNuGetFallbackFolder>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Biglup.TwdiwVerify" Version="[$version]" />
  </ItemGroup>

</Project>
PROJECT

cat > "$work_folder/Program.cs" <<'PROGRAM'
using System;
using System.IO;
using System.Linq;
using Biglup.TwdiwVerify;

string testData = args[0];
const long Now = 1781000000;

byte[] ReadValue(string name) => File.ReadAllBytes(Path.Combine(testData, name))[..^1];

CredentialResult credential = TwdiwVerifier.VerifyCredential(
    ReadValue("inputs/credential.txt"),
    new CredentialOptions { Now = Now });
PresentationResult presentation = TwdiwVerifier.VerifyPresentation(
    ReadValue("inputs/presentation.txt"),
    new PresentationOptions { Audience = "https://verifier.example/api/oidvp/response", Nonce = "n-0S6_WzA2Mj", Now = Now });
StatusEntry entry = credential.GetCredential()!.Status[0];
StatusListResult status = TwdiwVerifier.CheckStatusList(
    ReadValue("inputs/status-list-revocation.json"),
    ReadValue("inputs/status-keys.json"),
    entry.List,
    entry.Index,
    entry.Purpose,
    new StatusListOptions { Now = Now });

Console.WriteLine($".NET {Environment.Version}, twdiw-verify {TwdiwVerifier.Version}");
Console.WriteLine(credential);
Console.WriteLine(presentation);
Console.WriteLine(status);

bool matches = credential.GetJson().SequenceEqual(ReadValue("expected/credential_valid.json")) &&
    presentation.GetJson().SequenceEqual(ReadValue("expected/presentation_valid.json")) &&
    status.GetJson().SequenceEqual(ReadValue("expected/status_list_clear.json"));

if (!matches || !credential.Valid || !presentation.Valid || !status.Valid || status.IsSet)
{
    Console.Error.WriteLine("The package does not verify the samples of the shared test data.");

    return 1;
}

Console.WriteLine("The package verifies the samples of the shared test data.");

return 0;
PROGRAM

cd "$work_folder"
dotnet run --configuration Release -- "$root_folder/testdata"
