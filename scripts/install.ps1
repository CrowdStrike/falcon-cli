# Copyright (c) 2026 CrowdStrike, Inc.
#
# Permission is hereby granted, free of charge, to any person obtaining a copy
# of this software and associated documentation files (the "Software"), to deal
# in the Software without restriction, including without limitation the rights
# to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
# copies of the Software, and to permit persons to whom the Software is
# furnished to do so, subject to the following conditions:
#
# The above copyright notice and this permission notice shall be included in all
# copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
# IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
# FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
# AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
# LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
# OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

<#
.SYNOPSIS
Installs the falcon CLI on Windows from a GitHub release.

.DESCRIPTION
Downloads the release's zip for this machine (x86_64 or arm64), checks its
SHA-256 against the release's checksums.txt, and installs falcon.exe from it.
No administrator rights are needed for the default install directory.

  irm https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.ps1 | iex

To pass options, run it as a script block:

  & ([scriptblock]::Create((irm https://raw.githubusercontent.com/CrowdStrike/falcon-cli/main/scripts/install.ps1))) -Version v1.2.3

On Linux and macOS, use install.sh.

.PARAMETER Version
Release to install, e.g. v1.2.3. Defaults to $env:FALCON_INSTALL_VERSION, then
the latest release.

.PARAMETER InstallDir
Directory to install falcon.exe into. Defaults to $env:FALCON_INSTALL_DIR, then
$env:LOCALAPPDATA\Programs\falcon.

.PARAMETER NoModifyPath
Do not add the install directory to the user PATH.
#>
param(
    [string]$Version = $env:FALCON_INSTALL_VERSION,
    [string]$InstallDir = $env:FALCON_INSTALL_DIR,
    [switch]$NoModifyPath
)

function Install-Falcon {
    param(
        [string]$Version,
        [string]$InstallDir,
        [bool]$NoModifyPath
    )

    # Set inside the function so that "irm | iex" does not change the
    # caller's session.
    $ErrorActionPreference = 'Stop'
    $ProgressPreference = 'SilentlyContinue'

    $baseUrl = $env:FALCON_INSTALL_BASE_URL
    if (-not $baseUrl) { $baseUrl = 'https://github.com/CrowdStrike/falcon-cli/releases' }
    $baseUrl = $baseUrl.TrimEnd('/')

    if (-not $InstallDir) { $InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\falcon' }
    $InstallDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallDir).TrimEnd('\')

    if ($Version) {
        if (-not $Version.StartsWith('v')) { $Version = "v$Version" }
        if ($Version -notmatch '^v\d+\.\d+\.\d+$') { throw "version must look like v1.2.3, got $Version" }
    }

    if ($PSVersionTable.PSVersion.Major -ge 6 -and -not $IsWindows) {
        throw 'install.ps1 is for Windows; on Linux and macOS, use install.sh'
    }

    # PowerShell 5.1 on older .NET does not offer TLS 1.2 by default.
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
    }

    # OSArchitecture reports the machine, not the process, so an x64 shell on
    # Windows 11 on ARM still gets the arm64 build.
    $osArch = $null
    try {
        $osArch = [string][System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture
    } catch {
        $osArch = $env:PROCESSOR_ARCHITEW6432
        if (-not $osArch) { $osArch = $env:PROCESSOR_ARCHITECTURE }
    }
    # -in compares case-insensitively, so this covers both spellings.
    switch ($osArch) {
        { $_ -in 'X64', 'AMD64' } { $arch = 'x86_64' }
        { $_ -eq 'Arm64' } { $arch = 'arm64' }
        default { throw "no prebuilt falcon for Windows on $osArch" }
    }

    $tmp = Join-Path ([System.IO.Path]::GetTempPath()) ("falcon-install-" + [guid]::NewGuid())
    New-Item -ItemType Directory -Path $tmp | Out-Null
    try {
        # Without -Version, read the latest release's checksums.txt and take
        # the version from the archive name, so the zip below comes from the
        # same release even if a newer one is published in between.
        if ($Version) {
            $releaseUrl = "$baseUrl/download/$Version"
        } else {
            $releaseUrl = "$baseUrl/latest/download"
        }
        $sums = Join-Path $tmp 'checksums.txt'
        try {
            Invoke-WebRequest -UseBasicParsing -Uri "$releaseUrl/checksums.txt" -OutFile $sums
        } catch {
            throw "could not download $releaseUrl/checksums.txt: $($_.Exception.Message)"
        }

        $suffix = "-windows-$arch.zip"
        if ($Version) {
            $pattern = '^falcon-cli-' + [regex]::Escape($Version.Substring(1) + $suffix) + '$'
        } else {
            $pattern = '^falcon-cli-\d+\.\d+\.\d+' + [regex]::Escape($suffix) + '$'
        }
        $entries = @(Get-Content $sums | ForEach-Object {
                $fields = $_.Trim() -split '\s+'
                if ($fields.Count -eq 2 -and $fields[1] -match $pattern) {
                    [pscustomobject]@{ Sum = $fields[0].ToLower(); Name = $fields[1] }
                }
            })
        if ($entries.Count -eq 0) { throw "$releaseUrl/checksums.txt has no falcon-cli archive for windows-$arch" }
        if ($entries.Count -gt 1) { throw "$releaseUrl/checksums.txt has more than one falcon-cli archive for windows-$arch" }

        $archive = $entries[0].Name
        $expected = $entries[0].Sum
        $Version = 'v' + $archive.Substring('falcon-cli-'.Length, $archive.Length - 'falcon-cli-'.Length - $suffix.Length)
        $plainVersion = $Version.Substring(1)

        $exe = Join-Path $InstallDir 'falcon.exe'
        $current = $null
        if (Test-Path $exe) {
            try { $current = (& $exe version 2>$null | Out-String).Trim() } catch { $current = $null }
        }

        if ($current -eq $plainVersion) {
            Write-Host "falcon $plainVersion is already installed in $InstallDir."
        } else {
            $zip = Join-Path $tmp $archive
            $url = "$baseUrl/download/$Version/$archive"
            Write-Host "Downloading $url"
            try {
                Invoke-WebRequest -UseBasicParsing -Uri $url -OutFile $zip
            } catch {
                throw "could not download ${url}: $($_.Exception.Message)"
            }

            $actual = (Get-FileHash $zip -Algorithm SHA256).Hash.ToLower()
            if ($actual -ne $expected) {
                throw "checksum mismatch for ${archive}: checksums.txt has $expected, the download is $actual"
            }
            Write-Host 'Checksum matches checksums.txt.'

            $extract = Join-Path $tmp 'extract'
            Expand-Archive -Path $zip -DestinationPath $extract
            $newExe = Join-Path $extract 'falcon.exe'
            if (-not (Test-Path $newExe)) { throw "$archive has no falcon.exe binary" }

            New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
            Copy-Item $newExe $exe -Force

            $got = (& $exe version | Out-String).Trim()
            if ($got -ne $plainVersion) { throw "$exe reports version '$got', expected $plainVersion" }
            Write-Host "Installed falcon $plainVersion to $exe."
        }

        $onPath = @($env:Path -split ';' | Where-Object { $_ -and ($_.TrimEnd('\') -eq $InstallDir) }).Count -gt 0
        if (-not $NoModifyPath) {
            $userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
            $userDirs = @($userPath -split ';' | Where-Object { $_ })
            if (-not ($userDirs | Where-Object { $_.TrimEnd('\') -eq $InstallDir })) {
                [Environment]::SetEnvironmentVariable('Path', (($userDirs + $InstallDir) -join ';'), 'User')
                Write-Host "Added $InstallDir to your user PATH. Open a new terminal to pick it up."
            }
            if (-not $onPath) { $env:Path = "$env:Path;$InstallDir" }
        } elseif (-not $onPath) {
            Write-Warning "$InstallDir is not on your PATH; add it, or run $exe"
        }

        $found = Get-Command falcon -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($found -and $found.Source -ne $exe) {
            Write-Warning "falcon on your PATH is $($found.Source), which comes before $exe"
        }
    } finally {
        Remove-Item -Recurse -Force $tmp -ErrorAction SilentlyContinue
    }
}

Install-Falcon -Version $Version -InstallDir $InstallDir -NoModifyPath $NoModifyPath.IsPresent
