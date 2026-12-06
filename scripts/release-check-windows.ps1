# Release verification for the Windows artifact (release hygiene).
#
# Runs on the build host (windows-latest): the binary is executed for
# its version, audited for dynamically linked VC++ runtime DLLs, and
# scanned byte-precisely for the checkout and cargo-home paths that the
# build remaps away. Fails closed: any missing tool or unexpected result
# is a packaging failure, never a warning.
#
# Usage (see .github/workflows/release.yml):
#   pwsh -NoProfile -File scripts/release-check-windows.ps1 `
#     -Binary target/x86_64-pc-windows-msvc/release/xproxy.exe `
#     -ExpectedVersion 3.0.0 `
#     -RepoRoot D:\a\xproxy\xproxy `
#     -CargoHome C:\Users\runneradmin\.cargo

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string]$Binary,
    [Parameter(Mandatory = $true)] [string]$ExpectedVersion,
    # Windows-native (backslash) forms of the roots remapped at build time.
    [Parameter(Mandatory = $true)] [string]$RepoRoot,
    [Parameter(Mandatory = $true)] [string]$CargoHome
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    Write-Host "FAIL: $Message"
    exit 1
}

function Pass([string]$Message) {
    Write-Host "PASS: $Message"
}

# ---------------------------------------------------------------------------
# 1) A non-empty PE image.
# ---------------------------------------------------------------------------
if (-not (Test-Path -LiteralPath $Binary)) {
    Fail "artifact missing: $Binary"
}
$item = Get-Item -LiteralPath $Binary
if ($item.Length -le 0) {
    Fail "artifact is empty: $($item.FullName)"
}
$stream = [IO.File]::OpenRead($item.FullName)
try {
    $head = New-Object byte[] 2
    if ($stream.Read($head, 0, 2) -ne 2) {
        Fail "cannot read the artifact header"
    }
    if ($head[0] -ne 0x4D -or $head[1] -ne 0x5A) {
        Fail "artifact does not begin with the MZ (PE) magic"
    }
}
finally {
    $stream.Dispose()
}
Pass "artifact is a non-empty PE image ($($item.Length) bytes)"

# ---------------------------------------------------------------------------
# 2) The real binary answers the version request exactly.
# ---------------------------------------------------------------------------
$versionOutput = (& $item.FullName version 2>&1 | Out-String).Trim()
if ($LASTEXITCODE -ne 0) {
    Fail "xproxy version exited with ${LASTEXITCODE}: $versionOutput"
}
$expected = "xproxy $ExpectedVersion"
if ($versionOutput -ne $expected) {
    Fail "version output '$versionOutput' != '$expected'"
}
Pass $versionOutput

# ---------------------------------------------------------------------------
# 3) CRT audit: the artifact is crt-static, so it must not import the
#    dynamically linked VC++ runtime (VCRUNTIME/MSVCP/MSVCR). Ordinary
#    Windows system DLLs stay allowed — this check proves the static CRT,
#    not a zero-dependency binary.
# ---------------------------------------------------------------------------
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
if (-not (Test-Path -LiteralPath $vswhere)) {
    Fail 'vswhere.exe not found; cannot locate dumpbin for the CRT audit'
}
$dumpbin = @(
    & $vswhere -latest -products * -find 'VC\Tools\MSVC\*\bin\Hostx64\x64\dumpbin.exe'
) | Where-Object { $_ } | Select-Object -First 1
if (-not $dumpbin -or -not (Test-Path -LiteralPath $dumpbin)) {
    Fail 'dumpbin.exe not found via vswhere; cannot audit the imports'
}
$dependents = & $dumpbin /DEPENDENTS $item.FullName 2>&1 | Out-String
$imports = @(
    foreach ($token in ($dependents -split '\s+')) {
        if ($token -imatch '^[A-Za-z0-9_.@-]+\.dll$') {
            $token.ToLowerInvariant()
        }
    }
)
if ($imports.Count -eq 0) {
    Fail "no .dll imports parsed from dumpbin; audit input was:`n$dependents"
}
$forbidden = $imports | Where-Object {
    $_ -match '^(vcruntime\d*(_app|_1)?d?|msvcp\d+d?|msvcr\d+d?)\.dll$'
}
if ($forbidden) {
    Fail "dynamic VC++ runtime DLLs linked: $($forbidden -join ', ')"
}
Write-Host "     imports: $($imports -join ', ')"
Pass "no dynamic VC++ runtime among $($imports.Count) imports"

# ---------------------------------------------------------------------------
# 4) Path hygiene: a byte-exact scan (no regular expressions and no
#    newline-aware text grep) for the raw checkout and cargo-home roots.
#    The build remaps both away; leftovers would identify the build
#    machine the way a leaked /home/<user> would on Linux.
# ---------------------------------------------------------------------------
$bytes = [IO.File]::ReadAllBytes($item.FullName)
# ISO-8859-1 maps every byte to exactly one code point, so containment
# below compares the raw bytes: an ASCII path can hide nowhere, and no
# decoding or newline handling can soften the match.
$blob = [Text.Encoding]::GetEncoding('ISO-8859-1').GetString($bytes)
foreach ($root in @($RepoRoot, $CargoHome)) {
    if ($root -and $blob.Contains($root)) {
        Fail "local path leaked into the binary: $root"
    }
}
Pass 'no workspace or cargo-home path embedded in the binary'
