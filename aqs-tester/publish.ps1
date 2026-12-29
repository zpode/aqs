# Builds a single self-contained exe in .\publish (no .NET install needed on the target PC).
# Pass the thumbprint of a code-signing certificate in Cert:\CurrentUser\My to Authenticode-sign it.
param([string]$CertificateThumbprint)
$ErrorActionPreference = 'Stop'
# A runtime-specific restore rewrites these lock files, so they are put back afterwards.
$locks = @(
    (Join-Path $PSScriptRoot '..\src\System.Aqs.Cipher\packages.lock.json'),
    (Join-Path $PSScriptRoot 'src\packages.lock.json'))
$saved = @{}
foreach ($lock in $locks) { if (Test-Path $lock) { $saved[$lock] = [IO.File]::ReadAllBytes($lock) } }
try {
    dotnet publish "$PSScriptRoot\src\AqsConsole.csproj" -c Release -r win-x64 --self-contained `
        -p:PublishSingleFile=true -p:IncludeNativeLibrariesForSelfExtract=true `
        -p:EnableCompressionInSingleFile=true -p:DebugType=none -o "$PSScriptRoot\publish"
    if ($LASTEXITCODE -ne 0) { throw 'Publish failed.' }
}
finally {
    foreach ($lock in $saved.Keys) { [IO.File]::WriteAllBytes($lock, $saved[$lock]) }
}

$exe = "$PSScriptRoot\publish\AqsConsole.exe"
if ($CertificateThumbprint) {
    $certificate = Get-Item "Cert:\CurrentUser\My\$CertificateThumbprint"
    & "$PSScriptRoot\sign.ps1" -Path $exe -Certificate $certificate
    Write-Host 'Signed.'
}
else {
    Write-Warning 'The exe is NOT code-signed. Do not hand it out as an official build.'
}
# Written after signing, because signing changes the file.
$hash = (Get-FileHash $exe -Algorithm SHA256).Hash.ToLowerInvariant()
Set-Content "$PSScriptRoot\publish\SHA256SUMS" "$hash  AqsConsole.exe" -Encoding ascii
