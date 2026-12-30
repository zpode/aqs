# Authenticode-signs a file with a code-signing certificate you hold, and fails unless Windows trusts the result.
param(
    [Parameter(Mandatory)][string]$Path,
    [Parameter(Mandatory)][System.Security.Cryptography.X509Certificates.X509Certificate2]$Certificate,
    # A timestamp keeps the signature valid after the certificate expires.
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$arguments = @{ FilePath = $Path; Certificate = $Certificate; HashAlgorithm = 'SHA256' }
if ($TimestampServer) { $arguments.TimestampServer = $TimestampServer }
$result = Set-AuthenticodeSignature @arguments
if ($result.Status -ne 'Valid') {
    throw "Signing did not produce a trusted signature: $($result.Status). $($result.StatusMessage)"
}
