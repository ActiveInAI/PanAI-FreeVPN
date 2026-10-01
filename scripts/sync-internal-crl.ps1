param(
    [ValidateSet('CurrentUser','LocalMachine')][string]$Scope='CurrentUser',
    [string]$Url='https://status.in.arch-gpt.com/upload/archgpt-pki/ca.crl',
    [string]$InputFile,
    [string]$RootCertificateFile,
    [switch]$ValidateOnly,
    [switch]$InstallMachine
)
$ErrorActionPreference='Stop'
$expected='3981A7943D7C5347FED0E874D1BD26FC83348DD35634A835F07BA06C64507545'
function Get-InternalRoot([string]$Location) {
    foreach($cert in Get-ChildItem "Cert:\$Location\Root") {
        $sha=[Security.Cryptography.SHA256]::Create()
        try {$fp=([BitConverter]::ToString($sha.ComputeHash($cert.RawData))).Replace('-','')} finally {$sha.Dispose()}
        if($fp -eq $expected) {return $cert}
    }
    return $null
}
if($InstallMachine) {$Scope='LocalMachine'}
$root=Get-InternalRoot $Scope
if($InstallMachine -and -not $root) {$root=Get-InternalRoot 'CurrentUser'}
if(-not $root -and $RootCertificateFile) {
    $candidate=[Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile((Resolve-Path $RootCertificateFile))
    $sha=[Security.Cryptography.SHA256]::Create()
    try {$fp=([BitConverter]::ToString($sha.ComputeHash($candidate.RawData))).Replace('-','')} finally {$sha.Dispose()}
    if($fp -ne $expected -or $candidate.HasPrivateKey) {throw 'Bootstrap input is not the pinned public root certificate'}
    $root=$candidate
}
if(-not $root) {throw 'Pinned internal root is not trusted in the requested scope'}
if($Scope -eq 'LocalMachine' -and -not $ValidateOnly) {
    $principal=[Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
    if(-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'Machine-wide installation requires an elevated PowerShell terminal'
    }
}
if($InstallMachine) {
    $machinePolicy=Get-ExecutionPolicy -Scope MachinePolicy
    if($machinePolicy -eq 'Undefined') {$machinePolicy=Get-ExecutionPolicy -Scope LocalMachine}
    if($machinePolicy -notin @('RemoteSigned','Unrestricted')) {
        throw 'Machine policy requires a signed deployment; policy will not be changed'
    }
    $dir=Join-Path $env:ProgramData 'ArchGPT-InternalPKI'
    if(Test-Path $dir) {throw 'Destination exists; review previous installation before replacing it'}
    if(Get-ScheduledTask -TaskName 'ArchGPT-InternalCRL' -ErrorAction SilentlyContinue) {
        throw 'Refresh task already exists; review it before replacing it'
    }
}
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class ArchGPTCrlNative {
 [StructLayout(LayoutKind.Sequential)] public struct CRL_CONTEXT {
  public uint dwCertEncodingType; public IntPtr pbCrlEncoded; public uint cbCrlEncoded;
  public IntPtr pCrlInfo; public IntPtr hCertStore;
 }
 [DllImport("crypt32.dll",SetLastError=true)] public static extern IntPtr CertCreateCRLContext(uint enc,byte[] data,uint size);
 [DllImport("crypt32.dll",SetLastError=true)] public static extern bool CryptVerifyCertificateSignatureEx(IntPtr prov,uint enc,uint subjectType,IntPtr subject,uint issuerType,IntPtr issuer,uint flags,IntPtr extra);
 [DllImport("crypt32.dll")] public static extern int CertVerifyCRLTimeValidity(IntPtr time,IntPtr info);
 [DllImport("crypt32.dll",SetLastError=true,CharSet=CharSet.Unicode)] public static extern IntPtr CertOpenStore(IntPtr provider,uint enc,IntPtr prov,uint flags,string name);
 [DllImport("crypt32.dll",SetLastError=true)] public static extern bool CertAddCRLContextToStore(IntPtr store,IntPtr context,uint disposition,IntPtr output);
 [DllImport("crypt32.dll")] public static extern bool CertFreeCRLContext(IntPtr context);
 [DllImport("crypt32.dll")] public static extern bool CertCloseStore(IntPtr store,uint flags);
}
'@
if($InputFile) {
    $bytes=[IO.File]::ReadAllBytes((Resolve-Path $InputFile))
} else {
    # The default TLS handler verifies hostname and trust. The payload is also
    # independently authenticated against the pinned issuer before store writes.
    $handler=[Net.Http.HttpClientHandler]::new()
    $handler.UseProxy=$false
    $client=[Net.Http.HttpClient]::new($handler)
    $client.Timeout=[TimeSpan]::FromSeconds(15)
    try {$bytes=$client.GetByteArrayAsync($Url).GetAwaiter().GetResult()} finally {$client.Dispose()}
}
if($bytes.Length -gt 1048576) {throw 'CRL exceeds the configured size limit'}
$ctx=[ArchGPTCrlNative]::CertCreateCRLContext(1,$bytes,$bytes.Length)
if($ctx -eq [IntPtr]::Zero) {throw 'Invalid DER CRL'}
$store=[IntPtr]::Zero
try {
    if(-not [ArchGPTCrlNative]::CryptVerifyCertificateSignatureEx([IntPtr]::Zero,1,3,$ctx,2,$root.Handle,1,[IntPtr]::Zero)) {
        throw 'CRL signature does not match the pinned CA'
    }
    $info=[Runtime.InteropServices.Marshal]::PtrToStructure($ctx,[type][ArchGPTCrlNative+CRL_CONTEXT])
    if([ArchGPTCrlNative]::CertVerifyCRLTimeValidity([IntPtr]::Zero,$info.pCrlInfo) -ne 0) {
        throw 'CRL is expired or not yet valid'
    }
    if($ValidateOnly) {Write-Output 'PASS CRL issuer signature and validity'; return}
    if($InstallMachine -and -not (Get-InternalRoot 'LocalMachine')) {
        $roots=[Security.Cryptography.X509Certificates.X509Store]::new('Root','LocalMachine')
        try {$roots.Open('ReadWrite');$roots.Add([Security.Cryptography.X509Certificates.X509Certificate2]::new($root.RawData))} finally {$roots.Dispose()}
    }
    $flags=if($Scope -eq 'LocalMachine') {0x20000} else {0x10000}
    $store=[ArchGPTCrlNative]::CertOpenStore([IntPtr]10,0,[IntPtr]::Zero,$flags,'CA')
    if($store -eq [IntPtr]::Zero) {throw 'Unable to open the selected CA store'}
    $ok=[ArchGPTCrlNative]::CertAddCRLContextToStore($store,$ctx,6,[IntPtr]::Zero)
    if(-not $ok) {
        $errorCode=[Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if($errorCode -ne -2146885627) {throw ('CRL installation failed: '+$errorCode)}
        Write-Output 'PASS existing CRL is as new or newer; store not downgraded'
    } else {Write-Output ('PASS CRL updated: '+$Scope)}
} finally {
    if($store -ne [IntPtr]::Zero) {[ArchGPTCrlNative]::CertCloseStore($store,0) | Out-Null}
    [ArchGPTCrlNative]::CertFreeCRLContext($ctx) | Out-Null
}
if($InstallMachine) {
    [IO.Directory]::CreateDirectory($dir) | Out-Null
    & "$env:WINDIR\System32\icacls.exe" $dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
    if($LASTEXITCODE -ne 0) {throw 'Unable to protect machine refresh script directory'}
    & "$env:WINDIR\System32\icacls.exe" $dir /setowner '*S-1-5-32-544' | Out-Null
    if($LASTEXITCODE -ne 0) {throw 'Unable to protect directory ownership'}
    $script=Join-Path $dir 'sync-internal-crl.ps1'
    Copy-Item -LiteralPath $PSCommandPath -Destination $script
    & "$env:WINDIR\System32\icacls.exe" $script /setowner '*S-1-5-32-544' | Out-Null
    if($LASTEXITCODE -ne 0) {throw 'Unable to protect refresh script ownership'}
    $exe=Join-Path $PSHOME 'pwsh.exe'
    $action=New-ScheduledTaskAction -Execute $exe -Argument ('-NoProfile -NonInteractive -File "'+$script+'" -Scope LocalMachine')
    $triggers=@((New-ScheduledTaskTrigger -Daily -At '03:30'),(New-ScheduledTaskTrigger -AtStartup))
    $settings=New-ScheduledTaskSettingsSet -ExecutionTimeLimit (New-TimeSpan -Minutes 1) -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
    Register-ScheduledTask -TaskName 'ArchGPT-InternalCRL' -Action $action -Trigger $triggers -Settings $settings -User 'SYSTEM' -RunLevel Highest | Out-Null
    Write-Output 'PASS machine-wide CRL refresh task installed; no reboot requested'
}
