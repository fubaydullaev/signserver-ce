# Run with PowerShell 7 and a local Docker engine. Only disposable test containers are used.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$PSNativeCommandUseErrorActionPreference = $false
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE -ne 0) { throw "Docker command failed: $($args[0])" }
}
function Wait-Application {
    param([string[]]$Command, [string]$ReadyPattern)
    for ($attempt = 0; $attempt -lt 60; $attempt++) {
        if ((& docker inspect --format '{{.State.Status}}' $container) -ne 'running') {
            throw 'Test application container stopped during startup'
        }
        $output = & docker exec $container @Command 2>&1
        if ($LASTEXITCODE -eq 0 -and ($output -join "`n") -match $ReadyPattern) { return }
        Start-Sleep -Seconds 5
    }
    throw 'Application CLI did not become ready'
}
$container = 'ozmst-deployment-test-' + [Guid]::NewGuid().ToString('N').Substring(0,12)
$directory = Join-Path ([IO.Path]::GetTempPath()) $container
New-Item -ItemType Directory -Path $directory | Out-Null
$password = [Guid]::NewGuid().ToString('N')
$created = $false
try {
    Invoke-Docker run -d --name $container --network none --hostname localhost -e TLS_SETUP_ENABLED=simple 'keyfactor/signserver-ce@sha256:f8d64caeaea9424383651c254352f6d2e144a86787c854937b22191e520e08e1' | Out-Null
    $created = $true
    $cli = '/opt/keyfactor/signserver/bin/signserver'
    Wait-Application @($cli, 'getstatus', 'brief', 'all') 'Current version of server is'
    $properties = @"
WORKER7001.TYPE=CRYPTO_WORKER
WORKER7001.IMPLEMENTATION_CLASS=org.signserver.server.signers.CryptoWorker
WORKER7001.CRYPTOTOKEN_IMPLEMENTATION_CLASS=org.signserver.server.cryptotokens.KeystoreCryptoToken
WORKER7001.NAME=OzmstLocalToken
WORKER7001.KEYSTORETYPE=INTERNAL
WORKER7001.KEYSTOREPASSWORD=$password
WORKER7001.DEFAULTKEY=baseline
WORKER7002.TYPE=PROCESSABLE
WORKER7002.IMPLEMENTATION_CLASS=org.signserver.module.cmssigner.PlainSigner
WORKER7002.NAME=OzmstBaselineSigner
WORKER7002.AUTHTYPE=NOAUTH
WORKER7002.CRYPTOTOKEN=OzmstLocalToken
WORKER7002.DEFAULTKEY=baseline
WORKER7002.NOCERTIFICATES=true
WORKER7002.SIGNATUREALGORITHM=SHA256withRSA
WORKER7002.DISABLEKEYUSAGECOUNTER=true
"@
    $config = Join-Path $directory 'worker.properties'
    [IO.File]::WriteAllText($config, $properties)
    Invoke-Docker cp $config "${container}:/tmp/worker.properties"
    Invoke-Docker exec $container $cli setproperties /tmp/worker.properties
    Invoke-Docker exec $container $cli reload 7001
    Invoke-Docker exec $container $cli generatekey 7001 -keyalg RSA -keyspec 2048 -alias baseline
    Invoke-Docker exec $container $cli reload 7002
    Invoke-Docker exec $container $cli testkey 7001 baseline
    Invoke-Docker exec $container $cli generatecertreq 7002 CN=OzmstBaselineSigner SHA256withRSA /tmp/worker.csr -alias baseline
    $message = Join-Path $directory 'message.txt'
    [IO.File]::WriteAllText($message, 'public synthetic SignServer deployment test')
    Invoke-Docker cp $message "${container}:/tmp/message.txt"
    Invoke-Docker exec $container curl -kfsS -F 'workerName=OzmstBaselineSigner' -F 'file=@/tmp/message.txt' https://127.0.0.1:8443/signserver/process -o /tmp/signature.bin
    $request = Join-Path $directory 'worker.csr'
    $signature = Join-Path $directory 'signature.bin'
    Invoke-Docker cp "${container}:/tmp/worker.csr" $request
    Invoke-Docker cp "${container}:/tmp/signature.bin" $signature
    $csr = [System.Security.Cryptography.X509Certificates.CertificateRequest]::LoadSigningRequestPem(
        [IO.File]::ReadAllText($request), [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    $rsa = $csr.PublicKey.GetRSAPublicKey()
    try {
        if (!$rsa.VerifyData([IO.File]::ReadAllBytes($message), [IO.File]::ReadAllBytes($signature),
            [System.Security.Cryptography.HashAlgorithmName]::SHA256,
            [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)) { throw 'Worker signature invalid' }
    } finally { $rsa.Dispose() }
    $result = & docker exec $container $cli generatekey 7001 -keyalg 1.2.860.3.15.2.1.2.1 -keyspec 1.2.860.3.15.2.1.2.1.1 -alias ozmst-explicit 2>&1
    $code = $LASTEXITCODE
    if ($code -eq 0 -or ($result -join "`n") -notmatch 'NoSuchAlgorithmException: no such algorithm: 1\.2\.860\.3\.15\.2\.1\.2\.1 for provider BC') {
        throw "Unexpected stock provider result: $($result -join '`n')"
    }
    Write-Output 'SignServer deployment: RSA worker signature independently verified; OZmSt key generation rejected at BC key OID registration.'
} finally {
    if ($created) { & docker rm -f $container | Out-Null }
    $resolved = [IO.Path]::GetFullPath($directory)
    $expected = [IO.Path]::GetFullPath((Join-Path ([IO.Path]::GetTempPath()) $container))
    if ($resolved -eq $expected -and (Split-Path -Leaf $resolved) -eq $container) {
        Remove-Item -LiteralPath $resolved -Recurse -Force
    }
}
