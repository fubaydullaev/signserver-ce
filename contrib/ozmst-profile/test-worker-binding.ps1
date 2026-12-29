# Only for the disposable isolated 7.7.1 deployment. PowerShell 7.4+, JDK 21.
#Requires -Version 7.4
param([Parameter(Mandatory)][string]$ProviderDir,
      [Parameter(Mandatory)][string]$ServerLib,
      [Parameter(Mandatory)][string]$PatchedServer)
$ErrorActionPreference='Stop'
$PSNativeCommandUseErrorActionPreference=$false
$im='keyfactor/signserver-ce@sha256:f8d64caeaea9424383651c254352f6d2e144a86787c854937b22191e520e08e1'
$cn='synthetic-worker-'+[guid]::NewGuid().ToString('N')
$root='/opt/keyfactor'
$cli="$root/signserver/bin/signserver"
$bundle=(Get-Item -LiteralPath $ProviderDir).FullName
$staging=Get-Item $bundle
$patched=(Get-Item -LiteralPath $PatchedServer).FullName
$lib=(Get-Item -LiteralPath $ServerLib).FullName
$out=Join-Path ([IO.Path]::GetTempPath()) $cn
$run=Join-Path $out public
$created=$false
$src="$PSScriptRoot/../../signserver/modules/SignServer-Module-CMSSigner/src/main/java/org/signserver/module/cmssigner"
$cp="$out;$bundle\bcprov.jar;$bundle\bcutil.jar;$bundle\bcpkix.jar;$patched;$lib\*"

function SCLI {
    $null=docker exec $cn $cli @args 2>&1
    if($LASTEXITCODE){throw "CLI failed: $($args[0])"}
}
function MismatchCount {
    $log=docker logs --tail 500 $cn 2>&1
    if($LASTEXITCODE){throw 'Cannot read application diagnostics'}
    return @($log | Where-Object {$_ -match 'signing key mismatch'}).Count
}
function Switch-TestKey($alias){
@("WORKER7102.DEFAULTKEY=$alias","WORKER7103.DEFAULTKEY=$alias") | docker exec -i $cn sh -c 'cat >/tmp/synthetic-alias.properties'
if($LASTEXITCODE){throw 'alias setup failed'}
SCLI setproperties /tmp/synthetic-alias.properties
SCLI reload all
}

function Verify-Worker($label){
java "-Dorg.bouncycastle.ozmst.algorithm2.config=$bundle\synthetic-profiles.properties" -cp $cp WorkerBindingCertificate $run $label
if($LASTEXITCODE){throw 'Binding verification failed'}
}

function Post-Synthetic($label) {
foreach($type in 'Plain','CMS'){
 $file="$label-$type.bin".ToLowerInvariant()
 $before=MismatchCount
 $status=docker exec $cn curl -ksS --max-time 25 -o "/tmp/$file" -w '%{http_code} %{size_download}' -F "workerName=Synthetic${type}Signer" -F 'file=@/tmp/message.txt' https://127.0.0.1:8443/signserver/process
 if($LASTEXITCODE){throw 'curl failed'}
 if($label -eq 'replacement') {
    if($status -notmatch '^500 ' -or (MismatchCount) -le $before){throw "Missing rejection for $type ($status)"}
    docker exec $cn grep -q '<html' "/tmp/$file"
    if($LASTEXITCODE){throw 'Unexpected error body'}
 } else {
    if($status -notmatch '^200 '){throw "Signing failed: $label $type ($status)"}
    docker exec $cn cat "/tmp/$file" > "$run\$file"
    if($LASTEXITCODE){throw 'Response transfer failed'}
 }
 "$label $type $status"
}
}

try {
    New-Item -ItemType Directory -Path $run -Force | Out-Null
    javac -proc:none -cp $cp -d $out "$src/OzmstSignerBinding.java" "$src/PlainSigner.java" "$src/CMSSigner.java" "$PSScriptRoot/WorkerBindingCertificate.java"
    if($LASTEXITCODE){throw 'Worker compilation failed'}
$module='SignServer-Module-CMSSigner-7.7.1.jar'
$server='SignServer-Server-7.7.1.jar'
Copy-Item "$lib\$module" "$out\$module"
$classes=Get-ChildItem "$out\org\signserver\module\cmssigner" -Filter '*.class' | ? { $_.Name -match '^(PlainSigner|CMSSigner|OzmstSignerBinding)(\$.*)?\.class$' }
$patch=@()
foreach($c in $classes){$patch+='-C',$out,("org/signserver/module/cmssigner/"+$c.Name)}
jar uf "$out\$module" @patch
if($LASTEXITCODE){throw 'JAR creation failed'}
$w=$staging.FullName
$opts=@('run','-d','--name',$cn,'--network','none','--hostname','localhost','-e','TLS_SETUP_ENABLED=simple','-e','JAVA_TOOL_OPTIONS=-Dorg.bouncycastle.ozmst.algorithm2.config=/tmp/synthetic-profiles.properties')
foreach($lib in 'bcprov','bcutil','bcpkix'){
foreach($target in "$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib.jar","$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib/main/$lib-jdk18on-1.83.jar","$root/signserver/lib/ext/$lib-jdk18on-1.84.jar"){
$opts+='--mount',"type=bind,source=$($staging.FullName)\$lib.jar,target=$target,readonly"
}}
$opts+='--mount',"type=bind,source=$w\synthetic-profiles.properties,target=/tmp/synthetic-profiles.properties,readonly"
$opts+='--mount',"type=bind,source=$out\$module,target=$root/signserver/lib/$module,readonly"
$opts+='--mount',"type=bind,source=$patched,target=$root/signserver/lib/$server,readonly"

docker @opts $im | Out-Null
if($LASTEXITCODE){throw 'Container startup failed'}
$created=$true
for($attempt=0; $attempt -lt 75; ++$attempt){
    $ready=docker exec $cn $cli getstatus brief all 2>&1
    if(!$LASTEXITCODE -and ($ready -match 'Current version of server is')){break}
    Start-Sleep -Seconds 3
}
if($attempt -eq 75){throw 'Worker startup timed out'}
$password=[guid]::NewGuid().ToString('N')
$props=@"
WORKER7101.TYPE=CRYPTO_WORKER
WORKER7101.IMPLEMENTATION_CLASS=org.signserver.server.signers.CryptoWorker
WORKER7101.CRYPTOTOKEN_IMPLEMENTATION_CLASS=org.signserver.server.cryptotokens.KeystoreCryptoToken
WORKER7101.NAME=SyntheticBindingToken
WORKER7101.KEYSTORETYPE=INTERNAL
WORKER7101.KEYSTOREPASSWORD=$password
WORKER7101.DEFAULTKEY=original
"@
foreach($i in 7102,7103){
 $impl=if($i -eq 7102){'PlainSigner'}else{'CMSSigner'}
 $props+="`nWORKER$i.TYPE=PROCESSABLE`nWORKER$i.IMPLEMENTATION_CLASS=org.signserver.module.cmssigner.$impl`nWORKER$i.NAME=Synthetic$impl`nWORKER$i.AUTHTYPE=NOAUTH`nWORKER$i.CRYPTOTOKEN=SyntheticBindingToken`nWORKER$i.DEFAULTKEY=original`nWORKER$i.SIGNATUREALGORITHM=1.2.860.3.15.2.1.2.2.2.2`nWORKER$i.DISABLEKEYUSAGECOUNTER=true`n"
}
$props | docker exec -i $cn sh -c 'umask 077; cat > /tmp/binding.properties'
if($LASTEXITCODE){throw 'properties failed'}
SCLI setproperties /tmp/binding.properties
SCLI setproperty 7101 SIGNATUREALGORITHM 1.2.860.3.15.2.1.2.2.2.2
SCLI reload 7101
foreach($name in 'original','replacement'){
 SCLI generatekey 7101 -keyalg 1.2.860.3.15.2.1.2.1 -keyspec 1.2.860.3.15.2.1.2.1.1 -alias $name
}
SCLI reload 7102
SCLI generatecertreq 7102 CN=SyntheticWorker 1.2.860.3.15.2.1.2.2.2.2 /tmp/original.csr -alias original
docker exec $cn cat /tmp/original.csr > "$run\original.csr"

if($LASTEXITCODE){throw 'CSR transfer failed'}
java "-Dorg.bouncycastle.ozmst.algorithm2.config=$bundle\synthetic-profiles.properties" -cp $cp WorkerBindingCertificate $run
if($LASTEXITCODE){throw 'fixture'}
foreach($file in 'chain.pem','message.txt'){docker cp "$run\$file" "${cn}:/tmp/$file"; if($LASTEXITCODE){throw "Copy failed: $file"}}
foreach($id in 7102,7103){SCLI uploadsignercertificatechain $id GLOB /tmp/chain.pem}
SCLI reload all

Post-Synthetic original
Verify-Worker original
Switch-TestKey replacement
Post-Synthetic replacement
Switch-TestKey original
Post-Synthetic restored
Verify-Worker restored
} finally {
    if($created){docker rm -f $cn | Out-Null}
    Remove-Item -LiteralPath $out -Recurse -Force
}
