# JDK 21, PowerShell 7 and a local pinned SignServer image.
param([Parameter(Mandatory)][string]$ProviderDir,
      [Parameter(Mandatory)][string]$ServerLib)
$ErrorActionPreference = 'Stop'
$PSNativeCommandUseErrorActionPreference = $false
function Invoke-Docker {
    & docker @args
    if ($LASTEXITCODE) { throw "Docker failed: $($args[0])" }
}
$im='keyfactor/signserver-ce@sha256:f8d64caeaea9424383651c254352f6d2e144a86787c854937b22191e520e08e1'
$cn='synthetic-validation-'+[guid]::NewGuid().ToString('N')
$root='/opt/keyfactor'
$cli="$root/signserver/bin/signserver"
$staging=Get-Item -LiteralPath $ProviderDir
$w=$staging.FullName
$dir=Join-Path ([IO.Path]::GetTempPath()) $cn
$created=$false
Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory $dir | Out-Null
    $cp="$dir;$w\bcprov.jar;$w\bcpkix.jar;$w\bcutil.jar;$ServerLib\*"
    javac -proc:none -cp $cp -d $dir PkixExplicitInterop.java ServerCrlInterop.java WorkerHttpFixture.java
    if($LASTEXITCODE){throw 'Fixture compilation failed'}
    java -cp $cp WorkerHttpFixture multi-cases.vec pkix.vec $dir
    if($LASTEXITCODE){throw 'Fixture generation failed'}
    Copy-Item SyntheticCrlHttp.java $dir
    foreach($worker in 7011..7030){
        Copy-Item "$dir\$worker\4.crl" "$dir\$worker\root.crl"
        Copy-Item "$dir\$worker\5.crl" "$dir\$worker\leaf.crl"
    }
    $opts=@('run','-d','--name',$cn,'--network','none','--hostname','localhost','-e','TLS_SETUP_ENABLED=simple','-e','JAVA_TOOL_OPTIONS=-Dorg.bouncycastle.ozmst.algorithm2.config=/tmp/synthetic-profiles.properties')
    foreach($lib in 'bcprov','bcutil','bcpkix'){
    foreach($target in "$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib.jar","$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib/main/$lib-jdk18on-1.83.jar","$root/signserver/lib/ext/$lib-jdk18on-1.84.jar"){
    $opts+='--mount',"type=bind,source=$($staging.FullName)\$lib.jar,target=$target,readonly"
    }}
    $opts+='--mount',"type=bind,source=$w\synthetic-profiles.properties,target=/tmp/synthetic-profiles.properties,readonly"
    Invoke-Docker @opts $im | Out-Null
    $created=$true
    Invoke-Docker cp $dir "${cn}:/tmp/http-wildfly"
    Invoke-Docker exec -d $cn sh -c 'cd /tmp/http-wildfly && java SyntheticCrlHttp.java . > /tmp/issuer-fetch.log 2>&1'
    $endpoint='http://localhost:8080/signserver/ValidationWSService/ValidationWS'
    for($i=0; $i -lt 90; ++$i){
        $ready = & docker exec $cn curl -fsS --max-time 5 "${endpoint}?wsdl" 2>$null
        if(!$LASTEXITCODE -and ($ready -match 'ValidationWSService')){break}
        Start-Sleep -Seconds 3
    }
    if($i -eq 90){throw 'ValidationWS startup timeout'}
    Invoke-Docker exec $cn $cli setproperties /tmp/http-wildfly/worker.properties | Out-Null
    Invoke-Docker exec $cn $cli reload all | Out-Null
    foreach($worker in 7011..7030){
        foreach($id in 5,6,7,5){
            Invoke-Docker cp "$dir\$worker\$id.crl" "${cn}:/tmp/http-wildfly/$worker/leaf.crl"
            [xml]$reply=(Invoke-Docker exec $cn curl -fsS --max-time 20 -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: ""' --data-binary "@/tmp/http-wildfly/$worker/validate.xml" $endpoint) -join "`n"
            $decision=$reply.SelectSingleNode("//*[local-name()='isValidResponse']/return")
            $expected=if($id -eq 5){'VALID'}else{'DONTVERIFY'}
            $reason=switch($id){5 {'Trust anchor'} 6 {'Certificate revocation after'} 7 {'Cannot verify CRL'}}
            if(!$decision -or $decision.status -ne $expected -or $decision.statusMessage -notmatch $reason){
                throw "Unexpected response for list $id, $($decision.status) $($decision.statusMessage)"
            }
            "Worker $worker list $id $expected ($reason)"
        }
    }
    $fetches=Invoke-Docker exec $cn cat /tmp/issuer-fetch.log
    foreach($worker in 7011..7030){
        foreach($uri in "/$worker/root.crl","/$worker/leaf.crl"){
            if(@($fetches | Where-Object {$_ -eq $uri}).Count -ne 4){throw "Expected four GETs for $uri"}
        }
    }
    'ValidationWS passed 80 decisions and 160 HTTP fetches'
} finally {
    if($created){ & docker rm -f $cn | Out-Null }
    Pop-Location
    if(Test-Path -LiteralPath $dir){Remove-Item -LiteralPath $dir -Recurse -Force}
}
