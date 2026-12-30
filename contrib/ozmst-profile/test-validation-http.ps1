# JDK 21, PowerShell 7 and a local pinned SignServer image.
param([Parameter(Mandatory)][string]$ProviderDir,
      [Parameter(Mandatory)][string]$ServerLib,
      [switch]$Delta,
      [switch]$Rollover,
      [switch]$ReasonPartitions)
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
if($ReasonPartitions){
    if($Rollover -or $Delta){throw 'Choose one matrix'}
    $Rollover=$true
}
if($Rollover -and $Delta){throw 'Choose only one evidence matrix'}
$created=$false
Push-Location $PSScriptRoot
try {
    New-Item -ItemType Directory $dir | Out-Null
    $cp="$dir;$w\bcprov.jar;$w\bcpkix.jar;$w\bcutil.jar;$ServerLib\*"
    javac -proc:none -cp $cp -d $dir PkixExplicitInterop.java ServerCrlInterop.java WorkerHttpFixture.java
    if($LASTEXITCODE){throw 'Fixture compilation failed'}
    $extra=@()
    if($Delta -or $Rollover){
        $source="$PSScriptRoot/../../signserver/modules/SignServer-Server/src/main/java/org/signserver/validationservice/server/CRLValidator.java"
        $server='SignServer-Server-7.7.1.jar'
        javac -proc:none -cp $cp -d $dir $source
        if($LASTEXITCODE){throw 'CRLValidator compilation failed'}
        Copy-Item "$ServerLib\$server" "$dir\$server"
        jar uf "$dir\$server" -C $dir org/signserver/validationservice/server/CRLValidator.class
        if($LASTEXITCODE){throw 'CRLValidator packaging failed'}
        $extra+=if($ReasonPartitions){'--reasons'}elseif($Rollover){'--rollover'}else{'--delta'}
    }
    $evidence=if($Rollover){'linked-lists.vec'}else{'pkix.vec'}
    java -cp $cp WorkerHttpFixture multi-cases.vec $evidence $dir @extra
    if($LASTEXITCODE){throw 'Fixture generation failed'}
    Copy-Item SyntheticCrlHttp.java $dir
    foreach($worker in 7011..7030){
        if($Rollover){continue}
        Copy-Item "$dir\$worker\4.crl" "$dir\$worker\root.crl"
        if($Delta){Copy-Item "$dir\$worker\15.crl" "$dir\$worker\delta.crl"}
        else{Copy-Item "$dir\$worker\5.crl" "$dir\$worker\leaf.crl"}
    }
    $opts=@('run','-d','--name',$cn,'--network','none','--hostname','localhost','-e','TLS_SETUP_ENABLED=simple','-e','JAVA_TOOL_OPTIONS=-Dorg.bouncycastle.ozmst.algorithm2.config=/tmp/synthetic-profiles.properties')
    foreach($lib in 'bcprov','bcutil','bcpkix'){
    foreach($target in "$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib.jar","$root/wildfly-39.0.1.Final/modules/system/layers/base/org/bouncycastle/$lib/main/$lib-jdk18on-1.83.jar","$root/signserver/lib/ext/$lib-jdk18on-1.84.jar"){
    $opts+='--mount',"type=bind,source=$($staging.FullName)\$lib.jar,target=$target,readonly"
    }}
    $opts+='--mount',"type=bind,source=$w\synthetic-profiles.properties,target=/tmp/synthetic-profiles.properties,readonly"
    if($Delta -or $Rollover){
        $opts+='--mount',"type=bind,source=$dir\$server,target=$root/signserver/lib/$server,readonly"
    }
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
        $ids=if($Delta){15,11,13,14,16,11,15,21,24,25,22,23,26}else{5,6,7,5}
        if($Rollover){$ids='18-3','3-4','3-5','3-19','18-6','6-18','7-17','7-8','35-36','6-26','3-18'}
        if($ReasonPartitions){
            $ids='18-9-10','9-10-18','18-9-18','10-18-18','11-10-18','10-12-18',
                 '9-10-14','9-10-15','9-10-13','9-10-19','19-9-10','9-9-10',
                 '9-10-11','11-9-10','10-9-11','9-10-12','10-9-10','10-9-18'
        }
        $path=if($Delta){'delta.crl'}else{'leaf.crl'}
        foreach($id in $ids){
            if($Rollover){
                $left,$right,$third=$id.Split('-')
                if($ReasonPartitions){
                    Invoke-Docker cp "$dir\$worker\$third.crl" "${cn}:/tmp/http-wildfly/$worker/delta.crl"
                }
                Invoke-Docker cp "$dir\$worker\$left.crl" "${cn}:/tmp/http-wildfly/$worker/root.crl"
                Invoke-Docker cp "$dir\$worker\$right.crl" "${cn}:/tmp/http-wildfly/$worker/leaf.crl"
            } elseif($id -ge 21){
                Invoke-Docker cp "$dir\$worker\base-$id.crl" "${cn}:/tmp/http-wildfly/$worker/base.crl"
            }
            if(!$Rollover){Invoke-Docker cp "$dir\$worker\$id.crl" "${cn}:/tmp/http-wildfly/$worker/$path"}
            [xml]$reply=(Invoke-Docker exec $cn curl -fsS --max-time 20 -H 'Content-Type: text/xml; charset=utf-8' -H 'SOAPAction: ""' --data-binary "@/tmp/http-wildfly/$worker/validate.xml" $endpoint) -join "`n"
            $decision=$reply.SelectSingleNode("//*[local-name()='isValidResponse']/return")
            $expected=if($id -in '18-9-10','9-10-18','9-9-10','10-9-10','10-9-18','18-3','3-18','7-8','35-36',5,13,14,15,22){'VALID'}else{'DONTVERIFY'}
            $reason=switch($id){
                6 {'Certificate revocation after'}
                7 {'Cannot verify CRL'}
                11 {'Certificate revocation after'}
                16 {'Cannot verify delta CRL'}
                21 {'Certificate revocation after .*certificateHold'}
                24 {'Certificate revocation after .*certificateHold'}
                25 {'Cannot verify delta CRL'}
                23 {'Certificate revocation after .*keyCompromise'}
                26 {'Certificate revocation after .*keyCompromise'}
                '3-4' {'Certificate revocation after .*keyCompromise'}
                '3-5' {'Certificate revocation after .*cACompromise'}
                '3-19' {'Certificate revocation after .*cACompromise'}
                '18-6' {'Certificate revocation after .*cACompromise'}
                '6-18' {'Certificate revocation after .*cACompromise'}
                '6-26' {'Conflicting signed CRLs'}
                '7-17' {'No CRLs found'}
                '18-9-18' {'status could not be determined'}
                '10-18-18' {'status could not be determined'}
                '11-10-18' {'Certificate revocation after .*keyCompromise'}
                '10-12-18' {'Certificate revocation after .*cACompromise'}
                '9-10-14' {'Certificate revocation after .*keyCompromise'}
                '9-10-15' {'Certificate revocation after .*cACompromise'}
                '9-10-13' {'Certificate revocation after .*cessationOfOperation'}
                '9-10-19' {'Certificate revocation after .*cACompromise'}
                '19-9-10' {'Certificate revocation after .*cACompromise'}
                '9-10-11' {'Conflicting signed CRLs'}
                '11-9-10' {'Conflicting signed CRLs'}
                '10-9-11' {'Conflicting signed CRLs'}
                '9-10-12' {'Conflicting signed CRLs'}
                default {'Trust anchor'}
            }
            if(!$decision -or $decision.status -ne $expected -or $decision.statusMessage -notmatch $reason){
                throw "Unexpected response for list $id, $($decision.status) $($decision.statusMessage)"
            }
            "Worker $worker list $id $expected ($reason)"
        }
    }
    $fetches=Invoke-Docker exec $cn cat /tmp/issuer-fetch.log
    foreach($worker in 7011..7030){
        $paths=if($ReasonPartitions){'root.crl','leaf.crl','delta.crl'}elseif($Delta){'root.crl','base.crl','delta.crl'}else{'root.crl','leaf.crl'}
        foreach($path in $paths){
            $uri="/$worker/$path"
            if(@($fetches | Where-Object {$_ -eq $uri}).Count -ne $ids.Count){throw "Unexpected fetch count for $uri"}
        }
    }
    if($ReasonPartitions){'ValidationWS: 360 reason decisions and 1080 HTTP fetches passed'}
    elseif($Rollover){'ValidationWS: 220 rollover decisions and 440 HTTP fetches passed'}
    elseif($Delta){'ValidationWS: 260 decisions and 780 list fetches passed'}
    else{'ValidationWS: 80 decisions and 160 list fetches passed'}
} finally {
    if($created){ & docker rm -f $cn | Out-Null }
    Pop-Location
    if(Test-Path -LiteralPath $dir){Remove-Item -LiteralPath $dir -Recurse -Force}
}
