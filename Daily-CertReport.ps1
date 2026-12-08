# Windows PowerShell 5.1. Edit the scope below before registering the daily task.
[CmdletBinding()]
param([switch]$TestEndpoint, [switch]$InstallDaily)

$ErrorActionPreference = 'Stop'
if ($InstallDaily) {
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent().Name
    $taskName = 'Daily TLS Certificate Report'
    $credential = Get-Credential -UserName $identity -Message 'Windows Task Scheduler needs your VM account password to run the report while signed out.'
    if (!$credential) { throw 'Task setup cancelled.' }
    $action = New-ScheduledTaskAction -Execute "$PSHOME\powershell.exe" -Argument ('-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File "{0}"' -f $PSCommandPath)
    $trigger = New-ScheduledTaskTrigger -Daily -At '08:00'
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Hours 12)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User $credential.UserName -Password $credential.GetNetworkCredential().Password -ErrorAction Stop | Out-Null
    Get-ScheduledTaskInfo -TaskName $taskName | Select-Object NextRunTime
    return
}
$networks = [ordered]@{
    '120' = '172.16.120.0/24'
    '121' = '172.16.121.0/24'
    # '100' = '172.16.100.0/24'  # Enable only after confirming the CIDR.
}
$ports = '443,465,587,636,853,989,990,993,995,3269,3389,4433,5986,6443,8006,8443,9443,10443,25,110,143,389'
$base = Join-Path $env:USERPROFILE 'CertificateReports'
$now = [DateTimeOffset]::UtcNow
$dateFormat = 'yyyy-MM-dd HH:mm:ss'
$invariant = [Globalization.CultureInfo]::InvariantCulture
$run = Join-Path $base ($now.ToString('yyyy-MM-dd HH-mm-ss', $invariant))
$null = New-Item -ItemType Directory -Path $run -ErrorAction Stop
$rows = [Collections.Generic.List[object]]::new()
$notes = [Collections.Generic.List[string]]::new()
$seen = @{}
$nmap = (Get-Command nmap.exe).Source
function Value($node, $xpath) {
    $found = $node.SelectSingleNode($xpath)
    if ($found) { return $found.InnerText }
}

function Collect($target, $vlan, $portList, $name, $label) {
    $path = Join-Path $run "$label.xml"
    $opts = @('-n','-Pn','-sT','-p',$portList,'--script','+ssl-cert','-oX',$path)
    if ($name) { $opts += @('--script-args',"tls.servername=$name") }
    & $nmap @opts $target > (Join-Path $run "$label.log")
    if ($LASTEXITCODE -ne 0) { throw "Nmap failed for $label. See scan log." }
    [xml]$xml = Get-Content $path -Raw
    if ($xml.nmaprun.runstats.finished.exit -ne 'success') { throw "Incomplete scan for $label." }
    $open = @($xml.SelectNodes("//host/ports/port[state/@state='open']"))
    $count = 0
    foreach ($p in $open) {
        $ip = $p.SelectSingleNode("ancestor::host/address[@addrtype='ipv4']").GetAttribute('addr')
        $port = $p.GetAttribute('portid')
        $c = $p.SelectSingleNode("script[@id='ssl-cert']")
        if (!$c -or !(Value $c "elem[@key='pem']")) {
            $notes.Add("$ip TCP/$port - open; no readable certificate returned.")
            continue
        }
        $count++
        $pem = Value $c "elem[@key='pem']"
        $temp = Join-Path $run 'working-cert.pem'
        Set-Content -LiteralPath $temp -Value $pem -Encoding Ascii
        $cert = [Security.Cryptography.X509Certificates.X509Certificate2]::new($temp)
        try {
            $id = "$ip|$port|$name|$($cert.Thumbprint)"
            if ($seen.ContainsKey($id)) { continue }
            $seen[$id] = $true
            $start = $cert.NotBefore.ToUniversalTime()
            $end = $cert.NotAfter.ToUniversalTime()
            $days = [math]::Floor(($end - $now.UtcDateTime).TotalDays)
            $status = if ($now.UtcDateTime -lt $start) {'Not yet valid'} elseif ($now.UtcDateTime -gt $end) {'Expired'} elseif ($end -le $now.UtcDateTime.AddDays(30)) {'Expires within 30 days'} else {'Current'}
            $eku = $cert.Extensions | Where-Object { $_.Oid.Value -eq '2.5.29.37' }
            $purpose = if ($eku) { ($eku.EnhancedKeyUsages | ForEach-Object { $_.FriendlyName }) -join ', ' } else { 'No EKU extension' }
            $chain = [Security.Cryptography.X509Certificates.X509Chain]::new()
            try {
                $chain.ChainPolicy.RevocationMode = 'NoCheck'
                $trust = if ($chain.Build($cert)) {'Trusted'} else { ($chain.ChainStatus | ForEach-Object { $_.Status.ToString() }) -join ', ' }
            } finally { $chain.Dispose() }
            $rows.Add([pscustomobject][ordered]@{
                VLAN=$vlan; IP=$ip; DNSName=$name; Port=$port
                ServiceLabel=$p.service.name; Subject=$cert.Subject; Issuer=$cert.Issuer
                ValidFromUTC=$start.ToString($dateFormat, $invariant); ExpiresUTC=$end.ToString($dateFormat, $invariant); DaysRemaining=$days
                DateStatus=$status; Purpose=$purpose; KeyType=(Value $c "table[@key='pubkey']/elem[@key='type']")
                KeyBits=(Value $c "table[@key='pubkey']/elem[@key='bits']")
                WindowsChainTrust=$trust; SHA256=(Value $c "elem[@key='sha256']")
            })
        } finally { $cert.Dispose(); Remove-Item -LiteralPath $temp }
    }
    $notes.Add("$label - $count certificate observations across $($open.Count) open TCP ports.")
}

$failed = $false
if ($TestEndpoint) {
    $testName = 'ca.itdivision.org'
    try { Collect $testName '121' '443' $testName "$testName-443" }
    catch { $failed = $true; $notes.Add("Test endpoint check incomplete: $_") }
} else {
    foreach ($v in $networks.Keys) {
        try { Collect $networks[$v] $v $ports '' "VLAN-$v" }
        catch { $failed = $true; $notes.Add("VLAN $v incomplete: $_") }
    }
}
$sorted = @($rows | Sort-Object ExpiresUTC,IP,Port,DNSName)
$csv = Join-Path $run 'certificates.csv'
if ($sorted.Count) { $sorted | Export-Csv $csv -NoTypeInformation -Encoding UTF8 }
else { 'VLAN,IP,DNSName,Port,ServiceLabel,Subject,Issuer,ValidFromUTC,ExpiresUTC,DaysRemaining,DateStatus,Purpose,KeyType,KeyBits,WindowsChainTrust,SHA256' | Set-Content $csv -Encoding UTF8 }
function Escape($value) { [Net.WebUtility]::HtmlEncode([string]$value) }
$scope = if ($TestEndpoint) {'Named endpoint test'} else { 'VLANs ' + ($networks.Keys -join ', ') }
$section = foreach ($r in $sorted) {
    $title = if ($r.DNSName) {$r.DNSName} else {$r.IP}
    $flag = if ($r.DateStatus -eq 'Current' -and $r.WindowsChainTrust -eq 'Trusted') {'good'} else {'review'}
    "<section><h2>$(Escape $title) &middot; TCP/$($r.Port)</h2><p class='$flag'>$(Escape $r.DateStatus) &middot; $($r.DaysRemaining) days remaining</p><table>"
    foreach ($field in $r.PSObject.Properties) {
        if ($field.Value -ne '' -and $null -ne $field.Value) { "<tr><th>$(Escape $field.Name)</th><td>$(Escape $field.Value)</td></tr>" }
    }
    '</table></section>'
}
$logHtml = ($notes | ForEach-Object { "<li>$(Escape $_)</li>" }) -join ''
$html = Join-Path $run 'certificate-report.html'
@"
<!doctype html><html><head><meta charset="utf-8"><title>Daily certificate report</title>
<style>@page{margin:15mm}body{font:14px 'Segoe UI',Arial;color:#173448;max-width:900px;margin:auto}h1{color:#134c68}h2{font-size:18px}section{break-inside:avoid;border-top:3px solid #52849b;margin:18px 0}table{border-collapse:collapse;width:100%}td,th{text-align:left;padding:3px 8px;border-bottom:1px solid #ddd;overflow-wrap:anywhere}th{width:24%}.good{color:#24664b}.review{color:#8b470a}</style></head><body>
<h1>Certificate report</h1><p>Report time (UTC): $($now.ToString($dateFormat, $invariant)) &middot; $scope &middot; $($sorted.Count) endpoint observations</p>
<p>Run status: $(if ($failed) {'Partial - see collection notes'} else {'Completed'}). $(if (!$TestEndpoint) {"Configured TCP ports: $ports."}) $(if ($TestEndpoint) {'Test connection uses the configured DNS name (SNI).'} else {'IP checks show the default certificate.'}) Service labels can be port-based estimates. Trust uses this VM's Windows chain engine without revocation checking.</p>
$($section -join [Environment]::NewLine)
<h2>Collection notes</h2><ul>$logHtml</ul></body></html>
"@ | Set-Content $html -Encoding UTF8
$pdf = Join-Path $run 'certificate-report.pdf'
$browsers = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe","$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe","$env:ProgramFiles\Google\Chrome\Application\chrome.exe")
$available = @($browsers | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -Unique)
if (!$available) { throw "HTML and CSV saved in $run. Install Edge or Chrome for automatic PDF export." }
$exported = $false
foreach ($browser in $available) {
    $log = Join-Path $run (([IO.Path]::GetFileNameWithoutExtension($browser)) + '-pdf.log')
    $tempRoot = [IO.Path]::GetFullPath([IO.Path]::GetTempPath())
    $profile = Join-Path $tempRoot ("CertReportBrowser-" + [guid]::NewGuid())
    try {
        $uri = ([uri]$html).AbsoluteUri
        $argsList = @('--headless','--disable-gpu','--no-first-run','--no-pdf-header-footer',
            ('--user-data-dir="{0}"' -f $profile),('--print-to-pdf="{0}"' -f $pdf),$uri)
        $proc = Start-Process -FilePath $browser -WorkingDirectory $run -ArgumentList $argsList -PassThru -WindowStyle Hidden -RedirectStandardError $log
        if (!$proc.WaitForExit(120000)) { $proc.Kill(); throw 'PDF export timed out.' }
        for ($attempt = 0; $attempt -lt 10; $attempt++) {
            if ((Test-Path -LiteralPath $pdf) -and (Get-Item -LiteralPath $pdf).Length -gt 100) {
                $bytes = [IO.File]::ReadAllBytes($pdf)
                $exported = [Text.Encoding]::ASCII.GetString($bytes,0,5) -eq '%PDF-' -and [Text.Encoding]::ASCII.GetString($bytes,$bytes.Length-32,32).Contains('%%EOF')
                if ($exported) { break }
            }
            Start-Sleep -Milliseconds 500
        }
    } catch { Write-Warning $_.Exception.Message }
    finally {
        if ((Test-Path -LiteralPath $profile) -and ([IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($profile)) -eq $tempRoot.TrimEnd('\'))) {
            Remove-Item -LiteralPath $profile -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
    if ($exported) { Remove-Item -LiteralPath $log -ErrorAction SilentlyContinue; break }
}
if (!$exported) { throw "PDF export failed. Open $html or inspect the *-pdf.log files in $run." }
Write-Output "Reports saved in $run"
if ($failed) { throw 'Partial report saved. Review collection notes.' }
