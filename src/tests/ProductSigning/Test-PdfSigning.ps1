#Requires -PSEdition Core
#Requires -Version 7.6

[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$OutputDirectory,
    [Parameter(Mandatory)][Security.Cryptography.X509Certificates.X509Certificate2]$SigningCertificate,
    [Parameter(Mandatory)][uri]$Rfc3161Url,
    [string]$ExpectedTsaThumbprint
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ProductSigning.Common.ps1')

$testName = 'PDF document signature'
$acrobatPath = Get-ApplicationPath -ExecutableName 'Acrobat.exe'
if (-not $acrobatPath) {
    return New-ProductTestResult -Name $testName -Status Skipped -Detail 'Adobe Acrobat is not installed.'
}
if (Get-Process -Name 'Acrobat', 'AcroRd32' -ErrorAction SilentlyContinue) {
    return New-ProductTestResult -Name $testName -Status Skipped `
        -Detail 'Acrobat or Reader is already running. Close it so the temporary test JavaScript can load, then rerun.'
}

# Export only for an available Acrobat session. No other product needs a private-key file.
$pfxPath = Join-Path ([IO.Path]::GetTempPath()) `
    ("OpenTimeStamp-ProductSigning-$([Guid]::NewGuid().ToString('N')).pfx")
$pfxPassword = 'OpenTimeStamp-' + [Guid]::NewGuid().ToString('N')
try {
    $pfxBytes = $SigningCertificate.Export([Security.Cryptography.X509Certificates.X509ContentType]::Pfx, $pfxPassword)
}
catch [Security.Cryptography.CryptographicException] {
    return New-ProductTestResult -Name $testName -Status Skipped `
        -Detail 'The signing key is not exportable as the PFX that Acrobat PPKLite requires.'
}

$outputPath = [IO.Path]::GetFullPath($OutputDirectory)
$inputPath = Join-Path $outputPath 'PDF-Unsigned.pdf'
$artifactPath = Join-Path $outputPath 'PDF-PAdES-T-Signed.pdf'
New-MinimalPdf -Path $inputPath

$testId = 'OTS' + [Guid]::NewGuid().ToString('N')
$fieldName = "OpenTimeStampSignature$testId"
$runName = "${testId}Run"
$timerName = "${testId}Timer"
$pollName = "${testId}Poll"
$resultName = "${testId}Result"
$javascriptDirectory = Get-AcrobatJavaScriptDirectory -AcrobatPath $acrobatPath
$javascriptPath = Join-Path $javascriptDirectory "$testId.js"
New-Item -ItemType Directory -Path $javascriptDirectory -Force | Out-Null
Assert-Condition (-not (Test-Path -LiteralPath $javascriptPath)) `
    "The temporary Acrobat JavaScript path '$javascriptPath' already exists."

$inputJson = ConvertTo-AcrobatPath -Path $inputPath | ConvertTo-Json -Compress
$outputJson = ConvertTo-AcrobatPath -Path $artifactPath | ConvertTo-Json -Compress
$pfxJson = ConvertTo-AcrobatPath -Path $pfxPath | ConvertTo-Json -Compress
$passwordJson = $pfxPassword | ConvertTo-Json -Compress
$timestampJson = $Rfc3161Url.AbsoluteUri | ConvertTo-Json -Compress
$fieldJson = $fieldName | ConvertTo-Json -Compress
$javascript = @"
var ${testId}Attempts = 0;
global.$resultName = "WAITING";
global.setPersistent("$resultName", false);

var $runName = app.trustedFunction(function () {
    app.beginPriv();
    var handler = null;
    try {
        if (app.activeDocs.length === 0) return false;
        var doc = app.activeDocs[0];
        if (doc.path.toLowerCase() !== $inputJson.toLowerCase()) return false;

        var field = doc.addField($fieldJson, "signature", 0, [72, 144, 360, 72]);
        field.signatureSetSeedValue({
            filter: "Adobe.PPKLite",
            subFilter: ["adbe.pkcs7.detached"],
            digestMethod: ["SHA256"],
            timeStampspec: { url: $timestampJson, flags: 1 },
            flags: 67
        });
        handler = security.getHandler("Adobe.PPKLite");
        var loggedIn = handler.login({
            oParams: { cPassword: $passwordJson, cDIPath: $pfxJson },
            bUI: false
        });
        if (!loggedIn) throw new Error("PPKLite could not log in to the test digital ID.");
        var signed = field.signatureSign(handler, {
            reason: "OpenTimeStamp interoperability test",
            location: "Local test host",
            digestMethod: "SHA256",
            timeStamp: $timestampJson
        }, $outputJson, false);
        if (!signed) throw new Error("Acrobat did not create the PDF signature.");
        global.$resultName = "PASS";
        return true;
    }
    catch (error) {
        global.$resultName = "ERROR: " + error;
        return true;
    }
    finally {
        if (handler !== null) handler.logout();
        app.endPriv();
    }
});

function $pollName() {
    ${testId}Attempts++;
    if ($runName()) return;
    if (${testId}Attempts < 120) $timerName = app.setTimeOut("$pollName()", 500);
}

var $timerName = app.setTimeOut("$pollName()", 750);
"@

$acrobat = $null
$avDocument = $null
$signedAvDocument = $null
$signedPdfDocument = $null
$signedJsObject = $null
$signatureField = $null
$result = $null
$testFailure = $null
$cleanupFailures = [System.Collections.Generic.List[Exception]]::new()
try {
    [IO.File]::WriteAllBytes($pfxPath, $pfxBytes)
    [IO.File]::WriteAllText($javascriptPath, $javascript, [Text.UTF8Encoding]::new($false))
    $acrobat = New-Object -ComObject AcroExch.App
    $avDocument = New-Object -ComObject AcroExch.AVDoc
    Assert-Condition $avDocument.Open($inputPath, '') "Acrobat could not open '$inputPath'."
    [void]$acrobat.Show()

    # The unified Acrobat installer can expose COM classes without access to full document automation.
    $timer = [Diagnostics.Stopwatch]::StartNew()
    while (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf) -and $timer.Elapsed.TotalSeconds -lt 60) {
        if ($timer.Elapsed.TotalSeconds -ge 5 -and -not $avDocument.IsValid()) {
            throw 'Acrobat did not open an automation document. Verify full Acrobat is licensed and active for this user.'
        }
        Start-Sleep -Milliseconds 250
    }
    Assert-Condition (Test-Path -LiteralPath $artifactPath -PathType Leaf) `
        'Acrobat did not produce the signed PDF within 60 seconds. Check that Acrobat JavaScript is enabled.'
    Start-Sleep -Milliseconds 500

    [void]$avDocument.Close(1)
    Release-ComObject $avDocument
    $avDocument = $null
    $signedAvDocument = New-Object -ComObject AcroExch.AVDoc
    Assert-Condition $signedAvDocument.Open($artifactPath, '') "Acrobat could not reopen '$artifactPath'."
    $signedPdfDocument = $signedAvDocument.GetPDDoc()
    $signedJsObject = $signedPdfDocument.GetJSObject()
    $signatureField = $signedJsObject.GetField($fieldName)
    Assert-Condition ($null -ne $signatureField) 'Acrobat could not find the generated PDF signature field.'
    $validationStatus = [int]$signatureField.SignatureValidate()
    Assert-Condition ($validationStatus -in 3, 4) `
        "Acrobat returned PDF signature validation status '$validationStatus' instead of 3 or 4."

    Assert-PdfHasRfc3161Timestamp -Bytes ([IO.File]::ReadAllBytes($artifactPath)) `
        -ExpectedTsaThumbprint $ExpectedTsaThumbprint -ExpectedSignerThumbprint $SigningCertificate.Thumbprint

    $result = New-ProductTestResult -Name $testName -Status Passed -Artifact $artifactPath `
        -Detail ('Acrobat validated the PDF signature, and its CMS signature-time-stamp token validated ' +
            'cryptographically.')
}
catch {
    $testFailure = $_
}
finally {
    if ($signedAvDocument) {
        try { [void]$signedAvDocument.Close(1) }
        catch {
            $cleanupFailures.Add([InvalidOperationException]::new(
                'The signed Acrobat document could not be closed during cleanup.', $_.Exception))
        }
    }
    if ($avDocument) {
        try { [void]$avDocument.Close(1) }
        catch {
            $cleanupFailures.Add([InvalidOperationException]::new(
                'The unsigned Acrobat document could not be closed during cleanup.', $_.Exception))
        }
    }
    if ($acrobat) {
        try { [void]$acrobat.Exit() }
        catch {
            $cleanupFailures.Add([InvalidOperationException]::new(
                'Acrobat could not be stopped during cleanup.', $_.Exception))
        }
    }

    foreach ($entry in @(
            [pscustomobject]@{ Name = 'signature field'; Value = $signatureField },
            [pscustomobject]@{ Name = 'signed JavaScript object'; Value = $signedJsObject },
            [pscustomobject]@{ Name = 'signed PDF document'; Value = $signedPdfDocument },
            [pscustomobject]@{ Name = 'signed Acrobat document'; Value = $signedAvDocument },
            [pscustomobject]@{ Name = 'unsigned Acrobat document'; Value = $avDocument },
            [pscustomobject]@{ Name = 'Acrobat application'; Value = $acrobat })) {
        try { Release-ComObject $entry.Value }
        catch {
            $cleanupFailures.Add([InvalidOperationException]::new(
                "The Acrobat $($entry.Name) COM reference could not be released.", $_.Exception))
        }
    }

    try {
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    catch {
        $cleanupFailures.Add([InvalidOperationException]::new(
            'Pending Acrobat COM finalizers could not be drained.', $_.Exception))
    }

    foreach ($path in $javascriptPath, $pfxPath) {
        try { Remove-ProductSigningFileVerified -Path $path }
        catch { $cleanupFailures.Add($_.Exception) }
    }
}

if ($testFailure) {
    if ($cleanupFailures.Count -ne 0) {
        $failures = [System.Collections.Generic.List[Exception]]::new()
        $failures.Add($testFailure.Exception)
        foreach ($failure in $cleanupFailures) { $failures.Add($failure) }
        throw [AggregateException]::new(
            'PDF signing failed and one or more cleanup operations also failed.',
            $failures)
    }
    throw $testFailure
}
if ($cleanupFailures.Count -ne 0) {
    throw [AggregateException]::new('PDF signing cleanup failed.', $cleanupFailures)
}

$result
