#Requires -Version 5.1

<#
.SYNOPSIS
Signs and verifies a file or publishes a ClickOnce project using OpenTimeStamp.
.DESCRIPTION
File signing stages the signature before replacing the input. For ClickOnce,
supply MSBuildPath and the project as LiteralPath. MSBuild uses the project's
signing settings and accepts additional publish options in MSBuildArguments.
ClickOnce and HTTPS signing use a temporary loopback transport. A successful
publish requires a timestamp exchange. Verify the published manifests separately.
The transport validates HTTPS certificates and never follows redirects.
Certificate stores and application security settings are not changed.
#>

[CmdletBinding(DefaultParameterSetName = 'File', SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)][string]$LiteralPath,
    [Parameter(Mandatory = $true, ParameterSetName = 'File')]
    [Parameter(Mandatory = $true, ParameterSetName = 'ClickOnce')]
    [uri]$ServerUrl,
    [Parameter(ParameterSetName = 'File')][Parameter(ParameterSetName = 'ClickOnce')]
    [string]$Rfc3161Path = '/timestamp/rfc3161',
    [Parameter(ParameterSetName = 'File')][Parameter(ParameterSetName = 'ClickOnce')]
    [string]$AuthenticodePath = '/timestamp/authenticode',
    [Parameter(Mandatory = $true, ParameterSetName = 'Endpoint')][uri]$EndpointUrl,
    [Parameter(Mandatory = $true, ParameterSetName = 'ClickOnce')][string]$MSBuildPath,
    [Parameter(ParameterSetName = 'ClickOnce')][string[]]$MSBuildArguments = @(),
    [Parameter(Mandatory = $true, ParameterSetName = 'Endpoint')]
    [Parameter(Mandatory = $true, ParameterSetName = 'File')]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$CertificateThumbprint,
    [Parameter(ParameterSetName = 'Endpoint')]
    [Parameter(ParameterSetName = 'File')]
    [ValidateSet('CurrentUser', 'LocalMachine')][string]$CertificateStoreLocation = 'CurrentUser',
    [Parameter(ParameterSetName = 'Endpoint')]
    [Parameter(ParameterSetName = 'File')]
    [ValidateSet('SignTool', 'PowerShell')][string]$Tool = 'SignTool',
    [Parameter(ParameterSetName = 'Endpoint')]
    [Parameter(ParameterSetName = 'File')]
    [string]$SignToolPath,
    [Parameter(ParameterSetName = 'Endpoint')]
    [Parameter(ParameterSetName = 'File')]
    [ValidatePattern('^[0-9A-Fa-f]{40}$')][string]$ExpectedTsaThumbprint,
    [switch]$AllowInsecureHttp
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ClientConfiguration.Common.ps1')
if ($PSCmdlet.ParameterSetName -eq 'Endpoint') {
    $timestampUrl = Get-ClientTimestampUrl -Url $EndpointUrl -AllowInsecureHttp:$AllowInsecureHttp
}
else {
    $endpoints = Get-ClientServerEndpoints -ServerUrl $ServerUrl -Rfc3161Path $Rfc3161Path `
        -AuthenticodePath $AuthenticodePath -AllowInsecureHttp:$AllowInsecureHttp
    $timestampUrl = if ($Tool -eq 'PowerShell') { $endpoints.AuthenticodeUrl } else { $endpoints.Rfc3161Url }
}
$file = Get-Item -LiteralPath $LiteralPath -ErrorAction Stop
$publish = $PSCmdlet.ParameterSetName -eq 'ClickOnce'
if ($publish) {
    if ($file.PSIsContainer -or $file.Extension -notin '.csproj', '.vbproj') {
        throw 'Select a ClickOnce project to publish.'
    }
    $builder = Get-Item -LiteralPath $MSBuildPath -ErrorAction Stop
    if ($builder.PSIsContainer -or $builder.Name -ne 'MSBuild.exe') { throw 'Supply the path to MSBuild.exe.' }
    if (-not $PSCmdlet.ShouldProcess($file.FullName, "Publish ClickOnce with '$timestampUrl'")) { return }
}
else {
    if ($file.PSIsContainer -or $file.Attributes -band [IO.FileAttributes]::ReadOnly) {
        throw 'Select a writable file to sign.'
    }
    $certificate = Get-Item -LiteralPath "Cert:\$CertificateStoreLocation\My\$CertificateThumbprint"
    if (-not $certificate.HasPrivateKey) { throw 'The signing certificate has no private key.' }
    if ($Tool -eq 'SignTool') {
        if (-not $SignToolPath) {
            $command = Get-Command signtool.exe -ErrorAction SilentlyContinue
            if (-not $command) { throw 'Supply SignToolPath or place SignTool on PATH.' }
            $SignToolPath = $command.Source
        }
        $SignToolPath = (Get-Item -LiteralPath $SignToolPath -ErrorAction Stop).FullName
    }
    if (-not $PSCmdlet.ShouldProcess($file.FullName, "Sign and verify with '$timestampUrl'")) { return }
}

if (-not ('OpenTimeStamp.Clients.TimestampTransport' -as [type])) {
    $compilerParameters = @{}
    if ($PSVersionTable.PSEdition -eq 'Desktop') {
        $compilerParameters.ReferencedAssemblies = @('System.dll', 'System.Core.dll', 'System.Net.Http.dll')
    }
    Add-Type @compilerParameters -TypeDefinition @'
using System;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Authentication;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace OpenTimeStamp.Clients
{
    public sealed class TimestampTransport : IDisposable
    {
        private readonly TcpListener listener;
        private readonly Uri upstream;
        private readonly string path;
        private readonly Task worker;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();
        private int disposed;
        public string Url { get; private set; }
        public string Error { get; private set; }
        public volatile bool ReceivedReply;

        public TimestampTransport(string url, bool allowInsecureHttp = false)
        {
            upstream = new Uri(url, UriKind.Absolute);
            if (upstream.Scheme != "https" && !(allowInsecureHttp && upstream.Scheme == "http"))
                throw new ArgumentException("An HTTPS upstream is required unless HTTP is explicitly allowed.");
            path = "/" + Guid.NewGuid().ToString("N");
            listener = new TcpListener(IPAddress.Loopback, 0);
            listener.Start();
            Url = "http://127.0.0.1:" + ((IPEndPoint)listener.LocalEndpoint).Port + path;
            worker = Task.Factory.StartNew(Run, CancellationToken.None,
                TaskCreationOptions.LongRunning, TaskScheduler.Default);
        }

        private void Run()
        {
            try
            {
                while (!shutdown.IsCancellationRequested)
                {
                    if (!listener.Pending()) { shutdown.Token.WaitHandle.WaitOne(20); continue; }
                    using (var client = listener.AcceptTcpClient())
                    using (var deadline = CancellationTokenSource.CreateLinkedTokenSource(shutdown.Token))
                    using (deadline.Token.Register(client.Close))
                    {
                        // Bound the whole exchange as well as individual socket operations.
                        deadline.CancelAfter(TimeSpan.FromSeconds(45));
                        client.ReceiveTimeout = 10000;
                        client.SendTimeout = 10000;
                        using (var stream = client.GetStream())
                        {
                            try { Forward(stream, deadline.Token); }
                            catch (Exception exception)
                            {
                                if (shutdown.IsCancellationRequested) return;
                                Error = exception.GetBaseException().Message;
                                try
                                {
                                    Reply(stream, 502, "text/plain", Encoding.UTF8.GetBytes("Timestamp retrieval failed."));
                                }
                                catch (IOException) { }
                                catch (ObjectDisposedException) { }
                            }
                        }
                    }
                }
            }
            catch (Exception exception)
            {
                if (!shutdown.IsCancellationRequested) Error = exception.GetBaseException().Message;
            }
        }

        private void Forward(NetworkStream stream, CancellationToken cancellationToken)
        {
            // Bound the local request and accept only the private endpoint for this signing operation.
            var header = new StringBuilder();
            while (header.Length < 8192)
            {
                int value = stream.ReadByte();
                if (value < 0) throw new IOException("The timestamp client disconnected.");
                header.Append((char)value);
                if (header.Length >= 4 && header.ToString(header.Length - 4, 4) == "\r\n\r\n") break;
            }
            if (!header.ToString().EndsWith("\r\n\r\n", StringComparison.Ordinal))
                throw new IOException("The timestamp request headers are too large.");
            var lines = header.ToString().Split(new[] { "\r\n" }, StringSplitOptions.None);
            if (lines[0] != "POST " + path + " HTTP/1.1" && lines[0] != "POST " + path + " HTTP/1.0")
                throw new IOException("An unexpected timestamp request was rejected.");
            int length = -1;
            string contentType = "application/octet-stream";
            bool continueExpected = false;
            foreach (var line in lines)
            {
                int separator = line.IndexOf(':');
                if (separator < 0) continue;
                string name = line.Substring(0, separator).Trim();
                string value = line.Substring(separator + 1).Trim();
                if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
                {
                    if (length != -1 || !int.TryParse(value, out length) || length <= 0 || length > 65536)
                        throw new IOException("The timestamp request length is invalid.");
                }
                if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                    throw new IOException("Chunked timestamp requests are not accepted.");
                if (name.Equals("Content-Type", StringComparison.OrdinalIgnoreCase)) contentType = value;
                if (name.Equals("Expect", StringComparison.OrdinalIgnoreCase))
                    continueExpected = value.Equals("100-continue", StringComparison.OrdinalIgnoreCase);
            }
            if (length <= 0) throw new IOException("The timestamp request length is missing.");
            if (continueExpected)
            {
                var acknowledgement = Encoding.ASCII.GetBytes("HTTP/1.1 100 Continue\r\n\r\n");
                stream.Write(acknowledgement, 0, acknowledgement.Length);
            }
            var body = new byte[length];
            for (int offset = 0; offset < length;)
            {
                int read = stream.Read(body, offset, length - offset);
                if (read == 0) throw new IOException("The timestamp request body is incomplete.");
                offset += read;
            }

            // Validate TLS independently of any caller-supplied certificate bypass and reject redirects.
            using (var handler = new HttpClientHandler())
            using (var request = new HttpRequestMessage(HttpMethod.Post, upstream))
            {
                handler.AllowAutoRedirect = false;
                handler.SslProtocols = SslProtocols.Tls12;
                handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) =>
                    errors == SslPolicyErrors.None;
                request.Content = new ByteArrayContent(body);
                request.Content.Headers.TryAddWithoutValidation("Content-Type", contentType);
                using (var http = new HttpClient(handler))
                using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken))
                {
                    timeout.CancelAfter(TimeSpan.FromSeconds(30));
                    http.Timeout = TimeSpan.FromSeconds(30);
                    using (var response = http.SendAsync(request, HttpCompletionOption.ResponseHeadersRead, timeout.Token)
                        .GetAwaiter().GetResult())
                    // Closing the response also interrupts streams that ignore read cancellation.
                    using (timeout.Token.Register(response.Dispose))
                    {
                        if (response.StatusCode != HttpStatusCode.OK)
                            throw new IOException("The timestamp server did not return HTTP 200.");
                        using (var input = response.Content.ReadAsStreamAsync().GetAwaiter().GetResult())
                        using (var result = new MemoryStream())
                        {
                            var buffer = new byte[8192];
                            int read;
                            while ((read = input.ReadAsync(buffer, 0, buffer.Length, timeout.Token)
                                .GetAwaiter().GetResult()) > 0)
                            {
                                if (result.Length + read > 1048576)
                                    throw new IOException("The timestamp response is too large.");
                                result.Write(buffer, 0, read);
                            }
                            var type = response.Content.Headers.ContentType;
                            var comparer = StringComparer.OrdinalIgnoreCase;
                            if (result.Length == 0 || type == null ||
                                !(comparer.Equals(type.MediaType, "application/timestamp-reply") ||
                                  comparer.Equals(type.MediaType, "application/octet-stream")))
                                throw new IOException("The server did not send a timestamp reply.");
                            Reply(stream, 200, type.ToString(), result.ToArray());
                            ReceivedReply = true;
                        }
                    }
                }
            }
        }

        private static void Reply(NetworkStream stream, int status, string contentType, byte[] body)
        {
            string reason = status == 200 ? "OK" : "Bad Gateway";
            var header = Encoding.ASCII.GetBytes("HTTP/1.1 " + status + " " + reason + "\r\nContent-Type: " +
                contentType + "\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n");
            stream.Write(header, 0, header.Length);
            stream.Write(body, 0, body.Length);
        }

        public void Dispose()
        {
            if (Interlocked.Exchange(ref disposed, 1) != 0) return;
            shutdown.Cancel();
            listener.Stop();
            if (worker.Wait(TimeSpan.FromSeconds(5))) shutdown.Dispose();
        }
    }
}
'@
}

$stage = $backup = $transport = $null
try {
    if ($publish -or ([uri]$timestampUrl).Scheme -eq 'https') {
        $transport = [OpenTimeStamp.Clients.TimestampTransport]::new($timestampUrl, $AllowInsecureHttp.IsPresent)
        $nativeTimestampUrl = $transport.Url
    }
    else { $nativeTimestampUrl = $timestampUrl }
    if ($publish) {
        # ClickOnce uses SignTool for the executable and the manifest signer for both XML files.
        $timestampProperty = "/p:ManifestTimestampUrl=$nativeTimestampUrl"
        & $builder.FullName $file.FullName /target:Publish @MSBuildArguments $timestampProperty
        if ($LASTEXITCODE -ne 0) { throw "ClickOnce publish failed with MSBuild exit code $LASTEXITCODE." }
        if (-not $transport.ReceivedReply) {
            throw 'MSBuild did not receive a timestamp reply. Check ClickOnce manifest signing and the publish profile.'
        }
        return [pscustomobject]@{
            ProjectPath = $file.FullName
            Status = 'Published'
            TimestampUrl = $timestampUrl
            TimestampVerified = $false
        }
    }

    $stage = Join-Path $file.DirectoryName ('.opentimestamp-' + [guid]::NewGuid().ToString('N') + '-' + $file.Name)
    $backup = $file.FullName + '.OpenTimeStamp-' + [guid]::NewGuid().ToString('N') + '.bak'
    $originalHash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    [IO.File]::Copy($file.FullName, $stage, $false)
    if ((Get-FileHash -LiteralPath $stage -Algorithm SHA256).Hash -ne $originalHash) {
        throw 'The input file changed while it was copied; its newer contents were preserved.'
    }
    if ($Tool -eq 'PowerShell') {
        $signature = Set-AuthenticodeSignature -LiteralPath $stage -Certificate $certificate `
            -HashAlgorithm SHA256 -TimestampServer $nativeTimestampUrl
    }
    else {
        $arguments = @('sign', '/fd', 'SHA256', '/s', 'My', '/sha1', $CertificateThumbprint,
            '/tr', $nativeTimestampUrl, '/td', 'SHA256')
        if ($CertificateStoreLocation -eq 'LocalMachine') { $arguments += '/sm' }
        $arguments += $stage
        $previousErrorAction = $ErrorActionPreference
        try {
            $ErrorActionPreference = 'Continue'
            $output = & $SignToolPath @arguments 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally { $ErrorActionPreference = $previousErrorAction }
        if ($exitCode -ne 0) { throw "SignTool failed ($exitCode): $($output -join ' ')" }
        $signature = Get-AuthenticodeSignature -LiteralPath $stage
    }
    if ($signature.Status -ne 'Valid' -or -not $signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $CertificateThumbprint -or
        -not $signature.TimeStamperCertificate -or
        ($ExpectedTsaThumbprint -and $signature.TimeStamperCertificate.Thumbprint -ne $ExpectedTsaThumbprint)) {
        throw 'A valid signature with the intended timestamp was not obtained.'
    }
    # Prevent writes through the final check and retain the displaced file if its path was replaced.
    $inputLock = [IO.File]::Open($file.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read,
        ([IO.FileShare]::Read -bor [IO.FileShare]::Delete))
    try {
        if ((Get-FileHash -InputStream $inputLock -Algorithm SHA256).Hash -ne $originalHash) {
            throw 'The input file changed during signing; its newer contents were preserved.'
        }
        [IO.File]::Replace($stage, $file.FullName, $backup)
    }
    finally { $inputLock.Dispose() }
    if ((Get-FileHash -LiteralPath $backup -Algorithm SHA256).Hash -ne $originalHash) {
        throw "The input file was replaced during signing; its displaced contents were preserved at '$backup'."
    }
    [pscustomobject]@{
        FilePath = $file.FullName
        BackupPath = $backup
        Tool = $Tool
        TimestampUrl = $timestampUrl
        Status = [string]$signature.Status
        TsaThumbprint = $signature.TimeStamperCertificate.Thumbprint
        HttpsTransport = $null -ne $transport
        PowerShellArchitecture = if ([Environment]::Is64BitProcess) { 'x64' } else { 'x86' }
    }
}
catch {
    if ([IO.File]::Exists($backup) -and -not $_.Exception.Message.Contains($backup)) {
        throw "$($_.Exception.Message) The displaced input is preserved at '$backup'."
    }
    if ($transport -and $transport.Error -and -not [IO.File]::Exists($backup)) {
        throw "Timestamp retrieval failed: $($transport.Error)"
    }
    throw
}
finally {
    if ($transport) { $transport.Dispose() }
    if ([IO.File]::Exists($stage)) { [IO.File]::Delete($stage) }
}
