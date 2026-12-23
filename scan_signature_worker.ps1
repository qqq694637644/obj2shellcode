$ErrorActionPreference = 'Stop'
$utf8 = New-Object System.Text.UTF8Encoding($false)
$reader = New-Object System.IO.StreamReader([System.Console]::OpenStandardInput(), $utf8)
$writer = New-Object System.IO.StreamWriter([System.Console]::OpenStandardOutput(), $utf8)
$writer.AutoFlush = $true

try {
    while ($true) {
        $line = $reader.ReadLine()
        if ($null -eq $line) { break }
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        $id = $null
        try {
            $req = $line | ConvertFrom-Json
            $id = $req.id
            $sig = Get-AuthenticodeSignature -LiteralPath $req.path -ErrorAction Stop
            $status = $null
            $subject = $null
            if ($null -ne $sig) {
                $status = [string]$sig.Status
                if ($null -ne $sig.SignerCertificate) {
                    $subject = [string]$sig.SignerCertificate.Subject
                }
            }
            $resp = [ordered]@{ id = $id; ok = $true; status = $status; subject = $subject; error = $null }
        }
        catch {
            $resp = [ordered]@{ id = $id; ok = $false; status = $null; subject = $null; error = [string]$_.Exception.Message }
        }

        $json = $resp | ConvertTo-Json -Compress -Depth 4
        $writer.WriteLine($json)
    }
}
finally {
    try { $writer.Flush() } catch { }
    try { $reader.Close() } catch { }
    try { $writer.Close() } catch { }
}
