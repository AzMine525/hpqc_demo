param(
    [Parameter(Mandatory)] [ValidatePattern('^[A-Za-z0-9][A-Za-z0-9_-]*$')] [string] $Run,
    [Parameter(Mandatory)] [string] $StopFile
)

$ErrorActionPreference = 'Stop'

function Start-HpqcSsh {
    param([string] $HostAlias, [string] $Command, [switch] $Source)

    $info = [System.Diagnostics.ProcessStartInfo]::new()
    $info.FileName = (Get-Command ssh.exe -CommandType Application).Source
    $options = '-T -a -o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no -o ClearAllForwardings=yes -o ConnectTimeout=5'
    if ($Source) { $options += ' -n' }
    $info.Arguments = "$options $HostAlias `"$Command`""
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardOutput = $Source.IsPresent
    $info.RedirectStandardInput = -not $Source.IsPresent
    return [System.Diagnostics.Process]::Start($info)
}

function Invoke-HpqcRelay {
    param([string] $ReadCommand, [string] $SaveCommand, [string] $StopPath)

    $source = $destination = $null
    try {
        $source = Start-HpqcSsh ubuntu-pqc $ReadCommand -Source
        $destination = Start-HpqcSsh debian-pqc $SaveCommand
        $buffer = [byte[]]::new(8192)
        $inputStream = $source.StandardOutput.BaseStream
        $outputStream = $destination.StandardInput.BaseStream
        while (-not (Test-Path -LiteralPath $StopPath)) {
            $reading = $inputStream.ReadAsync($buffer, 0, $buffer.Length)
            while (-not $reading.Wait(200)) {
                if (Test-Path -LiteralPath $StopPath) { return }
                if ($destination.HasExited) { throw "SSH Debian berhenti (exit $($destination.ExitCode))." }
            }
            if ($reading.Result -eq 0) {
                $source.WaitForExit()
                throw "SSH Ubuntu berhenti (exit $($source.ExitCode))."
            }
            $outputStream.Write($buffer, 0, $reading.Result)
            $outputStream.Flush()
        }
    }
    finally {
        foreach ($process in @($source, $destination)) {
            if ($null -ne $process) {
                if (-not $process.HasExited) { $process.Kill() }
                $process.Dispose()
            }
        }
    }
}

$readLog = "exec tail -n +1 --follow=name --retry -s 0.1 -- /home/research2/hpqc_demo/captures/$Run/server.jsonl"
$saveLog = "umask 077; mkdir -p /home/research/hpqc_demo/captures/$Run && exec cat >> /home/research/hpqc_demo/captures/$Run/server.jsonl"
Invoke-HpqcRelay $readLog $saveLog $StopFile
