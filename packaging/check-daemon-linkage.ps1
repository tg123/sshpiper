param(
    [Parameter(Mandatory)][ValidateSet('linux', 'windows', 'darwin')][string]$Platform,
    [Parameter(Mandatory)][string]$Binary
)

$ErrorActionPreference = 'Stop'
$libdir = rustc --print target-libdir
if ($LASTEXITCODE -ne 0) { throw 'Cannot locate Rust toolchain' }
$readobj = Join-Path (Split-Path $libdir) 'bin/llvm-readobj'
[string[]]$options = switch ($Platform) {
    linux   { '--needed-libs'; '--program-headers' }
    windows { '--coff-imports' } # Includes normal and delay-load imports.
    darwin  { '--needed-libs' }
}
$headers = & $readobj @options $Binary
if ($LASTEXITCODE -ne 0) { throw "Cannot inspect $Binary" }

switch ($Platform) {
    linux {
        if (!($headers -cmatch '^Format: elf64-') -or !($headers -cmatch '^ProgramHeaders \[') -or
            !(($headers -join "`n") -cmatch '(?m)^NeededLibraries \[\n\]$') -or
            ($headers -match 'Type: PT_INTERP\b')) {
            throw "$Binary must be a static ELF with no PT_INTERP or DT_NEEDED"
        }
    }
    windows {
        if (!($headers -cmatch '^Format: COFF-')) { throw "Not a PE binary: $Binary" }
        $libraries = @($headers | Select-String '^  Name: (.+)$' | ForEach-Object { $_.Matches[0].Groups[1].Value })
        if (!$libraries.Count) { throw "Expected Windows OS imports in $Binary" }
        $osDlls = @('kernel32.dll', 'ntdll.dll', 'api-ms-win-core-synch-l1-2-0.dll', 'bcryptprimitives.dll',
                    'bcrypt.dll', 'advapi32.dll', 'ws2_32.dll', 'crypt32.dll')
        foreach ($dll in $libraries) {
            if ($dll -notin $osDlls) { throw "Unexpected Windows import in ${Binary}: $dll (static CRT and OS DLLs only)" }
        }
    }
    darwin {
        if (!($headers -cmatch '^Format: Mach-O ')) { throw "Not a Mach-O binary: $Binary" }
        $block = [regex]::Match(($headers -join "`n"), '(?ms)^NeededLibraries \[\n(.*?)^\]$')
        if (!$block.Success -or !$block.Groups[1].Value.Trim()) { throw "Expected system dylibs in $Binary" }
        foreach ($library in $block.Groups[1].Value.Trim().Split("`n")) {
            if ($library.Trim() -cnotmatch '^(/usr/lib/|/System/Library/Frameworks/)') {
                throw "Unexpected non-system macOS dependency in ${Binary}: $($library.Trim())"
            }
        }
    }
}
Write-Output "Verified $Platform linkage: $Binary"
