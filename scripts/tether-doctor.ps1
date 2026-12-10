<#
.SYNOPSIS
    tether-doctor.ps1 - read-only self-check for a Tether client install on Windows.

.DESCRIPTION
    The Windows counterpart of scripts/tether-doctor.sh. It never changes system state: no firewall
    edits, no DNS changes, no route changes. Every check prints PASS / WARN / FAIL and the script
    exits non-zero only when a check that should work is broken.

    Where the shell version reads /proc/net/route, this one uses Get-NetRoute; where it calls
    `nft list`, this one uses Get-NetFirewallRule.

.PARAMETER Server
    Control plane URL to probe when the state file has none.

.PARAMETER StateFile
    Path to client.toml. Defaults to %APPDATA%\tether\client.toml.

.EXAMPLE
    .\tether-doctor.ps1

.EXAMPLE
    .\tether-doctor.ps1 -Server https://tether.example.com

.NOTES
    Set TETHER_BIN to point at a tether.exe that is not on PATH.
#>

[CmdletBinding()]
param(
    [string]$Server = $env:TETHER_SERVER,
    [string]$StateFile = $env:TETHER_CLIENT_STATE,
    [int]$TimeoutSec = 5
)

$script:Failed = $false

function Write-Pass { param([string]$Message) Write-Host "  PASS  $Message" -ForegroundColor Green }
function Write-Warn { param([string]$Message) Write-Host "  WARN  $Message" -ForegroundColor Yellow }
function Write-Bad  { param([string]$Message) Write-Host "  FAIL  $Message" -ForegroundColor Red; $script:Failed = $true }
function Write-Info { param([string]$Message) Write-Host "        $Message" -ForegroundColor DarkGray }
function Write-Section { param([string]$Title) Write-Host ""; Write-Host $Title -ForegroundColor Cyan }

# ---------------------------------------------------------------------------
# 1. Binary
# ---------------------------------------------------------------------------
Write-Section "binary"

$bin = $null
if ($env:TETHER_BIN -and (Test-Path $env:TETHER_BIN)) {
    $bin = $env:TETHER_BIN
} else {
    $cmd = Get-Command tether.exe -ErrorAction SilentlyContinue
    if ($cmd) {
        $bin = $cmd.Source
    } elseif (Test-Path ".\target\release\tether.exe") {
        $bin = ".\target\release\tether.exe"
    } elseif (Test-Path ".\target\debug\tether.exe") {
        $bin = ".\target\debug\tether.exe"
    }
}

if (-not $bin) {
    Write-Bad "tether.exe not found (set TETHER_BIN or install it)"
} else {
    Write-Pass "tether binary: $bin"
    $version = & $bin --version 2>$null | Select-Object -First 1
    if ($version) { Write-Info $version }
}

# ---------------------------------------------------------------------------
# 2. Configuration / state file
# ---------------------------------------------------------------------------
Write-Section "configuration"

if (-not $StateFile) {
    $StateFile = Join-Path $env:APPDATA "tether\client.toml"
}

$cfgServer = $null
if (Test-Path $StateFile) {
    Write-Pass "state file: $StateFile"
    # The file holds a bearer token; a world-readable ACL is a real finding on a shared machine.
    try {
        $acl = Get-Acl $StateFile
        $broad = $acl.Access | Where-Object {
            $_.IdentityReference -match 'Everyone|BUILTIN\\Users|Authenticated Users' -and
            $_.FileSystemRights -match 'Read'
        }
        if ($broad) {
            Write-Warn "state file is readable by non-owners (it holds a token); restrict the ACL"
        } else {
            Write-Info "ACL restricts the token to its owner (ok)"
        }
    } catch {
        Write-Info "could not inspect the ACL: $($_.Exception.Message)"
    }
    $line = Select-String -Path $StateFile -Pattern '^\s*server\s*=\s*"(.*)"' |
        Select-Object -First 1
    if ($line) {
        $cfgServer = $line.Matches[0].Groups[1].Value
        Write-Info "server: $cfgServer"
    }
} else {
    Write-Warn "no state file at $StateFile (run ``tether login --server <url>``)"
}

if (-not $Server) { $Server = $cfgServer }
if ($Server) {
    $Server = $Server.TrimEnd('/')
    if ($Server -notmatch '^https?://') { $Server = "https://$Server" }
}

# ---------------------------------------------------------------------------
# 3. Control plane reachability
# ---------------------------------------------------------------------------
Write-Section "control plane"

function Test-Endpoint {
    param([string]$Url)
    try {
        $resp = Invoke-WebRequest -Uri $Url -TimeoutSec $TimeoutSec -UseBasicParsing `
            -ErrorAction Stop
        return [int]$resp.StatusCode
    } catch {
        # A non-2xx still carries a status code and is worth reporting; a transport failure is 000.
        if ($_.Exception.Response) { return [int]$_.Exception.Response.StatusCode }
        return 0
    }
}

if (-not $Server) {
    Write-Warn "no server configured; skipping reachability check"
} else {
    $code = Test-Endpoint "$Server/healthz"
    switch ($code) {
        200     { Write-Pass "/healthz on $Server" }
        0       { Write-Bad  "/healthz on $Server unreachable (network or DNS)" }
        default { Write-Warn "/healthz on $Server returned HTTP $code" }
    }

    $rcode = Test-Endpoint "$Server/readyz"
    switch ($rcode) {
        200     { Write-Pass "/readyz on $Server" }
        0       { Write-Warn "/readyz not reachable" }
        default { Write-Warn "/readyz returned HTTP $rcode (database?)" }
    }
}

# ---------------------------------------------------------------------------
# 4. Egress guard (Windows firewall rule installed by the netsh backend)
# ---------------------------------------------------------------------------
Write-Section "egress guard"

try {
    $rules = Get-NetFirewallRule -DisplayName "TetherGuard" -ErrorAction SilentlyContinue
    if ($rules) {
        $ruleCount = @($rules).Count
        Write-Pass "Windows firewall rule TetherGuard exists ($ruleCount rule(s))"
        $rules | Select-Object -First 5 | ForEach-Object {
            Write-Info "$($_.DisplayName) [$($_.Direction) $($_.Action) $($_.Enabled)]"
        }
        if ($ruleCount -gt 5) { Write-Info "... and $($ruleCount - 5) more" }
    } else {
        Write-Info "no TetherGuard firewall rule (guard is released, which is normal)"
    }
} catch {
    Write-Warn "cannot read firewall rules (run as Administrator for full detail)"
}

# ---------------------------------------------------------------------------
# 5. Default route / third-party TUN
# ---------------------------------------------------------------------------
Write-Section "routing"

try {
    $route = Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction Stop |
        Sort-Object -Property RouteMetric | Select-Object -First 1
    if ($route) {
        $iface = $route.InterfaceAlias
        Write-Info "default route interface: $iface"
        if ($iface -match '^(tun|tap|utun|wg|tailscale|zt|ppp|nordlynx|proton)') {
            Write-Warn "default route is a tunnel ($iface); another VPN may be forwarding Tether traffic"
        } else {
            Write-Pass "default route is not a foreign tunnel ($iface)"
        }
    } else {
        Write-Warn "could not read a default route"
    }
} catch {
    Write-Warn "could not determine the default route: $($_.Exception.Message)"
}

# WinINET proxy: a proxy in the path can silently carry provider traffic.
try {
    $proxy = Get-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' `
        -ErrorAction Stop
    if ($proxy.ProxyEnable -eq 1 -and $proxy.ProxyServer) {
        Write-Warn "WinINET proxy enabled: $($proxy.ProxyServer)"
    } else {
        Write-Pass "no WinINET proxy configured"
    }
} catch {
    Write-Info "could not read the WinINET proxy setting"
}

$proxyEnv = @('http_proxy','https_proxy','all_proxy','HTTP_PROXY','HTTPS_PROXY','ALL_PROXY') |
    Where-Object { (Get-Item "Env:$_" -ErrorAction SilentlyContinue) }
if ($proxyEnv) {
    Write-Warn "system proxy variables set: $($proxyEnv -join ', ')"
} else {
    Write-Pass "no system proxy variables set"
}

# ---------------------------------------------------------------------------
# 6. Provider DNS sanity (detection only)
# ---------------------------------------------------------------------------
Write-Section "dns"

$hosts = if ($env:TETHER_GUARD_HOSTS) {
    $env:TETHER_GUARD_HOSTS -split ','
} else {
    @('api.anthropic.com','claude.ai','api.openai.com')
}

foreach ($host in $hosts) {
    $host = $host.Trim()
    if (-not $host) { continue }
    try {
        $addrs = Resolve-DnsName -Name $host -Type A -ErrorAction Stop |
            Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress }
        if (-not $addrs) {
            Write-Warn "$host does not resolve (DNS blocked or offline)"
            continue
        }
        $private = $addrs | Where-Object {
            $_ -match '^(127\.|10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)'
        }
        if ($private) {
            Write-Warn "$host resolves to a private address ($($addrs -join ' ')): possible DNS hijack"
        } else {
            Write-Pass "$host -> $($addrs -join ' ')"
        }
    } catch {
        Write-Warn "$host does not resolve (DNS blocked or offline)"
    }
}

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Section "summary"
if (-not $script:Failed) {
    Write-Host "  no blocking problems found"
    exit 0
} else {
    Write-Host "  at least one check failed; see the FAIL lines above"
    exit 1
}
