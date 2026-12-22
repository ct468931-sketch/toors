#requires -Version 5.0
<#
    DVWA one-click fix
    ------------------
    Problem : security level always reverts to "impossible" + "CSRF token incorrect"

    Root cause (verified in source):
      * dvwa/includes/dvwaPage.inc.php:136  dvwaSecurityLevelGet() reads ONLY $_COOKIE['security']
      * dvwa/includes/dvwaPage.inc.php:26   startup resets the cookie to the configured
                                            default ('impossible') whenever the cookie is
                                            missing or invalid
      * dvwa/includes/dvwaPage.inc.php:149  setcookie('security', ..., NULL /* path */)
                                            -> no Path attribute -> the browser stores the
                                            cookie under the CURRENT DIRECTORY. Visiting
                                            /vulnerabilities/... then creates a second,
                                            different "security" cookie for that sub-path.
                                            Two cookies with the same name = undefined winner.
      * security.php:15                     checkToken() runs BEFORE the level is saved, so a
                                            token mismatch aborts the whole POST.

    What this script changes (all idempotent, backups kept as *.bak-<timestamp>):
      1. config/config.inc.php        default_security_level -> 'low'
      2. dvwaPage.inc.php:149         setcookie gets an explicit Path=/ plus a $_SESSION copy
      3. dvwaPage.inc.php             every request re-syncs the cookie from
                                      $_SESSION (or the configured default) -> stale
                                      per-directory cookies can no longer win
      4. dvwaPage.inc.php line 1      strip the stray blank line / BOM before <?php
      5. HTTP self-test               login -> set level -> read back the cookie

    Usage:
        .\fix_dvwa.ps1              apply + verify
        .\fix_dvwa.ps1 -Revert      restore newest backups
        .\fix_dvwa.ps1 -NoVerify    apply only
#>
param(
    [switch]$Revert,
    [switch]$NoVerify,
    [switch]$NoBrowser,
    [string]$Base = 'http://127.0.0.1',
    [string]$User = 'admin',
    [string]$Pass = 'password'
)

$ErrorActionPreference = 'Stop'
$Root  = 'C:\phpstudy_pro\WWW'
$Cfg   = Join-Path $Root 'config\config.inc.php'
$Page  = Join-Path $Root 'dvwa\includes\dvwaPage.inc.php'
$Utf8  = New-Object System.Text.UTF8Encoding($false)
$Stamp = Get-Date -Format 'yyyyMMdd-HHmmss'

function Info($m) { Write-Host "  [*] $m" -ForegroundColor Cyan }
function Good($m) { Write-Host "  [+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "  [!] $m" -ForegroundColor Yellow }
function Fail($m) { Write-Host "  [x] $m" -ForegroundColor Red }

function Show-Header { Write-Host ''
  Write-Host '============================================================' -ForegroundColor Magenta
  Write-Host '  DVWA FIX  -  security level + CSRF token' -ForegroundColor Magenta
  Write-Host '============================================================' -ForegroundColor Magenta }

# ---------------------------------------------------------------- revert
if ($Revert) {
    Show-Header
    Info 'restoring newest backups'
    foreach ($f in @($Cfg, $Page)) {
        $bak = Get-ChildItem "$f.bak-*" -ErrorAction SilentlyContinue |
               Sort-Object LastWriteTime -Descending | Select-Object -First 1
        if ($bak) {
            Copy-Item $bak.FullName $f -Force
            Good ("restored " + (Split-Path $f -Leaf) + " from " + $bak.Name)
        } else {
            Warn ("no backup for " + (Split-Path $f -Leaf))
        }
    }
    Write-Host ''
    exit 0
}

# ------------------------------------------------------------- pre-check
Show-Header

foreach ($f in @($Cfg, $Page)) {
    if (-not (Test-Path $f)) { Fail "missing file: $f"; exit 1 }
}

Write-Host ''
Info 'step 1/6  backup'
Copy-Item $Cfg  "$Cfg.bak-$Stamp"  -Force
Copy-Item $Page "$Page.bak-$Stamp" -Force
Good "config.inc.php  -> $(Split-Path $Cfg -Leaf).bak-$Stamp"
Good "dvwaPage.inc.php -> $(Split-Path $Page -Leaf).bak-$Stamp"

# -------------------------------------------------- patch 1: default = low
Write-Host ''
Info 'step 2/6  config/config.inc.php : default_security_level -> low'
$cfgText = [IO.File]::ReadAllText($Cfg)
$cfgPat  = "\[\s*'default_security_level'\s*\]\s*=\s*'([a-z]+)';"
$m = [regex]::Match($cfgText, $cfgPat)
if (-not $m.Success) {
    Fail 'cannot find default_security_level in config.inc.php'
} elseif ($m.Groups[1].Value -eq 'low') {
    Good "already 'low', skipped"
} else {
    $rx = New-Object System.Text.RegularExpressions.Regex($cfgPat)
    $cfgText = $rx.Replace($cfgText, "[ 'default_security_level' ] = 'low';", 1)
    [IO.File]::WriteAllText($Cfg, $cfgText, $Utf8)
    Good ("changed '" + $m.Groups[1].Value + "' -> 'low'")
}

# ------------------------------------- patch 2 + 3 + 4 : dvwaPage.inc.php
Write-Host ''
Info 'step 3/6  dvwaPage.inc.php : strip leading blank / BOM'
$text = [IO.File]::ReadAllText($Page)
$pos  = $text.IndexOf('<?php')
if ($pos -lt 0) {
    Fail 'no <?php found in dvwaPage.inc.php'
} elseif ($pos -eq 0) {
    Good 'file already starts with <?php'
} else {
    $text = $text.Substring($pos)
    Good "removed $pos leading byte(s)"
}

Write-Host ''
Info 'step 4/6  dvwaPage.inc.php : explicit cookie Path + $_SESSION copy'
$oldCookie = 'setcookie( ''security'', $pSecurityLevel, NULL, NULL, NULL, NULL, $httponly );'
$newCookie = '$_SESSION[ ''security'' ] = $pSecurityLevel; setcookie( ''security'', $pSecurityLevel, 0, ''/'', '''', false, $httponly );'

if ($text.Contains('0, ''/'', '''', false, $httponly')) {
    Good 'cookie path already patched, skipped'
} elseif ($text.Contains($oldCookie)) {
    $text = $text.Replace($oldCookie, $newCookie)
    Good 'setcookie now uses Path=/ and mirrors the value into $_SESSION'
} else {
    Warn 'setcookie line not found verbatim - skipped (edit it by hand, see report)'
}

Write-Host ''
Info 'step 5/6  dvwaPage.inc.php : sync level on every request'
if ($text.Contains('DSH-FIX')) {
    Good 'sync hook already present, skipped'
} else {
    $anchor = '// DVWA version'
    $index  = $text.IndexOf($anchor)
    if ($index -lt 0) {
        Warn 'anchor "// DVWA version" not found - sync hook skipped'
    } else {
        $hook = @'
// DSH-FIX: if the session already knows the level, re-apply it on every request with
// Path=/ so that stale same-name cookies created under a sub-directory cannot win.
// DVWA 1.10 calls setcookie() without a Path, so /vulnerabilities/... gets its own copy.
if( isset( $_SESSION['security'] ) && in_array( $_SESSION['security'], $security_levels ) ) {
	dvwaSecurityLevelSet( $_SESSION['security'] );
}

'@
        $text = $text.Insert($index, $hook)
        Good 'hook inserted: level is now cookie-independent'
    }
}

[IO.File]::WriteAllText($Page, $text, $Utf8)
Good 'dvwaPage.inc.php written (UTF-8, no BOM)'

if ($NoVerify) {
    Write-Host ''
    Warn 'self-test skipped (-NoVerify)'
    Write-Host ''
    exit 0
}

# ---------------------------------------------------------- self-test
Write-Host ''
Info 'step 6/6  HTTP self-test'
$ok = $true
$level = $null
$path  = $null
try {
    $s = New-Object Microsoft.PowerShell.Commands.WebRequestSession

    $r = Invoke-WebRequest "$Base/login.php" -WebSession $s -UseBasicParsing -TimeoutSec 10
    $t = [regex]::Match($r.Content, "name='user_token' value='([^']+)'")
    if (-not $t.Success) { throw 'login page has no user_token' }
    $null = Invoke-WebRequest "$Base/login.php" -Method Post -WebSession $s -UseBasicParsing `
        -Body @{ username = $User; password = $Pass; Login = 'Login'; user_token = $t.Groups[1].Value } `
        -TimeoutSec 10

    $r2 = Invoke-WebRequest "$Base/security.php" -WebSession $s -UseBasicParsing -TimeoutSec 10
    $t2 = [regex]::Match($r2.Content, "name='user_token' value='([^']+)'")
    if (-not $t2.Success) { throw 'security.php has no user_token (still blocked?)' }
    $null = Invoke-WebRequest "$Base/security.php" -Method Post -WebSession $s -UseBasicParsing `
        -Body @{ security = 'low'; seclev_submit = 'Submit'; user_token = $t2.Groups[1].Value } `
        -TimeoutSec 10

    $cookie = $s.Cookies.GetCookies("$Base/") | Where-Object { $_.Name -eq 'security' }
    if (-not $cookie) { throw 'no "security" cookie after switch' }
    $level = $cookie.Value
    $path  = $cookie.Path
    Good "cookie written: security=$level  path=$path"

    $r3 = Invoke-WebRequest "$Base/vulnerabilities/xss_r/?name=DSHTEST" -WebSession $s -UseBasicParsing -TimeoutSec 10
    if ($r3.Content -match 'DSHTEST') {
        Good 'xss_r reflects the parameter -> level is NOT impossible'
    } else {
        $ok = $false
        Warn 'xss_r did not reflect - level may still be impossible'
    }
} catch {
    $ok = $false
    Warn ("self-test failed: " + $_.Exception.Message)
    Warn 'Apache may be stopped, or admin/password is different'
}

Write-Host ''
Write-Host '============================================================'
if ($ok -and $level -eq 'low') {
    Write-Host '  FIXED' -ForegroundColor Green
} else {
    Write-Host '  PARTIALLY FIXED - see the notes above' -ForegroundColor Yellow
}
Write-Host '============================================================'
Write-Host ''
Write-Host '  Next steps:' -ForegroundColor Cyan
Write-Host '    1. refresh DVWA in the browser (Ctrl+F5)'
Write-Host '    2. the bottom-left level should now read "low" and stay'
Write-Host '    3. if it still says impossible, clear cookies for 127.0.0.1:'
Write-Host '       F12 -> Application -> Cookies -> right-click -> Clear'
Write-Host ''
Write-Host ("  Rollback: .\fix_dvwa.ps1 -Revert   (backups stamped " + $Stamp + ")")
Write-Host ''

if (-not $NoBrowser) {
    Start-Process "$Base/security.php"
}
