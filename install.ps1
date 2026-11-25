# Exploitless installer for Windows (PowerShell).
#   .\install.ps1                    # every agent found on this machine
#   .\install.ps1 claude codex       # specific agents
#   .\install.ps1 -Project cursor    # into the current project
param([switch]$Project, [switch]$Uninstall, [Parameter(ValueFromRemainingArguments)][string[]]$Targets)
$ErrorActionPreference = "Stop"
$Src = $PSScriptRoot
$H = $env:USERPROFILE
$Table = [ordered]@{
  claude   = @("$H\.claude\skills",            ".claude\skills",    "$H\.claude")
  agents   = @("$H\.agents\skills",            ".agents\skills",    $null)
  codex    = @("$H\.agents\skills",            ".agents\skills",    "$H\.codex")
  cursor   = @("$H\.cursor\skills",            ".cursor\skills",    "$H\.cursor")
  copilot  = @("$H\.copilot\skills",           ".github\skills",    "$H\.copilot")
  gemini   = @("$H\.gemini\skills",            ".gemini\skills",    "$H\.gemini")
  openclaw = @("$H\.openclaw\skills",          "skills",            "$H\.openclaw")
  hermes   = @("$H\.hermes\skills\security",   ".hermes\skills",    "$H\.hermes")
  cline    = @("$H\.cline\skills",             ".cline\skills",     "$H\.cline")
  opencode = @("$H\.config\opencode\skills",   ".opencode\skills",  "$H\.config\opencode")
  kiro     = @("$H\.kiro\skills",              ".kiro\skills",      "$H\.kiro")
}
if (-not (Test-Path "$Src\SKILL.md")) { throw "Run this from the exploitless repo (SKILL.md not found)." }
if (-not $Targets) {
  if ($Project) { $Targets = @("agents","claude") }
  else { $Targets = @("agents") + ($Table.Keys | Where-Object { $Table[$_][2] -and (Test-Path $Table[$_][2]) }) }
}
$seen = @{}
foreach ($t in $Targets) {
  if (-not $Table.Contains($t)) { Write-Host "skip: unknown target '$t'"; continue }
  $base = if ($Project) { Join-Path (Get-Location) $Table[$t][1] } else { $Table[$t][0] }
  $dest = Join-Path $base "exploitless"
  if ($seen[$dest]) { continue }; $seen[$dest] = $true
  if ($Uninstall) {
    if (Test-Path "$dest\SKILL.md") { Remove-Item -Recurse -Force $dest; Write-Host "removed  $t -> $dest" } else { Write-Host "absent   $t -> $dest" }
    continue
  }
  New-Item -ItemType Directory -Force -Path "$dest\references", "$dest\agents" | Out-Null
  Copy-Item "$Src\SKILL.md" $dest -Force
  Copy-Item "$Src\references\*.md" "$dest\references" -Force
  Copy-Item "$Src\agents\*" "$dest\agents" -Force
  Write-Host "installed $t -> $dest"
}
if (-not $Uninstall) { Write-Host "`nDone. Restart your agent, then ask: `"Run an Exploitless security audit on this app.`"" }
